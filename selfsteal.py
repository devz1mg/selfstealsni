#!/usr/bin/env python3
"""Set up a loopback TLS origin for an existing Xray REALITY inbound. Python 3.9+."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

VHOST = Path("/etc/nginx/conf.d/selfsteal.conf")
STATE = Path("/var/lib/selfstealsni")
SYSFILE = Path("/etc/sysctl.d/90-selfstealsni.conf")
MARK = "# managed by selfstealsni/v1\n"
PAGE = "Стенд работает"


class Error(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Error(message)


def fqdn(s):
    require(
        isinstance(s, str)
        and 1 < len(s) <= 253
        and "." in s
        and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", x)
            for x in s.split(".")
        ),
        "Нужен DNS-домен без схемы, порта и пробелов (IDN: punycode).",
    )
    try:
        ipaddress.ip_address(s)
    except ValueError:
        return s
    raise Error("Нужен домен, не IP-адрес.")


def safe_path(s):
    require(
        isinstance(s, str)
        and re.fullmatch(r"/[A-Za-z0-9_+@./ :\-]+", s)
        and not any(x in ("", ".", "..") for x in s.split("/")[1:]),
        "Нужен безопасный абсолютный путь без .., переменных и управляющих символов.",
    )
    return s


def make_plan(a):
    d = fqdn(a.domain)
    require(1024 <= a.port <= 65535, "Порт nginx: 1024–65535; 443 оставь Xray.")
    require(not a.webroot or a.issue, "--webroot используется только с --issue.")
    require(not a.key or a.cert, "--key указывается вместе с --cert.")
    if a.webroot:
        safe_path(a.webroot)
    if a.ca:
        safe_path(a.ca)
    if a.issue:
        directory = "/etc/letsencrypt/live/selfstealsni-" + d.lower()
        cert, key = directory + "/fullchain.pem", directory + "/privkey.pem"
    elif a.cert:
        cert = safe_path(a.cert)
        key = safe_path(a.key or cert.rsplit("/", 1)[0] + "/privkey.pem")
    else:
        directory = safe_path(a.cert_dir.rstrip("/"))
        cert, key = directory + "/fullchain.pem", directory + "/privkey.pem"
    require(cert != key, "Сертификат и закрытый ключ должны быть разными файлами.")
    plan = {
        "domain": d,
        "port": a.port,
        "certificate": cert,
        "key_file": key,
        "ca": a.ca,
        "realitySettings": {
            "target": f"127.0.0.1:{a.port}",
            "serverNames": [d],
            "xver": 0,
        },
        "sysctl": settings(a),
    }
    if a.network in ("idle", "mobile"):
        plan["sockopt"] = {
            "tcpKeepAliveIdle": a.idle,
            "tcpKeepAliveInterval": a.interval,
        }
    return plan


def render(p, version):
    listen = "ssl;\n    http2 on;" if version >= (1, 25, 1) else "ssl http2;"
    return (
        MARK
        + f'''server {{
    listen 127.0.0.1:{p["port"]} {listen}
    server_name {p["domain"]};
    ssl_certificate "{p["certificate"]}";
    ssl_certificate_key "{p["key_file"]}";
    ssl_protocols TLSv1.2 TLSv1.3;
    location = / {{
        default_type text/html;
        charset utf-8;
        return 200 '<!doctype html><html lang="ru"><meta charset="utf-8"><title>Тестовый сервер</title><h1>{PAGE}</h1></html>';
    }}
    location / {{ return 404; }}
}}
'''
    )


def run(*args, timeout=20, check=True):
    try:
        r = subprocess.run(
            [str(x) for x in args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as ex:
        raise Error(f"{args[0]}: не удалось запустить или истёк таймаут.") from ex
    if check and r.returncode:
        raise Error(
            f"{args[0]}: код {r.returncode}. Проверь журнал службы или запусти проверку вручную."
        )
    return r


def read_regular(path):
    require(not path.is_symlink(), f"Не заменяю символическую ссылку: {path}")
    if not path.exists():
        return None
    require(path.is_file(), f"Ожидался обычный файл: {path}")
    return (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))


def put(path, item):
    if item is None:
        path.unlink(missing_ok=True)
        return
    data, mode = item
    fd, name = tempfile.mkstemp(prefix=".selfsteal-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(name, mode)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def json_item(data):
    return (
        json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2).encode() + b"\n",
        0o600,
    )


def change_files(updates, accept, recover):
    old = {p: read_regular(p) for p in updates}
    touched = []
    try:
        for p, new in updates.items():
            if old[p] == new:
                continue
            touched.append(p)
            put(p, new)
        accept()
    except BaseException as first:
        errors = []
        for p in reversed(touched):
            try:
                put(p, old[p])
            except Exception as e:
                errors.append(str(e))
        try:
            recover()
        except Exception as e:
            errors.append(str(e))
        if errors:
            raise Error("Откат требует проверки: " + "; ".join(errors)) from first
        raise


def listeners(port):
    # A TIME_WAIT socket is not a listener; consider IPv6 as well as IPv4.
    return run("ss", "-H", "-ltn", f"sport = :{port}").stdout.splitlines()


def package_port80_free():
    if shutil.which("ss"):
        return not listeners(80)
    tables = [x for x in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")) if x.is_file()]
    require(tables, "Не удалось проверить TCP/80; установи iproute2.")
    for table in tables:
        for row in table.read_text().splitlines()[1:]:
            col = row.split()
            if col[3] == "0A" and int(col[1].split(":")[-1], 16) == 80:
                return False
    return True


def tcp_counters(text):
    names = {
        "Tcp.RetransSegs",
        "Tcp.EstabResets",
        "TcpExt.TCPTimeouts",
        "TcpExt.TCPMTUPFail",
        "TcpExt.TCPMTUPSuccess",
    }
    lines = text.splitlines()
    result = {}
    for header, values in zip(lines, lines[1:]):
        h = header.split()
        v = values.split()
        if not h or len(h) != len(v) or h[0] != v[0]:
            continue
        for name, raw in zip(h[1:], v[1:]):
            key = h[0].rstrip(":") + "." + name
            if key in names and raw.isdecimal():
                result[key] = int(raw)
    return result


def diagnose(seconds, port):
    require(
        1 <= seconds <= 120 and 1 <= port <= 65535,
        "Допустимо 1–120 с и TCP-порт 1–65535.",
    )

    def sample():
        return tcp_counters(
            "\n".join(Path("/proc/net/" + n).read_text() for n in ("snmp", "netstat"))
        )

    first = sample()
    time.sleep(seconds)
    last = sample()
    count = len(
        run(
            "ss", "-H", "-tn", "state", "established", f"sport = :{port}"
        ).stdout.splitlines()
    )
    return {
        "interval_seconds": seconds,
        "public_port": port,
        "established_on_port": count,
        "host_tcp_delta": {k: last[k] - v for k, v in first.items() if k in last},
    }


def cert_check(p):
    cert, key = p["certificate"], p["key_file"]
    require(
        Path(cert).is_file() and Path(key).is_file(),
        "Не найдена пара PEM. Если имя ключа отличается, передай --cert и --key.",
    )
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
            cert, key, password=lambda: ""
        )
    except (OSError, ValueError) as ex:
        raise Error(
            "nginx нужен читаемый PEM и соответствующий ключ без пароля."
        ) from ex
    san = run("openssl", "x509", "-in", cert, "-noout", "-ext", "subjectAltName").stdout
    require(b"DNS:" in san, "В сертификате нет DNS SAN.")
    ca = ["-CAfile", p["ca"]] if p["ca"] else []
    r = run(
        "openssl",
        "verify",
        "-purpose",
        "sslserver",
        "-verify_hostname",
        p["domain"],
        *ca,
        "-untrusted",
        cert,
        cert,
        check=False,
    )
    require(
        not r.returncode,
        "Не подтверждены срок, имя или цепочка сертификата. Для частного CA передай --ca.",
    )
    return hashlib.sha256(
        run("openssl", "x509", "-in", cert, "-outform", "DER").stdout
    ).digest()


def live(p, fingerprint):
    d, n = p["domain"], p["port"]
    ctx = ssl.create_default_context(cafile=p["ca"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])
    with (
        socket.create_connection(("127.0.0.1", n), timeout=2) as s,
        ctx.wrap_socket(s, server_hostname=d) as tls,
    ):
        require(
            tls.selected_alpn_protocol() == "h2"
            and hashlib.sha256(tls.getpeercert(binary_form=True) or b"").digest()
            == fingerprint,
            "Не совпал отдаваемый сертификат или ALPN h2.",
        )
    ca = ["--cacert", p["ca"]] if p["ca"] else []
    r = run(
        "curl",
        "-q",
        "--noproxy",
        "*",
        "--tlsv1.3",
        "--http2",
        "-fsS",
        "--max-time",
        "4",
        *ca,
        "--resolve",
        f"{d}:{n}:127.0.0.1",
        "-w",
        "\n%{http_version} %{http_code}",
        f"https://{d}:{n}/",
    )
    require(
        r.stdout.endswith(b"\n2 200") and PAGE.encode() in r.stdout,
        "Ожидалась страница стенда и HTTP/2 200.",
    )


def health(p, fingerprint, attempts=12):
    for i in range(attempts):
        try:
            rows = listeners(p["port"])
            require(
                len(rows) == 1
                and rows[0].split()[3] == f"127.0.0.1:{p['port']}".encode(),
                "Ожидался единственный loopback-слушатель.",
            )
            live(p, fingerprint)
            return
        except (OSError, Error) as ex:
            if i == attempts - 1:
                raise Error(
                    "Локальная проверка TLS 1.3 / HTTP/2 не прошла: " + str(ex)
                ) from ex
            time.sleep(0.22)


def nginx_test(included=False):
    r = run("nginx", "-T" if included else "-t", check=False)
    if r.returncode:
        # Do not echo nginx -T or arbitrary stderr: unrelated vhosts may contain secrets.
        hit = re.search(
            rb'\[emerg\](?:\s+\d+#\d+:)?\s+unknown directive "http2" in '
            + re.escape(os.fsencode(VHOST))
            + rb":(\d+)[ \t\r]*$",
            r.stderr,
            re.M,
        )
        if hit:
            raise LegacyHttp2(int(hit[1]))
        if (
            b"requires ngx_http_v2_module" in r.stderr
            or b"requires the ngx_http_v2_module" in r.stderr
        ):
            raise Error(
                "Эта сборка nginx не поддерживает HTTP/2. Проверь nginx -V; нужен ngx_http_v2_module."
            )
        raise Error(
            "Конфигурация не прошла nginx -t. Точная причина на сервере: sudo nginx -t."
        )
    require(
        b"conflicting server name" not in r.stderr.lower(),
        "nginx сообщил о конфликте server_name. Проверь sudo nginx -t.",
    )
    if included:
        require(
            ("# configuration file " + str(VHOST) + ":").encode() in r.stdout,
            "nginx не включает управляемый conf.d/selfsteal.conf.",
        )


def active():
    return (
        run("systemctl", "is-active", "--quiet", "nginx", check=False).returncode == 0
    )


def activate():
    nginx_test(True)
    run("systemctl", "reload" if active() else "start", "nginx")


def restore_service(was_active):
    nginx_test()
    if was_active:
        run("systemctl", "reload" if active() else "start", "nginx")
    elif active():
        run("systemctl", "stop", "nginx")


@contextlib.contextmanager
def locked():
    import fcntl

    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = STATE.lstat()
    require(
        stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and st.st_mode & 0o077 == 0,
        "Каталог состояния должен быть root:0700.",
    )
    with (STATE / "lock").open("a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Error("Уже выполняется другая операция selfstealsni.") from None
        yield


def acme_args(a, webroot):
    require(
        a.agree_tos,
        "Для нового сертификата прочти условия Let’s Encrypt и явно передай --agree-tos.",
    )
    if a.email:
        require(
            re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", a.email), "Некорректный email."
        )
    return [
        "certbot",
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "--keep-until-expiring",
        "--preferred-challenges",
        "http",
        "--cert-name",
        "selfstealsni-" + a.domain.lower(),
        "-d",
        a.domain,
        *(["--email", a.email] if a.email else ["--register-unsafely-without-email"]),
        *(["--webroot", "-w", webroot] if webroot else ["--standalone"]),
    ]


def webroot_probe(domain, webroot):
    import http.client
    import secrets

    root = Path(safe_path(webroot))
    require(root.is_dir(), "Каталог --webroot не найден.")
    dest = root / ".well-known" / "acme-challenge"
    for x in [*reversed(dest.parents), dest]:
        if x in (root / ".well-known", dest) and not x.exists():
            x.mkdir(mode=0o755)
        st = x.lstat()
        require(
            stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
            "Для webroot нужен настоящий каталог под контролем root (без ссылок и записи другими).",
        )
    token = secrets.token_hex(24)
    f = dest / token
    with f.open("xb") as out:
        out.write(token.encode())
    try:
        f.chmod(0o644)
        c = http.client.HTTPConnection("127.0.0.1", 80, timeout=3)
        try:
            c.request(
                "GET", "/.well-known/acme-challenge/" + token, headers={"Host": domain}
            )
            r = c.getresponse()
            require(
                r.status == 200 and r.read(128) == token.encode(),
                "Порт 80 занят, этот webroot не обслуживает challenge домена. Укажи --webroot или готовую пару.",
            )
        finally:
            c.close()
    finally:
        f.unlink(missing_ok=True)


def obtain(a):
    acme_args(a, None)  # consent before any challenge
    root = a.webroot
    if not root and listeners(80):
        root = "/var/www/html"
    if root:
        webroot_probe(a.domain, root)
    else:
        require(
            active(),
            "Для standalone сначала запусти настроенный nginx без слушателя :80; иначе последующий запуск может заблокировать продление. Либо используй webroot.",
        )
    r = run(*acme_args(a, root), timeout=300, check=False)
    require(
        not r.returncode,
        "Certbot не выпустил сертификат: проверь DNS, публичный TCP/80 и /var/log/letsencrypt/letsencrypt.log.",
    )


def dependencies(a):
    tools = {
        "nginx": "nginx",
        "openssl": "openssl",
        "curl": "curl",
        "sysctl": "procps",
        "ss": "iproute2",
    }
    if a.issue:
        tools["certbot"] = "certbot"
    missing = [pkg for tool, pkg in tools.items() if not shutil.which(tool)]
    if missing:
        require(
            a.install_deps and shutil.which("apt-get"),
            "Нужны пакеты: "
            + ", ".join(missing)
            + ". Для Debian/Ubuntu передай --install-deps.",
        )
        if "nginx" in missing:
            require(
                package_port80_free(),
                "Порт 80 занят: автоматическая установка пакетного nginx небезопасна.",
            )
        run("apt-get", "update", timeout=300)
        run(
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            *missing,
            "ca-certificates",
            timeout=600,
        )
    require(
        b"HTTP2" in run("curl", "-q", "-V").stdout,
        "Нужен curl с HTTP2 (пакет curl из Debian/Ubuntu).",
    )


HOOK = Path("/etc/letsencrypt/renewal-hooks/deploy/65-selfstealsni")


def load_doc(p):
    val = read_regular(p)
    if val is None:
        return None
    try:
        return json.loads(val[0])
    except (ValueError, UnicodeError) as ex:
        raise Error(f"Повреждён файл состояния {p}.") from ex


def digest(item):
    return None if item is None else hashlib.sha256(item[0]).hexdigest()


def state_files():
    return [VHOST, HOOK, STATE / "site.json"]


def snapshot(files, was_active):
    import base64

    records = []
    for path, new in files.items():
        old = read_regular(path)
        records.append(
            {
                "path": str(path),
                "expect": digest(new),
                "old": None
                if old is None
                else [base64.b64encode(old[0]).decode(), old[1]],
            }
        )
    return {"active": was_active, "files": records}


def rollback():
    import base64

    bak = STATE / "previous.json"
    data = load_doc(bak)
    require(data, "Нет сохранённой установки для отката.")
    updates = {}
    before = active()
    for rec in data["files"]:
        p = Path(rec["path"])
        require(p in state_files(), "Неизвестный путь в журнале отката.")
        x = rec["old"]
        updates[p] = (
            None if x is None else (base64.b64decode(x[0], validate=True), x[1])
        )
        require(
            digest(read_regular(p)) in (rec["expect"], digest(updates[p])),
            "Файл изменён вручную: автоматический откат отменён.",
        )
    updates[bak] = None

    def accept():
        restore_service(data["active"])
        prior = load_doc(STATE / "site.json")
        if prior and data["active"]:
            health(prior, cert_check(prior))

    change_files(updates, accept, lambda: restore_service(before))
    print("Предыдущая конфигурация nginx восстановлена. Сертификаты сохранены.")


def issue_hook(p):
    lineage = str(Path(p["certificate"]).parent)
    # lineage is produced locally from a validated DNS name, never from shell input.
    return (
        "#!/bin/sh\n"
        + MARK
        + f'[ "${{RENEWED_LINEAGE:-}}" = "{lineage}" ] || exit 0\n/usr/sbin/nginx -qt && /usr/bin/systemctl reload nginx\n'
    ).encode()


class LegacyHttp2(Error):
    def __init__(self, line):
        self.http2_line = line
        super().__init__(
            f"{VHOST}:{line}: nginx не распознаёт http2 on;. Проверь nginx -v и поддержку HTTP/2 в nginx -V."
        )


def manual_site(data):
    """Accept only this project's static site, not another site sharing its port or title."""

    def compact(text):
        raw = "\n".join(s for s in text.splitlines() if not s.lstrip().startswith("#"))
        # Ignore layout outside literals, never change the contents of a quoted PEM path or the page.
        flat = re.sub(
            r""""[^"\n]*"|'[^'\n]*'|\s+""",
            lambda m: " " if m[0].isspace() else m[0],
            raw,
        ).strip()
        return re.sub(r'(ssl_certificate(?:_key)? )([^"\s;]+);', r'\1"\2";', flat)

    try:
        flat = compact(data.decode("utf-8"))
        host = re.search(r"\bserver_name ([^ ;]+);", flat)
        listen = re.search(r"\blisten 127\.0\.0\.1:(\d{1,5}) ssl(?: http2)?;", flat)
        cert = re.search(r'\bssl_certificate "([^"]+)";', flat)
        key = re.search(r'\bssl_certificate_key "([^"]+)";', flat)
        if not (host and listen and cert and key):
            return None
        p = {
            "domain": fqdn(host[1]),
            "port": int(listen[1]),
            "certificate": safe_path(cert[1]),
            "key_file": safe_path(key[1]),
        }
        if 1024 <= p["port"] <= 65535 and any(
            flat == compact(render(p, v)) for v in ((1, 24, 0), (1, 25, 1))
        ):
            return p
    except (ValueError, Error):
        pass
    return None


def repair_legacy_http2(a, p, old, original, version, error):
    """Establish a tested rollback file before normal installation. Never reload in this step."""
    rows = old[0].splitlines()
    require(
        0 < error.http2_line <= len(rows)
        and re.fullmatch(rb"\s*http2\s+on;\s*", rows[error.http2_line - 1]),
        "Содержимое vhost не совпало с диагностикой nginx; ничего не исправлено.",
    )
    require(
        version < (1, 25, 1),
        "Этот nginx должен распознавать http2 on;. Проверь наличие ngx_http_v2_module (nginx -V); файл не изменён.",
    )
    if not a.issue:
        cert_check(p)  # do not change even the old file on bad operator input
    prior = dict(original)
    try:
        if not all(Path(prior[k]).is_file() for k in ("certificate", "key_file")):
            raise FileNotFoundError()
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
            prior["certificate"], prior["key_file"], password=lambda: ""
        )
    except (OSError, ValueError):
        require(
            not a.issue,
            "Старая пара PEM недоступна. Для восстановления передай существующую пару --cert-dir/--cert, а не --issue.",
        )
        prior.update({k: p[k] for k in ("domain", "certificate", "key_file")})
    compatible = (
        render(prior, version)
        .replace(MARK, "# Compatible manual fallback (pre-adoption).\n", 1)
        .encode()
    )
    require(
        read_regular(VHOST) == old,
        "Vhost изменился во время проверки; попробуй ещё раз.",
    )
    archive = STATE / ("legacy-http2-" + hashlib.sha256(old[0]).hexdigest() + ".bak")
    saved = read_regular(archive)
    if saved is None:
        put(archive, (old[0], 0o600))
    else:
        require(
            saved[0] == old[0] and (os.name != "posix" or saved[1] & 0o077 == 0),
            "Архив vhost не совпал; не перезаписываю.",
        )
    change_files({VHOST: (compatible, old[1])}, lambda: nginx_test(True), lambda: None)
    print(f"Исправлен синтаксис HTTP/2 старого шаблона, исходник: {archive}.")


def install(a, p):
    if a.issue:
        acme_args(a, None)
    old = read_regular(VHOST)
    owned = load_doc(STATE / "site.json")
    original = manual_site(old[0]) if old and not owned else None
    if old:
        if owned:
            require(
                old[0].startswith(MARK.encode())
                and digest(old) == owned["vhost_sha256"],
                "Управляемый vhost изменён вручную. Сначала разберись с изменениями.",
            )
        else:
            require(
                original,
                "Этот vhost отличается от ручного шаблона проекта; не перезаписываю.",
            )
            require(
                a.adopt,
                "Найден ручной шаблон selfstealsni. Для его переноса повтори install с --adopt.",
            )
    else:
        require(
            not owned, "Управляемый vhost исчез: автоматическая перезапись отключена."
        )
    dependencies(a)
    was = active()
    # An nginx wildcard listener must not turn a nominally local endpoint into a public one.
    listening = run("ss", "-H", "-ltnp", f"sport = :{p['port']}").stdout.splitlines()
    for row in listening:
        fields = row.split()
        require(
            len(fields) > 4
            and fields[3] == f"127.0.0.1:{p['port']}".encode()
            and b'"nginx"' in row
            and old
            and re.search(
                rb"listen\s+127\.0\.0\.1:" + str(p["port"]).encode() + rb"\s", old[0]
            ),
            "Выбранный порт занят вне управляемого loopback-сайта. Укажи другой --port.",
        )
    v = run("nginx", "-v")
    m = re.search(rb"nginx/(\d+)\.(\d+)\.(\d+)", v.stderr + v.stdout)
    if m is None:
        raise Error("Неизвестная версия nginx.")
    version = tuple(map(int, m.groups()))
    conf = (render(p, version).encode(), 0o644)
    hook_old = read_regular(HOOK)
    managed_hook = bool(owned and owned.get("hook_sha256"))
    if managed_hook:
        require(
            digest(hook_old) == owned["hook_sha256"], "Deploy-hook изменён вручную."
        )
    hook = (
        issue_hook(p)
        if (a.issue or (managed_hook and owned["certificate"] == p["certificate"]))
        else None
    )
    if hook and not managed_hook:
        require(hook_old is None, "Чужой deploy-hook не будет заменён.")
    try:
        nginx_test()
    except LegacyHttp2 as err:
        if not (a.adopt and original and old and not owned):
            raise
        repair_legacy_http2(a, p, old, original, version, err)
    if a.issue:
        obtain(a)
    fp = cert_check(p)
    files = {VHOST: conf}
    meta = dict(p, vhost_sha256=digest(conf), hook_sha256=None)
    if hook:
        HOOK.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        files[HOOK] = (hook, 0o755)
        meta["hook_sha256"] = digest(files[HOOK])
    elif managed_hook:
        files[HOOK] = None
    files[STATE / "site.json"] = json_item(meta)
    changed = any(read_regular(k) != v for k, v in files.items())
    if not changed:
        try:
            health(p, fp, 1)
            print("Без изменений: nginx уже отдаёт этот сертификат.")
            return
        except Error:
            pass
    if changed:
        files = {STATE / "previous.json": json_item(snapshot(files, was)), **files}
    change_files(
        files, lambda: (activate(), health(p, fp)), lambda: restore_service(was)
    )
    print("nginx: TLS 1.3, HTTP/2 200, имя и отпечаток сертификата проверены.")


NET_KEYS = (
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_mtu_probing",
)


def settings(a):
    require(
        30 <= a.idle <= 600 and 10 <= a.interval <= 120 and 3 <= a.probes <= 12,
        "Диапазон idle: 30–600 c, interval: 10–120 c, probes: 3–12.",
    )
    result = {}
    if a.network in ("idle", "mobile"):
        result.update(zip(NET_KEYS[:3], (a.idle, a.interval, a.probes)))
    if a.network in ("pmtu", "mobile"):
        result[NET_KEYS[3]] = 1
    require(result or not a.persist, "--persist требует явный сетевой профиль.")
    return result


def get_sys(k):
    require(k in NET_KEYS, "Недопустимый sysctl.")
    return int(run("sysctl", "-n", k).stdout.strip())


def set_sys(k, v):
    require(k in NET_KEYS and type(v) is int, "Недопустимый sysctl.")
    run("sysctl", "-w", f"{k}={v}")
    require(get_sys(k) == v, "Ядро не подтвердило sysctl " + k)


def sys_item(want):
    return (
        (MARK + "".join(f"{k} = {v}\n" for k, v in sorted(want.items()))).encode(),
        0o644,
    )


def set_bundle(want):
    old = {k: get_sys(k) for k in want}
    attempted = []
    try:
        for k, v in want.items():
            if old[k] != v:
                attempted.append(k)
                set_sys(k, v)
    except BaseException as err:
        faults = []
        for k in reversed(attempted):
            try:
                if get_sys(k) != old[k]:
                    set_sys(k, old[k])
            except Exception:
                faults.append(k)
        if faults:
            raise Error("Не удалось восстановить: " + ", ".join(faults)) from err
        raise


def net_change(want, persist):
    require(
        want and all(k in NET_KEYS and type(v) is int for k, v in want.items()),
        "Нет сетевого профиля.",
    )
    record = STATE / "network.json"
    prev = load_doc(record)
    prevfile = read_regular(SYSFILE)
    if prev:
        require(
            prev["want"] == want and prev["persist"] == persist,
            "Сначала выполни net restore для предыдущего профиля.",
        )
        require(
            digest(prevfile) == digest(sys_item(want) if persist else None),
            "Файл sysctl изменён вручную; не перезаписываю.",
        )
        require(
            all(get_sys(k) in (v, prev["old"][k]) for k, v in want.items()),
            "Параметры изменены администратором; не перезаписываю.",
        )
        set_bundle(want)
        return
    require(prevfile is None, "Уже существует чужой файл " + str(SYSFILE))
    old = {k: get_sys(k) for k in want}
    log = json_item({"old": old, "want": want, "persist": persist})
    # Write the restore journal before touching the live kernel. Only our small allowlist is applied.
    put(record, log)
    try:
        if persist:
            put(SYSFILE, sys_item(want))
        set_bundle(want)
    except BaseException:
        if all(get_sys(k) == v for k, v in old.items()):
            if persist and digest(read_regular(SYSFILE)) == digest(sys_item(want)):
                put(SYSFILE, None)
            put(record, None)
        raise


def net_restore():
    record = STATE / "network.json"
    state = load_doc(record)
    require(state, "Нет сохранённого сетевого профиля.")
    want, old = state["want"], state["old"]
    f = read_regular(SYSFILE)
    require(
        f is None or (state["persist"] and digest(f) == digest(sys_item(want))),
        "Файл sysctl изменён вручную; откат остановлен.",
    )
    require(
        all(get_sys(k) in (want[k], old[k]) for k in want),
        "Сетевые значения изменены вручную; откат остановлен.",
    )
    set_bundle(old)
    if f is not None:
        put(SYSFILE, None)
    put(record, None)


def net_options(q):
    q.add_argument(
        "--network", choices=("default", "idle", "pmtu", "mobile"), default="default"
    )
    q.add_argument("--idle", type=int, default=75)
    q.add_argument("--interval", type=int, default=20)
    q.add_argument("--probes", type=int, default=6)
    q.add_argument(
        "--persist",
        action="store_true",
        help="Записать выбранный профиль также в sysctl.d (по умолчанию до перезагрузки)",
    )


def wizard():
    require(sys.stdin.isatty(), "Используй --help или подкоманду plan/install.")
    d = fqdn(input("Домен: ").strip())
    base = "/root/cert/" + d
    ans = (
        input(
            f"Каталог PEM или путь к fullchain.pem [{base}], + для выпуска Let’s Encrypt: "
        ).strip()
        or base
    )
    av = ["install", "--domain", d]
    if ans == "+":
        require(
            input(
                "Принять условия https://letsencrypt.org/repository/ и выпустить сертификат? [y/N] "
            ).lower()
            in ("y", "yes", "да"),
            "Отменено.",
        )
        av += ["--issue", "--agree-tos"]
    else:
        is_dir = Path(ans).is_dir()
        cert = str(Path(ans) / "fullchain.pem") if is_dir else ans
        av += ["--cert", cert]
        default = Path(cert).parent / "privkey.pem"
        if not default.is_file():
            av += ["--key", input("Путь к парному приватному ключу: ").strip()]
    previous = read_regular(VHOST)
    if previous and not (STATE / "site.json").exists() and manual_site(previous[0]):
        if input(
            "Найден ручной шаблон selfstealsni. Принять его под управление и адаптировать к nginx? [y/N] "
        ).strip().lower() in ("y", "yes", "да"):
            av += ["--adopt"]
        else:
            raise Error("Отменено: прежний vhost не изменён.")
    missing = any(
        not shutil.which(x)
        for x in (
            "nginx",
            "curl",
            "openssl",
            "ss",
            "sysctl",
            *(["certbot"] if ans == "+" else []),
        )
    )
    if missing and input(
        "Установить отсутствующие пакеты через apt? Пакет nginx может занять :80. [y/N] "
    ).lower() in ("y", "yes", "да"):
        av += ["--install-deps"]
    return av


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    s = p.add_subparsers(dest="command", required=True)
    for name in ("plan", "install"):
        q = s.add_parser(name)
        q.add_argument("--domain", required=True)
        q.add_argument("--port", type=int, default=8443)
        mode = q.add_mutually_exclusive_group(required=True)
        mode.add_argument("--cert-dir")
        mode.add_argument("--cert")
        mode.add_argument("--issue", action="store_true")
        q.add_argument("--key")
        q.add_argument("--ca", help="PEM доверенного частного CA")
        q.add_argument("--webroot")
        q.add_argument("--agree-tos", action="store_true")
        q.add_argument("--email")
        q.add_argument("--install-deps", action="store_true")
        q.add_argument("--adopt", action="store_true")
        net_options(q)
    for name in ("check", "sync", "rollback"):
        s.add_parser(name)
    net = s.add_parser("net")
    sub = net.add_subparsers(dest="action", required=True)
    sub.add_parser("show")
    diag = sub.add_parser("diagnose")
    diag.add_argument("--seconds", type=int, default=5)
    diag.add_argument("--public-port", type=int, default=443)
    sub.add_parser("restore")
    net_options(sub.add_parser("apply"))
    return p


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    a = parser().parse_args(argv or wizard())
    p = make_plan(a) if a.command in ("plan", "install") else None
    if a.command == "plan":
        print(json.dumps(p, ensure_ascii=False, indent=2))
        return
    require(
        sys.platform == "linux",
        "Установка рассчитана на Linux с systemd; plan доступен без root.",
    )
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"
    if a.command == "net" and a.action == "diagnose":
        print(json.dumps(diagnose(a.seconds, a.public_port), indent=2))
        return
    if a.command == "net" and a.action == "show":
        print(json.dumps({k: get_sys(k) for k in NET_KEYS}, indent=2))
        return
    require(os.geteuid() == 0, "Запусти эту команду через sudo.")
    os.umask(0o022)

    def stop(*_):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, stop)
    with locked():
        if a.command == "rollback":
            rollback()
            return
        if a.command == "net":
            if a.action == "restore":
                net_restore()
                print("Исходные сетевые настройки восстановлены.")
            else:
                net_change(settings(a), a.persist)
                print("Сетевые настройки применены и прочитаны обратно.")
            return
        if a.command in ("check", "sync"):
            p = load_doc(STATE / "site.json")
            require(p, "Сначала выполни install.")
            require(
                digest(read_regular(VHOST)) == p["vhost_sha256"],
                "Vhost изменён вручную.",
            )
            fp = cert_check(p)
            try:
                health(p, fp, 1)
            except Error:
                if a.command == "check":
                    raise
                require(
                    active(),
                    "nginx остановлен. sync не запускает остановленную службу.",
                )
                activate()
                health(p, fp)
            print("OK: TLS 1.3, HTTP/2 200, правильный сертификат.")
            return
        assert p is not None
        install(a, p)
        print("Для существующего inbound; сохрани свои ключи и shortIds:")
        print(
            json.dumps(
                {k: p[k] for k in ("realitySettings", "sockopt") if k in p},
                ensure_ascii=False,
                indent=2,
            )
        )
        if p["sysctl"]:
            try:
                net_change(p["sysctl"], a.persist)
            except Error as ex:
                raise Error(
                    "Сайт уже настроен; сетевой профиль не принят: " + str(ex)
                ) from ex
            print("Сетевой профиль применён. Для отката: net restore.")


if __name__ == "__main__":
    try:
        main()
    except (Error, OSError, KeyboardInterrupt) as ex:
        print("Ошибка:", ex, file=sys.stderr)
        sys.exit(1)
