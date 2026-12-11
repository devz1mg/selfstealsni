#!/usr/bin/env bash
# Only for a disposable Ubuntu runner, never for a real proxy host.
set -euo pipefail
[[ ${SELFSTEAL_DISPOSABLE_RUNNER:-} == YES && $(id -u) == 0 ]] || exit 2
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin
s() { python3 selfsteal.py "$@"; }
state=/var/lib/selfstealsni; vhost=/etc/nginx/conf.d/selfsteal.conf
[[ ! -e $state && ! -e $vhost && ! -e /etc/sysctl.d/90-selfstealsni.conf ]] || exit 3
t=$(mktemp -d /root/selfsteal-ci.XXXXXX); peb_pid=''
cleanup() { if [[ -n $peb_pid ]]; then kill "$peb_pid" 2>/dev/null || :; fi; rm -rf -- "$t"; }
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=Temporary CI CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$t/ca.key" -out "$t/ca.pem" 2>/dev/null
leaf() {
  mkdir "$t/$1"; openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$t/$1/privkey.pem" -out "$t/$1/request" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$2" > "$t/$1/ext"
  openssl x509 -req -in "$t/$1/request" -CA "$t/ca.pem" -CAkey "$t/ca.key" -CAcreateserial \
    -days 2 -sha256 -extfile "$t/$1/ext" -out "$t/$1/fullchain.pem" 2>/dev/null
}
leaf a origin.example.test; leaf b origin.example.test; leaf acme-api localhost
# On the disposable runner, start once with the good fixture: a reload would return before worker turnover finishes.
systemctl stop nginx
base=(install --domain origin.example.test --ca "$t/ca.pem")
# Exercise adoption of this project's old manual template. A plain install must refuse it.
python3 - "$t" "$vhost" <<'PY'
from pathlib import Path
import sys,re,subprocess
t,vhost=map(Path,sys.argv[1:]); v=Path('selfsteal.conf').read_text().replace('/etc/letsencrypt/live/sni.example.com/',str(t/'a')+'/').replace('sni.example.com','origin.example.test')
ver=re.search(rb'nginx/(\d+)\.(\d+)\.(\d+)',subprocess.check_output(['nginx','-v'],stderr=subprocess.STDOUT))
if tuple(map(int,ver.groups())) < (1,25,1): v=v.replace('listen 127.0.0.1:8443 ssl;\n    http2 on;', 'listen 127.0.0.1:8443 ssl http2;')
vhost.write_text(v)
PY
nginx -t; systemctl start nginx
live_manual() { curl -q --retry 5 --retry-connrefused --http2 --noproxy '*' --cacert "$t/ca.pem" --resolve origin.example.test:8443:127.0.0.1 -fsS https://origin.example.test:8443/ >/dev/null; }
live_manual
control_stamp() { systemctl show nginx -p MainPID -p ExecReload -p ActiveEnterTimestampMonotonic; }
initial_stamp=$(control_stamp)
# Workers have a working site cached. Recreate the reported *disk* state exactly:
# nginx 1.24 rejects http2 on; the unedited example's certificate may not exist either.
cp selfsteal.conf "$vhost"; cp "$vhost" "$t/broken-original"
if nginx -t >"$t/legacy-diagnostic" 2>&1; then echo 'expected nginx 1.24 legacy failure'; exit 20; fi
grep -F 'unknown directive "http2" in /etc/nginx/conf.d/selfsteal.conf:' "$t/legacy-diagnostic"
if s "${base[@]}" --cert-dir "$t/a"; then exit 6; fi
cmp -s "$vhost" "$t/broken-original"
# A second, initially masked error must not be bypassed or cause nginx to reload.
workers() { ps -o pid=,args= --ppid "$(systemctl show -p MainPID --value nginx)" | awk '/nginx: worker process$/ {print $1}' | sort -n; }
initial_workers=$(workers); [[ -n $initial_workers ]]
printf 'ci_unknown_directive;\n' > /etc/nginx/conf.d/zzz-invalid-ci.conf
if s "${base[@]}" --cert-dir "$t/a" --adopt; then exit 21; fi
cmp "$vhost" "$t/broken-original" || { echo 'broken file was not restored byte for byte'; exit 22; }
[[ $(control_stamp) == "$initial_stamp" ]] || { echo 'service was restarted/reloaded'; exit 23; }
[[ $(workers) == "$initial_workers" ]] || { echo "worker mismatch: $initial_workers => $(workers)"; exit 24; }
[[ ! -e "$state/site.json" ]] || { echo 'unexpected published management state'; exit 25; }
live_manual
rm /etc/nginx/conf.d/zzz-invalid-ci.conf
s "${base[@]}" --cert-dir "$t/a" --adopt
s check
archive="$state/legacy-http2-$(sha256sum "$t/broken-original" | cut -d' ' -f1).bak"
cmp -s "$archive" "$t/broken-original"; [[ $(stat -c %a "$archive") == 600 ]]
nginx -t; echo 'PASS: adoption from unknown http2 directive with stale PEM paths; original preserved; live HTTP/2 verified'
backup=$(sha256sum "$state/previous.json"); s "${base[@]}" --cert-dir "$t/a"; [[ $(sha256sum "$state/previous.json") == "$backup" ]]
site=$(sha256sum "$vhost"); if s "${base[@]}" --cert "$t/a/fullchain.pem" --key "$t/b/privkey.pem"; then exit 4; fi
[[ $(sha256sum "$vhost") == "$site" ]]; s check
s "${base[@]}" --cert-dir "$t/b"; s check; s rollback
[[ $(sha256sum "$vhost") == "$site" ]]; s check
printf 'PASS: existing certificates, idempotence, rejected key mismatch, rotation and rollback\n'
# Another healthy vhost would conflict with the *candidate* server_name, not the current one.
leaf other conflict.example.test
cat > /etc/nginx/conf.d/ci-conflict.conf <<EOF
server { listen 127.0.0.1:8443 ssl; server_name conflict.example.test; ssl_certificate $t/other/fullchain.pem; ssl_certificate_key $t/other/privkey.pem; return 404; }
EOF
nginx -t; systemctl reload nginx
if s install --domain conflict.example.test --cert-dir "$t/other" --ca "$t/ca.pem"; then exit 7; fi
[[ $(sha256sum "$vhost") == "$site" ]]; s check; rm /etc/nginx/conf.d/ci-conflict.conf; nginx -t; systemctl reload nginx
echo 'PASS: legacy adoption gate and automatic recovery of live origin after candidate config rejection'
s net diagnose --seconds 1 | python3 -c 'import json,sys; d=json.load(sys.stdin); assert "Tcp.RetransSegs" in d["host_tcp_delta"] and isinstance(d["established_on_port"],int)'
s net show > "$t/net-before.json"; s net apply --network mobile --persist; s net apply --network mobile --persist
[[ $(sysctl -n net.ipv4.tcp_mtu_probing) == 1 && $(sysctl -n net.ipv4.tcp_keepalive_time) == 75 ]]
s net restore; s net show > "$t/net-restored.json"; cmp "$t/net-before.json" "$t/net-restored.json"
[[ ! -e /etc/sysctl.d/90-selfstealsni.conf ]]; echo 'PASS: real Linux TCP apply, readback and restore'
# This ACME server uses the actual HTTP-01 validation network path, not an always-valid flag.
export REQUESTS_CA_BUNDLE="$t/ca.pem"
cat > "$t/pebble.json" <<EOF
{"pebble":{"listenAddress":"127.0.0.1:14000","managementListenAddress":"127.0.0.1:15000","certificate":"$t/acme-api/fullchain.pem","privateKey":"$t/acme-api/privkey.pem","httpPort":80,"tlsPort":5001}}
EOF
export PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0
/usr/local/bin/pebble -config "$t/pebble.json" >"$t/pebble.log" 2>&1 & peb_pid=$!
for _ in {1..40}; do if curl --noproxy '*' -fsS --cacert "$t/ca.pem" https://localhost:15000/roots/0 -o "$t/issuer.pem" 2>/dev/null; then break; fi; sleep .2; done
test -s "$t/issuer.pem"; printf '127.0.0.1 acme.example.test solo.example.test\n' >> /etc/hosts
mkdir -p /etc/letsencrypt; printf '\nserver = https://localhost:14000/dir\n' >> /etc/letsencrypt/cli.ini
s install --domain acme.example.test --issue --agree-tos --ca "$t/issuer.pem"; s check
[[ -x /etc/letsencrypt/renewal-hooks/deploy/65-selfstealsni ]]
# Prove real renewal and the deploy hook's live effect, not only issuance.
oldfp=$(openssl x509 -in /etc/letsencrypt/live/selfstealsni-acme.example.test/fullchain.pem -noout -fingerprint -sha256)
certbot renew --non-interactive --force-renewal --cert-name selfstealsni-acme.example.test --no-random-sleep-on-renew >/dev/null
newfp=$(openssl x509 -in /etc/letsencrypt/live/selfstealsni-acme.example.test/fullchain.pem -noout -fingerprint -sha256); [[ $oldfp != "$newfp" ]]
for _ in {1..15}; do if s check; then break; fi; sleep .2; done; s check
printf 'PASS: real ACME webroot issuance, renewal, scoped deploy hook and new served certificate\n'
# Only this disposable runner's package-default site occupied 80. Leave the existing origin alive.
[[ -L /etc/nginx/sites-enabled/default ]]; unlink /etc/nginx/sites-enabled/default; nginx -t; systemctl reload nginx
for _ in {1..20}; do if [[ -z $(ss -H -ltn 'sport = :80') ]]; then break; fi; sleep .2; done
s install --domain solo.example.test --issue --agree-tos --ca "$t/issuer.pem"; s check
[[ -z $(ss -H -ltn 'sport = :80') ]]; printf 'PASS: real ACME standalone HTTP-01 and release of port 80\n'
