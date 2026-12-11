# SelfSteal SNI для Xray REALITY

[Конфиг nginx](../selfsteal.conf) отдаёт страницу «Стенд работает» на твоём домене. Публичный TCP-порт `443` слушает Xray: обычный HTTPS-запрос он передаёт в nginx на `127.0.0.1:8443`, а подключение VLESS обслуживает сам. Открывать `8443` в фаерволе не нужно.

Сайт уже работает? Переходи к [замене сертификата](#как-заменить-сертификат-на-работающем-сервере).

## Установка на Debian / Ubuntu

Нужны рабочий inbound REALITY и свой домен. Запись `A` (и `AAAA`, если она есть) должна указывать прямо на VPS, без проксирования через CDN. Команды ниже рассчитаны на nginx и Xray в одном сетевом пространстве: у двух отдельных Docker-контейнеров разный `127.0.0.1`.

**1. Проверь порты и скачай конфиг.** Выполняй команды в одной SSH-сессии. Подставь свой домен без `https://` и порта:

```bash
DOMAIN='vpn.example.com'
VHOST=/etc/nginx/conf.d/selfsteal.conf
sudo ss -ltnp '( sport = :80 or sport = :443 or sport = :8443 )'
```

`443` оставь Xray; `127.0.0.1:8443` должен быть свободен. Если пакеты уже установлены, пропусти команду `apt`. При первой установке пакет nginx может запустить стандартный сайт на `80`. Если порт занят другим сервисом или нужен ACME-клиенту в режиме `standalone`, сначала согласуй, кто будет слушать `80` при продлении.

```bash
sudo apt update && sudo apt install -y nginx curl openssl ca-certificates
nginx -v
WORK=$(mktemp -d)
curl -fsSL https://raw.githubusercontent.com/devz1mg/selfstealsni/main/selfsteal.conf -o "$WORK/template.conf" &&
  sed "s/sni\.example\.com/$DOMAIN/g" "$WORK/template.conf" > "$WORK/selfsteal.conf"
```

**2. Укажи сертификат.** По умолчанию конфиг ищет `fullchain.pem` и `privkey.pem` в `/etc/letsencrypt/live/ТВОЙ_ДОМЕН/`. Если Certbot сохранил их под другим именем, точные пути покажет `sudo certbot certificates`. Для сертификата от панели, другого ACME-клиента или своего центра сертификации открой `nano "$WORK/selfsteal.conf"` и укажи фактические пути:

```nginx
server_name vpn.example.com;
ssl_certificate     /etc/nginx/tls/vpn-v2/fullchain.pem;
ssl_certificate_key /etc/nginx/tls/vpn-v2/privkey.pem;
```

Если панель уже хранит сертификат в `/root/cert/`, перевыпускать его не нужно. Посмотри имена файлов: `sudo ls -1 "/root/cert/$DOMAIN/"`. Например, для домена `vpn.example.com`, **если ключ называется `privkey.pem`**, укажи:

```nginx
ssl_certificate     /root/cert/vpn.example.com/fullchain.pem;
ssl_certificate_key /root/cert/vpn.example.com/privkey.pem;
```

При другом имени ключа измени вторую строку. Если служба nginx не имеет доступа к `/root`, не открывай права на домашний каталог: настрой ACME-клиент так, чтобы при продлении он устанавливал пару в закрытый каталог `/etc/nginx/tls/` и перезагружал конфигурацию nginx.

В `fullchain.pem` первым идёт сертификат домена, затем промежуточные сертификаты. Домен должен входить в SAN. `privkey.pem` содержит TLS-ключ этого сертификата; ключ REALITY сюда не подходит. Не клади закрытый ключ в GitHub или каталог сайта.

<details>
<summary>Если сертификата ещё нет: Let's Encrypt через Certbot</summary>

Если `http://ТВОЙ_ДОМЕН/.well-known/acme-challenge/` обслуживается на порту `80` из `/var/www/html`, используй webroot. При другом корне сайта замени путь после `-w`:

```bash
sudo apt install -y certbot
sudo certbot certonly --webroot -w /var/www/html -d "$DOMAIN" \
  --deploy-hook 'nginx -t && systemctl reload nginx'
```

Если входящий `80` недоступен, используй [DNS-плагин своего провайдера](https://eff-certbot.readthedocs.io/en/stable/using.html#dns-plugins). Не отдавай порт `443` nginx ради выпуска сертификата.

</details>

**3. Подключи сайт и проверь его до изменения Xray.** Для nginx **старее 1.25.1** в подготовленном файле замени две строки `listen 127.0.0.1:8443 ssl;` и `http2 on;` на одну: `listen 127.0.0.1:8443 ssl http2;`.

```bash
sudo install --backup=simple --suffix=.prev -m 0644 "$WORK/selfsteal.conf" "$VHOST" &&
  sudo nginx -t && sudo systemctl reload nginx &&
curl --noproxy '*' --tlsv1.3 --http2 -fsS --resolve "$DOMAIN:8443:127.0.0.1" \
  "https://$DOMAIN:8443/" -w '\nHTTP/%{http_version} %{http_code}\n'
```

Если служба ещё не запущена, после успешного `nginx -t` используй `sudo systemctl start nginx` вместо `reload`. В ответе должны быть «Стенд работает» и `HTTP/2 200`. Для частного центра сертификации добавь к `curl` `--cacert /путь/к/ca.pem`; не отключай проверку через `-k`.

## Настройка Xray / 3x-ui

В существующем inbound открой **REALITY** и измени только эти поля:

| Поле | Значение |
| --- | --- |
| Target / Dest | `127.0.0.1:8443` |
| SNI / serverNames | Твой домен, например `vpn.example.com` |
| xver (PROXY protocol) | `0` |

Сохрани настройки. В клиенте укажи тот же SNI и публичный порт `443`. Ключи REALITY, UUID и Short ID менять не нужно. Не ставь в Target `ТВОЙ_ДОМЕН:443`: он ведёт обратно в Xray. С другого устройства открой `https://ТВОЙ_ДОМЕН/` без `:8443`, затем отдельно проверь подключение VLESS-клиентом.

## Как заменить сертификат на работающем сервере

1. Оставь старую пару файлов на месте до проверки. Для Certbot или панели возьми постоянные пути к обновляемым файлам. Если получил два PEM-файла вручную, положи их в **новый** каталог. Пример для файлов из текущей директории:

   ```bash
   sudo install -d -o root -g root -m 0700 /etc/nginx/tls/vpn-v2 &&
     sudo install -o root -g root -m 0644 ./fullchain.pem /etc/nginx/tls/vpn-v2/fullchain.pem &&
     sudo install -o root -g root -m 0600 ./privkey.pem /etc/nginx/tls/vpn-v2/privkey.pem
   ```

2. Сохрани рабочий конфиг, затем в редакторе поменяй `ssl_certificate` и `ssl_certificate_key` на пути к новой паре. Для того же домена больше ничего менять не нужно. При смене домена также обнови DNS, `server_name`, SNI в Xray и SNI у клиентов.

   ```bash
   VHOST=/etc/nginx/conf.d/selfsteal.conf
   sudo cp -p "$VHOST" "$VHOST.prev" && sudoedit "$VHOST"
   sudo nginx -t && sudo systemctl reload nginx
   ```

3. Убедись, что nginx **отдаёт новый сертификат**. Подставь свой домен и путь из `ssl_certificate`. Отпечатки SHA-256 должны совпасть. Повтори и проверку `curl` из шага 3 установки: она проверяет имя и доверие к цепочке.

   ```bash
   DOMAIN='vpn.example.com'
   CERT=/etc/nginx/tls/vpn-v2/fullchain.pem
   sudo openssl x509 -in "$CERT" -noout -fingerprint -sha256
   openssl s_client -connect 127.0.0.1:8443 -servername "$DOMAIN" </dev/null 2>/dev/null |
     openssl x509 -noout -fingerprint -sha256
   ```

**Откат:** если новая пара не подошла, верни сохранённые пути. Xray для этого перезапускать не нужно:

```bash
sudo cp -p /etc/nginx/conf.d/selfsteal.conf.prev /etc/nginx/conf.d/selfsteal.conf &&
  sudo nginx -t && sudo systemctl reload nginx
```

При автоматическом продлении используй постоянные пути (у Certbot это `live/`, не `archive/`). В существующий deploy-hook добавь `nginx -t && systemctl reload nginx` после записи обоих файлов, если этой команды ещё нет. Без reload nginx продолжит отдавать сертификат, загруженный в память.
