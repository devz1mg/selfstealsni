# SelfSteal SNI для Xray REALITY

[Установщик](selfsteal.py) поднимает локальный TLS-сайт nginx для **уже работающего** Xray на Debian 12+ или Ubuntu 22.04+ с systemd. Публичный TCP `443` остаётся у Xray; nginx слушает только `127.0.0.1:8443`. Открывать `8443` наружу не нужно. Домен должен указывать прямо на VPS без проксирующего CDN. У nginx и Xray должен быть общий loopback, а не два изолированных Docker-контейнера.

## Быстрый старт

```bash
curl -fsSL https://raw.githubusercontent.com/devz1mg/selfstealsni/main/selfsteal.py -o selfsteal.py
sudo python3 selfsteal.py
```

Мастер спросит домен и предложит `/root/cert/<домен>/`. Можно ввести каталог, путь к `fullchain.pem` или `+` для выпуска нового сертификата. Недостающие пакеты устанавливаются через apt только с согласия. Перед запуском от root можно просмотреть скачанный файл.

Для установки **без диалога** выбери одну команду:

```bash
# Готовая пара fullchain.pem + privkey.pem
sudo python3 selfsteal.py install --domain vpn.example.com --cert-dir /root/cert/vpn.example.com --install-deps

# Нестандартные имена или разные каталоги
sudo python3 selfsteal.py install --domain vpn.example.com --cert /srv/tls/fullchain.pem --key /srv/tls/site.key

# Выпустить сертификат Let's Encrypt (домен должен быть доступен снаружи по TCP/80)
sudo python3 selfsteal.py install --domain vpn.example.com --issue --agree-tos --install-deps
```

Отдельный `--cert` без `--key` ищет `privkey.pem` рядом с сертификатом. Закрытый ключ не копируется и не выводится. Для частного CA укажи `--ca /путь/к/ca.pem`. Без `--install-deps` пакеты не устанавливаются. Учти: пакет nginx на чистой системе может включить стандартный сайт на `:80`, что важно для уже существующих standalone-продлений.

**В 3x-ui один раз** укажи в существующем inbound: **Target / Dest** `127.0.0.1:8443`, **SNI / serverNames** свой домен, **xver** `0`. У клиента тот же SNI и публичный порт `443`. Для другого свободного локального порта есть `--port`. Установщик печатает точные поля для твоего домена, не заменяет БД панели и не трогает ключи REALITY, UUID и Short ID. Не указывай в target собственный публичный `:443`.

## Сертификаты и откат

- Установщик проверяет закрытый ключ, срок, имя и цепочку сертификата. После `nginx -t` и reload сверяет отпечаток **отдаваемого** сертификата и запрашивает страницу по TLS 1.3 / HTTP/2. Если применить новую конфигурацию не удалось, восстанавливает предыдущие файлы. Исправная повторная установка не перезагружает nginx.
- `--issue` использует отдельную линию Certbot `selfstealsni-<домен>`. При свободном `:80` используется standalone; при занятом скрипт проверяет, что запрос с нужным Host действительно получает временный challenge из `/var/www/html`. Для другого каталога передай `--webroot /var/www/site`. Он должен быть под контролем root. Если HTTP-01 недоступен, выпусти сертификат через DNS-01 и передай готовую пару. `--agree-tos` принимает [условия Let's Encrypt](https://letsencrypt.org/repository/), `--email` необязателен.
- Для выпущенного сертификата ставится deploy-hook только для его линии. Проверь планировщик своей установки Certbot (`systemctl list-timers --all`). Для внешнего ACME-клиента или панели добавь `python3 /постоянный/путь/selfsteal.py sync` в существующий deploy-hook после записи обоих файлов. Не открывай права на `/root`: если служба изолирована, настрой доставку пары в закрытый каталог `/etc/nginx/tls/`.
- Управляемый сайт один: `/etc/nginx/conf.d/selfsteal.conf`. Для перехода со старого ручного шаблона этого репозитория есть `--adopt`. Чужой vhost не заменяется. Для смены сертификата повтори `install` с новыми путями; старую пару сохрани до проверки.

```bash
python3 selfsteal.py plan --domain vpn.example.com --cert-dir /root/cert/vpn.example.com  # без root и записи
sudo python3 selfsteal.py check     # live TLS, имя, отпечаток, h2 и страница; не тест VLESS-туннеля
sudo python3 selfsteal.py sync      # перечитать обновлённую пару, если live-проверка не проходит
sudo python3 selfsteal.py rollback  # предыдущий vhost; при первой установке убрать новый; PEM остаются
```

## Если соединения обрываются

**По умолчанию сеть не меняется.** nginx обслуживает обычный HTTPS-сайт. Соединение VLESS держит Xray, поэтому изменение таймаутов nginx его не починит. Выбирай профиль по симптому и сравнивай на том же клиенте и той же сети:

| Профиль | Когда попробовать | Что меняется |
| --- | --- | --- |
| `idle` | Обрывается после простоя, под постоянной нагрузкой работает | TCP keepalive: 75 с до первой пробы, интервал 20 с, 6 проб. Только для сокетов с `SO_KEEPALIVE`, если приложение не переопределило значения. |
| `pmtu` | Маленькие запросы проходят, большие передачи зависают | `net.ipv4.tcp_mtu_probing=1`: ядро пробует меньший размер сегмента, когда обнаруживает проблему PMTU. MTU интерфейса не меняется. |
| `mobile` | Нужно проверить оба механизма | `idle` и `pmtu` вместе. Для диагностики начинай с одного. |

```bash
python3 selfsteal.py net diagnose --seconds 10   # дельта TCP-счётчиков всего хоста, без адресов клиентов
sudo python3 selfsteal.py net show
sudo python3 selfsteal.py net apply --network idle --idle 75 --interval 20 --probes 6
sudo python3 selfsteal.py net restore
```

`--network idle` или `--network pmtu` можно добавить прямо к `install`. Это настройки **всего Linux-хоста**, не одного VPN. По умолчанию они действуют до перезагрузки; `--persist` добавляет отдельный `/etc/sysctl.d/90-selfstealsni.conf`. `net restore` возвращает фактические прежние значения и убирает управляемый файл. Перед сменой профиля сделай `net restore`. Скрипт не меняет firewall, BBR, qdisc или сетевые интерфейсы.

Для `idle` / `mobile` команды `plan` и `install` также печатают `tcpKeepAliveIdle` и `tcpKeepAliveInterval`. Если Xray задаёт собственные значения, добавь эти поля в существующий `streamSettings.sockopt` нужного TCP-inbound через панель, сохранив другие настройки, и переподключи клиент. Ни один профиль не восстанавливает уже разорванную сессию и не чинит смену IP, блокировки, перегрузку или сбои UDP/QUIC.

[Ручная установка и проверка сертификата](docs/manual.md) · [Шаблон nginx](selfsteal.conf)
