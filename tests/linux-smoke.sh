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
systemctl start nginx
base=(install --domain origin.example.test --ca "$t/ca.pem")
s "${base[@]}" --cert-dir "$t/a"
s check
backup=$(sha256sum "$state/previous.json"); s "${base[@]}" --cert-dir "$t/a"; [[ $(sha256sum "$state/previous.json") == "$backup" ]]
site=$(sha256sum "$vhost"); if s "${base[@]}" --cert "$t/a/fullchain.pem" --key "$t/b/privkey.pem"; then exit 4; fi
[[ $(sha256sum "$vhost") == "$site" ]]; s check
s "${base[@]}" --cert-dir "$t/b"; s check; s rollback
[[ $(sha256sum "$vhost") == "$site" ]]; s check
printf 'PASS: existing certificates, idempotence, rejected key mismatch, rotation and rollback\n'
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
