#!/bin/sh
# Tests the proxy with the real Caddy of the compose file: it starts with .env.example and the settings that the README
# adds, and update-proxy.sh brings it to changed files. test-upgrade.sh tests what the scripts ask of docker, with a
# stand-in. This runs in a copy of this folder and a compose project of its own, on a free port of the loopback. Its hosts
# end in .localhost, for which Caddy makes the certificates itself. Needs docker, curl, and openssl. Run: ./test-proxy.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
cd "$work"
export COMPOSE_PROJECT_NAME="test-proxy-$$"
compose() { docker compose --profile public "$@"; }
trap 'compose down -v > /dev/null 2>&1 || true; rm -rf "$work"' EXIT
fail() { compose logs --tail 5 caddy >&2 || true; echo "test-proxy: $*" >&2; exit 1; }
works() { "$@" > out 2>&1 || { cat out >&2; fail "'$*' failed: $why"; }; }
refuses() { if "$@" > out 2>&1; then fail "'$*' reported success: $why"; fi; }
says() { grep -q "$1" out || { cat out >&2; fail "the output does not say '$1': $why"; }; }

# asks the proxy for the first page of the host $1, as a client on another machine does. More arguments go to curl
ask() { host=$1; shift; port=$(compose port caddy 443 | sed 's/.*://'); curl -s -m 5 --resolve "$host:$port:127.0.0.1" "$@" "https://$host:$port/"; }
# the host $1 answers with the text $2. Caddy makes a certificate after it has loaded a site, so this may need a moment
answers() {
  host=$1; text=$2; shift 2; n=0
  until ask "$host" "$@" 2> /dev/null | grep -q "$text"; do
    n=$((n + 1)); [ "$n" -lt 20 ] || fail "https://$host/ does not answer with '$text': $why"
    sleep 1
  done
}
container() { docker inspect -f '{{.Id}} {{.State.StartedAt}}' "$(compose ps -q caddy)"; }
stays() { [ "$(container)" = "$running" ] || fail "the running proxy was replaced or restarted: $why"; }
certificate() { openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$1" -addext "subjectAltName=DNS:own.localhost" -keyout sites.d/own.key -out sites.d/own.crt 2> /dev/null; }

cp "$here/docker-compose.yaml" "$here/Caddyfile" "$here/update-proxy.sh" "$here/.env.example" .
mkdir sites.d
# what the README says to set; everything else is as the example has it
{ cat .env.example; printf 'SIGNER_TOKEN=test\nPOSTGRES_PASSWORD=test\nLOG_HOST=log.localhost\nCHECKPOINTS_HOST=checkpoints.localhost\n'; } > .env
# Caddy has a fixed address, and it is also the stand-in for the portal, with the site in sites.d/portal.caddy below
net="198.18.$(($$ % 256))"
cat > docker-compose.override.yaml <<EOF
services: { caddy: { ports: !override ["127.0.0.1::443"], networks: { default: { ipv4_address: $net.10, aliases: [portal] } } } }
networks: { default: { ipam: { config: [{ subnet: $net.0/24 }] } } }
EOF

why="a first install with .env.example"
works compose up -d --no-deps caddy
answers log.localhost 'transparency log' -k
answers checkpoints.localhost 'Signed checkpoints' -k
running=$(container)

why="a new site, beside a running proxy that has a fixed address"
printf 'ws.localhost {\n\treverse_proxy 127.0.0.1:8793\n}\n' > sites.d/ws.caddy
works ./update-proxy.sh
answers ws.localhost 502 -k -w '%{http_code}'
stays

# a reload closes every WebSocket, so a run that has nothing to load must not cause one, the first after a start included
why="a run that changes nothing, while a WebSocket is open"
works docker restart "$(compose ps -q caddy)"
running=$(container)
compose exec -d -T caddy nc -lk -p 8793 -e sh -c 'printf "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nopen\n"; sleep 60'
set -- -k -N --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket'
answers ws.localhost open "$@" -m 2
ask ws.localhost "$@" -m 60 > ws &
websocket=$!
until grep -q open ws; do kill -0 "$websocket" 2> /dev/null || fail "no WebSocket was opened: $why"; sleep 1; done
works ./update-proxy.sh
sleep 1
kill -0 "$websocket" 2> /dev/null || fail "the WebSocket was closed: $why"

why="a site that asks for a client certificate"
certificate client
printf 'ca.localhost {\n\ttls {\n\t\tclient_auth {\n\t\t\ttrust_pool file /etc/caddy/sites.d/own.crt\n\t\t}\n\t}\n\trespond "known"\n}\n' > sites.d/ca.caddy
works ./update-proxy.sh
answers ca.localhost known -k --cert sites.d/own.crt --key sites.d/own.key
why="a new CA for client certificates under the name of the old one"
certificate other
works ./update-proxy.sh
answers ca.localhost known -k --cert sites.d/own.crt --key sites.d/own.key
stays
rm sites.d/ca.caddy

why="a site with a certificate file of its own"
certificate first
printf 'own.localhost {\n\ttls /etc/caddy/sites.d/own.crt /etc/caddy/sites.d/own.key\n\trespond "own"\n}\n' > sites.d/own.caddy
printf ':8792 {\n\trespond "the portal"\n}\n' > sites.d/portal.caddy
works ./update-proxy.sh
answers own.localhost own --cacert sites.d/own.crt
stays

why="a new certificate under the name of the old one, with a key that only root can read"
certificate second
docker run --rm -v "$work/sites.d:/own" "$(docker inspect -f '{{.Config.Image}}' "$(compose ps -q caddy)")" chown 0:0 /own/own.key
works ./update-proxy.sh
answers own.localhost own --cacert sites.d/own.crt
stays

# the container keeps the folder that it was started with
why="a new certificate in a sites.d that was replaced as a folder"
mv sites.d old && mkdir sites.d && cp old/*.caddy sites.d/
certificate third
works ./update-proxy.sh
answers own.localhost own --cacert sites.d/own.crt
running=$(container)

# the second run is the one that meets the socket of a running proxy
why="a site on a unix socket in a folder that a second container shares"
printf 'http://socket.localhost {\n\tbind unix//data/site.sock\n\trespond "from the socket"\n}\n' > sites.d/socket.caddy
printf 'via.localhost {\n\treverse_proxy unix//data/site.sock {\n\t\theader_up Host socket.localhost\n\t\ttransport http {\n\t\t\tkeepalive off\n\t\t}\n\t}\n}\n' > sites.d/via.caddy
works ./update-proxy.sh
answers via.localhost 'from the socket' -k
works ./update-proxy.sh
answers via.localhost 'from the socket' -k
stays

# Caddy accepts this file and does not start with it. PORTAL_HOST changes too, for which the running proxy is replaced, so
# only the second container can stop this run before every host is down
why="a site on an address that this machine does not have"
printf 'http://far.localhost {\n\tbind 192.0.2.1\n}\n' > sites.d/bad.caddy
refuses env PORTAL_HOST=app.localhost ./update-proxy.sh
says 'cannot assign requested address'
stays
rm sites.d/bad.caddy

# an operator who leaves PORTAL_HOST empty keeps the portal on this machine
why="PORTAL_HOST is empty, and a client asks for the name that Caddy gets instead"
if ask portal.localhost -k | grep -q 'the portal'; then fail "the portal answered: $why"; fi
why="PORTAL_HOST is set"
echo 'PORTAL_HOST=app.localhost' >> .env
works ./update-proxy.sh
answers app.localhost 'the portal' -k
answers via.localhost 'from the socket' -k
running=$(container)

why="a running proxy whose .env lost a host that it needs"
refuses env CHECKPOINTS_HOST= ./update-proxy.sh
refuses env LOG_HOST= ./update-proxy.sh
stays
echo "test-proxy: ok"
