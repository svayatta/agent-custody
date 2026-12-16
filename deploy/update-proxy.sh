#!/bin/sh
# Brings the proxy to this checkout: the Caddyfile, the files in sites.d/, and the image and settings in the compose
# file. It ends without an error only when the proxy runs with all of them. upgrade.sh and update-docs.sh run it. Run it
# by hand after a change in sites.d/.
set -eu
cd "$(dirname "$0")"
compose() { docker compose --profile public "$@"; }
# the path as in the command of Caddy's image: it becomes part of what Caddy loads, so another one counts as a change
config='--config /etc/caddy/Caddyfile --adapter caddyfile'
files='echo "files: $(cd /etc/caddy && cat Caddyfile sites.d/* 2> /dev/null | cksum)"'

# a proxy that cannot start with its files takes every host down, so a second one, which publishes no port, has to start
# with them before the running one is touched. It goes without what only one of them can have: a fixed address from an
# override file, and the path of a unix socket, which becomes a name that the running one does not see
trial="caddy adapt $config > /dev/shm/trial.json && sed -i 's#\"unix//#\"unix/@/#g' /dev/shm/trial.json && caddy start --config /dev/shm/trial.json && caddy stop && $files"
if ! out=$({ compose config | sed -E '/^ +ipv[46]_address: /d' | compose -f - run --rm --no-deps -T caddy sh -c "$trial"; } 2>&1); then
  printf '%s\n' "$out" >&2
  echo "update-proxy.sh: a proxy does not start with the files of this checkout, so the running one stays as it is" >&2
  exit 1
fi

# git replaces a mounted Caddyfile rather than editing it, and the container keeps the one it was started with. The same
# holds for the folder sites.d when somebody replaces it. So the container is recreated when it does not see the files
# that the second one has just seen. Compose sees any other change, such as a new image
force=--force-recreate
if [ "$(compose exec -T caddy sh -c "$files" 2> /dev/null)" = "$(printf '%s\n' "$out" | grep '^files: ')" ]; then force=; fi
compose up -d ${force:+"$force"} --no-deps caddy

# a running proxy loads a change in sites.d/ only when it is told to. An answer also shows that the proxy runs with the
# files, and one that has just been started needs a moment for it. Caddy skips a reload when its text is the same, so a
# new certificate file under an old name, of a site or of a CA, needs force. Only a host with such a file gets it: a
# reload closes WebSockets
reload="force=; if caddy adapt $config 2> /dev/null | grep -q -e '\"load_f' -e 'pem_files\"'; then force=--force; fi; caddy reload $config \$force"
tries=0
until out=$(compose exec -T caddy sh -c "$reload" 2>&1); do
  tries=$((tries + 1))
  if [ "$tries" = 15 ]; then
    printf '%s\n' "$out" >&2
    compose logs --tail 20 caddy >&2
    echo "update-proxy.sh: the proxy does not run with the files of this checkout; look at the host" >&2
    exit 1
  fi
  sleep 2
done
