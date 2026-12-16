#!/bin/sh
# Brings the proxy to this checkout: the Caddyfile, the files in sites.d/, and the image and settings in the compose
# file. It ends without an error only when the proxy runs with all of them. upgrade.sh and update-docs.sh run it. Run it
# by hand after a change in sites.d/.
set -eu
cd "$(dirname "$0")"
compose() { docker compose --profile public "$@"; }

# a proxy that cannot start with its files takes every host down, so a second one, which publishes no port, has to start
# with them before the running one is touched
if ! out=$(compose run --rm --no-deps -T caddy sh -c 'caddy start --config /etc/caddy/Caddyfile --adapter caddyfile && caddy stop' 2>&1); then
  printf '%s\n' "$out" >&2
  echo "update-proxy.sh: a proxy does not start with the files of this checkout, so the running one stays as it is" >&2
  exit 1
fi

# git replaces a mounted Caddyfile rather than editing it, and the container keeps the one it was started with. The same
# holds for the folder sites.d when somebody replaces it. So the container is recreated when it does not see the files on
# disk. Compose sees any other change, such as a new image
files='cat Caddyfile sites.d/*.caddy 2> /dev/null'
force=--force-recreate
if [ "$(compose exec -T caddy sh -c "cd /etc/caddy && $files" 2> /dev/null)" = "$(LC_ALL=C sh -c "$files")" ]; then force=; fi
compose up -d ${force:+"$force"} --no-deps caddy

# a running proxy loads a change in sites.d/ only when it is told to. An answer also shows that the proxy runs with the
# files, and one that has just been started needs a moment for it
tries=0
until out=$(compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile 2>&1); do
  tries=$((tries + 1))
  if [ "$tries" = 15 ]; then
    printf '%s\n' "$out" >&2
    compose logs --tail 20 caddy >&2
    echo "update-proxy.sh: the proxy does not run with the files of this checkout; look at the host" >&2
    exit 1
  fi
  sleep 2
done
