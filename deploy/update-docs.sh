#!/bin/sh
# Brings the proxy to this checkout: the Caddyfile, the files in sites.d/, and the image and settings in the compose
# file. It ends without an error only when the proxy runs with all of them. The name is from when this host served the
# docs site: upgrade.sh calls it by that name in every deploy, also the upgrade.sh already installed on a host. One from
# before 0.20.0 calls it last, and recreates the proxy itself only for a changed Caddyfile.
set -eu
cd "$(dirname "$0")"
compose() { docker compose --profile public "$@"; }

# a proxy that refuses its files takes every host down, so the new one reads them before it replaces the old one
compose run --rm --no-deps -T caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile > /dev/null

# git replaces a mounted Caddyfile rather than editing it, and the container keeps the file it was started with, so the
# container is recreated when its file is not the checkout's. Compose sees any other change of the proxy itself, such as
# a new image. --no-deps: the proxy alone, never the log and its database, which a deploy of "docs" leaves as they are
force=--force-recreate
if compose exec -T caddy cat /etc/caddy/Caddyfile 2> /dev/null | cmp -s - Caddyfile; then force=; fi
compose up -d ${force:+"$force"} --no-deps --remove-orphans caddy

# a running proxy takes a changed file in sites.d/ only when it is told to, and a new one can still stop at its start, for
# example on an address that the host does not have. The reload answers for both: it works only in a proxy that runs with
# the files on disk. A proxy that has just been started needs a moment before it answers
reload() { compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile; }
for _ in $(seq 10); do
  reload > /dev/null 2>&1 && break
  sleep 2
done
if ! reload > /dev/null; then
  echo "update-docs.sh: the proxy does not run with the files of this checkout; see: docker compose logs caddy" >&2
  exit 1
fi

docker image rm agent-custody-docs:local > /dev/null 2>&1 || true
echo "docs: retired; ${DOCS_HOST:-the docs host} redirects to https://agent-custody.dev"
