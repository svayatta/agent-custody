#!/bin/sh
# The docs site is no longer served from this host: DOCS_HOST redirects to the website, and the compose file has no
# docs service. This removes a docs container and image left from before. It keeps its name because upgrade.sh calls
# it after every deploy, including the upgrade.sh already installed on a host. One from before 0.20.0 recreates the
# proxy only for a changed Caddyfile, so this also brings the proxy to the compose file, its image included.
set -eu
cd "$(dirname "$0")"
# nothing rolls back after this script, and a proxy that refuses the Caddyfile takes every host down: the new one reads
# it first, and if it refuses, this stops here and the old one keeps running
docker compose --profile public run --rm --no-deps -T caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile > /dev/null
# --no-deps: the proxy alone, never the log and its database, which a deploy of "docs" must leave as they are
docker compose --profile public up -d --no-deps --remove-orphans caddy
docker image rm agent-custody-docs:local > /dev/null 2>&1 || true
echo "docs: retired; ${DOCS_HOST:-the docs host} redirects to https://agent-custody.dev"
