#!/bin/sh
# The docs site is no longer served from this host: DOCS_HOST redirects to the website, and the compose file has no
# docs service. This removes a docs container and image left from before. It keeps its name because upgrade.sh calls
# it after every deploy, including the upgrade.sh already installed on a host. One from before 0.20.0 applies no new
# image of the proxy, so this first brings the proxy to the checkout.
set -eu
cd "$(dirname "$0")"
./update-proxy.sh
docker compose --profile public up -d --no-recreate --remove-orphans caddy
docker image rm agent-custody-docs:local > /dev/null 2>&1 || true
echo "docs: retired; ${DOCS_HOST:-the docs host} redirects to https://agent-custody.dev"
