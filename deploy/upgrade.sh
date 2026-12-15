#!/bin/sh
# The one command the deploy key may run: its line in authorized_keys forces this script, and the client's command
# arrives as SSH_ORIGINAL_COMMAND. "docs" brings the checkout to main and applies its Caddyfile (the docs site itself
# is the website now; the docs host only redirects there). A version, such as
# 0.8.0, checks out the tag v0.8.0, so the compose file, the Caddyfile, and the scripts are the ones that were released
# and not whatever main has become, then backs up the log, moves log, signer, and portal to that published image, and
# puts the previous version and its checkout back if they are not healthy within two minutes. A version deploy leaves
# the checkout on the tag; "docs" returns it to main. By hand on the host: ./upgrade.sh docs, or ./upgrade.sh 0.8.0.
set -eu
cd "$(dirname "$0")"
what="${SSH_ORIGINAL_COMMAND:-${1:-}}"
if [ "$what" != docs ] && ! printf '%s\n' "$what" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+'; then
  echo "upgrade.sh: expected docs or a version such as 0.8.0, got '$what'" >&2
  exit 2
fi
compose() { docker compose --profile public "$@"; }

old_rev=$(git -C .. rev-parse HEAD)
if [ "$what" = docs ]; then
  git -C .. checkout -q main
  git -C .. pull -q --ff-only origin main
else
  git -C .. fetch -q origin "refs/tags/v$what:refs/tags/v$what"
  git -C .. checkout -q --detach "v$what"
fi
echo "checkout: $(git -C .. rev-parse --short HEAD)"

# a proxy that refuses its files takes every host down, so the new one reads them before it replaces the old one. git
# replaces a mounted Caddyfile rather than editing it, and the container keeps the file it was started with, so the
# container is recreated whenever its file is not the checkout's: also when an earlier deploy stopped halfway. Compose
# sees any other change of the proxy itself, such as a new image, and recreates the container for it
apply_caddy() {
  compose run --rm --no-deps -T caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile > /dev/null || return 1
  if compose exec -T caddy cat /etc/caddy/Caddyfile 2> /dev/null | cmp -s - Caddyfile; then
    compose up -d --no-deps caddy
  else
    compose up -d --force-recreate --no-deps caddy
  fi
}
# up in two looks in a row: a proxy that crashes and is started again is up for a moment, too
caddy_up() {
  looks=0
  for _ in $(seq 7); do
    if compose ps --format '{{.Status}}' caddy | grep -q '^Up'; then looks=$((looks + 1)); else looks=0; fi
    [ "$looks" = 2 ] && return 0
    sleep 5
  done
  return 1
}

if [ "$what" = docs ]; then
  apply_caddy
else
  ./backup.sh --local
  old=$(sed -n 's/^AGENT_CUSTODY_VERSION=//p' .env)
  set_version() { sed -i "s/^AGENT_CUSTODY_VERSION=.*/AGENT_CUSTODY_VERSION=$1/" .env; }
  healthy() {
    for _ in $(seq 24); do
      [ "$(compose ps --format '{{.Status}}' log signer portal | grep -c '(healthy)')" = 3 ] && return 0
      sleep 5
    done
    return 1
  }
  # the new proxy first, then the services, then both checked; any failure rolls the version and the checkout back
  upgrade() {
    apply_caddy || return 1
    compose pull -q log signer portal || return 1
    compose up -d log signer portal || return 1
    healthy || return 1
    caddy_up
  }
  echo "upgrading from $old to $what"
  set_version "$what"
  if ! upgrade; then
    echo "upgrade.sh: $what did not come up healthy; going back to $old" >&2
    set_version "$old"
    git -C .. checkout -q --detach "$old_rev"
    apply_caddy || echo "upgrade.sh: the proxy did not go back to $old; look at the host" >&2
    compose up -d log signer portal
    healthy || echo "upgrade.sh: $old is not healthy either; look at the host" >&2
    exit 1
  fi
fi

./update-docs.sh
compose ps --format '{{.Service}}\t{{.Image}}\t{{.Status}}'
