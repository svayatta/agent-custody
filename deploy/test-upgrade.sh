#!/bin/sh
# Tests upgrade.sh, update-proxy.sh, and update-docs.sh against a throwaway repository with a stand-in docker: a version
# deploy checks out the release tag and not the unreleased commits after it, "docs" returns to main, an unhealthy version
# puts the previous version and its checkout back, and either the proxy ends on the files and the compose file of the
# checkout, or the deploy fails. A host installed as README.md says deploys with no container restarting, and the portal
# counts only on a host whose .env has its secret. Needs git, openssl, and GNU sed (the host's upgrade.sh uses `sed -i`).
# Run: ./test-upgrade.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "test-upgrade: $*" >&2; exit 1; }
git_() { git -c user.name=t -c user.email=t@example.com "$@"; }

git_ init -q --bare "$work/origin.git"
git_ clone -q "$work/origin.git" "$work/host" 2> /dev/null
mkdir -p "$work/host/deploy" "$work/bin" "$work/stub"
cat > "$work/bin/docker" <<'STUB'
#!/bin/sh
# answers `docker compose` as far as the scripts need it, and logs every call. The stand-in proxy has the Caddyfile it
# was started with ($STUB/mounted), sees sites.d/ unless that folder was replaced under it ($STUB/stale), and has loaded
# some files ($STUB/loaded). It does not start with files that hold the word "refused", and with files that hold the word
# "dies" it starts once and then no more
echo "$*" >> "$STUB/log"
disk() { cat Caddyfile sites.d/*.caddy 2> /dev/null; }
seen() { if [ -e "$STUB/stale" ]; then cat "$STUB/mounted"; else cat "$STUB/mounted" sites.d/*.caddy 2> /dev/null; fi; }
case "$*" in
  *" run "*"caddy start "*) if disk | grep -q refused; then echo "Error: the files are refused" >&2; exit 1; fi; echo "files: $(disk | cksum)" ;;
  *" exec -T caddy sh -c "*"caddy reload "*) if seen | grep -q dies; then echo "Error: no answer" >&2; exit 1; fi; seen > "$STUB/loaded" ;;
  *" exec -T caddy sh -c "*) echo "files: $(seen | cksum)" ;;
  *" up -d --force-recreate "*" caddy") rm -f "$STUB/stale"; cp Caddyfile "$STUB/mounted"; disk > "$STUB/loaded" ;;
  # a line for each service asked about, or for all three. Like the real one, the portal does not start with a secret of
  # fewer than 32 characters
  *" ps "*)
    secret=$(sed -n 's/^PORTAL_SECRET=//p' .env | tail -n 1)
    for s in $(printf '%s\n' "$@" | grep -x -e log -e signer -e portal || echo log signer portal); do
      if [ "${STUB_HEALTHY:-1}" != 1 ]; then echo "$s Up (unhealthy)"
      elif [ "$s" = portal ] && [ "${#secret}" -lt 32 ]; then echo "$s Restarting (1)"
      else echo "$s Up (healthy)"; fi
    done ;;
esac
exit 0
STUB
# the stand-in answers at once, so the waits between the checks only cost time
printf '#!/bin/sh\nexit 0\n' > "$work/bin/sleep"
chmod +x "$work/bin/docker" "$work/bin/sleep"

cd "$work/host/deploy"
git_ checkout -q -b main
mkdir sites.d && printf '*\n!.gitignore\n' > sites.d/.gitignore
printf '#!/bin/sh\necho "backup $*" >> "$STUB/log"\n' > backup.sh
printf 'AGENT_CUSTODY_VERSION=0.7.0\nPORTAL_SECRET=a-test-secret-of-at-least-32-characters\n' > .env
# a release from before update-proxy.sh, whose update-docs.sh leaves a running proxy as it is
printf 'site-0.6\n' > Caddyfile
printf '#!/bin/sh\ndocker compose --profile public up -d --no-recreate --remove-orphans caddy\n' > update-docs.sh
chmod +x backup.sh update-docs.sh
git_ add -A && git_ commit -q -m "0.6.0 deploy files" && git_ tag v0.6.0
cp "$here/upgrade.sh" "$here/update-proxy.sh" "$here/update-docs.sh" .
printf 'site-0.7\n' > Caddyfile && git_ add -A && git_ commit -q -m "0.7.0 deploy files" && git_ tag v0.7.0
echo "released" > marker && printf 'site-0.8\n' > Caddyfile && git_ add -A && git_ commit -q -m "release 0.8.0 files" && git_ tag v0.8.0
# a release with the same Caddyfile and, say, a new image of the proxy
echo "patched" > marker && git_ add -A && git_ commit -q -m "release 0.8.1 files" && git_ tag v0.8.1
echo "unreleased" > marker && printf 'site-unreleased\n' > Caddyfile && git_ add -A && git_ commit -q -m "unreleased change after the tags"
git_ push -q origin main --tags
tip=$(git rev-parse main)

export PATH="$work/bin:$PATH" STUB="$work/stub"
# the state a case starts from: the checkout of $1, version 0.7.0, and a proxy that runs with the files of the checkout
at() {
  git_ checkout -q -f "$1"
  rm -f sites.d/*.caddy "$STUB/stale"
  cp Caddyfile "$STUB/mounted"; cp Caddyfile "$STUB/loaded"
  : > "$STUB/log"
}
works() { "$@" > "$work/out" 2>&1 || { cat "$work/out" >&2; fail "'$*' failed: $why"; }; }
refuses() { if "$@" > "$work/out" 2>&1; then fail "'$*' reported success: $why"; fi; }
says() { grep -q "$1" "$work/out" || fail "the output does not say '$1': $why"; }
on() { [ "$(git rev-parse HEAD)" = "$(git rev-parse "$1^{commit}")" ] || fail "the checkout is not on $1: $why"; }
version() { grep -qx "AGENT_CUSTODY_VERSION=$1" .env || fail "the version is not $1: $why"; }
runs_with() { [ "$(cat "$STUB/loaded")" = "$(printf "$1")" ] || fail "the proxy runs with '$(cat "$STUB/loaded")' and not with '$1': $why"; }
# how often the proxy was brought to the compose file, and how often it was restarted by force
brought() { n=$(grep -c -E 'up -d (--force-recreate )?--no-deps caddy$' "$STUB/log" || true); [ "$n" = "$1" ] || fail "the proxy was brought to the compose file $n times and not $1: $why"; }
forced() { n=$(grep -c -- '--force-recreate' "$STUB/log" || true); [ "$n" = "$1" ] || fail "the proxy was restarted by force $n times and not $1: $why"; }
untouched() { if grep -q " $1" "$STUB/log"; then fail "'$1' was run: $why"; fi; }

# the sed in upgrade.sh must be GNU; on a BSD sed run this test in a Linux container
why="a healthy version"; at main
works ./upgrade.sh 0.8.0
on v0.8.0; version 0.8.0; runs_with site-0.8; forced 1
[ "$(cat marker)" = released ] || fail "the released files are not the ones on disk"
grep -q '^backup --local$' "$STUB/log" || fail "the version deploy took no local backup"
# containers that the compose file no longer has go last, when the version is healthy
[ "$(grep ' up -d ' "$STUB/log" | tail -1)" = "compose --profile public up -d --no-recreate --remove-orphans caddy" ] || fail "old containers were not removed at the end"

why="docs"; at v0.7.0
works ./upgrade.sh docs
on "$tip"; runs_with site-unreleased; untouched "pull"

why="an unhealthy version"; at main
refuses env STUB_HEALTHY=0 ./upgrade.sh 0.8.0
on "$tip"; version 0.7.0; runs_with site-unreleased; forced 2; untouched "--remove-orphans"

# the README's own lines, with hosts of a test: no container restarts, and the log's id is its host, which verifiers
# pass to --log-id
why="a host installed as the README says"; at main
cp "$here/.env.example" .env
sed -n '/^cp .env.example .env$/,/^docker compose --profile public up -d$/p' "$here/README.md" | sed '1d;$d;s/example\.com/localhost/g' > "$work/install"
grep -q '^sed -i ' "$work/install" || fail "the README has no install lines to run: $why"
sh -e "$work/install"
works ./upgrade.sh 0.8.0
on v0.8.0; version 0.8.0
if grep -q Restarting "$work/out"; then cat "$work/out" >&2; fail "a container restarts: $why"; fi
grep -qx 'AGENT_CUSTODY_LOG_ID=log.localhost' .env || fail "the log's id is not its host: $why"

# a host installed before the README made the portal's secret: the portal cannot start, and the deploy goes on without it
why="a host without a portal secret"; at main
sed -i 's/^PORTAL_SECRET=.*/PORTAL_SECRET=/' .env
works ./upgrade.sh 0.8.0
on v0.8.0; version 0.8.0; says 'has no PORTAL_SECRET'

# a host with a portal waits for it, in the deploy and in the rollback
why="a portal that does not start"; at main
sed -i 's/^PORTAL_SECRET=.*/PORTAL_SECRET=too-short/' .env
refuses ./upgrade.sh 0.8.0
on "$tip"; version 0.7.0; says 'is not healthy either'

# the Caddyfile is the same, so nothing forces a restart, but compose has to see the new image, forward and back
why="a version with the same Caddyfile"; at v0.8.0
works ./upgrade.sh 0.8.1
on v0.8.1; brought 2; forced 0
why="an unhealthy version with the same Caddyfile"; at v0.8.0
refuses env STUB_HEALTHY=0 ./upgrade.sh 0.8.1
on v0.8.0; version 0.7.0; brought 2; forced 0

why="back to a release from before update-proxy.sh"; at v0.8.0
works ./upgrade.sh 0.6.0
on v0.6.0; version 0.6.0; runs_with site-0.6

# files that the proxy does not start with: the running one is left alone, and so are the services
why="a file that the proxy refuses"; at v0.7.0
echo "refused" > sites.d/a.caddy
refuses ./upgrade.sh 0.8.0
says 'the files are refused'; on v0.7.0; version 0.7.0; brought 0; untouched "pull"
refuses ./upgrade.sh docs
says 'the files are refused'; brought 0
# docs left the checkout on main. With the file put right, the next run must still see that the proxy is behind
why="the same file, put right"; echo "fine" > sites.d/a.caddy
works ./upgrade.sh docs
runs_with 'site-unreleased\nfine'

why="a changed file in sites.d"; at main
echo "another" > sites.d/b.caddy
works ./upgrade.sh docs
runs_with 'site-unreleased\nanother'; forced 0
why="a sites.d that was replaced as a folder"; at main
echo "another" > sites.d/b.caddy; touch "$STUB/stale"
works ./upgrade.sh docs
runs_with 'site-unreleased\nanother'; forced 1

why="a proxy that starts once and then no more"; at v0.7.0
echo "dies" > sites.d/c.caddy
refuses ./upgrade.sh 0.8.0
says 'does not run with the files'; on v0.7.0; version 0.7.0
refuses ./upgrade.sh docs
says 'does not run with the files'
echo "test-upgrade: ok"
