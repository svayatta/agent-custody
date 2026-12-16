#!/bin/sh
# Tests upgrade.sh and update-docs.sh against a throwaway repository with a stand-in docker: a version deploy checks out
# the release tag and not the unreleased commits after it, "docs" returns to main, an unhealthy version puts the previous
# version and its checkout back, and the proxy ends on the files and the compose file of the checkout, or the deploy
# fails. Needs git and GNU sed (the host's upgrade.sh uses `sed -i`). Run: ./test-upgrade.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "test-upgrade: $*" >&2; exit 1; }
git_() { git -c user.name=t -c user.email=t@example.com "$@"; }

git_ init -q --bare "$work/origin.git"
git_ clone -q "$work/origin.git" "$work/host" 2> /dev/null
mkdir -p "$work/host/deploy" "$work/bin"
cp "$here/upgrade.sh" "$here/update-docs.sh" "$work/host/deploy/"
printf 'site-0.7\n' > "$work/host/deploy/Caddyfile"
printf '#!/bin/sh\necho "backup $*" >> "$STUB/log"\n' > "$work/host/deploy/backup.sh"
chmod +x "$work/host/deploy/upgrade.sh" "$work/host/deploy/update-docs.sh" "$work/host/deploy/backup.sh"
printf 'AGENT_CUSTODY_VERSION=0.7.0\n' > "$work/host/deploy/.env"
cat > "$work/bin/docker" <<'STUB'
#!/bin/sh
# answers `docker compose` as far as the two scripts need it, and logs every call. The stand-in proxy keeps the Caddyfile
# that it was started with ($STUB/mounted) and the files that it has loaded ($STUB/loaded). It refuses files that hold
# the word "refused", and it stops at its start on files that hold the word "unstartable"
echo "$*" >> "$STUB/log"
files() { cat "$1" sites.d/* 2> /dev/null; }
case "$*" in
  *" caddy validate "*) if files Caddyfile | grep -q refused; then echo "Error: the files are refused" >&2; exit 1; fi ;;
  *" caddy reload "*) if files "$STUB/mounted" | grep -q unstartable; then echo "Error: cannot start" >&2; exit 1; fi; files "$STUB/mounted" > "$STUB/loaded" ;;
  *" exec -T caddy cat "*) cat "$STUB/mounted" ;;
  *" --force-recreate "*" caddy") cp Caddyfile "$STUB/mounted"; files Caddyfile > "$STUB/loaded" ;;
  *" ps "*) if [ "${STUB_HEALTHY:-1}" = 1 ]; then printf 'Up (healthy)\nUp (healthy)\nUp (healthy)\n'; else printf 'Up (unhealthy)\n'; fi ;;
esac
exit 0
STUB
# the stand-in answers at once, so the waits between the checks only cost time
printf '#!/bin/sh\nexit 0\n' > "$work/bin/sleep"
chmod +x "$work/bin/docker" "$work/bin/sleep"

cd "$work/host"
git_ checkout -q -b main
git_ add -A && git_ commit -q -m "0.7.0 deploy files" && git_ tag v0.7.0
echo "released" > deploy/marker && printf 'site-0.8\n' > deploy/Caddyfile && git_ add -A && git_ commit -q -m "release 0.8.0 files" && git_ tag v0.8.0
git_ push -q origin main --tags
echo "unreleased" > deploy/marker && printf 'site-unreleased\n' > deploy/Caddyfile && git_ add -A && git_ commit -q -m "unreleased change after the tag"
git_ push -q origin main
released=$(git rev-parse v0.8.0); tip=$(git rev-parse main)
git_ checkout -q v0.7.0
git_ checkout -q main

cd "$work/host/deploy"
mkdir -p sites.d "$work/stub"
export PATH="$work/bin:$PATH" STUB="$work/stub"
# the state a case starts from: the checkout and version of $1, and a proxy that runs with its files
at() {
  git_ checkout -q "$1"
  printf 'AGENT_CUSTODY_VERSION=0.7.0\n' > .env
  rm -f sites.d/*
  cp Caddyfile "$STUB/mounted"; cp Caddyfile "$STUB/loaded"
  : > "$STUB/log"
}
proxy_ups() { grep -c -E -- 'up -d .*caddy$' "$STUB/log" || true; }
recreates() { grep -c -- '--force-recreate' "$STUB/log" || true; }
works() { "$@" > "$work/out" 2>&1 || { cat "$work/out" >&2; fail "'$*' failed: $why"; }; }
refuses() { if "$@" > "$work/out" 2>&1; then fail "'$*' reported success: $why"; fi; }
went_back() { [ "$(git -C .. rev-parse HEAD)" = "$1" ] || fail "the checkout did not go back: $why"; grep -q '^AGENT_CUSTODY_VERSION=0.7.0$' .env || fail "the version did not go back: $why"; }

# the sed in upgrade.sh must be GNU; on a BSD sed run this test in a Linux container
why="a healthy version"; at main
works ./upgrade.sh 0.8.0
[ "$(git -C .. rev-parse HEAD)" = "$released" ] || fail "the version deploy is not on the release tag"
[ "$(cat marker)" = released ] || fail "the released files are not the ones on disk"
grep -q '^AGENT_CUSTODY_VERSION=0.8.0$' .env || fail "the version was not set"
[ "$(cat "$STUB/loaded")" = site-0.8 ] || fail "the proxy does not run with the release's Caddyfile"
grep -q '^backup --local$' "$STUB/log" || fail "the version deploy took no local backup"

why="docs"; git_ checkout -q -- .env
works ./upgrade.sh docs
[ "$(git -C .. rev-parse HEAD)" = "$tip" ] || fail "docs did not return the checkout to main"
[ "$(cat "$STUB/loaded")" = site-unreleased ] || fail "the proxy does not run with main's Caddyfile"

why="an unhealthy version"; at main
refuses env STUB_HEALTHY=0 ./upgrade.sh 0.8.0
went_back "$tip"
[ "$(recreates)" = 2 ] || fail "the proxy was recreated $(recreates) times, not on the way forward and back"
[ "$(cat "$STUB/loaded")" = site-unreleased ] || fail "the rollback did not bring the proxy back to its Caddyfile"

# a release with the same Caddyfile and, say, a new image of the proxy: compose is asked to bring the proxy to the
# compose file, on the way forward and back, and nothing forces a restart
git_ checkout -q v0.8.0
echo "patched" > marker && git_ add -A && git_ commit -q -m "release 0.8.1 files" && git_ tag v0.8.1 && git_ push -q origin v0.8.1
why="an unhealthy version with the same Caddyfile"; at v0.8.0
refuses env STUB_HEALTHY=0 ./upgrade.sh 0.8.1
went_back "$released"
[ "$(proxy_ups)" = 2 ] || fail "the proxy was brought to the compose file $(proxy_ups) times, not on the way forward and back"
why="a version with the same Caddyfile"; at v0.8.0
works ./upgrade.sh 0.8.1
[ "$(proxy_ups)" = 1 ] || fail "a new image of the proxy would not be applied: the Caddyfile is the same"
[ "$(recreates)" = 0 ] || fail "the proxy was forced to restart for the same Caddyfile"

# files that the new proxy refuses: the running one is left alone, the services do not move, and the reason is said
why="a file that the proxy refuses"; at v0.7.0
echo "refused" > sites.d/a.caddy
refuses ./upgrade.sh 0.8.0
grep -q 'the files are refused' "$work/out" || fail "the reason is not in the output"
went_back "$(git rev-parse v0.7.0)"
grep -q ' pull ' "$STUB/log" && fail "the services were upgraded: $why"
refuses ./upgrade.sh docs
[ "$(proxy_ups)" = 0 ] || fail "the running proxy was replaced: $why"
# docs left the checkout on main. With the file put right, the next run must still see that the proxy is behind
why="the same file, put right"; echo "fine" > sites.d/a.caddy
works ./upgrade.sh docs
[ "$(cat "$STUB/loaded")" = "site-unreleased
fine" ] || fail "the proxy does not run with the files on disk: $why"

# nothing but a file in sites.d changes: the running proxy takes it, without a restart
why="a changed file in sites.d"; at main
echo "another" > sites.d/b.caddy
works ./upgrade.sh docs
[ "$(cat "$STUB/loaded")" = "site-unreleased
another" ] || fail "the proxy does not run with the files on disk: $why"
[ "$(recreates)" = 0 ] || fail "the proxy was forced to restart: $why"

# a file that passes the check and stops the proxy at its start: no path reports success
why="a file that stops the proxy at its start"; at v0.7.0
echo "unstartable" > sites.d/c.caddy
refuses ./upgrade.sh 0.8.0
went_back "$(git rev-parse v0.7.0)"
refuses ./upgrade.sh docs
grep -q 'does not run with the files' "$work/out" || fail "the failure is not said: $why"
echo "test-upgrade: ok"
