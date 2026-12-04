#!/bin/sh
# Tests the token handling of onboard-tenant.sh with stand-ins for docker and curl: the token goes to a new 0600 file
# and to no output, and never to an entry that already exists at the path or appears there while the script runs.
# Run: ./test-onboard.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
reader=""
trap '[ -z "$reader" ] || kill "$reader" 2>/dev/null || true; rm -rf "$work"' EXIT
fail() { echo "test-onboard: $*" >&2; exit 1; }
mkdir -p "$work/bin" "$work/deploy" "$work/out"
cp "$here/onboard-tenant.sh" "$work/deploy/"
printf 'LOG_HOST=log.example.com\nCHECKPOINTS_HOST=checkpoints.example.com\n' > "$work/deploy/.env"
cat > "$work/bin/docker" <<'STUB'
#!/bin/sh
# token add prints the token; with STUB_FIFO set, a FIFO with a reader appears at that path first, and with STUB_DIR
# set, a directory
case "$*" in
  *"token add"*)
    if [ -n "${STUB_DIR:-}" ]; then mkdir "$STUB_DIR"; fi
    if [ -n "${STUB_FIFO:-}" ]; then mkfifo "$STUB_FIFO"; cat "$STUB_FIFO" > "$STUB_FIFO.read" & echo $! > "$STUB_FIFO.pid"; fi
    echo TOKEN-SECRET-VALUE ;;
esac
exit 0
STUB
printf '#!/bin/sh\nexit 1\n' > "$work/bin/curl"
chmod +x "$work/bin/docker" "$work/bin/curl"
export PATH="$work/bin:$PATH"
onboard() { "$work/deploy/onboard-tenant.sh" "$@" > "$work/stdout" 2> "$work/stderr"; }

onboard acme --token-out "$work/out/acme.token" || { cat "$work/stderr" >&2; fail "onboarding failed"; }
[ "$(cat "$work/out/acme.token")" = TOKEN-SECRET-VALUE ] || fail "the file does not hold the token"
[ "$(ls -l "$work/out/acme.token" | cut -c1-10)" = "-rw-------" ] || fail "the token file is not mode 0600"
grep -q TOKEN-SECRET-VALUE "$work/stdout" "$work/stderr" && fail "the token was printed"
[ "$(ls -A "$work/out")" = acme.token ] || fail "a temporary file is left: $(ls -A "$work/out")"

if onboard acme --token-out "$work/out/acme.token"; then fail "an existing file was accepted"; fi
if onboard acme --token-out; then fail "--token-out without a value was accepted"; fi
grep -q usage "$work/stderr" || fail "--token-out without a value got no usage line"

# a FIFO made at the path while the script runs gets nothing
if STUB_FIFO="$work/out/race.token" onboard race --token-out "$work/out/race.token"; then fail "the script wrote to a FIFO that appeared at the path"; fi
reader=$(cat "$work/out/race.token.pid")
sleep 1
[ ! -s "$work/out/race.token.read" ] || fail "the token reached the FIFO"
[ -z "$(find "$work/out" -name '.token.*')" ] || fail "a temporary file is left after a failure"

# a directory made at the path while the script runs gets nothing, inside it either
if STUB_DIR="$work/out/dir.token" onboard dir --token-out "$work/out/dir.token"; then fail "the script reported success with a directory at the path"; fi
[ -z "$(ls -A "$work/out/dir.token")" ] || fail "the token was linked into the directory: $(ls -A "$work/out/dir.token")"
if onboard acme --token-out -x.token; then fail "a path that starts with - was accepted"; fi
echo "test-onboard: ok"
