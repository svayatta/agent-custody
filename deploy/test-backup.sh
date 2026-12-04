#!/bin/sh
# Tests backup.sh and backup-offsite.sh with stand-ins for docker, rclone, and age: the nightly entry writes tonight's
# backup before the off-site step reads it, only age files reach the remote, and the off-site step refuses to run
# without a recipient, with a private key as the recipient, without tonight's backup, or with a file that is not
# encrypted. Run: ./test-backup.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "test-backup: $*" >&2; exit 1; }
mkdir -p "$work/bin" "$work/remote"
today=$(date +%F)

cat > "$work/bin/docker" <<'STUB'
#!/bin/sh
# the key tarball and the dump, as the real commands would write them
echo "docker $*" >> "${STUB_LOG:?}"
case "$*" in
  *"tar czf"*) printf 'key\n' > "$BACKUP_DIR/.log-$(date +%F).tgz" ;;
  *pg_dump*) printf 'dump\n' ;;
esac
STUB
cat > "$work/bin/rclone" <<'STUB'
#!/bin/sh
# a remote that is a directory: lsf lists it, copy copies into it what --include lets through
echo "rclone $*" >> "${STUB_LOG:?}"
case "$1" in
  lsf) ls "$STUB_REMOTE" ;;
  copy) for f in "$2"/*.age; do [ -e "$f" ] && cp "$f" "$STUB_REMOTE/"; done ;;
esac
exit 0
STUB
cat > "$work/bin/age" <<'STUB'
#!/bin/sh
# writes the age header and the input; STUB_AGE_PLAIN=1 writes the input alone, as a broken encryption would
echo "age $*" >> "${STUB_LOG:?}"
while [ $# -gt 1 ]; do case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac; done
if [ "${STUB_AGE_PLAIN:-0}" = 1 ]; then cat "$1" > "$out"; else { printf 'age-encryption.org/v1\n'; cat "$1"; } > "$out"; fi
STUB
chmod +x "$work/bin/docker" "$work/bin/rclone" "$work/bin/age"

mkdir -p "$work/deploy"
cp "$here/backup.sh" "$here/backup-offsite.sh" "$work/deploy/"
export PATH="$work/bin:$PATH" STUB_LOG="$work/calls" STUB_REMOTE="$work/remote" BACKUP_DIR="$work/backups" ENV_FILE="$work/env"
printf 'BACKUP_REMOTE=stub:backups\nBACKUP_AGE_RECIPIENT=age1testrecipientone age1testrecipienttwo\n' > "$ENV_FILE"

# the nightly entry: the local backup first, then the off-site copy, which finds tonight's files
"$work/deploy/backup.sh" > "$work/out1" 2>&1 || { cat "$work/out1" >&2; fail "the nightly backup failed"; }
[ "$(ls "$work/remote")" = "$(printf 'db-%s.sql.gz.age\nlog-%s.tgz.age' "$today" "$today")" ] || fail "the remote does not hold tonight's two encrypted files: $(ls "$work/remote")"
for f in "$work/remote"/*; do [ "$(head -c 21 "$f")" = "age-encryption.org/v1" ] || fail "$f on the remote is not encrypted"; done
grep -q -- '-r age1testrecipientone -r age1testrecipienttwo' "$STUB_LOG" || fail "age did not get both recipients"
[ "$(grep -n '^docker' "$STUB_LOG" | tail -1 | cut -d: -f1)" -lt "$(grep -n '^age' "$STUB_LOG" | head -1 | cut -d: -f1)" ] || fail "the off-site step ran before the local backup"
[ -z "$(find "$BACKUP_DIR" -mindepth 1 -name '.*')" ] || fail "a partial file is left in the backup directory"

# a second run sends nothing that the remote already has
: > "$STUB_LOG"
"$work/deploy/backup-offsite.sh" > "$work/out2" 2>&1 || { cat "$work/out2" >&2; fail "a second off-site run failed"; }
grep -q '^age' "$STUB_LOG" && fail "a second off-site run encrypted files that the remote has"

refused() { # $1 what, $2 the message expected; the remote must not change
  before=$(ls "$work/remote")
  if "$work/deploy/backup-offsite.sh" > "$work/out" 2>&1; then fail "the off-site step ran $1"; fi
  grep -q "$2" "$work/out" || { cat "$work/out" >&2; fail "the off-site step did not say why it refused $1"; }
  [ "$(ls "$work/remote")" = "$before" ] || fail "the off-site step sent a file $1"
}
rm -f "$work/remote"/*

printf 'BACKUP_REMOTE=stub:backups\n' > "$ENV_FILE"
refused "without a recipient" "BACKUP_AGE_RECIPIENT is not set"
printf 'BACKUP_REMOTE=stub:backups\nBACKUP_AGE_RECIPIENT=AGE-SECRET-KEY-1SECRETVALUE\n' > "$ENV_FILE"
refused "with a private key as the recipient" "holds an age private key"
grep -q SECRETVALUE "$work/out" && fail "the off-site step printed the private key"
printf 'BACKUP_REMOTE=stub:backups\nBACKUP_AGE_RECIPIENT=age1testrecipientone\n' > "$ENV_FILE"
export STUB_AGE_PLAIN=1
refused "with a file that is not encrypted" "it is not age-encrypted"
unset STUB_AGE_PLAIN
rm -f "$BACKUP_DIR/log-$today.tgz"
refused "without tonight's backup" "no backup for $today"
echo "test-backup: ok"
