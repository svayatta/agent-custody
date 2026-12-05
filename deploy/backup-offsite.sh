#!/bin/sh
# Copies the nightly backups off the machine, encrypted. backup.sh writes the key tarball and the database dump to
# /var/backups/agent-custody on the same disk as the data, which protects against nothing that takes the disk. This
# step encrypts each file with age to the public keys in BACKUP_AGE_RECIPIENT and copies the .age files to
# BACKUP_REMOTE with rclone, so a lost VM is a restore, not a lost key. The private key that decrypts them is never
# on this machine. backup.sh runs this step after the local backup; do not install it as a cron entry of its own.
#
# Both settings come from deploy/.env, for example:
#   BACKUP_REMOTE=hetzner:agent-custody-backups        (Hetzner Object Storage, an S3 remote in rclone)
#   BACKUP_REMOTE=storagebox:backups/agent-custody      (a Hetzner Storage Box, an sftp remote)
#   BACKUP_REMOTE=s3:my-bucket/agent-custody            (any S3)
#   BACKUP_AGE_RECIPIENT=age1...                        (one or more age public keys, separated by spaces)
# Each run sends every local backup that the remote does not have yet, so a night that failed is sent the next
# night. The remote keeps each file for ninety days.
set -eu
ENV_FILE="${ENV_FILE:-$(dirname "$0")/.env}"
SRC="${BACKUP_DIR:-/var/backups/agent-custody}"
# a value as .env holds it: one pair of matching quotes and a carriage return at the end are not part of it
unquote() { printf '%s' "$1" | tr -d '\r' | sed -e 's/^"\(.*\)"$/\1/' -e t -e "s/^'\(.*\)'\$/\1/"; }
if [ -f "$ENV_FILE" ]; then
  BACKUP_REMOTE="${BACKUP_REMOTE:-$(sed -n 's/^BACKUP_REMOTE=//p' "$ENV_FILE" | tail -1)}"
  BACKUP_AGE_RECIPIENT="${BACKUP_AGE_RECIPIENT:-$(sed -n 's/^BACKUP_AGE_RECIPIENT=//p' "$ENV_FILE" | tail -1)}"
fi
BACKUP_REMOTE=$(unquote "${BACKUP_REMOTE:-}")
BACKUP_AGE_RECIPIENT=$(unquote "${BACKUP_AGE_RECIPIENT:-}")
fail() { echo "agent-custody backup-offsite: $*" >&2; exit 1; }
[ -n "$BACKUP_REMOTE" ] || fail "BACKUP_REMOTE is not set in $ENV_FILE; backups stay on this disk only"
[ -n "$BACKUP_AGE_RECIPIENT" ] || fail "BACKUP_AGE_RECIPIENT is not set in $ENV_FILE; no backup leaves this machine unencrypted"
recipients=""
set -f # the value is split into keys, never expanded as a file name pattern
for r in $BACKUP_AGE_RECIPIENT; do
  # never print the value: a private key put here by mistake must not go into a log
  case "$r" in
    AGE-SECRET-KEY-*) fail "BACKUP_AGE_RECIPIENT holds an age private key; put only the public key (age1...) on this machine, and treat that private key as exposed" ;;
    age1*[!a-z0-9]*) fail "BACKUP_AGE_RECIPIENT holds a value that is not an age public key (age1...)" ;;
    age1?*) recipients="$recipients -r $r" ;;
    *) fail "BACKUP_AGE_RECIPIENT holds a value that is not an age public key (age1...)" ;;
  esac
done
set +f
[ -n "$recipients" ] || fail "BACKUP_AGE_RECIPIENT holds no age public key; no backup leaves this machine unencrypted"
command -v rclone >/dev/null 2>&1 || fail "rclone is not installed (apt install rclone)"
command -v age >/dev/null 2>&1 || fail "age is not installed (apt install age)"
# tonight's two files must exist, or the local backup is broken, and copying older files would hide that
today="${BACKUP_DAY:-$(date +%F)}"
[ -s "$SRC/log-$today.tgz" ] && [ -s "$SRC/db-$today.sql.gz" ] || fail "no backup for $today in $SRC; the local backup did not run or failed (backup.sh)"

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
trap 'exit 130' INT TERM
# exit status 3 is a directory that does not exist yet, before the first run; any other failure stops the run
rc=0
sent=$(rclone lsf "$BACKUP_REMOTE/current") || rc=$?
[ "$rc" = 0 ] || [ "$rc" = 3 ] || fail "cannot list $BACKUP_REMOTE/current (rclone exit status $rc)"
for f in "$SRC"/log-*.tgz "$SRC"/db-*.sql.gz; do
  [ -f "$f" ] || continue
  name="$(basename "$f").age"
  printf '%s\n' "$sent" | grep -qxF "$name" && continue
  # shellcheck disable=SC2086
  age $recipients -o "$out/$name" "$f"
done
# only age files leave this machine: anything else in the outgoing directory stops the run
for f in "$out"/*; do
  [ -e "$f" ] || continue
  case "$f" in *.age) ;; *) fail "refusing to send $(basename "$f"): it is not an .age file" ;; esac
  [ "$(head -c 21 "$f")" = "age-encryption.org/v1" ] || fail "refusing to send $(basename "$f"): it is not age-encrypted"
done
count=$(find "$out" -type f | wc -l | tr -d ' ')
rclone copy "$out" "$BACKUP_REMOTE/current" --include '*.age' --transfers 4 -q
rclone delete "$BACKUP_REMOTE/current" --min-age 90d -q 2>/dev/null || true
echo "agent-custody backup-offsite: $count encrypted file(s) copied to $BACKUP_REMOTE/current; it has every backup up to $today"
