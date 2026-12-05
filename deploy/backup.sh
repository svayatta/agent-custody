#!/bin/sh
# The nightly backup. It writes the key tarball (log-<date>.tgz) and the database dump (db-<date>.sql.gz) into
# BACKUP_DIR, keeps thirty days of them, and then runs backup-offsite.sh, which encrypts them and copies them off the
# machine. One cron entry runs both steps in this order, so the off-site step always finds tonight's files.
#
# Install on the host, once (the wrapper runs this file in place, so a checkout of a new release brings its changes):
#   printf '#!/bin/sh\nexec /opt/agent-custody/deploy/backup.sh\n' > /etc/cron.daily/agent-custody-backup
#   chmod +x /etc/cron.daily/agent-custody-backup
#
#   ./backup.sh            the local backup, then the off-site copy
#   ./backup.sh --local    the local backup only (upgrade.sh runs this before it changes anything)
set -eu
case "$#:${1:-}" in 0: | 1:--local) ;; *) echo "usage: $0 [--local]" >&2; exit 2 ;; esac
cd "$(dirname "$0")"
DIR="${BACKUP_DIR:-/var/backups/agent-custody}"
day=$(date +%F)
umask 077
mkdir -p "$DIR"
chmod 700 "$DIR"
# each file is written under a dot name and renamed when it is complete, so no step reads a half-written backup, and
# a failure or a signal removes the partial files
partial() { rm -f "$DIR/.log-$day.tgz" "$DIR/.db-$day.sql" "$DIR/.db-$day.sql.gz"; }
partial
trap partial EXIT
trap 'exit 130' INT TERM
docker run --rm -v agent-custody_logdata:/data:ro -v "$DIR:/backup" alpine tar czf "/backup/.log-$day.tgz" -C / data
docker compose exec -T postgres pg_dump -U custody custody_log > "$DIR/.db-$day.sql"
[ -s "$DIR/.log-$day.tgz" ] && [ -s "$DIR/.db-$day.sql" ] || { echo "agent-custody backup: the key tarball or the database dump for $day is empty" >&2; exit 1; }
gzip -f "$DIR/.db-$day.sql"
# the container writes the tarball with its own umask; it holds the signing key
chmod 600 "$DIR/.log-$day.tgz" "$DIR/.db-$day.sql.gz"
mv -f "$DIR/.log-$day.tgz" "$DIR/log-$day.tgz"
mv -f "$DIR/.db-$day.sql.gz" "$DIR/db-$day.sql.gz"
find "$DIR" -name 'log-*.tgz' -mtime +30 -delete
find "$DIR" -name 'db-*.sql.gz' -mtime +30 -delete
echo "agent-custody backup: $day written to $DIR"
[ "${1:-}" = --local ] && exit 0
# the same day for the off-site step, so a run that passes midnight still finds tonight's files
export BACKUP_DAY="$day"
exec ./backup-offsite.sh
