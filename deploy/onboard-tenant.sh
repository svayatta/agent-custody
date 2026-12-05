#!/bin/sh
# Onboards one tenant on this log server: creates the tenant and its first token, writes the token to the new file
# that --token-out names (mode 0600), and prints the welcome sheet to hand to the tenant. The script prints no token.
# Hand the token over once, by a channel you trust, then delete the file. Run on the server, in deploy/.
#
#   ./onboard-tenant.sh <tenant-id> --token-out <new file> [--log-id <id>] [--label <fleet name>]
#
# Put the file on a memory file system, for example /dev/shm/<tenant-id>.token, so that it never reaches the disk.
#
# The tenant id is what appears in their URL, /t/<tenant-id>/. The log id is what their tree heads name and what
# their verifiers pass as --log-id; it defaults to the tenant id. The label names the fleet the token is for.
set -eu

usage() { echo "usage: $0 <tenant-id> --token-out <new file> [--log-id <id>] [--label <fleet name>]" >&2; exit 2; }
tenant=""; log_id=""; label="first fleet"; out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --token-out|--log-id|--label) [ $# -ge 2 ] && [ -n "$2" ] || usage ;;
  esac
  case "$1" in
    --token-out) out="$2"; shift 2 ;;
    --log-id) log_id="$2"; shift 2 ;;
    --label) label="$2"; shift 2 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) tenant="$1"; shift ;;
  esac
done
[ -n "$tenant" ] && [ -n "$out" ] || usage
case "$out" in -*) echo "the --token-out path starts with -; write it as ./$out" >&2; exit 2 ;; esac
# checked before the tenant exists; the link below checks again, because something can appear at the path meanwhile
[ ! -e "$out" ] && [ ! -L "$out" ] || { echo "$out exists; name a new file" >&2; exit 2; }
[ -d "$(dirname "$out")" ] || { echo "the directory of $out does not exist" >&2; exit 2; }
# the token goes to a new 0600 file beside the target, which link(1) then publishes. link fails for any entry at the
# path (a file, a link, a FIFO, a directory) and never links into a directory, unlike ln, so the token never reaches
# something that another user made there
umask 077
tmp=$(mktemp "$(dirname "$out")/.token.XXXXXX")
trap 'rm -f "$tmp"' EXIT
trap 'exit 130' INT TERM
[ -n "$log_id" ] || log_id="$tenant"

env_file="$(dirname "$0")/.env"
log_host=$(grep '^LOG_HOST=' "$env_file" | cut -d= -f2)
cp_host=$(grep '^CHECKPOINTS_HOST=' "$env_file" | cut -d= -f2)
[ -n "$log_host" ] || { echo "LOG_HOST is not set in $env_file" >&2; exit 1; }

admin() { docker compose -f "$(dirname "$0")/docker-compose.yaml" exec -T log agent-custody log-admin --db-env DATABASE_URL "$@"; }

admin tenant add "$tenant" --log-id "$log_id" >&2
token=$(admin token add "$tenant" --label "$label" 2>/dev/null)
[ -n "$token" ] || { echo "token was not created" >&2; exit 1; }

printf '%s\n' "$token" > "$tmp"
if ! link "$tmp" "$out" 2>/dev/null; then
  echo "could not write the token to $out; revoke it (log-admin token list $tenant, token revoke) and run token add again" >&2
  exit 1
fi
unset token
echo "the token is in $out (mode 0600). Hand it over once, by a channel you trust, then delete it: rm $out" >&2
keys=$(curl -sf "https://$log_host/.well-known/agent-custody-log.json" || echo '{}')
keyid=$(printf '%s' "$keys" | sed -n 's/.*"keyid":"\([0-9a-f]*\)".*/\1/p' | head -1)

cat <<EOF

================================================================================
agent-custody log: welcome sheet for tenant "$tenant"
================================================================================

Your log            https://$log_host/t/$tenant/
Your log id         $log_id
Your checkpoints    https://$cp_host/$tenant/latest.json
The log's keys      https://$log_host/.well-known/agent-custody-log.json  (current keyid ${keyid:-see the document})

Your token comes to you once, separately from this sheet, by a channel you trust. The server keeps only its hash,
so it cannot be recovered, only replaced (log-admin token add / token revoke).

--- In your gateway or SDK config ---------------------------------------------

  "log": { "url": "https://$log_host/t/$tenant/", "tokenEnv": "AGENT_CUSTODY_LOG_TOKEN", "hashOnly": true }

hashOnly means this log never receives your receipts, only their hashes. Your receipts stay in your receiptsDir.

--- For whoever verifies your receipts ----------------------------------------

  npx @agent-custody/receipts verify receipts/<id>.json --issuer-key <your gateway.pub> --principal-key <your principal.pub> \\
      --log-url https://$log_host/t/$tenant/ --log-id $log_id

  npx @agent-custody/receipts audit --older receipts/<earlier>.json --newer receipts/<later>.json \\
      --log-url https://$log_host/t/$tenant/ --log-id $log_id

--log-url fetches this log's published keys and pins them; --log-id makes sure the tree heads are this log's.
An auditor who keeps any signed tree head can later fetch a newer checkpoint from your checkpoints URL and audit
between the two, which proves nothing before it was rewritten.

--- What this log does not do -------------------------------------------------

It holds no receipt contents, only hashes. It cannot forge a receipt: those are signed by your gateway key.
It is one signer today; a second, independent witness is the next step. Ask for the proof table at
https://agent-custody.dev/receipts/#what-a-receipt-proves-and-what-it-does-not before repeating any claim.
================================================================================
EOF
