#!/usr/bin/env bash
# Waits until PyPI's index lists agent-custody at the given version, the way uv and pip ask for it. The index lags
# behind a publish, and a job that resolves the version before then fails with "there is no version".
# The index is served through a CDN, so the wait wants the version three times in a row.
# Silent on success.
set -u

version=${1:?usage: wait-for-pypi.sh <version>}
index="https://pypi.org/simple/agent-custody/"
# uv's own header: the CDN caches each format separately
accept="application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01"

seen=0
for _ in $(seq 60); do
  if curl -s --max-time 10 -H "Accept: $accept" "$index" | jq -e --arg v "$version" '.versions | index($v) != null' > /dev/null 2>&1; then
    seen=$((seen + 1))
    [ "$seen" -ge 3 ] && exit 0
    sleep 5
    continue
  fi
  seen=0
  sleep 15
done

echo "::error::PyPI did not list agent-custody $version within 15 minutes. Check that the release workflow published it, then rerun this workflow."
exit 1
