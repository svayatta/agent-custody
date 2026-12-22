#!/usr/bin/env bash
# Fails unless HEAD is on main. A release is a merged version bump: a tag on any other commit would publish code that no
# pull request showed. Needs the full history (`fetch-depth: 0`). A changed copy of the workflow does not run this
# script, so it stops a mistake. The tag ruleset and the environments' reviewers stop a person (CONTRIBUTING.md).
set -eu

git fetch -q origin main
if ! git merge-base --is-ancestor HEAD FETCH_HEAD; then
  echo "::error::$(git rev-parse HEAD) is not on main. Merge the version bump, then tag the commit on main."
  exit 1
fi
