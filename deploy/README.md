# Deploying the log

This directory runs the log server as a container: on one VM with docker compose, or on Kubernetes with the manifests in `k8s/`. Both use the same image. They do not deploy the same thing: the compose file runs the tenanted log described below, and the manifests in `k8s/` run the single-file log server only ([Kubernetes](#kubernetes)).

What the compose file deploys is the log service from `@agent-custody/receipts` as it runs at log.agent-custody.dev: tenants with their own logs and bearer tokens (hashed at rest) in Postgres, hash-only leaves, a separate signer process, the only one that loads the key, signed checkpoints published on a second host, the key document at `/.well-known/agent-custody-log.json`, the operator's page on a host of its own, and per-tenant usage for invoicing. The witness is a separate stack for a machine the operator does not control. The single-file server is still there behind `--profile file` for a second machine of your own. Day-two operations, restore, key rotation, token and tenant lifecycle, incidents, are in [RUNBOOK.md](RUNBOOK.md).

Operators who log here should set `"hashOnly": true` in their `log` config, so the server commits to receipts without ever holding them; the log file then contains hashes only. Without it, the server stores whole receipt envelopes, arguments and results included, which is fine for your own second machine and not for other people's receipts.

The gateway has its own image and recipes in [gateway/](gateway/README.md): one shared gateway for every agent on a host or cluster. [door/](door/README.md) has stock nginx and Envoy configs that ask the door for a decision on every request. This page is about the log.

## The image

`ghcr.io/svayatta/agent-custody-log:<version>`, built for amd64 and arm64 by the `image` workflow from `deploy/Dockerfile` and the published npm package of that version. The compose file builds the same image locally if the registry has no such tag yet, so nothing waits on the registry. To publish a version by hand: `gh workflow run image.yml -f version=0.3.0`; a `v0.3.0` tag does the same. The first push creates the package as private; make it public once in the package settings on GitHub so `docker pull` needs no login.

### Verifying an image

Each pushed image is signed by the workflow that built it (cosign, keyless) and carries a provenance attestation and an SBOM. Pin the digest rather than a tag, and check the signature before you run it. The signature is a Sigstore bundle that the registry keeps as an OCI 1.1 referrer of the image. Use cosign 3 or later to verify it: cosign 2 does not find it.

```bash
cosign verify ghcr.io/svayatta/agent-custody-log:0.8.0 \
  --certificate-identity-regexp '^https://github.com/svayatta/agent-custody/\.github/workflows/image\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
docker buildx imagetools inspect ghcr.io/svayatta/agent-custody-log:0.8.0 --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/svayatta/agent-custody-log:0.8.0 --format '{{ json .Provenance }}'
```

The identity is pinned to the `image` workflow on main (a release build runs as the default branch), and the workflow refuses to point a version tag or `latest` at anything but the tagged release commit. If a verify fails on a genuine image, print the certificate with `cosign verify ... | jq '.[0].optional'` and compare its identity before relaxing the check. The workflow's step summary lists each release's digest. Base images in every Dockerfile and compose file are pinned by digest, and Dependabot proposes the updates. A pull request that touches `deploy/` builds the image from the workspace package and starts it (`smoke-log.sh`), starts Caddy with the settings of `.env.example` (`test-proxy.sh`), and checks the compose files, the manifests, the shell scripts, and `upgrade.sh` (`test-upgrade.sh`), so a broken image or script is found before the release.

If a pull or an inspect fails with `pull access denied` or `insufficient_scope` on an image that is public, docker is probably sending a stored ghcr.io login that has expired or lacks access, and the registry rejects the login although an anonymous request would succeed. Run `docker logout ghcr.io` and try again: a public image needs no login. (The same applies to `docker buildx imagetools inspect`.)

## The contract

| variable | meaning | default |
| --- | --- | --- |
| `AGENT_CUSTODY_LOG_FILE` | the Merkle log, one leaf per line | `/data/log.jsonl` |
| `AGENT_CUSTODY_LOG_KEY` | the signing key; generated on first start if absent, public half printed to the container log | `/data/keys/log.key` |
| `AGENT_CUSTODY_LOG_PORT` | listen port inside the container | `8787` |
| `AGENT_CUSTODY_LOG_TOKEN` | bearer token required on append; without it the log accepts appends from anyone who can reach it | unset |
| `AGENT_CUSTODY_LOG_ID` | the id written into every tree head, checked by verifiers with `--log-id`; use the public host | unset |
| `AGENT_CUSTODY_LOG_TENANTS` | path to a tenants file inside the container, for several file logs at `/t/<tenant>/` | unset |
| `DATABASE_URL` | with it, leaves, tenants, tokens, and checkpoints live in Postgres and the file is not used; the compose file sets it | unset |
| `ROLE` | `signer` runs the signer instead of the log | `log` |
| `AGENT_CUSTODY_SIGNER_URL`, `SIGNER_TOKEN` | the log signs through this signer with this shared secret instead of holding a key; the compose file sets them | unset |
| `AGENT_CUSTODY_HASH_ONLY` | `1` refuses `{ leaf }` on append and accepts only `{ leafHash }`, so the log process never receives a receipt; the compose file sets it for the tenanted log and not for the single-file `--profile file` server | unset (the compose file: 1) |
| `TRUST_PROXY` | `1` when a reverse proxy you run is the only way in, so per-address limits key on `X-Forwarded-For`; the compose file sets it for Caddy | unset |
| `ADMIN_HOST` | turns on the operator's page and its API, on this host and no other (A record to this VM): Caddy maps the host's root to the log service's `/admin`, and answers 404 for `/admin` on `LOG_HOST`. Each operator signs in with a token of their own, made with `log-admin operator add <name>`. `LOG_HOST` and `CHECKPOINTS_HOST` fill the welcome sheet | unset |
| `ADMIN_ALLOW` | the addresses Caddy lets reach `ADMIN_HOST`, as space-separated CIDR ranges: the operators' office or VPN. Everyone else is answered 403 before the log service sees the request | `127.0.0.1/32`, which admits nobody, the VM itself included: Caddy sees a request from the VM as coming from the Docker bridge |
| `DOCS_HOST` | the retired documentation host: Caddy answers it with a permanent redirect to the same path on https://agent-custody.dev, the one copy of the docs. Leave it set while old links exist | unset |
| `ROLE=portal` with `PORTAL_SECRET`, `PORTAL_HOST`, and optionally `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_TEAM` (the last two written by `stripe-setup.sh`), `MAIL_API_KEY`, `MAIL_FROM`, `MAIL_NOTIFY`, `MAIL_REPLY_TO`, `MAIL_SIGNER`, `MAIL_SIGNER_ROLE` (the last two only for `followup.sh`), `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | the tenant portal: registration, first key, usage against plan, keys, billing, export; the compose file runs it as the `portal` service and Caddy serves it at `PORTAL_HOST`. The image installs `pg` and `@node-saml/node-saml` (SAML sign-in) beside the CLI, as optional peers | unset |
| `AGENT_CUSTODY_CHECKPOINT_DIR`, `AGENT_CUSTODY_CHECKPOINT_EVERY`, `AGENT_CUSTODY_CHECKPOINT_HEARTBEAT` | where signed checkpoints are written, how often the publisher looks for growth, and how often a quiet log's head is re-signed anyway so the checkpoint stays fresh; the compose file serves the directory from `CHECKPOINTS_HOST` | unset, 300, 21600 |

For the single-file server (`--profile file`, and the manifests in `k8s/`), the volume at `/data` is the whole state: the log and the key. In the default compose deployment the volume holds the key, in `/data/keys`, and Postgres holds the leaves, the tenants, the token hashes, the checkpoints, and the portal's tables. Back both up; a lost key means every tree head it signed is still verifiable, but new heads will be signed by a different key, which verifiers must be told about.

## Checking a change to deploy/

- `docker-compose.yaml` and `k8s/` take their variables from the table above. The manifests set `AGENT_CUSTODY_LOG_FILE`, `AGENT_CUSTODY_LOG_KEY`, `AGENT_CUSTODY_LOG_PORT`, `AGENT_CUSTODY_LOG_ID`, and `AGENT_CUSTODY_LOG_TOKEN`, and no other.
- In `docker-compose.yaml`, the `log`, `signer`, and `portal` services get only the variables that their `environment` blocks list, never the whole `.env`: a new variable needs a line there. Only `signer` and `log` get `SIGNER_TOKEN`, and only they join the `signer` network.
- Only `signer` can read the signing key, and `log-file`, the single-process log of `--profile file`, which holds its own key. `log` mounts the same volume at `/data`, with an empty read-only tmpfs over `/data/keys`, so it can neither read nor replace the key. A new service that mounts `logdata` needs the same tmpfs over the `keys` directory under its mount point. The `config` job of the `image` workflow fails, in every profile, when a service other than these two mounts the key's volume (under any volume key whose `name` is that volume) with a subpath or without that tmpfs, or takes the volumes of another service.
- The profiles `public` (Caddy TLS and the docs site) and `file` (the file-backed log, no Postgres) are off by default. Their variables must stay optional, so that `docker compose config` passes without them. Caddy refuses an empty host name, though: a new host in the `Caddyfile` that an operator may leave empty needs a name in the `caddy` service, on a port that is not published, as `PORTAL_HOST` has.
- Check with `docker compose -f deploy/docker-compose.yaml config -q` and `kubectl kustomize deploy/k8s`. CI runs both, `shellcheck deploy/*.sh`, `test-upgrade.sh`, `test-proxy.sh`, `test-backup.sh`, `test-onboard.sh`, and the image smoke test on every pull request that touches `deploy/`. The gateway's files in `deploy/gateway` are checked the same way by the `gateway-image` workflow.
- `.github/workflows/image.yml` pushes the image to ghcr.io on a `v*` tag or by hand (`gh workflow run image.yml -f version=X`). It uses `GITHUB_TOKEN`, never a personal token. It builds each architecture on a native runner (`ubuntu-24.04-arm` for arm64), then merges the digests into one tag. Do not merge these into one multi-arch job: npm under QEMU emulation dies with SIGILL.
- `door/` holds a stock `nginx.conf` and a stock `envoy.yaml` and the compose file and `demo.sh` that run them against the door. Keep the configs stock: no module or filter beyond what ships with nginx and Envoy. Each sets `X-Original-Method`, `X-Original-URI`, and `X-Forwarded-For` itself and never passes the client's copies, fails closed when the door is down, passes only the door's `X-Agent-Custody-Receipt` and `X-Agent-Custody-Class` to the origin, and strips the grant and the declared agent name. The door is never published on a port. A change to either config, to the door's authz mode, or to `door.json` must pass `deploy/door/demo.sh`, which the `image` workflow runs on the pull request with `docker compose -f deploy/door/docker-compose.yaml config -q` and `shellcheck deploy/door/*.sh`. The demo's receipts record decisions, not results: a step that claims the origin did or did not see a request checks the origin's own log.
- `door/proxy/`, `door/k8s/`, `door/agent-custody-door.service`, and `door/smoke.sh` run the door as a reverse proxy from the gateway image in `door` mode, and belong to the `gateway-image` workflow, which runs on a pull request that touches `deploy/gateway` or `deploy/door`. A change to them, to the entrypoint's door mode, or to the healthcheck must pass `deploy/door/smoke.sh <image>` after `deploy/gateway/smoke.sh <image>` on an image built from the workspace ([deploy/gateway/README.md](gateway/README.md#building-it-yourself)), `AGENT_CUSTODY_GATEWAY_VERSION=ci docker compose -f deploy/door/proxy/docker-compose.yaml config -q`, `kubectl kustomize deploy/door/k8s`, `shellcheck deploy/door/smoke.sh`, and `systemd-analyze verify deploy/door/agent-custody-door.service`. The workflow runs all of them.
- The site build excludes `deploy/**`.

## Deploying from GitHub Actions

`.github/workflows/deploy.yml` deploys the host over SSH, by hand from the Actions tab. With a version it runs `deploy/upgrade.sh <version>` on the host and then `agent-custody log-check` from outside. Run it with a version once `image.yml` has built that image, which happens after the release workflow publishes. With `docs` it runs `deploy/upgrade.sh docs`. It does nothing until the repository variable `DEPLOY_HOST` is set.

`deploy/upgrade.sh` is also the command an operator runs by hand on the host: `./upgrade.sh docs`, or `./upgrade.sh 0.8.0`.
- **`docs`:** brings the checkout to main, and Caddy to the files there: the Caddyfile, `sites.d/`, and the image and settings in the compose file.
- **A version:** does the same, and also:
  - backs up the log;
  - sets `AGENT_CUSTODY_VERSION` in `.env`;
  - pulls and restarts log, signer, and portal;
  - waits up to two minutes for log and signer to be healthy, and for the portal when `.env` sets `PORTAL_SECRET`. If they are not, it puts the previous version back and exits 1.

Postgres and Caddy keep running, unless the release changes them in the compose file, for example to a new image. Then they restart in the same deploy, and the log cannot answer until Postgres is back, which takes some seconds. Before Caddy is replaced, a second container starts once with the new image, the Caddyfile, and the files in `sites.d/`. If that fails, the running Caddy stays as it is and the deploy fails with the reason.

Setup, once:

1. Make a key for the workflow alone, on a machine you trust: `ssh-keygen -t ed25519 -N '' -C deploy@github -f deploy_key`.
2. On the host, add its public half to `/root/.ssh/authorized_keys` with a forced command, so the key can run `upgrade.sh` and nothing else:
   `command="/opt/agent-custody/deploy/upgrade.sh",restrict ssh-ed25519 AAAA… deploy@github`. The script reads the target from `SSH_ORIGINAL_COMMAND` and refuses anything but `docs` or a version.
3. Record the host key: `ssh-keyscan -t ed25519 <host>`, and compare its fingerprint with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the host.
4. In the repository settings, create the environment `production`. Add required reviewers to it if a release should wait for a person.
   - **Environment secrets:** `DEPLOY_SSH_KEY` (the private key file) and `DEPLOY_KNOWN_HOSTS` (the `ssh-keyscan` line).
   - **Repository variables:** `DEPLOY_HOST`, `LOG_URL`, and `CHECKPOINTS_URL`. Set `DEPLOY_USER` if the key is not root's.
5. Delete the local copy of the private key.

The images come from the published npm package, so the order is: push the tag, `release.yml` publishes, `image.yml` builds, then run this workflow with the version. Anything that runs `docker compose` on the host can take root, which is why the key is pinned to the one script rather than given a user of its own.

## One VM, docker compose

Any Linux VM with Docker works. A Hetzner CX22 (2 vCPU, 4 GB, about 4 EUR a month) is more than the first tenants need; the log does a hash and a signature per append.

```bash
# on the VM
git clone https://github.com/svayatta/agent-custody.git && cd agent-custody/deploy
cp .env.example .env
sed -i "s/^AGENT_CUSTODY_LOG_TOKEN=.*/AGENT_CUSTODY_LOG_TOKEN=$(openssl rand -hex 32)/" .env
sed -i "s/^SIGNER_TOKEN=.*/SIGNER_TOKEN=$(openssl rand -hex 32)/; s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/" .env
sed -i "s/^PORTAL_SECRET=.*/PORTAL_SECRET=$(openssl rand -hex 32)/" .env   # signs the portal's sessions; the portal does not start without it
sed -i "s/^LOG_HOST=.*/LOG_HOST=log.example.com/; s/^CHECKPOINTS_HOST=.*/CHECKPOINTS_HOST=checkpoints.example.com/" .env   # A records for both hosts must point at the VM
sed -i "s/^AGENT_CUSTODY_LOG_ID=.*/AGENT_CUSTODY_LOG_ID=$(sed -n 's/^LOG_HOST=//p' .env)/" .env   # the log's id is its host
docker compose --profile public up -d
docker compose logs log | grep -A3 "public key"                # hand this to verifiers as --log-key
```

Caddy needs the two hosts and does not start while one of them is empty. `PORTAL_HOST`, `ADMIN_HOST`, and `DOCS_HOST` can stay empty: then no client from outside reaches the portal, the admin page, or the redirect. The portal runs either way, and it does not start without `PORTAL_SECRET`. The log writes `AGENT_CUSTODY_LOG_ID` into every head that it signs, and it keeps the id that it had at its first start: a later change in `.env` does not change it.

Caddy obtains the certificate and forwards to the log. The log host and the checkpoints host each answer `/` with a branded page, and Caddy answers its own errors (404 on the checkpoints host, 502, 503, and 504 on both) with a branded page; the `errorpages` snippet in `Caddyfile` holds it. Each page is one static HTML response with inline CSS in the colours of `packages/receipts/src/design.ts` (a test compares them), no script, and no outside request. Answers from the log server pass through unchanged, its own 404 and 401 included, and every other path still reaches the upstream. Check a changed Caddyfile with `caddy validate --config deploy/Caddyfile --adapter caddyfile` (set `LOG_HOST` and `CHECKPOINTS_HOST`) and `caddy fmt --diff deploy/Caddyfile`; recreate the container as `RUNBOOK.md` says. Without `--profile public` the log listens on the VM's loopback only, for a VPN or your own reverse proxy.

The operator's side is one config line, with the token in their environment:

```json
"log": { "url": "https://log.example.com/", "tokenEnv": "AGENT_CUSTODY_LOG_TOKEN", "hashOnly": true }
```

Verifiers add `--log-url https://log.example.com/ --log-id log.example.com`, which fetches and pins the published keys, and, to prove history was not rewritten between two receipts, `agent-custody audit` against `GET /consistency`.

**Tenants.** `docker compose exec log agent-custody log-admin --db-env DATABASE_URL tenant add acme --log-id acme-eu`, then `token add acme --label support-fleet`; the token prints once. The tenant appends at `https://log.example.com/t/acme/` and verifies with `--log-id acme-eu`. A tenant's id and log id are its own: the command, the admin page, and the portal refuse a tenant whose id or log id is the id or the log id of another tenant. A file log from before Postgres comes in with `log-admin --db-env DATABASE_URL import --file /data/log.jsonl`, which adds its hashes to the default tenant and is safe to run twice.

**Operators.** Each person who runs the log gets an account: `docker compose exec log agent-custody log-admin --db-env DATABASE_URL operator add ada` prints her token once (the database keeps its hash), `operator list` shows the accounts, and `operator revoke ada` ends hers at the next request. Set `ADMIN_HOST` and `ADMIN_ALLOW` in `.env` and point the admin host's A record at the VM. There is no shared admin secret: `ADMIN_TOKEN` is no longer read, so take it out of `.env`.

**Onboarding a tenant.** Open `https://admin.example.com/` (`ADMIN_HOST`) from an address in `ADMIN_ALLOW` and sign in with your operator token; the page keeps it for as long as the tab is open, and a reload asks again. Create the tenant, mint a token: the token is shown once beside the welcome sheet, ready to copy. The audit trail records each action under your account. No admin route answers without an operator's token, refused attempts are throttled and recorded, and the page is not served on the log's own host, so tenants never see it. The same from the server: `./onboard-tenant.sh acme --token-out /dev/shm/acme.token --log-id acme-eu --label "support fleet"` creates the tenant and its first token, writes the token to the new file that `--token-out` names (mode 0600), and prints the welcome sheet: their URL, log id, checkpoints URL, the one config line, and the two verifier commands. Hand the token over once by a channel you trust, then delete the file; the server keeps only its hash. Revoke with `log-admin token revoke acme <hash-prefix>`, disable with `log-admin tenant disable acme`.

**Backups.** `backup.sh`, one nightly cron entry, tars the data volume (the key) and `pg_dump`s the database (leaves, tenants, token hashes, checkpoints, and the portal's tables) into `/var/backups/agent-custody`, keeping thirty days. These local files are not encrypted; the script gives them mode 0600 in a directory of mode 0700. That directory is on the same disk as the data, so the same script then runs `backup-offsite.sh`, which encrypts each file with age to the public key in `BACKUP_AGE_RECIPIENT` and copies only the encrypted files with rclone to the remote named by `BACKUP_REMOTE` in `.env`. The key that decrypts them is never on the VM. The runbook has the setup; restore from it once a quarter the way the runbook describes, since a backup that has never been restored is a hope. Keep at least one signed tree head somewhere the VM cannot touch; that is what an auditor compares against, and the witness does it continuously.

**Upgrades.** Run `./upgrade.sh <version>`, or follow the steps by hand in the [runbook](RUNBOOK.md), "Upgrade". A new `AGENT_CUSTODY_VERSION` in `.env` is not enough: the images of Postgres and Caddy are named in the compose file of the release. The log format and the endpoints are stable within a major version; rolling back is the same with the previous version.

## Kubernetes

```bash
kubectl create namespace agent-custody
kubectl -n agent-custody create secret generic agent-custody-log --from-literal=AGENT_CUSTODY_LOG_TOKEN="$(openssl rand -hex 32)"
# edit k8s/ingress.yaml: your host and cluster issuer
kubectl apply -k k8s
kubectl -n agent-custody logs deploy/agent-custody-log | grep -A3 "public key"
```

One replica, `Recreate` strategy, a `ReadWriteOnce` volume: a log has one writer, and this keeps it that way.

The manifests deploy the single-file log server: one container that holds the signing key and writes `/data/log.jsonl`, the same server as `--profile file` in the compose file. They do not deploy Postgres, the signer, the portal, or the checkpoints host, and they do not set `AGENT_CUSTODY_HASH_ONLY`, so the server accepts full leaves. The Deployment reads only `AGENT_CUSTODY_LOG_TOKEN` from the secret: a `DATABASE_URL` in the secret does not reach the container.

## Monitoring and metering

`.github/workflows/monitor.yml` runs `agent-custody log-check` against the log every ten minutes from GitHub's machines, which are not ours, and a failing run emails the workflow's owner; the workflow badge is the status page. The same probe runs from any cron: `agent-custody log-check --log-url https://log.example.com/ --checkpoints-url https://checkpoints.example.com/ --tenant default --max-lag 900`, exit code 1 on trouble. `GET /health` is the liveness check for a load balancer or the container. Usage per tenant per month is on the admin page and at `/admin/usage.csv?month=YYYY-MM` for invoicing; the Registrations section at the top of the page, and `/admin/registrations.csv?month=YYYY-MM`, lists who registered each tenant through the portal, its plan and billing state, appends that month, and leaves in total, with totals.

## The witness, on someone else's machine

`deploy/witness/` is a separate compose stack: the same image with `ROLE=witness`, and a Caddy serving what it signs. It belongs on a machine and under an account that the log's operator does not control; run on the log's own machine it proves nothing. It needs the log's API URL, the checkpoints URL, and the tenants to watch, generates its own key on first start, and publishes that key at `/.well-known/agent-custody-witness.json` on its host. Every five minutes it fetches each watched log's latest checkpoint, proves it extends the last head it signed with the log's own consistency proof, and countersigns it; a checkpoint that does not extend, or a second history at the same size, gets an `ALARM.json` on the host instead of a signature. Verifiers add `--witness-url https://witness.example.org/` to `audit` and the newer head must then carry the witness's signature. `audit --older` and `--newer` accept checkpoint files from either host as well as receipt bundles.

**Alarm notice.** The witness writes `ALARM.json` and sends no message. Anyone can poll for it from any host with the public URLs, so no token is needed. `log-check` fails the check "witness has raised no alarm" when `<tenant>/ALARM.json` exists on the witness host, and the command then exits 1. The check runs only when `--checkpoints-url` and `--witness-url` are both set. The anchor does the same in its own directory, and `log-check` fails "anchor has raised no alarm" for it whenever `--anchor-url` is set. Put this line in the crontab of a machine that is not the log's, and set `MAILTO` so that cron mails the output:

```
*/10 * * * * out=$(agent-custody log-check --log-url https://log.example.com/ --checkpoints-url https://checkpoints.example.com/ --witness-url https://witness.example.org/ --tenant default --max-lag 900 2>&1) || printf '%s\n' "$out"
```

The line prints only when a check fails. The witness never deletes `ALARM.json`, so the line keeps failing until the witness operator removes the file after the cause is understood.

**The witness's state.** The witness writes the head that it signs to `state.json` before it publishes the signature. Only a missing `state.json`, in a folder with no `latest.json`, means that the witness has signed nothing for that log. The witness signs nothing for a log, and each run reports the log as `unavailable`, while one of these is true: it cannot read a head from `state.json`; `state.json` is absent and `latest.json` is there; or `state.json` is behind `latest.json`. Restore `state.json` with the head that `latest.json` holds (`treeSize`, `rootHash`, `logId`). Do not delete the file to start the witness again: a witness without its last head signs whatever history the log shows it.

Run one witness on a directory. A second run on the same directory (`witness --once` from cron beside the service, for example) signs nothing for a log while the first run holds that log's `.state.lock`, and reports the log as `unavailable`. `witness --once` exits 1 when a log is refused or `unavailable`.

**When the log rotates its key.** The witness pins the log's keys. At the first head that it signs for a log, it writes the keyids of the log's key document to that log's `state.json` (`logKeyids`). After that, it refuses with an alarm a head under any other key, and a key document that does not list every pinned key. A refusal leaves `state.json` as it was and signs nothing. The log's operator tells you the new key id and the time of the switch. Confirm the key id through a second channel. From the switch until you run the pass below, the witness refuses each head under the new key and writes `ALARM.json`. This is expected: the witness fails closed. Run the pass right after the log's key document lists the new key, not before. A pin of a key that the key document does not list yet makes the service refuse every head. Give `--log-key` for each key in the log's key document that you accept (the log keeps its retired keys there), and one `--tenant` for each watched log:

```bash
curl -s https://log.example.com/.well-known/agent-custody-log.json      # the new keyid must be here
docker compose cp log-new.pub witness:/data/keys/log-new.pub
docker compose cp log-old.pub witness:/data/keys/log-old.pub
docker compose exec witness sh -c 'agent-custody witness --key "$AGENT_CUSTODY_LOG_KEY" --log-url "$WITNESS_LOG_URL" --checkpoints-url "$WITNESS_CHECKPOINTS_URL" --out /witnessed --tenant default --log-key /data/keys/log-new.pub --log-key /data/keys/log-old.pub --once'
```

The pass writes the new keyids to `state.json`, also when the head did not move, and the service goes on with that pin. A log that the service holds at that moment is `unavailable`: run the pass again. Remove `ALARM.json` when the cause is understood.

**Rotating the witness key.** Run these steps in `deploy/witness/` on the witness host. Keep the `witnessed` volume: it holds `state.json`, the last head the witness signed.

```bash
docker compose cp witness:/data/keys/witness.pub ./witness-old.pub
docker compose exec witness sh -c 'mkdir -p /data/keys/retired && mv /data/keys/witness.key /data/keys/retired/$(date +%F).key && mv /data/keys/witness.pub /data/keys/retired/$(date +%F).pub'
docker compose restart witness
curl -s https://witness.example.org/.well-known/agent-custody-witness.json      # the new key only
```

Send `witness-old.pub` and the new key id to every verifier, and keep the old private key offline or destroy it. The next countersignature carries the new key, and the consistency check against the last head continues unchanged.

What the code does not do:

- The key document lists only the current key. The witness writes it again at every start, and it has no retired-key option, unlike the signer. A verifier that reads the key by `--witness-url` cannot verify a countersignature that the old key made.
- The witness does not sign again at a tree size that it already signed. Until the log grows, `latest.json` keeps the old signature. In that time `log-check --witness-url` fails "witness has countersigned", and `audit --witness-url` fails "newer tree head countersigned by a witness" for that checkpoint.
- Nothing links the new key to the old one. A verifier cannot tell a rotation from a takeover of the witness host. Confirm the new key id through a second channel.
- The witness has no revocation list. After a leak, the old key must not stay in any verifier's key list for heads newer than the rotation, and a countersignature carries no signed time that separates the good ones from the forged ones.

What a verifier does after a rotation:

- To check a checkpoint that the old key countersigned, add `--witness-key witness-old.pub`. The option repeats, and it combines with `--witness-url`. One valid signature from any listed key is enough.
- To check a checkpoint that the new key countersigned, keep `--witness-url`. For a log that stays quiet, wait for the first countersignature at a larger tree size.
- Remove the old key from the list when it is not needed any more.

## Hetzner now, AWS later

Yes, and it is the right order. Nothing here depends on a cloud provider: a container, a database, a volume, a hostname, and a certificate. A Hetzner VM runs the compose file as written. Moving to AWS later, when a tenant's procurement asks for it or an integration needs it, is:

1. Run the same image on ECS or EKS. The `k8s/` manifests apply to EKS apart from the ingress class and the storage class, and they deploy the single-file log server only ([Kubernetes](#kubernetes)): the signer, the portal, and Postgres need manifests that this directory does not have.
2. Copy the volume: the key. `tar` out, `tar` in, start. The key moves with it, so verifiers notice nothing; if you prefer a fresh key in AWS's secret store, rotate as the runbook describes and keep the old public key published.
3. `pg_dump` from Hetzner to RDS.
4. Point the DNS record at the new address. The gateway's config does not change.

Migration is a volume copy and a DNS change because the design keeps the state in one place and the trust in the key.

## What issue #6 delivered, phase by phase

| phase | what lands in the packages | what changes in this directory |
| --- | --- | --- |
| 1 | hash-only appends, tenant-scoped paths, `log` id in tree heads | done: `AGENT_CUSTODY_LOG_ID` and `AGENT_CUSTODY_LOG_TENANTS` in the contract |
| 2 | Postgres store, tokens table, rate limits | done: Postgres is in the default profile; `DATABASE_URL` in the contract; `--profile file` keeps the old single-file server |
| 3 | signer process, well-known keys, checkpoint publisher | done: the `signer` service holds the key; the log publishes checkpoints to a volume Caddy serves at `CHECKPOINTS_HOST`; verifiers use `--log-url` |
| 4 | | this is the deployment, running at log.agent-custody.dev |
| 5 | | `onboard-tenant.sh` creates a tenant and prints the welcome sheet |
| 6 | witness | done: `deploy/witness/` is its own compose stack for a machine the operator does not control; `ROLE=witness` in the same image |
