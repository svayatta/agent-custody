# Running the log: the runbook

Day-two procedures for the deployment in this directory, written against the live one at log.agent-custody.dev. Every command runs on the log's host in `deploy/` unless it says otherwise. Nothing here prints a token. Tokens live in `.env`. A new tenant's token goes to a file that you name, which you delete after you hand the token over once by a channel you trust.

What the pieces hold, so the blast radius of each procedure is clear:

| piece | holds | if lost | if leaked |
| --- | --- | --- | --- |
| `signer` (volume `/data/keys/log.key`; `log` mounts the volume with `/data/keys` covered, so only `signer` reads the key) | the private key that signs every tree head and checkpoint | new heads are signed by a new key; old heads keep verifying if the old public key stays published | an attacker can sign a false head; rotate, publish the old key as retired, tell tenants the date |
| `postgres` | leaf hashes per tenant, the last head signed for each tenant, tenants, operator accounts, token **hashes**, checkpoints, the audit trail, and the policy texts that tenants publish. The portal's tables: accounts (email, name, company, role, phone, Telegram username), scrypt password hashes, hashes of reset tokens and of MFA recovery codes, linked sign-in identities, invites, and Stripe ids. Stored as they are, not hashed: each account's TOTP secret, and each tenant's single sign-on setting with its OIDC client secret | restore from backup; leaves appended since the backup are gone and their receipts no longer verify inclusion | no receipt content, and no token to replay. The personal data of the accounts is exposed. Replace the two secrets that are not hashed: `user mfa-reset <email>` for each account with MFA on, and `sso set` again with a new client secret from each tenant's IdP |
| the local backups (`/var/backups/agent-custody`) | thirty nights of the key tarball and the database dump, not encrypted, mode 0600 | the off-site copies, when they are set up | the same as the signer's key and `postgres` together |
| the off-site backups | the same files, each encrypted with age | the local backups | ciphertext; the key that decrypts it is not on the host |
| `.env` | `SIGNER_TOKEN`, `POSTGRES_PASSWORD`, `AGENT_CUSTODY_LOG_TOKEN`, `PORTAL_SECRET`, and, when they are set, the Stripe keys, `MAIL_API_KEY`, and the GitHub and Google client secrets | regenerate | rotate the leaked one, below |
| an operator's token (their side; its hash in `postgres`) | the admin page and its API, under that operator's name, from an address in `ADMIN_ALLOW` | `operator revoke <name>`, then `operator add <name>` | revoke it, read the audit trail for that name, below |
| `/checkpoints` volume | signed checkpoints the second host serves | regenerated from Postgres on the next publish | public data |
| a tenant's token (their side) | the right to append to their log | mint another | revoke, mint another; appends made with it in between are in their log and visible in usage |

## Routine

**Upgrade.** Run the `deploy` workflow from the Actions tab with the version once its image is built (`.github/workflows/deploy.yml`, set up in `deploy/README.md`), or `./upgrade.sh <version>` on the host. Either one does: backup, check out the release tag `v<version>` (so the compose file, the Caddyfile, and the scripts are the released ones and not main's), version, pull, restart, health, and the previous version and its checkout back if the new one is not healthy. A release can also bring a new image of Postgres or Caddy, which the compose file pins by digest: that container then restarts in the same deploy. A version deploy leaves the checkout on the tag; `docs` returns it to main. Without the script, take the same steps by hand. A new version in `.env` alone is not enough: the compose file of the release names the images of Postgres and Caddy, so check out its tag too.

```bash
./backup.sh --local
git -C .. fetch origin tag v0.21.3 && git -C .. checkout v0.21.3   # the release, here 0.21.3
sed -i 's/^AGENT_CUSTODY_VERSION=.*/AGENT_CUSTODY_VERSION=0.21.3/' .env
./update-proxy.sh   # Caddy; go on only if this ends without an error
docker compose --profile public pull && docker compose --profile public up -d
docker compose --profile public ps
```

`log`, `signer`, and `portal` restart on the new image; Postgres and Caddy restart only if the release changes them. Roll back by checking out the previous tag, setting the previous version, and running the same commands. A release before 0.20.0 has no `update-proxy.sh`: leave that line out. Then confirm from outside: `agent-custody log-check --log-url https://log.example.com/ --checkpoints-url https://checkpoints.example.com/ --tenant default`.

**Upgrade to a release where `log` cannot read the key.** From this release, the compose file covers `/data/keys` in the `log` container with an empty read-only tmpfs. The key stays where it is, on the `logdata` volume, and the signer keeps it: no key moves, and no new key is made. Before the upgrade, record the key ids that the log publishes:

```bash
curl -fsS https://log.example.com/.well-known/agent-custody-log.json | jq -r '.keys[].keyid' > keyids-before.txt
test -s keyids-before.txt   # fails when the fetch failed: then fix the fetch before the upgrade
```

The upgrade above recreates `log` with the new mount. Then check both sides:

```bash
docker compose exec log ls -A /data/keys       # prints nothing: the log sees no key
docker compose exec signer ls /data/keys       # log.key, log.pub, and retired/ when you rotated
curl -fsS https://log.example.com/.well-known/agent-custody-log.json | jq -r '.keys[].keyid' | diff keyids-before.txt -   # prints nothing: the same keys
```

**Docs.** The docs are the website at agent-custody.dev, built and published by the `site` workflow on every merge to main. This host serves no docs: `docs.<domain>` redirects to the same path there. The `deploy` workflow's `docs` target brings the host's checkout to main and Caddy to the files there; `update-docs.sh` removes a docs container left from before.

**Caddyfile changes.** After a change of the Caddyfile or of a file in `sites.d/`, run `./update-proxy.sh`. First a second container starts once with the files. If that fails, the script says why and the running Caddy stays as it is. A change in `sites.d/` is loaded without a restart. A Caddyfile that `git pull` replaced needs a new container, which drops every host for a second or two: the `caddy` service mounts `./Caddyfile` as a single file, so the running container keeps the old one, and a plain `caddy reload` re-reads that and reports success. The script ends without an error only when Caddy runs with the files on disk. It asks Caddy's admin API inside the container, so leave that on. Three things to know when you have sites or an override file of your own:

- **Certificate files**, of a site or of a CA: Caddy does not notice a new file under the old name. So when a site has such a file, every run, and so every deploy, reloads Caddy, and a reload closes open WebSockets.
- **A fixed address for Caddy in an override file**: the second container starts without it, because the running one has it. So a site with a `bind` to that address makes every run fail: leave the `bind` out.
- **Any other file that Caddy reads only when it starts or reloads**, and a file that an override mounts by itself: the script does not see that it changed. Recreate Caddy after the change: `docker compose --profile public up -d --force-recreate --no-deps caddy`.

**Backups.** One cron entry runs `backup.sh` every night. It writes the key tarball and the database dump to `/var/backups/agent-custody` and keeps thirty days of them. Then it runs `backup-offsite.sh`, which encrypts each file with [age](https://age-encryption.org) and copies the `.age` files off the machine with rclone. The off-site step runs after the local backup, in the same script, and fails with a message when tonight's two files are not there. It sends only age-encrypted files, and it refuses to run without a destination or without a recipient key. `upgrade.sh` runs `./backup.sh --local` before it changes anything, and a failed backup stops the upgrade.

Set up, once:

1. On a machine that is not the log's host, make the key pair that decrypts the backups: `age-keygen -o backup-key.txt`. The command prints the public key (`age1...`). Keep `backup-key.txt` offline, in two places. Never copy it to the host. Without it, nobody can read the off-site backups.
2. On the host, `apt install age rclone`, then `rclone config` to make the remote.
3. In `.env`, set `BACKUP_REMOTE` to the destination (`hetzner:agent-custody-backups`, `s3:bucket/prefix`, or an sftp storage box), and `BACKUP_AGE_RECIPIENT` to the public key from step 1. For more than one key, for example a second operator's, separate the keys with spaces.
4. Install the cron entry. It runs the script in place, so a new release brings its changes:

```bash
printf '#!/bin/sh\nexec /opt/agent-custody/deploy/backup.sh\n' > /etc/cron.daily/agent-custody-backup && chmod +x /etc/cron.daily/agent-custody-backup
rm -f /etc/cron.daily/agent-custody-log-backup /etc/cron.daily/agent-custody-backup-offsite   # the two entries of an earlier setup
/etc/cron.daily/agent-custody-backup
```

The last line runs the backup one time; read its output. A remote that an earlier setup filled holds files that are not encrypted. When the first night of `.age` files is on the remote, delete the others: `rclone delete <BACKUP_REMOTE> --exclude '*.age'`.

The tarball is the key; the dump is everything else. Each night the off-site step sends every local backup that the remote does not have yet, so a failed night is sent the next night. The remote keeps each `.age` file for ninety days. Whenever you log in, check that the directory has yesterday's two files, and that `rclone lsf <BACKUP_REMOTE>/current` lists the same two names with `.age` added.

**Restore from the off-site copy.** On the machine that holds `backup-key.txt`, get the two files of a night from the remote (`rclone copy <BACKUP_REMOTE>/current ./restore --include '*<date>*'`, or the provider's console). Decrypt each one: `age -d -i backup-key.txt -o log-<date>.tgz log-<date>.tgz.age`, and the same for `db-<date>.sql.gz.age`. Copy the two decrypted files to the host, into `/var/backups/agent-custody` or a directory of their own, then follow the drill or the rebuild below. After the restore, delete the decrypted files from both machines.

**Restore drill, quarterly.** `./restore-drill.sh [YYYY-MM-DD]` on the log's host restores that night's dump and key tarball into a second compose project on its own volumes, with no ports and no Caddy, starts postgres, signer, and log there, checks the restored log's head against its own key document, requires the restored key id to equal the live log's, prints the leaf and tenant counts, and tears the project down. It touches nothing in the live project. It reads the local backups. To drill the off-site copy, decrypt a night as the paragraph above says, put the two files in a directory on the host, and run `BACKUP_DIR=<that directory> ./restore-drill.sh <date>`. Exit 0 is a pass; record the date and result below. To rebuild on a fresh VM for real, the same steps by hand: clone, `.env` with the same secrets, `up -d postgres`, pipe the dump into `psql`, untar the key into the `logdata` volume, `up -d`.

Drills: 2026-09-09, backups of 2026-09-08, PASS (first drill).

**Disk and certificates.** Caddy renews certificates itself; `docker compose logs caddy | grep -i error` if a host stops answering on 443. Postgres grows by roughly a hundred bytes per leaf; `df -h /` is the check, and the nightly dumps are the first thing to prune if it fills.

## Tenants and tokens

**Onboard.** `./onboard-tenant.sh <id> --token-out /dev/shm/<id>.token --log-id <id> --label "<team>"` creates the tenant and its first token, writes the token to the new file that `--token-out` names (mode 0600; `/dev/shm` keeps it off the disk), and prints the welcome sheet to hand over. The script prints no token. Hand the token over once, by a channel you trust, then delete the file: `rm /dev/shm/<id>.token`. The server keeps only the hash, so a lost token is replaced, not recovered. On a host where an earlier version kept tokens in `/root/agent-custody-tenants/`, hand over each token there that its tenant does not have yet, then delete the directory: `rm -r /root/agent-custody-tenants`. Or the admin page, at `https://<ADMIN_HOST>/` from an address in `ADMIN_ALLOW`, signed in with your operator token; its Registrations section is where to see who has signed up, on what plan, whether they pay, and how much they have logged this month and in total.

**Change a tenant's plan.** `docker compose exec log agent-custody log-admin --db-env DATABASE_URL tenant plan <id> team`, or the plan column on the admin page. The new allowance applies from the next append; the change is in the audit trail. Free allows ten thousand appends a month, team a million, enterprise has no allowance.

**Rotate a tenant's token.** Mint the new one first, hand it over, let them switch, then revoke the old:

```bash
docker compose exec log agent-custody log-admin --db-env DATABASE_URL token add <id> --label "<team> 2026-10"
docker compose exec log agent-custody log-admin --db-env DATABASE_URL token revoke <id> <old hash prefix>
```

Every one of these commands is recorded in the audit trail with your user and host. Hash prefixes are on the admin page and in `log-admin token list <id>` (the first eight characters of the stored hash; the plaintext is not recoverable). A revoked token gets 401 on its next append; the gateway behind it withholds pre-committed calls and errors on the rest, which is the tenant's signal that the switch missed a machine.

**Export, theirs to run.** A tenant takes their own log with `agent-custody log-export --log-url https://log.example.com/ --tenant <id> --token-env AGENT_CUSTODY_LOG_TOKEN --out <dir>`: every leaf hash as a log file the verifier reads, the signed head, the keys, the checkpoints, their usage, self-checked. Put it in the welcome sheet and in the offboarding email; a tenant who runs it monthly never depends on this machine for their evidence.

**Operators.** `docker compose exec log agent-custody log-admin --db-env DATABASE_URL operator add <name>` gives a person who runs the log an account: the token prints once, to hand over by a channel you trust, and the database keeps its hash. `operator list` shows who has one and since when; `operator revoke <name>` ends it at that operator's next request, and is what to run on the day someone leaves. One account per person, never shared: the audit trail is only as good as that. The page is reachable only from the addresses in `ADMIN_ALLOW` in `.env` (space-separated CIDR ranges; `docker compose --profile public up -d caddy` after a change). The default, `127.0.0.1/32`, admits nobody, the VM itself included: Caddy runs in a container, and a request from the VM reaches it from the Docker bridge's gateway address, not from `127.0.0.1`. Set `ADMIN_ALLOW` to the operators' office or VPN range before you use the page.

**Offboard.** `tenant disable <id>` refuses new appends and keeps the log readable (`tenant enable <id>` takes it back), so receipts the tenant already holds keep verifying inclusion and their auditors can still fetch consistency proofs; this is the default and the honest one. Every instance applies the disable within ten seconds. After it, `POST /t/<id>/append` answers `404`, the public reads answer as before, and the tenant's tokens still read `leaves`, `usage`, `audit`, and `policies`, so the tenant can run `log-export`. The portal gives the tenant nothing new: no key, no invite, no new member, no policy change, no checkout, and no agent change. The tenant can still read everything, revoke a key, cancel an invite, change a role, remove a member, and open its billing page to cancel. To end the token reads too, revoke the tenant's tokens. The log gets no new checkpoint. The server sets no end to the reads: the terms promise ninety days, so do not delete the log before `disabled_at` plus ninety days unless the tenant asks in writing. The leaves themselves are hashes and stay: removing them would change every later root in that tenant's tree and break their own evidence. If a contract requires the tenant's log gone entirely, `DELETE FROM log_leaves WHERE tenant_id = '<id>'` and the rows in `log_nodes`, `log_signed_heads`, `log_heads`, `log_tokens`, and `log_tenants` for it, after telling them in writing that their receipts will no longer prove inclusion; take a dump first.

**Accounts that never verified their address.** The portal lets such an account invite nobody, so its tenant has one member. An earlier version did not have this rule. Run this query one time after the upgrade; it lists each such account whose tenant has another member:

```sql
SELECT m.tenant_id, u.email, u.created_at FROM portal_users u JOIN portal_members m ON m.user_id = u.id
WHERE u.email_verified_at IS NULL
  AND EXISTS (SELECT 1 FROM portal_members o WHERE o.tenant_id = m.tenant_id AND o.user_id <> u.id);
```

For each row, ask the tenant who holds the address. If the person who registered holds it, tell them to sign in and use the verification link, or a password reset, which also proves the address. If they do not, remove the account's membership (`DELETE FROM portal_members WHERE user_id = '<id>' AND tenant_id = '<tenant>'`) after you make another member an owner. While a row stays, a single sign-on for that address into another tenant answers `403`.

## The portal and billing

**What it is.** `app.<your domain>`, the `portal` service: a team registers with an email, a password, and a tenant id, and gets the tenant and its first key at once; the dashboard shows appends against the plan, the tree size, the latest checkpoint, keys, and the audit rows; keys are minted and revoked there, and the team plan is bought there through Stripe Checkout. Every action the portal takes on a tenant is in the audit trail as `portal:<email>`, and every plan change by Stripe as `stripe:<event>`.

**Stripe setup, once.** Put the secret key in `.env` without it touching a terminal history or a transcript: `read -s k && printf 'STRIPE_SECRET_KEY=%s\n' "$k" >> .env && unset k`. Then `./stripe-setup.sh`: it creates the product "agent-custody Team" with a recurring monthly price of $50 and the webhook endpoint at `https://<PORTAL_HOST>/stripe/webhook` for `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed`, `customer.subscription.updated`, and `customer.subscription.deleted`, reusing any that exist (an endpoint that exists gets these events), and writes `STRIPE_PRICE_TEAM` and `STRIPE_WEBHOOK_SECRET` into `.env` (the signing secret is only returned when the endpoint is created; for an endpoint made by hand, paste its secret from the dashboard). Enable the customer portal under Settings, Billing, so "Manage billing" works. Then `docker compose --profile public up -d portal`. Test mode first: the same three variables from the test dashboard, a checkout with card 4242 4242 4242 4242, the tenant's plan moving to team on the admin page and in the audit trail, then swap to live keys.

**A tenant says they paid and are still on free.** The webhook did not arrive or was refused: check Stripe's webhook log for the endpoint and the portal's log for `bad signature`; a wrong `STRIPE_WEBHOOK_SECRET` is the usual cause. Fix the secret, then resend the checkout's event from Stripe's webhook log, so that Stripe keeps control of the plan. A plan that you set by hand (`tenant plan <id> team`) stays until you change it by hand: a later subscription event, a cancellation too, does not change it. A paid checkout still moves a `free` plan to `team`. A checkout that is still `unpaid` (a bank debit) changes the plan only when the payment succeeds.

**Mail setup, once.** Registration sends the person a link that verifies the address, and a welcome (the setup sheet, never the key) once it is verified, and, with `MAIL_NOTIFY`, sends you a note with their contact details. Create a Resend account, add the domain and its DNS records there, make an API key, then put `MAIL_API_KEY`, `MAIL_FROM` (an address on that domain, no display name) and `MAIL_NOTIFY` in `.env`. Add `MAIL_REPLY_TO` (an address, no display name) when a reply must go to another mailbox than `MAIL_FROM` and `docker compose --profile public up -d portal`. Each email goes out as HTML with a plain-text part. A provider failure is logged by the portal and never fails a registration. A failed invite email does not remove the invite: the inviter sees that the email did not go out, and sends the person the portal address another way.

**Sign-in providers, once.** GitHub: Settings, Developer settings, OAuth Apps, New OAuth App, with the callback `https://<PORTAL_HOST>/auth/github/callback`; Google: a project in the Google Cloud console, OAuth consent screen (external, the email scope only), then Credentials, OAuth client ID, web application, with the same shape of redirect URI at `/auth/google/callback`. Put the ids and secrets in `.env` as `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, then `docker compose --profile public up -d portal`. A provider sign-in links to the account with the same verified email, or creates one; the person then sets up their tenant on the next screen.

**The founder's note, hourly.** About an hour after someone registers, or later when the address is verified later (within a week), `followup.sh` sends them a personal note from `MAIL_FROM` (who they are, which stack, an offer to do the integration, start in observe mode), once each, to registrations up to a week old; accounts on your own mail domains are skipped. The note has an opt-out link (`/unsubscribe`), signed with `PORTAL_SECRET`: a person who opens it sees a page with a **Stop these emails** button, and gets no more automatic messages after the button is pressed. Put `MAIL_SIGNER` and `MAIL_SIGNER_ROLE` in `.env` to name who signs the note; without them the note is signed "The agent-custody team". The script reads `.env` beside itself, so cron must run it in place, not a copy. Install it once as a wrapper:

```bash
printf '#!/bin/sh\nexec /opt/agent-custody/deploy/followup.sh >> /var/log/agent-custody-followup.log 2>&1\n' > /etc/cron.hourly/agent-custody-followup && chmod +x /etc/cron.hourly/agent-custody-followup
```

It runs `agent-custody portal-followup` inside the portal container and logs one line per run to `/var/log/agent-custody-followup.log`; `./followup.sh --dry-run` shows who would get it. A provider failure leaves the person pending for the next hour. The text is `founderNote` in `portal.ts`; change it there. Rotating `PORTAL_SECRET` also makes the opt-out links in earlier notes stop working.

**A lost password.** With mail configured, the person uses "Forgot password?" on the sign-in page and gets a link that works one time for one hour. Without mail, the page does not show the link. Verify the person by another channel, then `docker compose exec portal agent-custody log-admin --db-env DATABASE_URL audit --tenant <id>` shows which email registered the tenant; a new password is set by deleting the row in `portal_users` for that email and letting them register the same email again against the existing tenant is not supported, so instead update `password_hash` with a hash from `PortalStore.hashPassword` in a node one-liner inside the container. Write down that you did it.

**Single sign-on for a tenant.** The operator does this, never the tenant. Get from the tenant's IT team: for OIDC, the issuer URL, a client id, and a client secret, with the redirect URI `https://<PORTAL_HOST>/auth/sso/<tenant>/callback` registered at their IdP; for SAML, the IdP's sign-in URL and its signing certificate as a PEM file, and give them the metadata from `https://<PORTAL_HOST>/auth/sso/<tenant>/saml`. Put the OIDC secret in the environment of the command, not in the command line: `read -s s && ACME_OIDC_SECRET=$s docker compose exec -e ACME_OIDC_SECRET portal agent-custody log-admin --db-env DATABASE_URL sso set <tenant> --oidc-issuer <url> --oidc-client-id <id> --oidc-secret-env ACME_OIDC_SECRET --domains acme.com --default-role readonly; unset s`. For SAML use `--saml-entry-point <url> --saml-cert <pem file> --domains acme.com` instead. A domain belongs to one tenant. Test with `sso show <tenant>` and one real sign-in from a test member, then run `sso set` again with all its flags and `--enforce` once the tenant's owners have signed in through the IdP: an owner whose address is not verified is locked out when enforcement is on, because the IdP sign-in is refused (`409`) and the password sign-in is refused (`403`), so each owner must verify the address, or sign in through the IdP, first. With it on, members cannot use a password, GitHub, or Google, and their older sessions end. `sso remove <tenant>` turns single sign-on off for the tenant and unlinks the members' IdP identities. `sso set` with another protocol, another IdP issuer, or another OIDC client id unlinks them too, so each member links the subject that the new IdP gives at the next sign-in. `sso set` with the same IdP keeps them. A member to whom the IdP gives a new subject for the same address is refused (`403`). For one member, an admin of the tenant removes the member and invites the address again. When the same IdP gives every member a new subject, for example after a change of the NameID format, run `sso remove <tenant>`, then `sso set` with all its flags. `sso set`, `sso remove`, and `user mfa-reset` are in the audit trail like the other commands, with your user and host and never a secret.

**A member lost their authenticator.** Verify the person by another channel, then `docker compose exec portal agent-custody log-admin --db-env DATABASE_URL user mfa-reset <email>`. The account has MFA off until the person sets it up again. A member who signs in through single sign-on has no portal MFA to reset: their IdP owns it.

**Sign everyone out.** Rotate `PORTAL_SECRET` and restart the portal.

## Keys and secrets

**Rotating the signing key.** Heads signed by the old key must keep verifying, so the old public key stays published as retired. The entrypoint lists every `.pub` in `/data/keys/retired/` in the key document.

```bash
docker compose exec signer sh -c 'mkdir -p /data/keys/retired && cp /data/keys/log.pub /data/keys/retired/$(date +%F).pub && mv /data/keys/log.key /data/keys/retired/$(date +%F).key.retired && agent-custody keygen --dir /data/keys --name log'
docker compose --profile public restart signer log
curl -s https://log.example.com/.well-known/agent-custody-log.json      # the new keyid first, the old one after it
```

Then tell tenants the new key id and the date; verifiers that pin by `--log-url` pick it up on their next fetch, and verifiers holding a `--log-key` file need the new one. Gateways that pin the key in `log.keys` (required with `precommit`) refuse every append signed by the new key, so tell tenants before the switch to add the new `.pub` beside the old one; a gateway that fetched the keys on first use needs a restart. Keep the retired private key offline or destroy it; nothing needs it again. Rotate on a schedule you state in your terms (yearly is reasonable), and immediately on any suspicion of the host.

The witness and the anchor pin the log's keys. They refuse each head under the new key until their operators accept the key with `--log-key`. Before the switch, send those operators the new key id and the time of the switch. After the switch, when the key document lists the new key, each operator runs one pass with `--log-key` for each key to accept: the witness as "When the log rotates its key" in [README.md](README.md) says, and the anchor as its [guide](../packages/receipts/docs/anchoring.md) says. A pass before the key document lists the new key pins a key that the document does not list, and the service then refuses every head. Between the switch and the pass, the witness and the anchor refuse each head under the new key and write `ALARM.json`. This is expected: they fail closed. The witness has its own key, and its rotation is different: see "The witness, on someone else's machine" in [README.md](README.md).

**A leaked operator token.** `log-admin --db-env DATABASE_URL operator revoke <name>`, which takes effect on the next request, then `operator add <name>` for a new one. Then read the Activity list on the admin page, or `log-admin audit`: every tenant and token change carries the operator's account and the address it came from, so what that account did and its owner did not stands out; revoke those tokens and disable or re-enable the tenants. A token alone is of use only from an address in `ADMIN_ALLOW`, and requests it was refused for are in the trail as `admin.denied`. Appends made through a token the attacker minted are hashes in that tenant's log, worthless to them and harmless to others.

**A leaked signer token.** Same with `SIGNER_TOKEN`, restarting both `signer` and `log`. Only the log shares a network with the signer, and the signer signs tree heads only, so a leaked token alone signs nothing from outside; treat it as a sign the host may be compromised and rotate the key as well.

**A compromised host.** Assume the private key was read, and everything that `postgres` and the local backups hold (the table at the top). Rotate the key as above with the old one retired, rotate every secret in `.env`, revoke every tenant token and mint new ones, replace the TOTP secrets and the OIDC client secrets as that table says, rebuild the VM from a clean image, and restore Postgres from the last backup you trust. Tell tenants the window between the last checkpoint the witness countersigned and the rotation; heads signed inside it are the ones a verifier should treat as unwitnessed. This is the case the witness exists for: with one running, `audit --witness-url` proves any head from the window that the attacker did not manage to get countersigned.

## Incidents a monitor failure means

The `monitor` workflow, or your own cron running `log-check`, fails for one of these:

| check that failed | likely cause | do |
| --- | --- | --- |
| key document served | log down, Caddy down, certificate | `docker compose --profile public ps`, `logs log`, `logs caddy`; a Caddy that restarts with `unrecognized global option` or `server block without any key` means that `LOG_HOST` or `CHECKPOINTS_HOST` is empty in `.env` |
| head verifies against the trusted keys | the signer restarted with a key not in the document; with `--log-key`, the log signs with a key that the monitor does not pin | check `/data/keys`; a rotation done without copying the `.pub` into `retired/` looks like this |
| latest checkpoint verifies | the checkpoints volume was edited or served stale | `docker compose restart log` republishes; compare with Postgres `log_heads` |
| checkpoint keeps up with the head | the publisher stopped, or `--max-lag` is shorter than `AGENT_CUSTODY_CHECKPOINT_EVERY`. The lag is the age of the last checkpoint, by the time that the log signed in it. A log that was quiet for longer than `--max-lag` also fails after it grows, until the publisher's next run | `logs log \| grep checkpoint`; to stop the failure after a quiet time, keep `AGENT_CUSTODY_CHECKPOINT_HEARTBEAT` plus `AGENT_CUSTODY_CHECKPOINT_EVERY` below `--max-lag` |
| anchor has raised no alarm | the anchor refused a checkpoint of this log: it does not extend the anchored one, or shows a second history | read `ALARM.json` on the anchor's host; handle it as "head extends the checkpoint" below. The anchor's operator removes the file when the cause is known |
| head extends the checkpoint | **the log's history changed.** | stop the log, keep every file, page whoever is on call, and do not restart until the cause is known; a consistency failure is the one alarm that must never be cleared by a restart |
| witness keeps up with the checkpoints | the witness stopped, or cannot reach the log or its checkpoints. A log that was quiet for longer than `--max-witness-lag` (a day by default) also fails after it grows, until the witness's next run | start the witness, and read its log |
| head extends the witnessed checkpoint | **the log's history changed** below a head that the witness signed | as "head extends the checkpoint" |
| witness countersigned / no alarm | the witness's view of the log disagrees with the log's | read the witness's `ALARM.json`; it names the two heads |

**The log refused to sign a head.** An append or `GET /head` is answered 500, or a checkpoint is not published, and `docker compose logs log | grep ALARM` shows `the head at size … and the head signed at size … are not one history`. Before it signs a head, the log proves that the head and the last one it signed for that tenant are one history; these were not, so the new one was not signed. The last signed head of each tenant is a row of `log_signed_heads`, so a restart and a second instance prove against the same head; a tenant with no row yet starts from its latest checkpoint in `log_heads`. Handle it as "head extends the checkpoint" above: keep every file, find the cause before anything else, and run the check below. The refused append's leaf is in the table without a receipt, and the client's retry appends it again. The log signs nothing for that tenant while its leaves are not the history of the recorded head. Removing the tenant's row makes the log sign again, from a history that the heads it signed before are not part of: that is a decision to make with the tenant once the cause is known, not a repair. A restore of the whole database takes `log_signed_heads` back with the leaves, so the log signs on after it; the check below and the witness show what such a restore lost.

**Check the past.** `docker compose exec log agent-custody log-admin --db-env DATABASE_URL heads check --log-url http://127.0.0.1:8787 --checkpoint-dir /checkpoints` verifies every checkpoint in `log_heads`, and every file the checkpoints host serves, under the keys of the log's key document, and compares it with the root the leaves table has at that size. A file or a tenant's folder that does not read stops it with an error. Add `--checkpoint-dir <dir>` with a copy of the witness's directory for the heads it countersigned. Exit status 1 names the tenant and the size of each head that is not in the log's history: keep that head, and tell the tenant. Run it after a restore, after either incident above, and after an upgrade that changes how the log stores its tree. On a database that a release without the `log_nodes` table wrote, the first read or append for a tenant builds that tenant's rows in it, 4,096 leaves at a time, each page in a transaction of its own under the tenant's lock; a build that stops goes on from its last page. A tenant's appends wait until its rows are built. This command builds them for every tenant that has a checkpoint, so after such an upgrade run it before traffic reaches the log.

Write down, for each incident: when it was noticed, what failed, what was done, and when it cleared. Tenants whose logs were affected get that record.

## Contacts and cadence

- Security reports: see [SECURITY.md](../SECURITY.md).
- Weekly: `df -h`, yesterday's backup files present, the monitor badge green, Dependabot pull requests reviewed.
- Quarterly: restore drill; review the tenant list and revoke tokens with no appends in the quarter.
- Yearly: key rotation.
