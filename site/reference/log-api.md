# The log API

The transparency log is an RFC 6962 Merkle tree of receipt leaf hashes whose heads are signed. It exists in three forms with one contract: a local file (`logFile`), a server you run (`agent-custody log`), and the hosted one. The gateway and SDK append to it; verifiers read from it.

## Files

A log file is one JSON value per line: a leaf string, `{"hash":"<64 hex>"}` for a leaf appended by hash, or `{"pruned":"<64 hex>"}` for a leaf whose content was removed by retention. The tree is rebuilt from the file on open. `MerkleLog` in `@agent-custody/receipts`: `append(leaf)`, `appendHash(hex)`, `root(size?)`, `inclusionProof(leafIndex, treeSize?)`, `consistencyProof(oldSize, newSize?)`, `leafHashes(from, to)`, `close()`; `leafHash(data)`, `rootOf(hashes, size?)`, `verifyInclusion(leaf, proof, root)`, `verifyConsistency(oldSize, oldRoot, newSize, newRoot, proof)` are the primitives. They refuse, before any hashing, a proof hash or a root that is not a string of 64 lowercase hex digits, a leaf that is not 32 bytes, and an index or a size that is not a non-negative integer; a head of size 0 passes only with the empty tree's root, `sha256("")`, and an empty proof. A `MerkleLog` keeps one descriptor open for its appends and reopens the file when a prune has replaced it or it was removed; `close()` releases the descriptor, and the next append opens the file again. An append returns only once its line is fsynced, and when it opens the descriptor it syncs the file's directory too, and each directory that the log made for it. Lines that another writer left in the file are synced before the log takes them into its tree. The log reads the file a line at a time and keeps only the leaf hashes, so a file past the largest string Node can make (about 512 MiB) opens like any other: its memory grows with the number of leaves, and each start hashes every leaf again. `prune` and `log-admin import` read the file the same way.

**Durability.** The file log (`logFile`, and `agent-custody log --file`) returns an append, and signs its head, only once the line is on the disk; that costs one fsync per append, whose cost depends on the disk (about 3.3 ms on a Mac, where an fsync flushes the drive's cache). The Postgres backend (`agent-custody log --db-env`) answers an append only after its transaction commits, so a leaf is as durable as a commit: on the disk with Postgres's defaults (`fsync` and `synchronous_commit` on). A remote log (`log.url`) gives the guarantee of the server behind it; the hosted log runs the Postgres backend.

## The server

```bash
agent-custody log --db-env DATABASE_URL --signer-url http://signer:8790/ --signer-token-env SIGNER_TOKEN --log-id log.example.com --checkpoint-dir /checkpoints --admin-host admin.example.com --public-url https://log.example.com/ --checkpoints-url https://checkpoints.example.com/ --trust-proxy --port 8787
```

Or `--file log.jsonl --key log.key [--token-env NAME] [--tenants tenants.json]` for one file log and no database. The root paths serve the tenant `default`; every other tenant is under `/t/<tenant>/`. Bearer tokens are `Authorization: Bearer <token>`.

### Public routes

| route | response |
| --- | --- |
| `GET /health` | `{ "ok": true, "keyid": "6ddd…", "checkpoints": true }`; `503` when the signer or the default log does not answer, or when the default tenant is disabled |
| `GET /.well-known/agent-custody-log.json` | the key document, below |
| `GET /head`, `GET /t/<tenant>/head` | `{ "treeHead": <signed envelope> }`, the current head, signed on request; `500` when the head and the last head the log signed are not one history, as for an append below |
| `GET /root?size=N` | `{ "treeSize": N, "rootHash": "<hex>" }`; `400` if `size` is not in `0..current` |
| `GET /consistency?old=M&new=N` | `{ "oldSize": M, "newSize": N, "hashes": ["<hex>", …] }`, the RFC 6962 consistency proof; `new` defaults to the current size |
| `GET /checkpoints?since=S&limit=N` | `{ "checkpoints": [{ "treeSize", "rootHash", "signedAt", "treeHead": <signed envelope> }, …] }` with `treeSize > S`, oldest first. At most `N` of them, 1,000 by default and at most: for the next page, ask with `since` set to the last `treeSize`, until a page is empty |

The key document:

```json
{ "log": "log.example.com", "keys": [
  { "keyid": "6ddde646…", "alg": "ed25519", "publicKeyPem": "-----BEGIN PUBLIC KEY-----…", "validFrom": "2026-09-08T00:00:00.000Z" },
  { "keyid": "a1b2…", "alg": "ed25519", "publicKeyPem": "…", "validFrom": "1970-01-01T00:00:00.000Z", "validTo": "2026-09-08T00:00:00.000Z" }
] }
```

Current key first, retired keys after it, so heads they signed keep verifying. A tree head payload is `{ "treeSize": 5, "rootHash": "<hex>", "timestamp": "…", "log": "log.example.com" }` in an envelope of type `application/vnd.agent-custody.treehead+json`.

### Appending

`POST /append` or `POST /t/<tenant>/append`, token required when the log has one.

**Request** `{ "leaf": "<the canonical receipt envelope>" }` or, with `hashOnly`, `{ "leafHash": "<64 hex>" }`. Body at most 64 KB.

**Response** `200`

```json
{ "inclusion": { "leafIndex": 6, "treeSize": 7, "hashes": ["<hex>", "<hex>"] }, "treeHead": { "payloadType": "application/vnd.agent-custody.treehead+json", "payload": "…", "signatures": [{ "keyid": "6ddd…", "sig": "…" }] } }
```

| status | meaning |
| --- | --- |
| `401 { "error": "unauthorized" }` | no token, or not this tenant's |
| `404 { "error": "this log is disabled; …" }` | the operator disabled the tenant; its other routes still answer |
| `413` | body over the cap |
| `429 { "error": "too many appends; retry shortly" }` with `Retry-After: 1` | rate limit: 50 a second, burst 100, per token |
| `429 { "error": "monthly quota reached: …" }` with `Retry-After: <seconds to month end>` | the tenant's [plan allowance](./hosted#plans) is used |
| `503 { "error": "log unavailable" }` | the store did not answer |
| `500 { "error": "internal error" }` | the store or the signer failed; the detail is in the operator's log, never in the answer |
| `500 { "error": "internal error" }` | also when the log would not sign the head. Before it signs a head, the server proves that the head and the last head it signed for the log are one history, and these were not: nothing was signed, and the operator's log has a line that starts `ALARM` and names the two heads. The server keeps the last signed head with the log, so the proof holds after a restart and for each instance. The leaf is in the log without a receipt; append again |

The client retries 429 and 5xx three times with backoff and then fails the call; nothing is issued for a leaf the log did not take.

### A tenant's own routes

Token required. What the [export](./verify#log-export) fetches. A disabled tenant keeps these routes and the public ones, so it can still export and its receipts still verify; only its appends are refused.

| route | response |
| --- | --- |
| `GET /t/<tenant>/leaves?since=N&limit=M` | `{ "since": N, "size": <tree size>, "leaves": ["<hex>", …] }`, at most 10,000 per page |
| `GET /t/<tenant>/usage?month=YYYY-MM` | `{ "month", "appends", "totalLeaves", "liveTokens", "plan", "quota" }` |
| `GET /t/<tenant>/policies` | `{ "policies": [{ "id", "name", "digest", "bytes", "createdAt", "createdBy", "text" }] }`, the versions the tenant published through the portal, with the tenant token |
| `GET /t/<tenant>/audit?limit=N` | `{ "entries": [{ "id", "at", "actor", "action", "tenantId", "detail" }, …] }`, newest first |

### Checkpoints

Every `--checkpoint-every` seconds (default 300) the server signs the head of each log that has grown, and every `--checkpoint-heartbeat` seconds (default 21600) re-signs a quiet log's head so a checkpoint is never stale. Checkpoints are written as `<dir>/<tenant>/<treeSize>.json` and `latest.json`, each `{ "tenant", "logId", "treeSize", "rootHash", "signedAt", "envelope": <signed tree head> }`, served from a second host so the record of what the log signed does not depend on the log's API. A [witness](#the-witness) countersigns them.

### The signer

`agent-custody signer --key log.key --port 8790 --token-env SIGNER_TOKEN [--retired-key old.pub]… [--signs treehead|passport]` is the one process that holds the key. `POST /sign` `{ "payloadType", "payload" }` with the shared token → the signed envelope; `GET /keys` → the key document. The log runs with `--signer-url` and never holds the key. A signer signs one payload type: the log's tree head (`application/vnd.agent-custody.treehead+json`) by default, or with `--signs passport` the registry's passport (`application/vnd.agent-custody.passport+json`). It answers `400` for any other type.

### The admin API

On with `--admin-host <name>`, and served for that host name only: a request for `/admin` under any other `Host`, the log's public one included, is answered 404. Every route but the page needs an operator's own token as `Authorization: Bearer`. An operator is a named account made on the server with `log-admin operator add <name>`, which prints the token once; the audit trail records that name with each action. There is no shared admin token, no HTTP Basic, and no `WWW-Authenticate` challenge, so a browser holds no credential that it would send by itself. A request that is not a GET must have `content-type: application/json` (415 otherwise) and, when it carries `Origin` or `Sec-Fetch-Site`, must come from the admin origin (403 otherwise). A refusal is `401 { "error": "an operator's token is required" }`, or 429 after five from one address in a minute, and each refusal within that budget is an `admin.denied` entry in the audit trail. `GET /admin` is the page, served without a token because it holds no data: it asks for the operator's token, keeps it in memory, and forgets it on reload. It has one tab for each of registrations, tenants, tokens, usage, and activity (the tab is in the URL hash, for example `#tab-tenants`), each table in its own scroll container, and the result of an action beside the control that caused it. A change of plan opens a dialog that names the tenant, the old plan, and the new plan; nothing saves until the operator confirms it. `GET /admin/tenants`, `POST /admin/tenants { id, logId? }` (each a plain identifier: letters, digits, `.`, `_`, `-`; anything else is 400), `POST /admin/tenants/<id>/disable` and `/enable` (404 for a tenant that does not exist), `POST /admin/tenants/<id>/plan { plan }`, `GET /admin/tenants/<id>/tokens`, `POST /admin/tenants/<id>/tokens { label }` → `{ token, tokenHash, welcome }`, `POST /admin/tenants/<id>/tokens/<hash prefix>/revoke` → `{ revoked }`, `GET /admin/usage?month=` and `/admin/usage.csv`, `GET /admin/registrations?month=` → `{ month, rows: [{ tenant, logId, plan, email, name, company, role, phone, telegram, registeredAt, billing, appends, quota, totalLeaves, liveTokens, disabled }], totals: { tenants, registered, appends, totalLeaves } }` (the contact fields, registeredAt, and billing are null for a tenant onboarded by script rather than through the portal; the month defaults to the current one) and `/admin/registrations.csv`, `GET /admin/audit?tenant=&limit=`, `GET /admin/info` → `{ operator, publicUrl, checkpointsUrl, keyid }`. Both CSVs quote a cell that holds a comma, a quote, or a line break (RFC 4180), and put `'` before a text cell that starts with `=`, `+`, `-`, `@`, a tab, or a carriage return, so a spreadsheet shows it as text and does not run it as a formula; a phone number such as `+49 30 1234` therefore reads `'+49 30 1234`. Wrong tokens from one address are throttled.

## The witness

`agent-custody witness --key witness.key --log-url <url> [--log-key <pub>]… --checkpoints-url <url> --out <dir> [--tenant <name>]… [--every 300] [--once]` runs on a machine the log's operator does not control. Each cycle, per watched log: fetch `latest.json`, verify it against the log's pinned keys, prove with `GET /consistency` that it extends the last head this witness signed, countersign it into `<dir>/<tenant>/<treeSize>.json` and `latest.json` (the same checkpoint, one more signature). A checkpoint that does not extend, a second history at the same size, or a signature by a key that is not pinned gets `<dir>/<tenant>/ALARM.json` and `ALARM-<time>.json` instead. The witness keeps the last head that it signed in `<dir>/<tenant>/state.json`, written before the signature is published. It signs nothing for a log whose state it cannot read, or whose state is absent or behind beside a published `latest.json`: that log is `unavailable`. One run at a time signs for a log (a lock file in the log's folder). `--once` exits 1 when a log is refused or `unavailable`. The witness's key document is `<dir>/.well-known/agent-custody-witness.json`; verifiers give `audit --witness-url` and the newer head must then carry the witness's signature.

The pinned keys are the `--log-key` files when they are given; the witness then does not read the log's key document. Without `--log-key`, the first head that the witness signs for a log pins the keyids of the log's key document in that log's `state.json` (`logKeyids`). After that, a head verifies only under a pinned key, and a key document that does not list every pinned key is refused with an alarm. A key that the log adds later signs nothing that the witness accepts. A refusal changes no state and signs nothing. To accept a new log key, confirm it through a second channel. Right after the log's key document lists it, not before, run the witness with `--log-key` for each key to accept: the run writes those keyids to `state.json`, also when the head did not move. Between the log's switch and that run, the witness refuses each head under the new key with an alarm. A `state.json` from an earlier version has no `logKeyids`, and the next run pins the key document of that run.

## The anchor

`agent-custody anchor --log-url <url> [--log-key <pub>]… --checkpoints-url <url> --out <dir> --rpc-url-env NAME --key-env NAME [--tenant <name>]… [--chain ethereum] [--max-fee-gwei <gwei>] [--every 21600] [--once]` commits the log's checkpoints to a chain: Ethereum mainnet by default, or `base`, `arbitrum`, `optimism`, `polygon`, or any EVM chain id, with a default fee cap per named chain (required for a bare id). Each run, per watched log, it fetches `latest.json`, verifies it against the log's pinned keys (the `--log-key` files, or else the keyids that its first run read from the log's key document and wrote to `<dir>/state.json`, with the same rules as the witness), and proves with `GET /consistency` that it extends the last checkpoint it anchored. A checkpoint that does not extend, a second history at the same size, or a signature by a key that is not pinned gets `<dir>/<tenant>/ALARM.json` and `ALARM-<time>.json`.

When any log moved, the checkpoint of each log that the run verified (the new one, or the one anchored when it did not move) becomes a leaf of one Merkle tree; a log that was refused or could not be read stays out, and its record keeps its older block. One zero-value transaction from the anchor's address to itself carries its root as calldata (`0x` + hex(`agent-custody/anchor/1:`) + root). Once it is in a block, each log gets `<dir>/<tenant>/<treeSize>.json` and `latest.json`, written again if a reorg moves the transaction; it stays pending, and nothing new is sent, until its block is finalized, and a transaction that is in no block for 30 minutes is sent again at the same nonce. A record is `{ tenant, logId, treeSize, rootHash, checkpoint, anchor: { chainId, address, txHash, blockNumber, root, proof, sentAt } }`.

`<dir>/.well-known/agent-custody-anchor.json` names the chain and address for discovery; verifiers pin the address from elsewhere, and the address must send nothing but anchors.

The key and the endpoint come from the environment. The command needs the optional package `viem`. In code: `new Anchor(options)`, `evmChain(options)`, `resolveAnchorChain(name)`, and `checkAnchorRecord(record, options)`; [anchoring](https://github.com/svayatta/agent-custody/blob/main/packages/receipts/docs/anchoring.md) is the guide. The anchor writes its pin before it checks the logs, and it has no lock between two processes: to accept a new log key, stop the service and run one `--once` pass with `--log-key`, as the guide says.

## Monitoring

`agent-custody log-check --log-url <url> [--log-key <pub>]… [--checkpoints-url <url>] [--witness-url <url>] [--tenant <name>]… [--max-lag 900] [--max-witness-lag 86400] [--anchor-url <url> --anchor-address <0x…> --anchor-rpc-env NAME… --anchor-log-id <tenant>=<id>…] [--json]` is the outside probe: key document served; with `--log-key`, key document lists the pinned keys, and every head and checkpoint then verifies only under those keys (log-check keeps no state, so without `--log-key` it trusts the key document of each run); per tenant, head verifies against the trusted keys (the pinned keys with `--log-key`, else the key document's), latest checkpoint verifies, checkpoint keeps up with the head (the last checkpoint is signed within `--max-lag` when the tree grew past it, within a day when it did not), head extends the checkpoint; with a witness, witness countersigned, keeps up (when the log has a later checkpoint, that checkpoint is signed within `--max-lag`, and the head that the witness signed within `--max-witness-lag`), head extends the witnessed checkpoint, and witness raised no alarm. Each size, root, and time is the one in the signed tree head, never a field beside the envelope, and the time of a checkpoint is the time the log signed in it; a signed time more than five minutes in the future fails the lag checks. A checkpoint, and a countersigned checkpoint, count only for the log that the head names, and a countersigned checkpoint must not be beyond the head or have another root at the checkpoint's size; with `--anchor-url <url> --anchor-address <0x…> --anchor-rpc-env NAME… --anchor-log-id <tenant>=<id>… [--anchor-chain ethereum] [--max-anchor-lag 46800]`, anchor has raised no alarm (no `ALARM.json` for the log on the anchor's host), anchor verifies on chain (against every endpoint, which must agree, also on the time of the block), anchor and head name the pinned log, anchor is the newest from its address (by the address's transaction count), head extends the anchored checkpoint, and anchor keeps up with the log (a head ahead of an anchor whose block is older than the lag fails). `--json` prints `{ "ok": boolean, "checks": [{ "tenant", "name", "ok", "detail"? }] }`; exit 1 on any failure. `checkLog(options): Promise<LogCheckResult>` in code.
