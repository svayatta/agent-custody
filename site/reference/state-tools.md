# Explain, review, packs, blast radius, evals, retention

The commands that turn a receipts directory and a ledger into something a reviewer, counsel, or an auditor can hold. All in `@agent-custody/state`, as the `agent-custody-memory` command and as functions.

## `explain`

One action, answered from a receipt and, with a ledger, the beliefs around it.

```bash
agent-custody-memory explain --receipts receipts --receipt <receiptId> [--ledger ledger.sqlite] [--issuer-key gateway.pub] [--principal-key principal.pub] [--log-key log.pub] [--json]
agent-custody-memory explain … --out action.json --sign action.key      # the same as one signed action pack
agent-custody-memory explain --verify action.json --key action.pub [--issuer-key …] [--principal-key …] [--log-key …]
```

The text output is ten answers, one per line: `WHO`, `WHO AUTHORIZED IT`, `WHAT WAS ALLOWED`, `WHAT THE AGENT SAW`, `WHAT THE CHECKS FOUND` (only for a receipt with content-check findings; arguments and result), `WHAT IT DID`, `WHY`, `WHAT EVIDENCE`, `CAN I VERIFY IT`, `DID ANYTHING DEPEND ON THIS`, `WHAT NEEDS REVERSAL`. Without a ledger the last two say so rather than pretending. A control character in a value, a line break too, shows as an escape such as `\u000a`, so a value cannot add a line of its own; the review page and its verification report do the same. `--receipt` takes a receipt id only (letters, digits, and hyphens): explain refuses any other id before it reads a file. The JSON, and the signed pack's payload:

```json
{ "version": "0.1", "generatedAt": "…", "receiptId": "…", "receipt": { "…": "the bundle" },
  "consumed": { "facts": [ {…} ], "unknown": ["<factId>"] },
  "written": [ {…} ], "status": { "<factId>": "believed" | "retracted" | "forgotten" | "superseded" },
  "downstream": { "receipts": [{ "receiptId", "timestamp", "tool", "status", "consumed": [] }], "derivedFacts": [ {…} ], "stillBelieved": [ {…} ] },
  "receipts": { "<receiptId>": { "…": "every downstream bundle" } }, "missingReceipts": [] }
```

In code: `buildActionPack(receiptsDir, receiptId, ledger?)`, `signActionPack(pack, key): Envelope` (type `https://agent-custody.dev/action-pack/v0.1`), `verifyActionPack(envelope, packKeys, receiptKeys?)` which checks the pack's signature, the receipt inside, and every downstream receipt, and `formatExplain(pack, verification, withLedger)`.

## `review`

Search receipts and read the ten answers in a browser, then export a portable case for another reviewer.

```bash
agent-custody-memory review --receipts receipts [--ledger ledger.sqlite] [--issuer-key …] [--principal-key …] [--approval-key …] [--log-key …] [--upstream-key …] [--log-id …] [--port 8791] [--host 127.0.0.1] [--allow-host <name[:port]>]... [--title "Support agents, September"]
agent-custody-memory review … [--transaction re_123] [--customer cust_123] [--agent support-agent] [--from 2026-10-01T00:00:00Z] [--to 2026-10-31T23:59:59Z]
agent-custody-memory review … --out review-site/
agent-custody-memory review … --case <receiptId> --out refund.case.html
agent-custody-memory review … --case <receiptId> --out refund.case.json
agent-custody-memory review --verify-case <refund.case.json|refund.case.html> [--issuer-key …] [--principal-key …] [--approval-key …] [--log-key …] [--upstream-key …] [--log-id …] [--json]
```

Serves on `127.0.0.1` by default, with no login of its own. SIGINT or SIGTERM closes it. The pages load no outside content. The index shows when, tool, outcome, transaction and customer ids, agent, principal, producer, and verification verdict. Search filters combine with AND; ids and agent ids are exact and case sensitive. `from` and `to` are inclusive ISO 8601 date-times with `Z` or an explicit UTC offset, and an inverted or invalid range is rejected. The page shows two date and time fields, labelled "UTC", and reads their values as UTC. A `from` or `to` value without an offset, such as `2026-10-01T00:00`, is also read as UTC. The page has the logo, a theme toggle that shares the saved choice of the portal (`agent-custody-theme`), and `lang="en"`. The case file has the same header and the same colours, and it stays one file that opens from disk and makes no request. Search reads only the public signed view: named identifiers in arguments, results (including complete JSON objects in MCP text), and gateway facts. It does not search prose or restore values withheld by a capture rule. Search stops at 64 levels of nesting and ignores JSON text longer than 64 KiB. A receipt with such a skipped value, including JSON text just below the depth cap, is marked "partially indexed" (`truncated: true` on its row), and an id filter keeps it in the list. A record that lacks a part the pages read (it fails the verifier's structural check) gets a NOT VERIFIED page that names the problem; it does not stop an export or answer 500. A ledger or file error is not a defect of the record: it fails the export and the live page answers 500. A record whose receipt id differs from its file name is listed as NOT VERIFIED ("file name does not match receipt id") and linked by file name, and the header counts the files that cannot be read.

| route | response |
| --- | --- |
| `GET /` | receipt index and search form |
| `GET /?transaction=re_123&customer=cust_123&agent=support-agent&from=2026-10-01T00:00:00Z&to=2026-10-31T23:59:59Z` | matching receipt rows; each query parameter is optional |
| `GET /r/<receiptId>` | ten answers, verification report, bundle and case downloads |
| `GET /r/<receiptId>.json` | bundle as issued |
| `GET /r/<receiptId>.case.html` | standalone offline HTML case download |
| `GET /r/<receiptId>.case.json` | portable case data download |

`--out <dir>` writes `index.html`, `r/<id>.html`, `r/<id>.json`, `r/<id>.case.html`, and `r/<id>.case.json`. CLI filters decide which receipts enter an export; the static index filters only that exported set in the browser, including when opened locally. `--case <receiptId> --out <file.html|file.json>` exports one case directly.

A case carries the action pack's primary, belief-source, and downstream receipt bundles, embedded signed authorizations, log heads and inclusion proofs, the supplied public keys with SHA-256 fingerprints, the ten answers, and the ledger snapshot when provided. The HTML embeds the verifier and uses WebCrypto to check signatures, digests, authorizations, and inclusion proofs afresh when opened; it makes no external requests. Its historical export report is not accepted as verification evidence. The page result is not independent, because the script is in the same file as the data; the page says so, and it does not compare the ten answers with the receipts. Use `--verify-case` for that. Without a ledger, belief dependencies remain `unknown without a ledger`; withheld evidence and missing receipts remain explicit.

Confirm the public key fingerprints through an independent trusted source before relying on their identity: bundled keys prove internal consistency. `--verify-case` takes the format from the file name (`.json` as JSON, every other name as a page; content that does not match the name fails) and recomputes verification from the JSON or from the `case-data` script of the page, uses bundled keys by default, and exits 1 on failure. It rebuilds the ten answers from the signed receipt and prints them. Their `CAN I VERIFY IT` line uses only the keys that you give with the key flags, never the keys in the file; without key flags it says `not checked here`. It fails the check `ten answers match the signed receipt and the unsigned ledger snapshot` when the saved `explanation` differs. For a `.case.html` it also fails the check `page is exactly what its case data renders` unless the page is byte for byte what the data renders with this build of the package (an edit, a second copy of the data, or another build fails it); trust the printed answers, not the page. The belief, dependency, and reversal lines come from the unsigned ledger snapshot in the file, so a forged snapshot with matching answers passes: those lines are not attested. Independent key flags replace the entire bundled trust set, so provide all issuer, principal, log, and upstream keys that the case requires; the key flags may be repeated for rotations. The JSON report includes `ok`, `complete`, `trust` (`bundled`, `independent`, or `none`), `checks`, and a verification report per receipt. `complete` requires a ledger and no missing receipts, unknown consumed beliefs, or withheld dependency evidence; it does not attest the ledger snapshot. The ledger data is an unsigned exporter assertion. The ten answers are checked against the signed receipt, but the belief answers still rest on that ledger data. Cryptographic verification establishes what the signed gateway record says and detects receipt tampering; it does not independently prove an external payment side effect. Export reads no private key, capture key, disclosure, or issuer salts file, and withheld values stay unavailable.

In code:

```ts
import { loadPublicKey } from "@agent-custody/receipts";
import { buildCaseFile, listReceipts, renderCaseFile, verifyCaseFile } from "@agent-custody/state";

const keys = {
  issuerKeys: [loadPublicKey("keys/gateway.pub")],
  principalKeys: [loadPublicKey("keys/principal.pub")],
};
const options = { receiptsDir: "receipts", keys }; // add ledger to answer belief dependency questions
const rows = listReceipts(options, { transaction: "re_123", customer: "cust_123" });
const file = await buildCaseFile(options, rows[0]!.receiptId);
const checked = verifyCaseFile(file, keys);
const html = renderCaseFile(file);
```

`ReviewOptions` accepts `receiptsDir`, optional `ledger`, `keys`, `title`, and `search: ReceiptSearch`. `keys` contains `issuerKeys`, `principalKeys`, and optional `approvalKeys`, `logKeys`, `upstreamKeys`, and `logId`. `listReceipts(options, query = options.search ?? {})` returns newest-first rows with `transactionIds` and `customerIds` alongside the receipt fields and verdict. A row has `file` (the file name without `.json`, which links use) and, for a record that does not match its file name, `problem` and `verified: false`. `scanReceipts(options, query)` returns `{ rows, unreadable }`, where `unreadable` counts the files that could not be decoded. `ReceiptSearch` has optional string fields `transaction`, `customer`, `agent`, `from`, and `to`; `validateReceiptSearch(query)` rejects invalid filters, `receiptSearchTerms(predicate)` returns public `transactionIds` and `customerIds`, and `matchesReceiptSearch(predicate, query)` applies the combined filters.

`buildCaseFile({ receiptsDir, ledger?, keys? }, receiptId): Promise<CaseFile>` constructs the portable case. `verifyCaseFile(file, trustedKeys?): CaseFileVerification` reruns verification, `parseCaseHtml(html): CaseFile` reads the `case-data` script of a rendered `.case.html` (it does not validate; `verifyCaseFile` does), `verifyCaseHtml(html, trustedKeys?)` verifies a rendered page and its data, `CaseFileVerification.answers` holds the rebuilt ten answers (their `CAN I VERIFY IT` line uses only the `trustedKeys` given, never the keys in the file; without them it is `not checked here`), and `renderCaseFile(file): string` renders the standalone HTML. `CaseFile` contains `version`, `generatedAt`, `receiptId`, `withLedger`, `pack: ActionPack`, `keys` (public `{ keyid, pem }` arrays by role and optional `logId`), `explanation`, and the export-time `verification`. The page APIs remain `renderIndex(rows, options, link, staticPage?, unreadable?)`, `renderReceipt(pack, verification, options, backLink, rawLink)`, `serveReview(options, { port, host? })`, and `writeReview(options, outDir)`.

[The runnable review example](https://github.com/svayatta/agent-custody/blob/main/packages/state/examples/08-review-console.ts) makes a refund through a real gateway in front of the local fake Stripe server, searches its returned transaction id and customer, and exports and verifies the case without a payment provider.

## `pack`

Everything about one fact as one signed artefact.

```bash
agent-custody-memory pack --ledger ledger.sqlite --receipts receipts --fact <factId> --out pack.json --sign pack.key
agent-custody-memory pack --verify pack.json --key pack.pub [--issuer-key …] [--gateway-key …] [--principal-key …]
```

Payload (type `https://agent-custody.dev/custody-pack/v0.1`): `{ "version": "0.1", "generatedAt", "factId", "fact", "history": [events], "receipts": { "<id>": bundle }, "missingReceipts": [], "blast": {…}, "forget": { "event", "receiptId", "verification", "removedFrom" } | null, "holds": [events] }`. The pack reads only the files `<id>.json` whose record names that id, so an `<id>.authorization.json` or another file never stands in for a receipt. A forget that `memory.sweep` made goes in the pack as a direct forget does, with the entry of the sweep's result for this fact. Verification checks the pack's signature and every receipt inside it, against the keys of `--issuer-key` and `--gateway-key`. A forget is certified only with `--gateway-key`; without it, no forget is certified. The forget is certified only when all of these are true: the forget event cites a receipt that verifies; a `--gateway-key` signed it, with `issuer.kind: "gateway"`; it records the tool as `observed` and has no `reconciliation`; it is a receipt of `memory.forget` or `memory.sweep`; its result names this fact with `erasedFromLedger: true` and the event's `valueDigest` and `digestKind`; the result is not an error and its `stillHeld` is empty; no store outcome is `stillIndexed` or `failed`; and the pack's `verification` and `removedFrom` are the same as the signed result's. A store outcome `unverified` passes, and the check names each such store. A sweep reports `stillHeld` once for all its facts, so when any fact of a sweep stays held, no fact of that sweep certifies. A pack that shows the fact as forgotten without a forget event fails the forget check. A sweep receipt from a version before this check has no top-level `erasedFromLedger`, and it does not certify a forget. The shape of a result from any other tool does not count. Known limit: when the first forget left the value somewhere (`erasedFromLedger: false`, a non-empty `stillHeld`, or a store `stillIndexed` or `failed`), a later `memory.forget` that completes the removal does not make the pack certify the forget. The ledger keeps one forget event, and that event cites only the first receipt. The receipt of the later call is the record of the completed removal: keep it with the pack. The text of `pack` and the check lines of `pack --verify` show a control character or a bidirectional control in a value as an escape. In code: `buildPack`, `signPack`, `verifyPack(envelope, packKeys, { issuerKeys, gatewayKeys?, principalKeys? })`, `formatPack`.

## `blast`

Everything that relied on a fact: later calls that had been shown it, beliefs derived from it, and whether it was retracted.

```bash
agent-custody-memory blast --ledger ledger.sqlite --receipts receipts --fact <factId> [--capture-key-env NAME] [--json]
```

`{ "factId", "retracted": boolean, "consumers": [{ "receiptId", "timestamp", "tool", "status" }], "derived": [ facts ], "stillBelieved": [ facts ], "withheld": [ receipts ] }`. A receipt issued under a [capture rule](./gateway#private-evidence) withholds what the agent had been shown: such a call made since the ledger learned the fact (its assert's transaction time, not its validity) is listed under `withheld`, the text report says `INCOMPLETE` and lists it, and the sets above are incomplete while any is listed. The bound compares instants and starts `CLOCK_SKEW_MS` (five minutes) before the transaction time, because the receipt's time comes from the gateway's clock and the transaction time from the memory server's clock; a timestamp that is not an ISO 8601 date-time with `Z` or an offset is inside the bound. `--capture-key-env` decrypts the ids of receipts in mode `encrypted` so the query sees through. In code: `blastRadius(ledger, loadReceipts(dir, { captureKey? }), factId, { clockSkewMs? })`; a summary carries `consumedWithheld`. `explain` and `pack` take `--capture-key-env` the same way: it opens the explained receipt's own consumed ids too, and without it the action pack's `consumedWithheld` is true and the report says so. An action pack's `downstream.withheld` and the custody pack's `blast.withheld` list the calls the query could not see, which `formatExplain` and `formatPack` print as `INCOMPLETE`. The authorization file beside a pre-committed receipt is not read as a second receipt.

## `eval`

Scores a memory system on stale reads, contradictions, blast radius, and correct reads over scripted incidents.

```bash
agent-custody-memory eval [--scenarios scenarios.json] [--baseline] [--json] [--sign eval.key --out report.json]
agent-custody-memory eval --verify report.json --key eval.pub
```

Report: `{ "scenarios": [{ "name", "reads", "staleReads", "contradictions", "blastRadius", "correctReads", "failures": [] }], "totals": {…} }`; `--baseline` scores a naive overwrite store beside the ledger; exit 1 if the ledger regresses. In code: `runAll(system, scenarios)`, `runScenario`, `formatReport`.

## `sweep`, `repair`, and `export`

```bash
agent-custody-memory sweep --via gateway.json --reason "90-day retention" [--before <ISO>] [--space team:support] [--no-digest]
agent-custody-memory sweep --ledger ledger.sqlite --before <ISO> --reason "…" [--space …] [--actor …] [--forget-key-env NAME] [--no-digest]
agent-custody-memory repair --via gateway.json --reason "ledger outage" [--before <ISO instant>]
agent-custody-memory export --ledger ledger.sqlite --out ledger.jsonl
```

`--via` runs `memory.sweep` through a gateway as the principal in its grant, so the sweep is a receipted call; put it on a timer. The ledger-only form is for ledgers with nothing in front of them. `repair --via` runs [`memory.repair`](./memory#memory-repair) through a gateway, so the repair is a receipted call. It removes the store entries that the ledger has no fact for, which a failed ledger append leaves behind, verifies each removal, and prints `{ before, repaired, unlisted, stillHeld, unrecorded }`. It removes only entries stored before the cutoff, the earlier of `--before` and ten minutes ago, so a write in progress is safe. It exits 1 when `stillHeld` or `unrecorded` is not empty. It needs a gateway because the stores are configured on the memory server. `export` writes the auditable JSONL of any ledger, one event per line, which is also the feed for a warehouse.

## `check`

```bash
agent-custody-memory check --ledger ledger.sqlite [--json]
```

Lists what in a ledger an operator should review:

- `verified` facts whose stored value has a key named `__proto__`, with the path of the key;
- `forget`, `hold`, `release` and `repair` events with no receipt;
- `retract` events with no receipt of a fact that was attested, verified or confirmed at the time.

The memory server takes each of the last two only through a gateway ([callers](./memory#callers)), so a ledger that only a current server wrote lists none of them. Work on the ledger itself has no receipt either and is listed with the rest: `sweep --ledger`, and calls of the `Ledger` in code. Run it after an upgrade, and on a ledger that direct writers or a server built in code have written to. With `--json` it prints `{ "protoKeys": [{ "factId", "path", "provenance", "actor", "receiptId", "txTime" }], "unreceipted": [{ "kind", "factId", "actor", "reason", "txTime" }] }`. The text form prints the actor, the reason and the path as JSON strings, because a caller chose them. It exits 1 when it lists anything, and 0 when it lists nothing.
