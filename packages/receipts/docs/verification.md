# How verification works

A verifier needs three things and no network access:

1. the receipt bundle, one JSON file
2. the issuer's public key: the gateway key, or the application key for SDK receipts
3. the principal's public key, for gateway receipts, which carry a signed delegation

A receipt carrying approval evidence for a forwarded call also needs the human approvers' public keys, trusted separately from issuer and principal keys.

A copy of the log file is optional. It lets the verifier confirm the receipt sits in a log whose root the verifier recomputed, not one the issuer merely asserted.

When the issuer logs to a remote log, the tree head is signed by the log's key rather than the issuer's. The verifier then needs that public key too, and the report says which key signed the tree head. That is the point of a remote log: a tree head signed by a party that is not the operator says the receipt was in a log the operator could not rewrite. A tree head signed by the issuer's own key says only that the issuer has not changed its story since. For that reason, when you give a log key (`--log-key` or `--log-url`), the verifier accepts a tree head only under a log key: the receipt's tree head, and the tree head of an embedded authorization. An issuer key vouches for a tree head only when you give no log key, which is the case of the issuer's own local log.

## From the command line

```bash
node src/cli.ts verify receipts/<id>.json \
  --issuer-key keys/gateway.pub \
  --principal-key keys/principal.pub \
  --approval-key keys/approver.pub \
  --log-key keys/log.pub \
  --upstream-key keys/upstream.pub \
  --log log.jsonl
```

`--approval-key` is needed for forwarded calls carrying human approvals (not for a refusal), `--idp-issuer` and `--idp-keys`, the IdP's issuer and its JWKS file, for one whose approval the IdP attested, with `--idp-client` to pin the gateway's client id ([approvals through the IdP](approvals.md#ask-through-the-enterprise-idp-openid-ciba)), `--log-key` for a remote log, `--upstream-key` when checking a signed upstream result, and `--policy-key` when checking a decision an AuthZEN service signed. `--log` is optional. `--require-strict` refuses a receipt that a gateway in [strict mode](usage.md#strict-mode) did not issue, a receipt whose tree head no given log key signed, and a forwarded call without its precommitted authorization. Give it `--log-key` or `--log-url`: strict mode logs to a log that the operator does not run, and only that log's key shows that a tree head came from it. The verifier does not refuse a key that you give as an issuer key and as a log key. With such a key, `strict: tree head signed by a log key` passes for a log that the issuer signs, so give as a log key only the key of a log that the issuer does not run.

Exit code 0 when every check passes, 1 otherwise. Add `--json` for machine-readable output. `--issuer-key`, `--principal-key`, and `--approval-key` can be repeated to accept rotated keys; signatures are matched by keyid. `--gateway-key` is an alias for `--issuer-key`. `--principal-key` may be omitted for SDK receipts, which carry no delegation.

When a receipt was issued under a capture rule ([private evidence](usage.md#private-evidence)), some of its arguments, result, or facts are commitments rather than values. `--capture-key-env NAME` names the environment variable holding the customer's capture key: the verifier decrypts every encrypted field, checks it against its commitment, and recomputes the digests from the real values. `--disclose disclosure.json` does the same from a file holding the withheld values, `{ "receiptId", "args"?, "result"? }`, as `agent-custody reveal` writes it or as the party that holds them hands it over. Without either, the receipt digest checks pass as committed and the report says so. For a forwarded call carrying approval evidence, the separate approval payload binding check fails while any argument remains withheld.

A real report, produced by `node scripts/demo.ts`:

```
PASS  receipt signature (issuer key)  (keyid f2f53b689a84)
PASS  receipt payload type
PASS  issuer kind is known  (gateway)
PASS  issuer keyid matches signer
PASS  gateway receipt carries a delegation
PASS  gateway receipt carries a policy decision
PASS  delegation signature (principal key)  (signed by bfa1a505f55b)
PASS  delegation binds principal and agent
PASS  delegation valid at receipt time  (2026-09-04T13:06:20.074Z .. 2026-09-04T14:06:21.074Z)
PASS  executed tool within delegated scope  (stripe.refund)
PASS  request args digest
PASS  execution result digest
PASS  policy decision consistent with execution  (allow -> executed)
PASS  no policy errors on an allow
PASS  tree head signature
PASS  tree head matches inclusion proof size
PASS  log inclusion proof  (leaf 0 of 1, root 4efaea879930)
PASS  log file root matches tree head  (recomputed 4efaea879930)

RESULT: VERIFIED

ISSUER: gateway, enforced outside the agent's process; the agent could neither skip nor forge this receipt

field           provenance  value
principal       attested    user_456
agent           attested    support-agent
model           claimed     claude-fable-5-1
tool            observed    stripe.refund
args            claimed     {"amount":50000,"customer_id":"cust_123"}
fact.customer   observed    {"email":"alex@example.com","id":"cust_123","verified":true}
policy          observed    allow [policy1] policy ba4e4461ffc4
execution       observed    executed
```

A refused call's `execution` row carries the reason the receipt records, for example `denied: delegation grant has been revoked`, and so does a `withheld` one. Under a capture rule the reason is a commitment, and the row says `(reason withheld under the capture rule)` rather than printing it.

## A directory of receipts, as a Markdown table

`verify --markdown <dir> --issuer-key <pub>` verifies every bundle in a directory and prints one table: the receipt id, the tool, the status (`executed`, `denied`, `failed`, `error`, `withheld`), and `verified` or the names of the failed checks. It takes the same key and log options as `verify`. It reads regular `.json` files only, not symbolic links in the directory; it follows a link that is itself the file argument or the directory argument, and the table shows only fixed error text or verified fields. It does not combine with `--json` or `--disclose`. The exit code is 1 when one receipt does not verify and when the directory holds no receipt. The [GitHub Action](github-action.md) posts this table on a pull request. A receipt that goes into a repository publishes its arguments and result unless a capture rule withholds them; that page says how to commit private receipts.

## What each check means

| check | what it establishes | what a failure usually means |
| --- | --- | --- |
| receipt signature (issuer key) | the bundle's envelope was signed by a key you trust as an issuer and has not changed since | edited receipt, or an issuer key you do not trust |
| receipt payload type | the payload is an in-toto Statement with this project's predicate type | wrong file, or a different envelope replayed as a receipt |
| issuer kind is known | the receipt says whether a gateway, a door, an egress witness, an ACS Guardian, or an SDK produced it; the detail shows which, and the framework | a predicate this verifier does not understand |
| issuer keyid matches signer | the receipt's own claim of who signed it matches the actual signature | mixed-up or forged predicate |
| gateway receipt carries a delegation | gateway receipts embed the signed grant they enforced, unless the session opened with an access token, when this check is replaced by the three below | an SDK receipt relabelled as gateway |
| gateway receipt carries a policy decision | gateway receipts always record the Cedar decision | same |
| door receipt carries a policy decision | a door decides every arrival by policy; it carries a grant only when the arrival presented one, so there is no delegation check for it | a record-only receipt relabelled as door |
| door authz decided, relayed nothing | only on a door receipt with `issuer.framework: "authz"`: the door answered a proxy's authz check (nginx `auth_request`, Envoy `ext_authz`) and relayed nothing, so an allow is `withheld` and a deny `denied`; the receipt records the decision, never the body or the origin's answer ([the door](door.md#behind-nginx-or-envoy-authz-mode)) | an authz receipt re-signed to claim the request was executed with a result |
| egress receipt carries a policy decision | an egress witness decides every connection by policy | a record-only receipt relabelled as egress |
| egress destination observed | the receipt's tool, `host:port`, is the witness's observation and equals the destination fact the policy decided on; an observed bypass of the gateway, not a record of what was sent | a receipt re-signed to name another destination |
| egress open committed before relaying | a relayed connection carries the authorization the witness committed to the log before any byte moved | a bypass with no record until it closed, or a receipt re-signed to drop the commitment |
| egress peer matches the destination | for an IP literal, the witness connected to that very address; for a host name, to a public address | a permit for a public name turned into a request to the metadata service or the private network, or a receipt re-signed to show another peer |
| egress relayed only for a checked agent | a connection that was relayed (executed, failed, or error) names an agent whose proxy credential the witness checked (`observed`) | an issuer that relayed for an unidentified agent, or a receipt re-signed to hide who it was |
| guardian receipt carries a policy decision | an ACS Guardian decides every step by policy | a record-only receipt relabelled as guardian |
| guardian decided, executed nothing | an allowed step is `withheld` (a Guardian forwards nothing) and a denied one is `denied`; the agent asked, reports the call itself, and is trusted to honor the answer ([the ACS Guardian](acs.md)) | a guardian receipt re-signed to claim the call was executed |
| delegation signature (principal key) | the embedded grant was signed by a key you trust as a principal; on every link of its chain, an agent named by a did:key decodes to an Ed25519 key, and that key is the one in `agentKey` when there is one | a grant the principal never issued, a did:key that names no key, a grant whose did:key agent and `agentKey` are different keys |
| delegation chain to the principal | only when the grant embeds a parent: every link is signed by the key its parent names, holds no scope its parent lacks, sits inside its parent's window, and names the same principal, up to three delegations deep | a sub-agent given more than its delegator had, a link signed by the wrong key, a chain that never reaches a trusted principal |
| delegation binds principal and agent | the grant names the same principal and agent the receipt names, and the principal keyid matches | a valid grant for someone else, spliced in |
| delegation valid at receipt time | the receipt's timestamp is inside the grant's window, `[issuedAt, expiresAt)`: a grant is no longer valid at its `expiresAt`. A forwarded call (executed, failed, or error) must sit inside the window; a call the gateway refused after the grant ran out passes with a note | expired or not-yet-valid authority behind an executed call |
| executed tool within delegated scope | if the tool ran, the grant covered it. Denied calls pass this check by construction | a gateway that forwarded out of scope |
| access token binds principal and agent | only on a gateway or door receipt with a `token` record: the principal and the agent are labelled `observed` and are `oauth:` and the token's subject and client. The detail names the issuer and the key that signed the token. The issuer of the receipt checked that signature; a reader cannot repeat the check, because the receipt does not hold the token ([an OAuth access token](configuration.md#an-oauth-access-token-instead-of-a-grant)) | an issuer that wrote a principal or an agent its own `token` record does not name, or a principal marked attested when no principal key signed anything. This check and the two below compare the issuer's own `token` record with the rest of the same receipt. A token record edited or spliced in from another receipt after signing is caught by the receipt signature, not by these checks |
| access token valid at receipt time | the receipt's timestamp is inside the token's window, `nbf` to `exp`, with the clock skew the record names. A forwarded call must sit inside it; a call refused after the token ran out passes | an executed call under an expired token |
| executed tool within token scope | if the tool ran, the token's scopes named it, read through the record's `scopePrefix` | a gateway that forwarded outside the token's scopes as its own record gives them |
| principal is claimed, not attested | SDK receipts only: there is no delegation, so the principal is a config string and is labelled as such | an SDK receipt pretending to an attested principal |
| approval signatures (human keys) | for a forwarded call carrying an approval record, enough distinct human approval keys signed the embedded envelope; issuer and principal keys never substitute. Under a private rule the envelope is a commitment: the check passes as committed until it is disclosed or decrypted. It fails when the envelope is withheld beside arguments in clear | missing approval keys, untrusted signer, or insufficient threshold |
| approval payload binding | the signed approval names the same principal, agent, tool, complete arguments, and configured amount/currency/beneficiary | changed arguments or a spliced approval. Arguments that are still withheld pass as committed, as `request args digest` does; disclose them or provide the capture key to check the full binding |
| approval valid at forward time | the approval was valid at the recorded check and consumption times (forwarded calls only); for an approval answered in a channel, they are inside the window from a minute before the message to its expiry | expiry or a future issuance time behind a forwarded call |
| approval consistent with execution | forwarded calls with approval evidence have an approved, consumed record with matching signer observations, each approver key id one time; denied or withheld calls verify as evidence of refusal without endorsing the rejected approval | an execution without the recorded approval consumption, or inconsistent observed signer ids |
| approval answer (observed by the gateway) | for a forwarded call whose approval was answered in Slack, Jira, or ServiceNow, enough distinct people answered, and the detail says where and by whom, and that no approver's or IdP's signature attests it. It needs no key, and it is weaker than a signature | a receipt that claims an answer that fewer people gave |
| approval payload binding not checked | the same approvals: the check says that only the gateway's record ties the answer to this call, because nothing the approver signed names it | |
| tested build consistent with execution | a gateway receipt with a `build` record: a call that was forwarded rests on a tested build. For a refused one, the detail gives the reason | a gateway that forwarded a call it recorded as untested |
| tested build is the grant's build | for a tested build: the principal's grant, not a delegated one, names this fingerprint. It is the build that was registered and tested, not proof of what is running | a result for one build shown beside a grant for another |
| build result signature (evaluator key) | for a tested build: the signed result verifies under a key given with `--evaluator-key`. Without one the check fails, because the reader cannot confirm who tested the build | a result that the gateway or the agent's author made up |
| build result passing and in force | the result is for this build, at least one test ran, none failed, and the gateway's check falls inside the result's window | a failed or expired result recorded as a pass |
| authorization names this build | with `precommit`: the authorization committed first names the same build, tested | a build swapped in after the authorization was logged |
| request args digest | the args in the predicate hash to the digest in the subject. Recomputed when the arguments are in clear, disclosed with `--disclose`, or decrypted with `--capture-key-env`; when fields are withheld and neither is given, it passes as committed, the detail saying "committed, not recomputed" and how many fields are withheld | edited arguments, or a disclosure that contradicts a commitment |
| execution result digest | executed and failed calls: the result in the predicate hashes to `execution.resultDigest`, under the same rules as the arguments; a provider delivery withheld with the result is restored first, since the digest covered it | an edited result, or a disclosure or key that does not match the commitment, or a capture note naming a field that is not a commitment |
| fact `<name>` value, fact `<name>` args | only for a captured fact: its commitments hold against the disclosed or decrypted value, or pass as committed when neither is given | a disclosure that lies about a fact the policy decided on |
| fact `<name>` signature (upstream key) | only for a fact marked `attested` (the door's partner verdict, or a [content engine's](content-checks.md#an-outside-engine) findings on the arguments): its `attestation` envelope verifies under an upstream key given with `--upstream-key` (for the facts `argsFindings` and `resultFindings`, under `--findings-key` when one is given), names this receipt and tool, and signs the digest of the fact's value as recorded. Without an upstream key it fails, since the receipt says the fact is attested and the reader cannot confirm it. A withheld envelope beside a value in clear fails it; `fact <name> signature not checked` passes with a note when the value itself is withheld | a verdict signed by another key, edited, or moved from another receipt |
| policy signature (policy key) | only for a decision marked `attested` (an [AuthZEN service](policies.md#an-authzen-decision-service) signed its answer): the envelope in `policy.authzen.attestation` verifies under a key given with `--policy-key`, names this receipt and tool, and signs the digest of `{ request: <requestDigest>, answer }` as recorded; `requestDigest` is the digest of the request rebuilt from the receipt's agent, tool, arguments, fact values, grant or access token record, and rate counts ([what the check binds](policies.md#an-authzen-decision-service)); and the answer's `decision` is the receipt's (`true` for allow, `false` for deny). Without a policy key it fails, since the receipt says the decision is attested and the reader cannot confirm it; an upstream key does not count. `policy signature not checked` passes with a note in its place when `policy.authzen`, the arguments, a fact value, or the grant is withheld under a capture rule and not disclosed | an answer signed by another key, edited, moved from another receipt, given for other arguments, facts, grant, or token than the receipt records, or a receipt whose decision the signed answer does not support |
| upstream signature not checked | only when the result is withheld and an upstream key or provider secret was given: the signature cannot be checked against a result the verifier cannot see, so the line passes with a note in place of the signature check; disclose the result or give the key to run it | nothing; it is a note |
| policy decision consistent with execution | allow went with executed or failed; an enforced deny went with denied; a deny carrying `enforced: false` (observe mode) went with anything but denied, and the detail says "observe mode, not enforced". Skipped when no policy was evaluated | an issuer that executed after a deny |
| no policy errors on an allow | an allow was not produced while Cedar reported errors | broken fail-closed behaviour |
| result decision consistent with outcome | only for a tool with a decision on the result: the call was executed or failed; an allow without errors, or an observe-mode deny, went with `delivered`; an enforced deny went with `withheld`, or with `redacted` and at least one removed field, whose `redaction` records the policy's allow on what was left | an issuer that gave the agent a result the policy refused, or recorded a redaction that removed nothing |
| result fact `<name>` signature (upstream key) | only for a fact in `resultPolicy.facts` marked `attested` (a content engine's findings on the result): the same checks as for a fact on the call, with the fact as restored under the capture rule, and with `--findings-key` for `resultFindings` when one is given and the upstream keys otherwise. Nothing is checked while `resultPolicy.facts` is still withheld | a verdict signed by another key, edited, or moved from another receipt, and no upstream key |
| result kept from the agent is withheld | only when the outcome is `withheld` or `redacted`: the result but a boolean `isError`, the upstream's evidence but `provider`, the decision's errors, each removed field, and `resultPolicy.facts` are commitments the capture note names | an issuer that recorded in clear what it says the agent did not get. A verifier cannot tell enforce mode from observe mode: `enforced` is what the issuer recorded, and an issuer that delivered a result while recording `withheld` passes |
| authorization signature (issuer key) | pre-commit receipts only: the embedded authorization statement was signed by the same issuer key as the receipt | an authorization from another gateway, or none the issuer signed |
| authorization names this call | the committed authorization names this receipt id, tool, argument digest, agent, and principal, and recorded an allow | an authorization spliced in from a different call |
| authorization carries this approval | when present, the human approval envelope (or the IdP token, or the channel record), signature threshold, and field mapping match the final receipt | a different approval substituted after the precommit |
| authorization approval was valid | for a forwarded call, the precommit recorded an approved statement, distinct trusted signer observations, and a check inside the signed window. Under a private rule only the status, the times, and the signer count are checked until the envelope is restored. The envelope counts as withheld only when the precommit's own note names it beside withheld arguments and a well-formed commitment stands there; a malformed note names nothing | an invalid initial approval hidden by a valid final receipt |
| authorization tree head signature | the authorization's own tree head is signed by a trusted log key, or by a trusted issuer key when you give no log key | a fabricated log position for the authorization |
| authorization tree head names the expected log | with `--log-id`: the authorization's tree head carries that log id too | an authorization that is in another log than the receipt |
| authorization log inclusion proof | the authorization statement is a leaf of that tree | an authorization that was never logged |
| authorization logged before execution | the authorization's leaf precedes the receipt's leaf, at a tree size no larger than the receipt's | evidence written after the side effect, dressed up as before |
| authorization log file root matches tree head | with `--log`: the root of your copy of the log at the authorization's tree size is the root in the authorization's tree head | an authorization whose tree head is not a head of the log you hold |
| tree head signature | the tree head was signed by a trusted log key, or by a trusted issuer key when you give no log key, and its tree size is a count (a safe integer of 0 or more) | forged log position, or a tree head that the issuer signed where a remote log's is expected |
| strict mode in force | with `--require-strict`: a gateway receipt whose issuer says `strict: true`. It is the gateway's own statement, signed with its key, so it binds the operator to a mode it can be held to; it does not prove the gateway's code | an ordinary receipt presented where strict ones are required |
| strict: tree head signed by a log key | with `--require-strict`: a log key that you gave signed the receipt's tree head. It fails when you give no log key, because an issuer key does not show that the log is remote | a strict claim on a receipt that is only in the issuer's own log |
| strict: call precommitted before forwarding | with `--require-strict`: a call that was executed, failed, or errored carries its authorization, which the `authorization …` checks then place in the log before the receipt. A reconciliation receipt is a provider read and needs none | a strict claim on a call that went out before any log entry |
| tree head names the expected log | with `--log-id`: the tree head carries that log id, so a head from another tenant's log on the same server cannot be presented as this one's | a receipt logged to a different log than claimed |
| tree head matches inclusion proof size | the proof and the tree head describe the same tree | mismatched bundle parts |
| log inclusion proof | this exact envelope is a leaf of the tree with that root | receipt never logged, or logged then changed |
| log file root matches tree head | recomputing the root from your copy of the log at that size gives the same value | your log copy and the issuer's history diverge: deletion, reordering, or edit |

Approval-bearing forwarded calls add four approval checks. For an approval answered in a channel, which has no signature to check, they are `approval answer (observed by the gateway)`, `approval payload binding not checked`, `approval valid at forward time`, and `approval consistent with execution`. A refused call runs only `approval consistent with execution`, so it verifies without approval keys, with a valid approval or with the invalid approval that caused its refusal. Gateway receipts otherwise run seventeen checks, eighteen with a log file, one more (`execution result digest`) when the call was executed or failed, and five more when the tool was committed before it ran (`precommit` in the gateway config); for such a call, `--log-id` and a log file each add one check of the authorization's tree head. `--require-strict` adds three. SDK receipts run fewer, because there is no delegation to check, and the report says so on the `principal is claimed` line. A receipt issued to a sub-agent under a delegation chain runs one more, `delegation chain to the principal`.

Financial receipts add `operation …` checks and `authorization names this operation` for the durable id (absent under a private capture rule; the provider key then links the receipts), provider key, precommitted lookup, and budget. Reconciliation receipts embed their original receipt or authorization and run its checks under `reconciliation original …`. An original that is an authorization alone gets the checks of an ordinary authorization: strict mode with `--require-strict`, `authorization approval was valid` and `approval payload binding` when it carries an approval, and `fact <name> signature (upstream key)` for an attested fact. Its approval envelope counts as withheld only when its capture note names the envelope. With an argument withheld, `approval payload binding` still checks the principal, agent, tool, and check time. Each approver key id counts once. Reconciliation receipts reject nested reconciliation evidence, preserve identity at `reconciliation links the original operation`, and check the configured mapping and provider record at `reconciliation lookup matches authorization`, `reconciliation lookup args match request`, and `reconciliation provider status`. The provider's terminal state must agree with the financial outcome and its record must echo the idempotency key. `reconciliation logged after original` checks ordering. These observations do not independently prove settlement without trusting the gateway and provider; private provider results verify as committed until disclosed or decrypted. See [financial operations](financial-operations.md).

## What a verified receipt lets you conclude

Read the `ISSUER` line first, then the provenance column. For the executed refund above, a gateway receipt, a verified result supports exactly this statement:

> The gateway holding key `f2f5…` observed that the agent `support-agent`, acting under a grant signed by the holder of principal key `bfa1…` for `user_456`, requested `stripe.refund` with these arguments; the gateway itself looked up the customer and got `verified: true`; policy with digest `ba4e…` allowed it; the upstream server returned a result with this digest; and the gateway committed all of that to position 0 of a log whose root is `4efa…`.

For an SDK receipt the statement is shorter: a process holding the application key reported this call, with these arguments and this result, and the record has not changed since. Nothing in it was checked outside that process. The report prints this under `ISSUER` so nobody has to remember it.

A gateway receipt does **not** support:

- that Stripe really executed the refund. The upstream result is `observed`, not signed by Stripe. That is the first roadmap item.
- that the side effect exists because the receipt does, unless the receipt carries an authorization. Without one, the call was forwarded first and logged second. With one, the `authorization` checks establish that the gateway had committed the call to the log before it went out, including the human approval when required, and a `withheld` execution establishes that it never went out.
- that the arguments were correct. They are `claimed`: they are what the agent asked for, which is what a receipt should record.
- that a receipt issued under a capture rule shows everything the call carried. The `capture` note says which fields are withheld; the verifier establishes that every value shown, disclosed, or decrypted is the one the signed digest was made over, and nothing about the ones it was not shown.
- that a human approval was not used by another gateway. The signature establishes the exact action and window; single use depends on the gateway's persistent consumption store shared across every process that accepts the approval.
- that a human approval is valid, for a reviewer who holds neither the capture key nor a disclosure: under a private rule the receipt withholds the approval envelope, because it carries the action fields and an unsalted digest of all arguments. The approval checks then pass as committed. See [approval privacy limits](approvals.md#privacy-limits).
- that the model named in `model` produced the call. No hosted provider signs model identity.
- that the gateway operator is honest. The operator holds the gateway key. Against a dishonest operator you need a log copy taken out of their control, or a signer they do not control. See the threat model table in the README.

## In the browser

[agent-custody.dev/verify](https://agent-custody.dev/verify) runs the same checks in the page over WebCrypto, nothing uploaded. It is a second implementation of this verifier, and it passes every published [conformance vector](https://agent-custody.dev/receipt/vectors).

## Programmatic verification

```ts
import { readFileSync } from "node:fs";
import { loadPublicKey } from "../src/crypto.ts";
import { verifyBundle, formatReport } from "../src/verify.ts";

const bundle = JSON.parse(readFileSync("receipts/<id>.json", "utf8"));
const result = verifyBundle(bundle, {
  issuerKeys: [loadPublicKey("keys/gateway.pub")],   // gateway keys and SDK application keys
  principalKeys: [loadPublicKey("keys/principal.pub")],
  approvalKeys: [loadPublicKey("keys/approver.pub")], // separately trusted human keys; repeat for a two-key rule
  logKeys: [loadPublicKey("keys/log.pub")],           // only for receipts logged to a remote log
  upstreamKeys: [loadPublicKey("keys/upstream.pub")], // only when the upstream signed its result
  findingsKeys: [loadPublicKey("keys/acme-dlp.pub")], // only when a content engine signed its findings
  policyKeys: [loadPublicKey("keys/authzen.pub")],     // only when an AuthZEN service signed its decision
  logFile: "log.jsonl",           // optional
});

result.ok                          // every check passed
result.checks                      // [{ name, ok, detail? }]
result.statement?.predicate        // the decoded receipt, only when the signature verified
console.log(formatReport(result));
```

`verifyBundle` is pure and synchronous. It reads the log file only when `logFile` is given. `disclosed: { args?, result? }` hands it the withheld values of a receipt issued under a capture rule and `captureKey: Buffer` the customer's key (`captureKeyFrom(text)` parses the hex or base64 form); the digests are then recomputed instead of passing as committed.

## Verifying without this codebase

The formats are standard on purpose, so a verifier in another language needs no code from here:

- **Envelope:** [DSSE](https://github.com/secure-systems-lab/dsse). Signature is Ed25519 over `"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload`.
- **Payload:** [in-toto Statement v1](https://github.com/in-toto/attestation), canonical JSON with sorted keys and no whitespace.
- **keyid:** sha256 of the SPKI DER encoding of the public key, hex.
- **Log:** RFC 6962 hashing (`0x00` prefix for leaves, `0x01` for nodes) and the RFC 9162 inclusion-proof algorithm. Leaves are the canonical JSON of the envelope. The log file is one JSON string per line.

## Auditing a log copy

Take copies of `log.jsonl` on a schedule and keep them where the operator cannot write. A remote log serves `GET /root?size=N` so an auditor can compare a tree head with the log's own root without a copy; example 13 does this. Then for any receipt:

```bash
node src/cli.ts verify receipts/<id>.json --issuer-key ... --principal-key ... --log /audit/copies/log-2026-09-04.jsonl
```

The last check recomputes the root at the receipt's tree size from your copy. If the operator later deletes, reorders, or edits a line before that position, the recomputed root changes and the check fails.

Today a copy must be at least as long as the receipt's tree size. Consistency proofs between two tree heads, which would let you check that a newer log extends an older copy without holding the whole file, are on the roadmap.

## Proving history was not rewritten

An inclusion proof says a receipt was in the log at one moment. It does not say the log still contains, unchanged, everything it contained earlier. That is what a consistency proof is for: given two tree heads, it proves the larger tree extends the smaller one, so nothing before the older head was rewritten. Keep the tree head from any receipt; it is the older head in every later audit.

```bash
node src/cli.ts audit --older receipts/<earlier>.json --newer receipts/<later>.json --log log.jsonl --issuer-key keys/gateway.pub
node src/cli.ts audit --older receipts/<earlier>.json --newer receipts/<later>.json --log-url https://log.example.com/t/acme/ --log-id acme

A witness that countersigns the log's checkpoints from a machine the operator does not control is required with `--witness-url https://witness.example.org/` or `--witness-key witness.pub`: the check `newer tree head countersigned by a witness` then has to pass, and `--newer` may be a checkpoint file from the witness's host. `--log-url` also fetches the log's published keys from `/.well-known/agent-custody-log.json` and pins them by keyid, so no key file changes hands; `--log-key` still works for a key you were handed. The same flag on `verify` does the same for a receipt. As in `verify`, with a log key given (`--log-key` or `--log-url`), `audit` accepts a tree head under a log key only; `--issuer-key` vouches for a tree head only when no log key is given.
```

Both tree heads must be signed by a trusted key. With `--log` the proof is computed from a copy of the log; with `--log-url` it is fetched from the log's `GET /consistency?old=M&new=N`. Exit code 0 means the newer log extends the older one. A failure means either history was rewritten between the two heads or the proof belongs to other tree heads; example 14 shows a rewritten log failing this way while every individual receipt still verifies.

Programmatically, `auditExtends(older.treeHead, newer.treeHead, proof, keys)` returns the same checks. The proof algorithm is RFC 9162 section 2.1.4, so any log implementing it can answer, and any verifier implementing it can check.

The remote log also serves `GET /head`, its current tree head signed with the log's key, so an auditor can record heads on a schedule and later audit any two of them without holding a receipt for each.

## Conformance vectors

`vectors/` in the package holds fixed receipts, keys, logs, proofs, and the verdicts this verifier produces for them, generated by `bun run vectors` and checked by the test suite on every run. `bun run vectors` needs the `opa` binary on `PATH`, because one case decides by a Rego policy. A verifier written elsewhere proves it agrees by reproducing every verdict. They are published at [agent-custody.dev/receipt/vectors](https://agent-custody.dev/receipt/vectors).

The Lean 4 model in [`spec/lean`](../../../spec/lean/README.md) checks the Merkle vectors as a third implementation. It also has machine-checked proofs about its model of the two Merkle checks of `log.ts`. For every tree, each audit path verifies. An accepted inclusion proof places the leaf at its index, and an accepted consistency proof gives the root of the old tree, or a program in the model computes two different 65-byte inputs with the same SHA-256 digest. The model does not cover signatures, canonical JSON, or the receipt checks. A differential fuzzer in `spec/lean/fuzz` gives the model, `log.ts`, the browser verifier, and the Python verifier the same tens of thousands of generated proofs, for trees of up to 2^53 − 1 leaves, and fails when any two disagree.

## Attested execution

On a gateway receipt the execution is `observed`: the gateway saw what the upstream returned. An upstream that holds a key can do better and sign its result for the receipt being issued; the gateway embeds the signature, and a verifier given the upstream's public key checks it and reports the execution as `attested` by that key. The check binds the signature to the receipt id, the tool, and the digest of the result content, so a signature cannot be moved between receipts. The digest covers `content` and `isError`, not `structuredContent`: when the result has one, the report adds `it does not cover structuredContent`, and that part is as the gateway recorded it.

For upstream authors, `signResult(result, key, receiptId, tool)` from `@agent-custody/receipts` does the signing; the receipt id arrives in the call's `_meta["agent-custody/receipt"]`. The memory server in `@agent-custody/state` signs when started with `--key`, and the demo's fake upstream does too.

### Provider-native deliveries

Real providers do not sign per receipt. Stripe signs webhooks and GitHub signs deliveries with an HMAC over the raw body under a shared secret, unbound to any receipt. An MCP server wrapping such a provider can attach the delivery that corresponds to the call, with `attachProviderAttestation(result, { provider: "stripe-webhook", rawBody, signature, bind: "data.object.id" })`, and the gateway embeds it as `execution.upstream`. A verifier given the secret recomputes the HMAC, checks Stripe's timestamp against the receipt's within five minutes, and checks that the value at `bind` in the delivery appears in the receipt's result, which is what ties a delivery to this call. `bind` is a dot path through the delivery's own fields, with a list item named by its index. The value there is a string or an integer; it has no minimum length. A boolean, an object, or a list fails the check. The value must appear in the `content`, `isError`, or `structuredContent` that the agent received: equal to the text of a number there, or inside a string there with no ASCII letter, digit, or underscore directly before or after it. Thus `re_3MtwBw` does not match inside `re_3MtwBwX`, and it matches inside `re_3MtwBw-2` and `a.re_3MtwBw.b`. The verifier reads a string as text, so a JSON text in `content` also matches on a field name in that text. The names of the result's own fields and `_meta` do not count. A `Stripe-Signature` header has one `t` and can carry more than one `v1` while a secret rolls; one `v1` must verify.

**The limit of this check.** The verifier accepts every `bind` path. It does not know which field of a delivery identifies its object. The check shows that one value of the delivery is also in the result, and no more. When `bind` names a field whose value many objects share (a type, a status, a time, an API version, or a large amount), a delivery about one object passes with a result about another object. The conformance vector `resigned-provider-bind-status` shows this: a delivery bound on `data.object.status` passes. Before you rely on `attested (shared secret)`, read `bind` in the receipt: it must name the id of the object, such as `data.object.id`. The format does not name the permitted paths for each provider; that is a change for a later version of the specification.

```bash
STRIPE_WEBHOOK_SECRET=whsec_... node src/cli.ts verify receipts/<id>.json --issuer-key keys/gateway.pub --principal-key keys/principal.pub --stripe-secret-env STRIPE_WEBHOOK_SECRET
```

The report then says `attested (shared secret)`, deliberately distinct from `attested`: anyone holding the secret could forge a delivery, so this is the provider's word as far as the secret is trusted, not a signature only the provider could make. Without the secret the delivery is carried and not checked, and the report says so. The demo's fake Stripe attaches webhooks when started with `--webhook-secret`; the conformance vectors include a receipt verified with and without the secret.

## Retention on the log

Receipts hold values: request arguments, results, facts. The log is append-only and hashed, so nothing can simply be deleted from it. `prune` is how retention reaches it without breaking a proof:

```bash
node src/cli.ts prune --log log.jsonl --before 2026-06-01T00:00:00Z --receipts receipts
```

Every leaf whose receipt is older than the cutoff is replaced in the file by its leaf hash, and the receipt's bundle file, its salts file, and its authorization file are deleted. `prune` compares the cutoff and each receipt's time as instants, so `10:00:00.500Z` is not before `10:00:00Z`. `--before` must be an ISO time with an offset (`Z` or `+01:00`); `prune` refuses any other cutoff and changes nothing. The leaves of one receipt id (the authorization of a call and its receipt) stay together: `prune` keeps all of them while one is at or after the cutoff. A leaf whose stored time is not an ISO time with an offset stays whole, with every leaf and file of its receipt id, and `prune` prints it; look at each such leaf. `prune` deletes files only for a receipt id that no whole leaf in the log has. It writes those ids to `<log>.prune-pending`, rewrites the log, deletes the files, and then removes `<log>.prune-pending`. A `prune` that stops part way leaves that file. The next `prune` with `--receipts` reads it, adds its ids to the deletes of that run, and deletes those files after it rewrites the log. When `prune` cannot delete a file, it deletes the others and fails with the name of each file that remains; remove what stops the delete and run `prune` again. `prune` synchronizes the log, the pending file, and their directories to disk. It reads the log a line at a time, twice, and writes the new file a batch of lines at a time, so it runs on a log larger than the largest string Node can make (about 512 MiB). A receipts directory that does not exist has no files to delete, and `prune` still prunes the log. The Merkle tree is built from leaf hashes, so every root, every inclusion proof, and every consistency proof for the remaining leaves is unchanged, and `--log` verification of later receipts still passes. Someone who kept a pruned receipt's bundle can still prove it was in the log; nobody holding only the log can recover what it said. `prune` holds the log lock (`<log>.lock`) while it rewrites the file, so a process that appends at the same time waits, and its leaf is kept. `prune` waits up to 20 seconds for the lock. Run it on the same schedule as memory retention.

