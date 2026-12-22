# The TypeScript SDK

The receipt issuer inside the agent's own process, for tools that are plain functions rather than MCP servers. Every field it records is `claimed`: the SDK is the agent's own report, not evidence against the agent. Use it to record everything; use the [gateway](./gateway) to enforce the calls that matter.

```ts
import { createSdkIssuer, loadSdkConfig } from "@agent-custody/receipts";
const issuer = createSdkIssuer(loadSdkConfig("sdk.json"));
```

## The config file

`sdk.json`, paths relative to the file. A key that the schema does not know, at any depth, is refused before the issuer starts: the error names its path and the known key nearest to it.

```json
{
  "agentId": "support-agent",
  "principalId": "user_456",
  "identity": { "keyFile": "keys/app.key" },
  "policyFile": "policy.cedar",
  "receiptsDir": "receipts",
  "log": { "url": "https://log.agent-custody.dev/t/acme/", "tokenEnv": "AGENT_CUSTODY_LOG_TOKEN", "hashOnly": true },
  "framework": "openai-agents",
  "otel": { "url": "http://localhost:4318" }
}
```

| field | meaning |
| --- | --- |
| `version` | *optional* `1`, the version of the config format, as for the [gateway config](./gateway#the-config-file); any other version is refused |
| `agentId` | recorded on every receipt as the agent, `claimed` |
| `principalId` | *optional*, recorded as the principal, `claimed` |
| `identity.keyFile` | the application's Ed25519 key; signs receipts |
| `policyFile` | *optional* Cedar policy; with it, `decide` and `wrap` can deny |
| `mode` | *optional* `"enforce"` (default) or `"observe"`: in observe mode `decide` returns the decision with `enforced: false`, `wrap` runs the function on a deny and records it, and every hook adapter returns no block |
| `receiptsDir` | where bundles are written |
| `logFile` or `log` | exactly one: a local Merkle log, or a remote one as in the [gateway config](./gateway#the-config-file) |
| `framework` | *optional* free-text label, recorded on `issuer.framework` |
| `otel`, `splunk` | *optional* [exporters](./gateway#exporters) |
| `capture`, `captureKeyEnv` | *optional* [private evidence](./gateway#private-evidence), as for the gateway: what the receipt file carries of each tool's arguments and result, and the environment variable holding the key that encrypts withheld fields |

## `SdkIssuer`

```ts
interface SdkIssuer {
  agentId: string;
  keyid: string;
  log: LogSink;                                             // { kind: "file" | "http", where, append(leaf) }
  ruleReasons: readonly (string | null)[];                  // the @reason of each policy in the file, in order, or null
  decide(ev: ToolEvent): PolicyDecision | null;
  record(ev: ToolEvent, outcome: Outcome, policy?: PolicyDecision | null): Promise<ReceiptBundle>;
  wrap<A, R>(tool: string, fn: (args: A) => R | Promise<R>, meta?: { model?, session? }): (args: A) => Promise<R>;
}
interface ToolEvent { tool: string; args: Record<string, unknown>; model?: string | null; session?: { id?: string | null; toolUseId?: string | null } }
type Outcome = { status: "executed" | "failed"; result: unknown } | { status: "denied"; reason: string } | { status: "error"; error: string };
interface PolicyDecision { decision: "allow" | "deny"; reasons: string[]; errors: string[]; policyDigest: string }
```

### `decide(event)`

Evaluates the policy for a call, records nothing. `null` when no policy is configured. It does not throw: a call the evaluator throws on, such as one with a `BigInt` argument, is a `deny` with the error in `errors`, as at the gateway.

```ts
issuer.decide({ tool: "stripe.refund", args: { customer_id: "cust_123", amount: 5_000_000 } });
// → { decision: "deny", reasons: [], errors: [], policyDigest: "0e56…" }
```

Over the SDK the Cedar context has `args` and `facts: {}`; there is no gateway to fetch facts and no signed grant to supply `context.grant`.

### `record(event, outcome, policy?)`

Issues one receipt: signs it, appends its hash to the log, writes `receipts/<id>.json`, tells the exporters. Rejects if the log refuses; then no bundle is written.

```ts
const bundle = await issuer.record({ tool: "crm.lookup", args: { id: 1 } }, { status: "executed", result: { plan: "pro" } }, issuer.decide(ev));
bundle.inclusion.leafIndex;                                    // 0
receiptIdOf(bundle);                                           // "c92e582b-…"
```

The bundle is the same [receipt bundle](./gateway#the-receipt-bundle) the gateway writes, with `issuer.kind: "sdk"`, `principal.provenance: "claimed"`, and no `delegation`.

### `wrap(tool, fn, meta?)`

Decide, run, record. Throws `PolicyDeniedError` (`.tool`, `.reason`, `.receiptId`) on deny, after issuing the denial receipt; a thrown `fn` is recorded as `error` and re-thrown.

```ts
const refund = issuer.wrap("stripe.refund", async (args: { customer_id: string; amount: number }) => stripe.refunds.create(args));
await refund({ customer_id: "cust_123", amount: 2500 });     // executed, recorded
```

## Simulating a policy

Exported from `@agent-custody/receipts`:

```ts
import { simulatePolicy, formatSimulation } from "@agent-custody/receipts";
// predicates are the recorded statements from bundles you have verified with verifyBundle.
const report = simulatePolicy(proposedCedar, predicates);
console.log(formatSimulation(report));
```

`simulatePolicy(policyText: string, receipts: Iterable<ReceiptPredicate>, options?: SimulationOptions): SimulationReport` is a pure replay of the recorded policy inputs: `args`, each fact's `value`, and, for gateway receipts, `grant: { principal, scopes, chain }` from the embedded delegation, or `token: { issuer, subject, clientId, scopes }` from the access token record of a session opened with one. For a delegated grant it decides one time for each agent in the chain, as the gateway does. It neither verifies signatures nor executes tools; use `verifyBundle` first, or the [CLI](./cli). It compares `policy.decision` even in observe mode, rather than the execution status. A receipt with `resultPolicy` is replayed a second time with its recorded result as `context.result`, and when the recorded result was redacted and the proposed policy agrees on the result, a third time with what the redaction left.

| report field | meaning |
| --- | --- |
| `runId`, `timestamp` | a UUID for this run and its ISO timestamp |
| `policyDigest`, `previousPolicyDigests` | sha256 of the proposed text and the sorted distinct original digests |
| `total`, `evaluated`, `unchanged` | supplied calls, replayed calls, and calls whose decision stayed the same |
| `reconciliations` | reconciliation receipts: provider reads with no policy decision. A replay counts them here, not in `evaluated` or `skipped`, and they do not make the report incomplete, unless the original receipt of the call is missing: then the call is in `skipped`. Call `verifyBundle` first: the replay trusts a reconciliation by its shape and its link only |
| `changes` | `{ receiptId, tool, phase?, previous, proposed, outcome?, redacted? }[]`: both decisions for every changed call. `phase` is `"result"` for a change in the decision on the result, and `"redacted result"` for the proposed policy refusing what a recorded redaction left; absent for the call. For a phase on the result, `outcome` is what the agent got, `redacted` the names of the fields a redaction removed, and neither decision carries error text, which can quote the result: an error reads `the policy could not decide on the result`, as the agent was told |
| `groups` | `{ tool, phase?, reason, receiptIds }[]`: changed calls grouped by tool, phase, and the proposed reasons or errors |
| `skipped` | `{ receiptId, tool, reason }[]`: unavailable inputs, missing baseline, or calls stopped before policy evaluation; also a decision on the result whose result is withheld and not opened by the key or a disclosure, while the call's own decision is still replayed |
| `withoutFindings` | the number of receipts with no content-check findings to read: made without the checks, made when an engine gave no verdict, or with the findings withheld while the draft does not name them. A rule that reads findings was not tested on them |
| `complete` | false when any receipt was skipped |

`formatSimulation(report): string` prints the digests, grouped receipt ids and decision changes, counts, and any incomplete calls. `options` takes `captureKey` (a 32-byte `Buffer`) to decrypt withheld inputs, `disclosures` (a `Map` from receipt id to a disclosure file's contents), and `unreplayable` (`SimulationSkip[]`: calls that have no receipt; each counts in `total` and `skipped`). The function reads `receipts` once, so a generator that verifies one bundle at a time keeps memory flat. Types: `SimulationReport`, `SimulationOptions`, `SimulationChange`, `SimulationSkip`, `SimulationGroup`. Withheld arguments or fact values are reported as incomplete; withheld results do not affect replay. Grant restrictions cannot be widened by Cedar. See the [policy guide](https://agent-custody.dev/receipts/policies#simulating-a-policy-against-recorded-history) and [tutorial 28](https://github.com/svayatta/agent-custody/blob/main/packages/receipts/examples/28-policy-simulation.ts).

## Checking a policy against the configured tools

Exported from `@agent-custody/receipts`:

```ts
import { checkPolicy, formatPolicyCheck, loadConfig } from "@agent-custody/receipts";
const findings = checkPolicy(draftCedar, loadConfig("gateway.json"));
console.log(formatPolicyCheck(findings));
if (findings.some((f) => f.level === "error")) process.exitCode = 1;
```

`checkPolicy(policyText: string, cfg: GatewayConfig): CheckFinding[]` builds a Cedar schema from the config, in the shape of the request the gateway builds (each tool an action, its `inputSchema` as `context.args`, its fact lookups as `context.facts`, `context.grant`, and under `oauth` `context.token`, each then optional, `context.rate` when the config has `rateLimits`, and an optional `context.result` for each tool that `resultPolicy` names), and runs Cedar's validator in strict mode. It returns `{ level: "ok" | "warn" | "error", check, message }[]`: `validation` errors (an argument, fact, or grant field that does not exist, an attribute read without `has`, a type mismatch, an unknown tool), `validation` warnings (a rule that can never apply), `ids` warnings (an `oauth:` id that no call can have), `precommit` warnings (a permit with no condition on a precommitted tool), and `reach` warnings (a tool that no permit reaches). A policy that does not parse gives one `parse` error. It reads no file and calls no upstream. `formatPolicyCheck(findings): string` prints one line per finding and a count. The console runs the same check before it saves a policy. See the [policy guide](https://agent-custody.dev/receipts/policies#checking-a-draft-against-the-configured-tools) and [tutorial 72](https://github.com/svayatta/agent-custody/blob/main/packages/receipts/examples/72-policy-check.ts). With the content checks on, it types `context.facts.argsFindings`, and `resultFindings` for a tool in `resultPolicy`, as optional records.


## Content checks

Exported from `@agent-custody/receipts`, for an adapter that wants to build on the gateway's [content checks](/receipts/content-checks):

- `checkContent(content, side, maxChars?, rules?)` runs the built-in rule set (`agent-custody`, version `1`) on a JSON value and returns `{ detector, version, side, complete, categories, kinds, findings }`, where `side` is `"args"` or `"result"`. `CONTENT_RULES` lists the rules.
- `signFindings(verdict, key, receiptId, tool)` signs a verdict for the receipt and tool the gateway named, in the upstream attestation form. `checkFindingsAnswer(answer, key, expected)` is the check that the gateway applies to an engine's answer.
- `withoutRemoved(findings, removedDotPaths)` drops the findings at or under removed fields, as the gateway does before its second decision on a redacted result.
- `contentChecksOf(cfg)` gives the settings with their defaults (on unless `enabled` is `false`), and `withContentChecks(cfg, "on" | "off")` applies a start setting.

## Tool checks

The [tool checks](/receipts/tool-checks) that the gateway runs when it starts, for code of your own. `offered` is a list of `{ upstream, definition, remote }`, as `GatewayHost.offered()` gives it:

- `scanTools(offered)` returns `{ name, upstream, findings }` for each remote tool. `TOOL_RULES` and `TOOL_KINDS` list the kinds.
- `reportTools(offered, pinFile?)` adds `pin` (`"pinned"`, `"new"`, or `"changed"`) and, for a changed tool, the fields in `changed`. It throws when the pin file is missing or damaged.
- `pinTools(pinFile, offered, names?)` writes the pins and returns `{ pinned, refused }`. Without `names`, it refuses the tools that have findings.

## Adapters

Each records the framework's tool calls through the issuer. Enforce or observe, never both on one tool.

| import | function | what it does |
| --- | --- | --- |
| `@agent-custody/receipts/sdk/vercel-ai` | `wrapTools(issuer, tools)` | returns the same tool map with each `execute` wrapped: decide, run, record; a denial returns the denial text as the tool result |
| `@agent-custody/receipts/sdk/openai-agents` | `wrapTools(issuer, tools)` | the same for OpenAI Agents SDK function tools (`invoke` wrapped) |
| `@agent-custody/receipts/sdk/openai-agents` | `observeRunner(issuer, runner)` | record-only: listens to a runner's tool events; evaluates no policy |
| `@agent-custody/receipts/sdk/langchain` | `receiptCallbacks(issuer)` → `{ callbacks }` | record-only callback handler for LangChain and LangGraph; pass it in the run config |
| `@agent-custody/receipts/sdk/claude` | `handleHookEvent(issuer, input)` | Claude Code and Claude Agent SDK hooks; see [Claude Code](./claude-code) |
| `@agent-custody/receipts/sdk/claude` | `claudeAgentHooks(issuer, matcher?)` | the in-process hooks object for the Claude Agent SDK, built on `handleHookEvent` |
| `@agent-custody/receipts/sdk/openclaw` | `openclawHooks(issuer)` → `{ before_tool_call, after_tool_call }` | OpenClaw plugin hooks: `before_tool_call(event, ctx)` returns `{ block: true, blockReason }` on a policy deny after issuing the denial receipt, nothing otherwise; `after_tool_call(event, ctx)` records the executed or failed call with the decision `before_tool_call` made for it, or decides again when the tool or the parameters that ran are not the ones decided on. `event` is OpenClaw's `{ toolName, params, toolCallId?, result?, error? }`, `ctx` its `{ sessionId?, sessionKey? }` |
| `@agent-custody/receipts/sdk/openclaw` | `registerOpenClaw(api, issuer)` | calls `api.on` for both hooks, for a plugin's `register(api)` |
| `@agent-custody/receipts/sdk/deepseek-harness` | the module itself: `name`, `inject`, `Config`, `apply(ctx, { config? })` | a DeepSeek Harness plugin, listed by this path with the SDK config file as its setting (or `AGENT_CUSTODY_CONFIG`); registers `tools/pre-execute` and `tools/post-execute` |
| `@agent-custody/receipts/sdk/deepseek-harness` | `deepseekHarnessHooks(issuer)` → `{ preExecute, postExecute }` | `preExecute(exec, next)` returns `{ kind: "deny", reason }` on an enforced policy deny after issuing the denial receipt, else `next()`; `postExecute(exec, result, next)` records the executed (`content`/`value`) or failed (`error`) call with the decision `preExecute` made for it, or decides again when the tool or the arguments that ran are not the ones decided on, then `next()`. `exec` is the harness's `{ name, arguments, callId, agent }` |
| `@agent-custody/receipts/sdk/deepseek-harness` | `registerDeepSeekHarness(ctx, issuer)` | calls `ctx.on` for both events |

When an enforcing adapter cannot issue the denial receipt, the call stays denied and the reason ends with `(no receipt: <why>)` in place of `(receipt <id>)`. `noReceipt(error)`, exported from the package root, builds that text: `no receipt: the receipt could not be recorded`. The reason reaches the model, and the error can carry the log's answer, so `noReceipt` writes the error to stderr and keeps it out of the reason. A log error shows the log URL without its user, password, or query string. `handleHookEvent`, OpenAI Agents `wrapTools`, `openclawHooks`, and `deepseekHarnessHooks` use it. The Vercel AI `wrapTools` and `issuer.wrap` throw `PolicyDeniedError`, which needs a receipt id, so a failed denial receipt there still rejects with the log's error.

## Agents over A2A

Exported from `@agent-custody/receipts` beside the gateway. They belong to the gateway, not the in-process issuer, and are listed here with the other exports; the behaviour is on the [gateway](./gateway#an-a2a-agent-as-an-upstream) page.

| export | signature | what it does |
| --- | --- | --- |
| `a2aUpstream` | `(name, cfg: A2aUpstreamConfig, { fetch?, env? }?)` → upstream client with `resolved(): Promise<ResolvedCard>` | a remote agent as an upstream: `<prefix>.send` delegates a task, `<prefix>.card` reads its card, and each other A2A method is a tool of its own (`<prefix>.get`, `<prefix>.cancel`, `<prefix>.push.set`, …) |
| `fetchAgentCard` | `(url, headers, fetch, timeoutMs, endpointOrigins?: string[]): Promise<ResolvedCard>` | fetches the card from a base URL or a card URL, and rejects one whose endpoint is on another origin than `url` and the ones listed; `ResolvedCard` is `{ card: AgentCard, cardUrl, endpoint, legacy }`, `legacy` true for a 0.3 card |
| `serveA2a` | `(host: GatewayHost, cfg: A2aUpstreamConfig, { port, host?, grant?, log?, allowedOrigins?, allowedHosts? }: A2aServerOptions): Promise<RunningA2aServer>` | the gateway as an A2A agent; `RunningA2aServer` is `{ url, close() }` |
| `textOf` | `(message) => string` | a message's text parts joined, what a policy reads as `context.args.text` |
| `A2A_CARD_PATH`, `A2A_RECEIPT_METADATA_KEY`, `A2A_STREAM_META_KEY` | `"/.well-known/agent-card.json"`, `"agent-custody/receipt"`, `"agent-custody/a2a-stream"` | the card path, the metadata key an answered task or message names its receipt under, and the `_meta` key a `.send` result carries a relayed stream's events under |

Types: `AgentCard`, `ResolvedCard`, `A2aServerOptions`, `RunningA2aServer`.

## Human approvals

Exported from `@agent-custody/receipts` for signing and verifying exact actions at the [gateway](./gateway#human-approvals). The SDK issuer does not enforce these gateway rules.

```ts
interface ApprovalBinding {
  principal: string;
  agent: string;
  tool: string;
  args: Record<string, unknown>;
  fields?: { amount?: string; currency?: string; beneficiary?: string };
}
type ApprovalVerifyResult =
  | { ok: true; approval: Approval; approverKeyids: string[] }
  | { ok: false; error: string };
```

| export | signature | behaviour |
| --- | --- | --- |
| `createApproval` | `(key: KeyPair, input: ApprovalBinding & { approvalId?: string; issuedAt?: string; expiresAt: string }): Envelope` | signs a v0.1 approval; defaults to a UUID id and current issuance time; requires expiry after issuance. The digest covers every JSON argument. Present action fields are copied by the configured top-level names; defaults are `amount`, `currency`, `beneficiary`. Amount is a safe integer in minor units; the other two are nonempty strings |
| `verifyApproval` | `(envelope: unknown, trusted: PublicKeyRef[], binding: ApprovalBinding, { at?: string, minApprovers?: 1 \| 2, maxLifetimeSeconds?: number }?): ApprovalVerifyResult` | checks the envelope/schema, distinct trusted signatures, complete binding, the lifetime cap when given (`expiresAt` minus `issuedAt`), and half-open validity window `[issuedAt, expiresAt)`; current time, one approver, and no cap by default. Returns a failure for untrusted input; does not consume |
| `verifyApprovalStatement` | `(envelope: unknown, trusted: PublicKeyRef[], minApprovers: 1 \| 2 = 1): ApprovalVerifyResult` | checks only the schema and distinct trusted signatures. Does not establish action binding or time validity; use `verifyApproval` at an enforcement boundary |
| `consumeApproval` | `(usedDir: string, approvalId: string, receiptId: string, at: string): void` | exclusively creates a persistent consumption marker before a side effect; throws on replay or storage failure; synchronizes the marker, `usedDir`, and the directories it creates, and opens no directory above them; does not undo a marker after later failures |
| `ApprovalSchema` | Zod schema | strict payload schema for `Approval`, with `version: "0.1"`, UUID `approvalId`, principal, agent, tool, `argsDigest`, optional action fields, `issuedAt`, `expiresAt` |
| `approvalConsumed` | `(usedDir: string, approvalId: string): boolean` | whether `consumeApproval` has burned that id in `usedDir` |
| `approvalRequestId` | `(binding: ApprovalBinding): string` | the [approval request](./gateway#approval-requests) id of an exact call: a SHA-256 digest, 64 hex characters, the same for the same principal, agent, tool, field mapping, and arguments |
| `readApprovalRequest`, `listApprovalRequests` | `(dir: string, requestId: string): ApprovalRequest \| undefined`, `(dir: string): ApprovalRequest[]` | one request, or every request oldest first; a file that is not a request is skipped, and so is one whose id or argument digest is not that of the call it holds |
| `approveApprovalRequest` | `(dir: string, requestId: string, key: KeyPair, { expiresAt: string, trusted: PublicKeyRef[], at?: string, maxLifetimeSeconds?: number }): ApprovalRequest` | signs a pending request's exact call, or countersigns its envelope with a different key, through `signApprovalRequest`'s checks; `status` becomes `"approved"` at the rule's number of distinct keys. Throws for a request that is not pending, a key that is not trusted or already signed, a file whose id does not match its call, or an envelope already there that does not verify and bind the call. A first signature that expired is dropped, and the signature starts a new approval |
| `approvalRequestPayload`, `signApprovalRequest` | `(dir, requestId, { expiresAt, trusted: PublicKeyRef[], at?, maxLifetimeSeconds? }): { payloadType, payload, pae, signedBy }`, `(dir, requestId, { payload, keyid, sig }, trusted: PublicKeyRef[], { at?, maxLifetimeSeconds? }?): ApprovalRequest` | for a signer elsewhere, as the console's browser signing is: the payload and the DSSE bytes to sign, always the statement built from the request's call, then a signature that is stored only if it verifies with a trusted key over that statement; a countersignature only beside a first signature that passes the same checks, and `approvalRequestPayload` throws for one that does not |
| `approvalRequestExpiresAt` | `(request: ApprovalRequest): string \| undefined` | the expiry in the signed payload a request carries |
| `approvalRequestSigners` | `(request: ApprovalRequest, trusted: PublicKeyRef[], at?: string): string[]` | the key ids whose signature verifies with a trusted key over the statement of the request's call; empty for a first signature that expired. The key ids in the file itself are not checked |
| `approvalStatement` | `(input: ApprovalBinding & { approvalId?, issuedAt?, expiresAt }): Approval` | the statement `createApproval` signs |
| `denyApprovalRequest` | `(dir: string, requestId: string, { reason?: string, at?: string }?): ApprovalRequest` | marks a pending request `"denied"` |
| `pickupApproval` | `(dir, usedDir, binding, requiredApprovers, receiptId, at, usable: (envelope) => { ok: true } \| { ok: false; error: string }, options?: { nonce?: boolean }): ApprovalPickup` | the gateway's side: an approved, unconsumed envelope that `usable` accepts, or the pending or denied request, opening a new one when there is none usable. With `nonce`, a pending request carries `nonce?`, the value that its round is derived from; the request file keeps it |
| `pickupChannelRound` | `(dir, binding, requiredApprovers, receiptId, at, over: (round) => string \| undefined): ChannelPickup` | the gateway's side for a rule answered in a channel, where no signature is evidence: a denied request as it is, a pending one with a nonce as it is, or a new pending request with a new nonce, which is a new round, when `over` gives a reason that the last round is over (used, expired, or asked in another channel) |
| `requestStatusShown` | `(usedDir, request): string` | the status to show for a request answered in a channel: `used` once the gateway has consumed its round, the file's status otherwise |
| `majorUnits` | `(amount: number, currency: string \| undefined): string` | an integer in minor units as the currency's major units, such as `2500` and `GBP` as `25.00`; the text of an IdP's binding message and of a channel's message |
| `argsInClear` | `(rule): Set<string> \| null` | the arguments that a capture rule keeps in clear: `null` when it keeps all of them, so that a channel's message may show the action digest |
| `APPROVAL_TYPE`, `APPROVAL_META_KEY` | `"application/vnd.agent-custody.approval+json"`, `"agent-custody/approval"` | signed payload type and caller `_meta` key |
| `APPROVAL_REQUEST_META_KEY` | `"agent-custody/approval-request"` | where a refusal names the request it opened |
| `approvalAction`, `approvalActionDigest` | `(binding: ApprovalBinding): { principal, agent, tool, argsDigest, amount?, currency?, beneficiary? }`, `(binding: ApprovalBinding): string` | the action an approval binds, and its digest with the type `IDP_ACTION_TYPE`, which an [approval through the IdP](/receipts/approvals#ask-through-the-enterprise-idp-openid-ciba) carries; throw as `createApproval` does for an amount that is not a safe integer or an empty currency or beneficiary |
| `createIdpClient` | `(settings: IdpSettings, clientSecret: string, { fetch?, signal? }?): { ask(approver: string, binding: ApprovalBinding): Promise<IdpAnswer> }` | the gateway's OpenID CIBA client in poll mode, with `client_secret_basic`: `ask` starts a backchannel request for `approver` with the action digest in `authorization_details` or `binding_message`, polls until the approver answers, the request expires, or `holdSeconds` pass, and answers `{ approved: true, token, keys }` (the ID token and the IdP's key set) or `{ approved: false, reason }`. The token verifies under the key set, answers this request (its `auth_req_id` claim, when present), and was issued no earlier than 60 seconds before it. At most `maxPending` asks (`DEFAULT_IDP_MAX_PENDING`, 5) are held at once; past it, `ask` refuses without asking. It never throws, and a reason never quotes the IdP; every fetch ends within the hold and reads at most 256 KiB; `signal` releases a held call. `verifyIdpApproval` checks the rest |
| `bindingMessage` | `(binding: ApprovalBinding): string` | the `binding_message` the client sends: the tool, the amount in the currency's major units and the currency, and the beneficiary when the call has them, then `#` and the first 8 hex digits of the action digest; at most `BINDING_MESSAGE_MAX` (64) characters of letters, digits, spaces, and `+-_.,:` |
| `verifyIdpToken` | `(token: unknown, keys: IdpKey[], { issuer, clientId }): IdpTokenCheck` | checks an ID token's signature under one of the IdP's keys (RS256 with an RSA key of at least 2048 bits and exponent 65537, or ES256 over P-256; no `crit`; a key's `use` and `key_ops` must allow it), its issuer, its audience (and `azp` with several), its subject, and its `iat` and `exp`; answers `{ ok: true, claims, kid?, tokenId, issuedAt, expiresAt }` or `{ ok: false, error }`. `tokenId` is the SHA-256 of the signed part, the id `consumeApproval` takes; the window starts 60 seconds (`IDP_CLOCK_SKEW_SECONDS`) before `iat` |
| `verifyIdpApproval` | `(record: IdpApprovalRecord \| undefined, keys: IdpKey[], binding: ApprovalBinding, at: string)` | the gateway's check of an approval through the IdP, with the shape of `verifyApproval`'s answer: the token verifies, its subject is the record's `subject` when it has one, the record is for this action, the token names no other and, under `authorization_details`, carries it, the approver is not the caller, and `at` is inside the token's window |
| `idpTokenBinding`, `approverIsCaller` | `(claims, actionDigest): "carried" \| "absent" \| "other"`, `(approver, subject, { principal, agent }): boolean` | whether the token's own `authorization_details` carry the action digest; whether whom the gateway asked, or the token's subject, is the call's principal or agent (case ignored) |
| `channelRound`, `channelMessage`, `slackSignature`, `verifyChannelApproval` | `(requestId, nonce): string`, `(view: MessageView): ChannelMessage`, `(secret, timestamp, body): string`, `(record, round, minApprovers, at)` | approvals asked in a channel: the round tag that a message links by (a SHA-256 of the request id and the request's nonce), the message for a vendor (only values that the capture rule keeps in clear), Slack's `v0` request signature, and the gateway's check of an answer. `serveApprovalReceiver(cfg, { port?, host?, env?, fetch? }): Promise<ApprovalReceiver>` serves `POST /slack/actions` and `GET /health` for Slack's button presses |

Types: `Approval`, `ApprovalBinding`, `ApprovalRecord`, `ApprovalVerifyResult`, `ApprovalRequest`, `ApprovalPickup`, `ChannelApprovalRecord`, `ChannelVia`, `ApprovalReceiver`, `ChannelMessage`, `MessageView`, `ChannelPickup`, `IdpApprovalRecord`, `IdpKey`, `IdpSettings`, `IdpAnswer`, `IdpTokenCheck`. `ApprovalRecord` is the gateway's observed check, embedded in receipts and pre-commit authorizations; it carries the envelope when its statement has a trusted signature and valid schema, threshold, optional field mapping, times, status, optional reason and signer keyids. An approval through the IdP carries `idp` instead of the envelope: `{ attestedBy: "idp-key", issuer, clientId, approver, subject?, binding, actionDigest, token? }`, with an empty `approverKeyids`.

For two approvers, `dsseCountersign(createApproval(firstKey, action), secondKey)` adds a signature to the same payload. Distinct trusted keyids count once each; distinct human identities are an operational assumption. Keep private keys with the people reviewing the complete action. [Tutorial 28](/receipts/tutorials) runs the gateway, refusals, two signatures, consumption and offline verification.

## Private evidence

Exported from `@agent-custody/receipts`. `createIssuer(key, receiptsDir, log, { capture: { rules, key } })` applies the rule to every statement it signs (`issue(predicate, ctx?, retainPrepared?)`, `authorize(predicate, ctx?)`), which is how the gateway and `createSdkIssuer` get it, and the verifier uses `restorePaths` to put the values back; the behaviour is on the [gateway](./gateway#private-evidence) and [verify](./verify#reveal) pages.

The optional synchronous `retainPrepared(candidate): PreparedReceipt` callback durably chooses the signed view before a log append. `PreparedReceipt` contains `{ envelope, view: { predicate, salts } }`; it is private recovery data, including commitment salts, and must never be exported or handed to a verifier. Returning the stored winner lets restarted/concurrent reconciliation attempts append identical bytes and retain the same salts. The issuer checks its signature, statement and receipt id before appending. Ordinary callers omit this callback.

| export | signature | what it does |
| --- | --- | --- |
| `privateView` | `(predicate, rule: CaptureRule \| undefined, key?: Buffer, ctx?: CaptureContext) => { predicate, salts }` | the statement a receipt carries under a rule: every non-structural value withheld as the rule says, the digests salted from the field salts, the `capture` note set; and the salts by `pathKey`, which the issuer keeps in `receipts/salts/<id>.json` and never signs. The predicate itself and no salts under a clear rule. `ctx.clearFactArgs` names the fact arguments that may stay in clear, `ctx.factResults` the lookup results behind the fact digests |
| `restorePaths` | `(predicate, note: CaptureNote \| undefined, disclosed?, key?: Buffer) => Restoration` | the statement with every restorable path put back: `{ predicate, restored: Map<pathKey, "disclosed" \| "decrypted">, salts: Map<pathKey, string>, missing: Path[], problems: { path, error }[] }`; a path the note names that holds no commitment, a disclosed value without its salt, or a disclosure that contradicts a commitment, is a problem, never a throw. `digestSaltFor(restoration, note, prefix)` is the salt of the digest over a part once its values are back |
| `withhold` | `(value, key?: Buffer) => { commitment, salt }` | a commitment over a random salt and the canonical value, and the salt, which the receipt never carries; with a key, the value and the salt under AES-256-GCM inside the commitment |
| `checkCommitment` | `(c: Commitment, value, salt) => boolean` | true when `value` under `salt` is what the commitment was made over |
| `reveal` | `(c: Commitment, key: Buffer) => { value, salt }` | the value and the salt behind an encrypted commitment, checked against it; throws for a `withheld` commitment or a key that is not the one it was encrypted under |
| `isCommitment`, `isDisclosed`, `digestSalt` | `(v) => boolean`, `(v) => boolean`, `(salts: string[]) => string \| undefined` | whether a value is a well-formed commitment; whether it is a disclosed value `{ $custody: "disclosed", salt, value? }`; the salt of a digest over values with these salts, none when there are none |
| `ruleMode`, `ruleFor` | `(rule) => CaptureMode`, `(capture: CaptureConfig \| undefined, tool) => CaptureRule \| undefined` | the one mode a rule withholds in (`encrypted` when any side is, `digest` when any side is private, else `clear`); the tool's rule, or the `"*"` rule |
| `REST` | `"$rest"` | the slot in a captured side's view that holds the commitment over every field not kept in clear |
| `getAt`, `setAt`, `pathKey`, `pathText`, `under` | `(root, path: Path)`, `(root, path, value) => root'`, `(path) => string`, `(path) => string`, `(path, prefix) => boolean` | own-property reads and copying writes at a path (a field named `__proto__` stays a field); a path as a map key, as text, and whether it lies under a prefix |
| `captureKeyFrom`, `captureKeyId` | `(text) => Buffer`, `(key) => string` | the 32-byte key from its hex or base64 form; the sha256 of a key, which an encrypted commitment carries as `keyid` |

Types: `CaptureMode`, `CaptureSide`, `CaptureRule`, `CaptureConfig`, `CaptureNote` (`{ mode, withheld: Path[] }`), `Path`, `CaptureContext`, `PrivateView`, `Restoration`, `How`, `Withheld`, `Encrypted`, `Commitment`, `Disclosed`.

## The log client

`httpLog(url, { token?, hashOnly?, retries? = 3, timeoutMs? = 10000, fetch? })` is what the gateway and SDK use for a remote log: `POST <url>append` with `{ leaf }` or `{ leafHash }`, retrying 429 and 5xx with backoff and honouring `Retry-After`. A 400, 413, or 422 throws `LogRefused`, with the HTTP `status`: the log read the receipt and refused it, so an outbox flush sets that receipt aside and goes on; every other failure is a plain `Error`. A `LogSink` of your own throws `LogRefused` for the same case. `fileLog(path, key)` is the local one. Both are `LogSink`s: `append(leaf): Promise<{ inclusion, treeHead }>`. `openLog(config, key)` picks from a config.

`takeLock(lockFile, staleMs)` takes the lock file that the local log, prune, the outbox, the witness state, the revocation list, and the memory ledger's JSONL store take: an exclusive create that records an owner token, the process id, the start time of the process, the host name and, on Linux, the PID namespace and the boot id. It returns the release, or `undefined` while a live process holds the lock. It does not wait. It takes over at once a lock whose owner in this PID space (this host and, on Linux, the same PID namespace and boot) is gone, and never the lock of a live process there that recorded its start time. The lock of an owner in another PID space (another machine, or another container even with the same host name), or of an owner that recorded no start time, it takes over once nobody has touched the file for `staleMs`. The release removes the file only while it holds this call's token.

## Verifying in code

```ts
import { verifyBundle, formatReport, loadPublicKey } from "@agent-custody/receipts";
const r = verifyBundle(bundle, { issuerKeys: [loadPublicKey("keys/app.pub")], principalKeys: [] });
r.ok; r.checks;                                                // [{ name, ok, detail? }]
console.log(formatReport(r));
```

Every option and check is on the [verify](./verify) page.

## Keys

`generateKeyPair(): KeyPair`, `writeKeyPair(kp, dir, name)` → `{ keyFile, pubFile }`, `loadPrivateKey(path)`, `loadPublicKey(path): PublicKeyRef` (`{ publicKey, keyid }`), `publicKeyFromPem(pem)` (which refuses an Ed25519 key whose signatures anyone could forge), `publicKeyToPem(publicKey)`, `weakEd25519Fault(raw32)` (why 32 raw Ed25519 key bytes must not be trusted: a point of small order, off the curve, or not canonically encoded; or null). Keys are Ed25519; a keyid is the SHA-256 of the SPKI DER. `dsseSign(payloadType, payload, keyPair): Envelope`, `dsseCountersign(envelope, keyPair): Envelope`, and `dsseVerify(envelope, trustedKeys)` are the primitives every signed artefact uses; `dsseVerify` answers `malformed envelope` for one whose fields are not strings where the format says so, rather than throwing. `pae(payloadType, payload): Buffer` returns the DSSE pre-authentication encoding that a signature covers, for a signer that holds its key elsewhere, such as the console page signing in the browser.

## Design tokens

`DESIGN_CSS` is a string of CSS: the colour, type, spacing, and radius tokens of agent-custody, light and dark, and the shared button, select, card, dialog, and heading styles. The portal, the log admin, the gateway console, and the review page of `@agent-custody/state` put it in their own `<style>` element, so a page with `default-src 'none'` makes no outside request. Dark mode follows the system, or `data-theme="dark"` or `"light"` on `<html>`.

| token | use |
| --- | --- |
| `--bg`, `--panel`, `--soft` | page background, cards and panels, hover fill |
| `--line`, `--line-strong` | dividers, control borders |
| `--ink`, `--ink2`, `--ink3` | text, secondary text, quiet text (all 4.5:1 or more on `--panel`) |
| `--accent`, `--accent-hover`, `--accent-active`, `--accent-ink`, `--accent-bg` | the amber action colour, its states, the text on it, a soft fill |
| `--ok`, `--warn`, `--bad` and `--ok-bg`, `--warn-bg`, `--bad-bg` | status text and fills |
| `--font`, `--mono` | Inter where the machine has it, else the system font; monospace for code and ids |
| `--text-xs` to `--text-3xl` | 12, 14, 16, 18, 24, 32, 44 px |
| `--space-1` to `--space-8` | 4, 8, 12, 16, 24, 32, 48, 64 px |
| `--radius-sm`, `--radius-md`, `--radius-full` | controls, cards and dialogs, pills |
