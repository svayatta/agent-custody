# The gateway

> Every field, route, and flag. How it works and when to use it is in [the guide](/receipts/usage).

A separate process between the agent and its tools. The agent connects to it as an MCP server and sees only the tools its grant names; the gateway checks the grant, fetches the facts the policy needs, evaluates the policy, forwards or refuses the call, and issues a signed receipt whose hash goes to the log. For tools named in `precommit`, the authorization is logged before the call is forwarded. Tools named in `approvals` also require short-lived human signatures over the exact action.

## The config file

`gateway.json`, paths relative to the file. Loaded with `loadConfig(path)`. A key that the schema does not know, at any depth, is refused before the gateway starts: the error names its path and the known key nearest to it. Every loader throws an `Error` with one line, `<file> is not a valid config: <path>: <problem>; …`, and `configIssues(error.issues)` makes the same lines from a failed `safeParse` of any config schema.

```json
{
  "identity": { "keyFile": "keys/gateway.key" },
  "upstream": { "command": "node", "args": ["memory-server.js"], "env": { "TOKEN": "..." } },
  "grantFile": "grant.json",
  "trustedPrincipalKeys": ["keys/principal.pub"],
  "policyFile": "policy.cedar",
  "facts": [
    { "name": "customer", "tool": "customer.lookup", "args": { "customer_id": "$args.customer_id" }, "forTools": ["stripe.refund"], "optional": false }
  ],
  "precommit": ["stripe.refund"],
  "receiptsDir": "receipts",
  "logFile": "log.jsonl",
  "otel": { "url": "http://localhost:4318", "headersEnv": { "x-api-key": "OTEL_KEY" }, "serviceName": "support-agents" },
  "splunk": { "url": "https://splunk.example.com:8088", "tokenEnv": "HEC_TOKEN", "index": "agents" }
}
```

| field | type | meaning |
| --- | --- | --- |
| `version` | `1`, *optional* | the version of the config format. A config without it is version 1. This release reads version 1 only. It refuses any other at start, and names it before any other problem: `version: this release reads config version 1, not 2`. A later release that renames or removes a key will read a new version |
| `identity.keyFile` | path | the gateway's Ed25519 private key; signs every receipt. From `agent-custody keygen` |
| `upstream` | one of four shapes | `{ command, args?, env? }` spawns an MCP server over stdio; `{ url, tokenEnv? }` connects to an MCP server over Streamable HTTP with a bearer token from the environment, or `{ url, credential, tools }` for one that takes each caller's own credential, with its tools declared; `{ rest: {...} }` describes a plain HTTP API as tools; `{ a2a: {...} }` is another agent reached over the A2A protocol, both below |
| `upstreams` | array of the above, each with `name` | several upstreams behind one gateway; each tool name must belong to exactly one, checked at startup. Exactly one of `upstream` or `upstreams` |
| `grantFile` | path, *optional* | the signed delegation the stdio gateway serves. Not needed over HTTP, where each connection presents its own |
| `trustedPrincipalKeys` | paths | public keys of principals whose grants are accepted; matched by keyid |
| `allowedOrigins` | array of origins, *optional* | over HTTP, the origins of the browser pages the gateway serves, such as `https://app.example.com`: `http` or `https`, a host, and a port when it is not the default, with no path. A client whose `Origin` is of another scheme, such as a browser extension, cannot be allowed. A request whose `Origin` header names any other origin gets `403`. Unset or empty, every request with an `Origin` gets `403`. A request without `Origin` is served. [Origin and Host](#origin-and-host) |
| `allowedHosts` | array of `host` or `host:port`, *optional* | over HTTP, the `Host` values the gateway serves, such as `gateway.example.com`, with no scheme, path, wildcard, or space. Set, it is enforced on any bind. Unset, the `Host` is checked only on a loopback bind. Not empty when set. [Origin and Host](#origin-and-host) |
| `oauth` | object, *optional* | accept a JWT access token (RFC 9068) in place of a grant over HTTP: `issuer` (an https URL, or http to a loopback address), `audience` (this gateway's resource identifier, which a token's `aud` must include), `resource` (default `audience`, which must then be such a URL: this gateway's URL as an RFC 9728 protected resource, an https URL, or http to a loopback address, with no credentials, query, or fragment, in normal form, as `new URL` writes it or without the trailing slash when it has no path; the metadata names it, and its address and the 401 challenge are made from it), `algorithms` (default `["RS256"]`; any of RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA), `clockSkewSeconds` (default 60, at most 300), `timeoutMs` (default 3000, for each read of the metadata or the keys), `cacheSeconds` (default 300, at most 3600), `scopePrefix` (default `""`; the start of a scope that names a tool, `tools:` recommended). The keys come from the issuer's RFC 8414 metadata, or else its OpenID discovery document. See [an OAuth access token instead of a grant](/receipts/configuration#an-oauth-access-token-instead-of-a-grant) |
| `vault` | object, *optional* | where each user's own credential for an upstream is kept, encrypted, for the upstreams with `credential.vault`: `dir` (relative to the config file, kept apart from `receiptsDir`), `keyEnv` (the name of the variable that holds the 32-byte key, as 64 hex characters or base64), and `previousKeyEnvs` (earlier keys, to open entries written under them). [Configuration](/receipts/configuration#a-credential-per-user-kept-in-the-vault) |
| `policyFile` | path | the policy: Cedar, or Rego when the path ends in `.rego` ([Rego](/receipts/policies#rego)); its SHA-256 is in every receipt. A Rego file is compiled with the `opa` binary on `PATH` when it loads, and a gateway whose Rego file does not compile does not start. A changed Rego file is compiled on the first call after the change, synchronously: the whole gateway waits for `opa build`, typically a few hundred milliseconds, `/health` included. The compile has no deadline, so an `opa` that hangs stalls the gateway until it exits or the process is killed. A changed file that does not compile is compiled once, not again until it changes. Re-read whenever the file changes (and on each call while it is under two seconds old) and applied from the next call, with no restart; a changed file that does not parse or cannot be read is refused and the policy in force stays. Each change and refusal is appended to `<receiptsDir>/policy-reloads.jsonl` with both digests |
| `opa` | object | instead of `policyFile`: an OPA server that decides each call. `url`; `decision`, the package path under `/v1/data` (default `agentcustody`); `tokenEnv`, a variable holding a bearer token; `timeoutMs` (default 2000), after which the call is denied. The URL must be `https`, or `http` on a loopback address, and a redirect is refused. The receipt's `policyDigest` is the sha256 of the decision URL and the bundle revisions the server reports, each new one recorded in `<receiptsDir>/policy-reloads.jsonl` as `opa-provenance`; a call the server did not answer carries the URL's unanswered digest, recorded with `bundles: null`. The gateway does not start when the server cannot be reached or does not define the package. Exactly one of `policyFile`, `opa`, and `authzen` |
| `authzen` | object | instead of `policyFile`: a decision service that implements the OpenID AuthZEN Authorization API 1.0 ([an AuthZEN service](/receipts/policies#an-authzen-decision-service)). `url`, the access evaluation endpoint itself; `tokenEnv`, a variable holding a bearer token; `timeoutMs` (default 2000), for the whole exchange, after which the call is denied; `keyFile`, the service's public key. For each agent of the call the gateway posts the subject (`{ type: "agent", id, properties: { principal } }`), the action and the resource (the tool), and the context (`args`, `facts`, `grant`, and `rate` with `rateLimits`), with the receipt id as `X-Request-ID`. Only a 200 answer whose `decision` is `true` allows the call: an error, a timeout, a redirect, or a malformed answer is a deny. The receipt's `policyDigest` is the sha256 of `url`, and `policy.authzen` records `url`, `requestDigest` (the sha256 of the body sent), and the `answer`. With `keyFile`, only an answer the service signed for this receipt and tool counts, and the decision is `attested`. The arguments, facts, and grant go to the service in clear: a capture rule hides them in the receipt, not from the service. The answer, free text included, goes into the receipt, in clear under the default capture rule. With a delegation chain, every agent is asked under the one receipt id, and the receipt records one exchange: the last agent's for an allow, or else the first refused or unanswered agent's. The URL must be `https`, or `http` on a loopback address, with no user name, password, or query string. The service is not asked at start. `verify` and `policy simulate` take the service's key as `--policy-key`, and the console reads `keyFile`. `export`, `completeness`, the GitHub Action, and in the state package `review` with its case files, `explain`, and `pack --verify` take none, so they report an attested decision as failing `policy signature (policy key)` ([commands that take no policy key](/receipts/policies#an-authzen-decision-service)). Exactly one of `policyFile`, `opa`, and `authzen` |
| `facts` | array | lookups the gateway makes itself before deciding: `name` under `context.facts`, the upstream `tool` to call, `args` templates where `"$args.<key>"` copies the agent's argument, `forTools` the intercepted tools that trigger it, `optional` skips the lookup when the template's argument is absent |
| `precommit` | array of tool names or `["*"]` | consequential tools: the authorization is logged before the call is forwarded, and the call is withheld if the log will not take it or answers with a head or proof that does not verify |
| `requirePrecommit` | boolean, *optional* | with a remote `log`, refuse to start when `precommit` is empty; without it the gateway prints a warning |
| `strict` | boolean, *optional* | strict mode: every tool is precommitted, as with `precommit: ["*"]`, so no call is forwarded before its authorization is in the log, in observe mode too; the log must be remote, `hashOnly`, and pinned with `keys`, or the gateway does not start; no receipt goes to the outbox, so a receipt the log refuses after the forward is not kept, the call returns an error, and the authorization in the log stands; receipts left in the outbox from before are appended once at start, with no 30-second retry. Every receipt and authorization carries `issuer.strict: true`, which `verify --require-strict` requires. A fact lookup and a `reconcile` read are the gateway's own reads and still go out before any log entry |
| `approvals` | `{ trustedKeys?: path[], usedDir: path, maxLifetimeSeconds?: number, requests?: { dir: path }, idp?: { issuer, backchannelEndpoint, tokenEndpoint, jwksUri, clientId, clientSecretEnv, binding: "authorization_details" \| "binding_message", authorizationDetailsType?, holdSeconds?, maxPending? }, channels?: { consoleUrl, expiresSeconds?, slack?: { tokenEnv, signingSecretEnv?, teamId?, apiUrl?, timeoutMs? }, jira?: { url, user?, tokenEnv, timeoutMs? }, servicenow?: { url, user, passwordEnv, table, timeoutMs? } }, tools: [{ tool, minApprovers?: 1 \| 2, fields?: { amount?, currency?, beneficiary? }, idp?: { approver, subject? }, channel?: { mode?: "link" \| "answer", slack?: { to, approvers? }, jira?: { serviceDeskId, requestTypeId, approvers?, approversField? }, servicenow?: { approvers? } } }] }`, *optional* | exact-action human approval rules; nonempty tools, unique tool names, and a nonempty trust list while a rule takes signed approvals; paths resolve relative to this file. A rule with `idp` holds a call that the grant and the policy allow, asks `approver` through the IdP by OpenID CIBA, and takes the IdP's signed ID token as the approval; with `subject`, only a token whose `sub` is that subject. One approver, no capture rule that withholds for that tool or `*`, the client secret from the variable `clientSecretEnv` names, endpoints over `https` (or `http` to localhost), `holdSeconds` 50 by default and 600 at most, and at most `maxPending` calls held at once, 5 by default and 100 at most. Under `binding: "authorization_details"` the ID token must carry the action digest in its claims; under `"binding_message"` the approver reads a summary of at most 64 characters with the digest's first 8 hex digits. See [approvals through the IdP](/receipts/approvals#ask-through-the-enterprise-idp-openid-ciba). A rule with `channel` (exactly one vendor, and `requests`, and not `idp`) asks the approvers in Slack, Jira, or ServiceNow once for each round of a request, after the grant, the rate limits, and the policy allow the call. In `link` mode (the default) the message links to the console and the approver signs there. In `answer` mode the listed people answer in the vendor, `minApprovers` of them must, no trusted key is needed, and the receipt records `approval.channel`, which the gateway observed. Tokens and secrets come from the variables that `tokenEnv`, `signingSecretEnv`, and `passwordEnv` name. `expiresSeconds` is at most `maxLifetimeSeconds`. See [approvals in Slack, Jira, or ServiceNow](/receipts/approvals#ask-in-slack-jira-or-servicenow). Defaults to one trusted signer and a lifetime cap of 3600 seconds (`maxLifetimeSeconds`, a positive integer: the gateway refuses an approval whose `expiresAt` minus `issuedAt` is longer). `"*"` covers all agent calls, an exact rule takes precedence. `requests.dir` turns on approval requests: [below](#approval-requests) |
| `operations` | `{ database, budgets, tools }`, *optional* | durable financial operations: stable ids, provider keys, atomic daily reservations and reconciliation; configured tools always precommit, including observe mode. [Below](#financial-operations) |
| `rateLimits` | `{ agent?: { burst?, minute?, day? }, tools?: { <tool or "*">: { burst?, minute?, day? } } }`, *optional* | counts each agent's calls and each tool's calls over the last 10 seconds (`burst`), 60 seconds (`minute`), and 24 hours (`day`), and gives the counts to the policy as `context.rate`. A limit is the most calls a window allows, this call included, a positive integer; each limit names at least one window. A call that would pass a limit is refused before the policy runs, in observe mode too. `"*"` limits each tool that has no entry of its own. `{}` counts calls and refuses none. A tool name that no upstream offers stops the gateway at start. [Below](#rate-limits) |
| `testedBuilds` | `{ tools, evaluatorKeys, dir }`, *optional* | tools that only a tested build of an agent may call, in observe mode too; `"*"` covers every tool. The grant names the build's fingerprint, `dir` holds the signed test results, read on every call, and `evaluatorKeys` are the public keys trusted to sign them. A tool name that no upstream offers stops the gateway at start. [Tested builds](/receipts/tested-builds) |
| `toolPins` | path, *optional* | the tool definitions that a person reviewed, written by `agent-custody tools pin`. A tool that an MCP server or an A2A agent lists and that is new or changed is not offered, and a call to it is denied, in observe mode too. Read at start; a missing or damaged file stops the gateway. Without it, the gateway only warns about what it finds in a definition. [Tool checks](/receipts/tool-checks) |
| `revokedGrants` | path, *optional* | a JSON array of grant digests (sha256 over the grant's signed payload), re-read whenever the file changes and checked on every call against every link of the grant's chain; `agent-custody revoke` appends to it. A file that cannot be read denies every call |
| `capture` | map of tool name or `"*"` to `{ args?, result?, facts? }`, *optional* | private evidence: what the receipt file carries of each tool's arguments, result, and facts. Each side is `{ "mode": "clear" \| "digest" \| "encrypted", "clear"?: [fields] }`: `clear` records the value (the default); `digest` withholds every top-level field not listed in `clear` and leaves a salted sha256 commitment in its place; `encrypted` does the same and carries the value encrypted under the capture key. Digests and signatures are always over the whole call, and the policy decides on the real values. [Below](#private-evidence) |
| `captureKeyEnv` | environment variable name, *optional* | the 32-byte key (64 hex characters or base64) that encrypts withheld fields in mode `encrypted`, read at startup and never from the file; a rule in mode `encrypted` without it fails at startup |
| `resultPolicy` | map of tool name to `{ redact?: string[] }`, *optional* | a decision on the result: for each tool named, the policy decides again on the upstream's answer before the agent gets it. On a deny the agent gets an error; with `redact`, the agent gets the result without the fields at those dot paths, when the policy allows what is left. A name no upstream offers stops the gateway at start, there is no `"*"`, and a [financial operation](#financial-operations) tool is refused. Not with `authzen`: the gateway does not start, since an AuthZEN service is asked about the call and not about its result. [Below](#a-decision-on-the-result) |
| `contentChecks` | `{ enabled?, maxChars?, engine? }`, *optional* | [content checks](#content-checks): the gateway reads each call's arguments, and the result of each tool in `resultPolicy`, for secrets, personal data, and instructions aimed at the model, and gives what it finds to the policy as facts. **On unless `enabled` is `false`.** `maxChars`: the most characters of one call or result that are read (default 262144). `engine`: an outside engine in place of the built-in rule set, [below](#content-checks). A fact named `argsFindings` or `resultFindings` is refused |
| `mode` | `"enforce"` (default) or `"observe"` | observe records Cedar decisions with `enforced: false` and forwards calls despite Cedar denial; authorization log failure is printed instead of withholding. Grants and configured human approvals remain enforced, including fresh checks before forwarding, and so do rate limits. The way to run a new policy against real traffic before turning it on |
| `receiptsDir` | path | one `<receiptId>.json` per receipt, and `<receiptId>.authorization.json` for pre-committed calls |
| `logFile` | path | a local Merkle log, one leaf per line. Exactly one of `logFile` or `log` |
| `log` | `{ url, tokenEnv?, hashOnly?, timeoutMs?, keys?, logId? }` | a remote log: the tenant's append URL, the bearer token's environment variable, `hashOnly: true` to send only the leaf hash (use it for any log run by someone else), how long one append may take (default 10000 ms), the log's public key files to pin (without them its key document is fetched from the log once and pinned; required when `precommit` is not empty), and the id its tree heads must carry. Every append's answer is verified against them before a pre-committed call is forwarded |
| `otel` | *optional* | OpenTelemetry export, one span per receipt, after the receipt, never on its path |
| `splunk` | *optional* | Splunk HTTP Event Collector export, one event per receipt, the token from the environment |

### Human approvals

```json
{ "approvals": {
  "trustedKeys": ["keys/approver.pub", "keys/second-approver.pub"],
  "usedDir": "approvals-used",
  "maxLifetimeSeconds": 900,
  "tools": [{ "tool": "stripe.refund", "minApprovers": 2, "fields": { "beneficiary": "customer_id" } }]
} }
```

`Gateway.handleCall` and MCP `tools/call` take a DSSE envelope in `_meta["agent-custody/approval"]`, made with [`createApproval`](./sdk-typescript#human-approvals). This key is removed before forwarding. The signed payload binds the grant's principal and agent, tool name, full argument digest, optional amount/currency/beneficiary, and validity window. Action field names default to `amount`, `currency`, and `beneficiary`; `fields` maps each to a top-level argument name. Amounts must be safe integers in minor units. Extra arguments also affect the digest.

`minApprovers: 2` counts two distinct trusted keys. The operator assigns keys to distinct people; the signatures do not prove that two keys belong to different humans. An exact rule for a configured fact-lookup tool is rejected at startup. The wildcard protects agent calls and leaves internal fact lookups unchanged.

The first check runs before facts and Cedar; failures issue denial receipts even in observe mode. A rule with `channel` is the exception in one respect: the refusal for a call with no approval yet comes after the policy allows the call, so that nobody is asked about a call the policy denies (below). A valid approval does not override grants or Cedar. After awaited facts and any pre-commit append, a fresh check and exclusive consumption happen immediately before forwarding; expiry or a concurrent use then withholds the call. The receipt records `approval: { envelope?, idp?, channel?, requiredApprovers, fields?, checkedAt, status, reason?, approverKeyids, consumedAt?, provenance: "observed" }`. `status` is `"approved"` or `"denied"`; a malformed or untrusted approval statement is not embedded, and only individually verified trusted signatures are retained. Pre-commit authorizations include the initial approval record; the final receipt adds the consumption result.

`usedDir` must persist across restarts and be shared by every gateway accepting these approvals, on a filesystem with consistent exclusive creation. The gateway synchronizes the record, `usedDir`, and the directories it creates for it, and opens no directory above them. A consumed id stays burned after crashes, log failures, or unknown upstream outcomes. Do not remove records while the approvals can remain valid. No automatic pruning or outcome reconciliation is supplied. An offline verifier checks approval signatures and action binding with separately trusted [`approvalKeys`](./verify#verify); it cannot establish global single use.

Under a private capture rule the receipt withholds `approval.envelope` and `approval.reason` as commitments, because the envelope carries the action fields and an unsalted full-argument digest that would disclose private values or confirm guesses. The status, times, and signer key ids stay in clear. Verifying the signatures and the full binding needs the capture key or a disclosure. When nothing under `request.args` is withheld for the call, an approved envelope stays in clear. The [approval guide](/receipts/approvals) covers the complete workflow and privacy boundary.


### Approval requests

With `approvals.requests.dir`, a protected call that arrives with no approval in `_meta`, under a grant that covers the tool, also writes `<dir>/<requestId>.json` (mode `0600`, directory `0700`). It holds `{ version: "0.1", requestId, createdAt, binding: { principal, agent, tool, args, fields? }, argsDigest, requiredApprovers, receiptId, status: "pending" | "approved" | "denied", envelope?, nonce?, decidedAt?, reason? }`. `requestId` is the SHA-256, 64 hex characters, over the principal, agent, tool, field mapping, and argument digest, so one exact call has one request. A file whose `requestId` or `argsDigest` is not that of its `binding` is not a request. The refusal's text names the request, and its `_meta["agent-custody/approval-request"]` is `{ requestId, status }`. The receipt is the same denial receipt as without requests, with that text as its policy error.

The same call sent again with no approval in `_meta` takes `envelope` from an `approved` request and checks it as if the agent had sent it. If the envelope is consumed, or does not verify and bind this call, a new pending request replaces it, and the refusal says why. The same happens to a `pending` request whose first signature expired before the second approver signed. A `denied` request keeps that call refused until the file is removed; the refusal says it was denied and does not repeat the file's `reason`. Approvers use [`agent-custody approvals`](./cli). A request that cannot be written is logged to stderr, and the call is refused as without requests.

### A REST API as an upstream

```json
{ "rest": {
  "baseUrl": "https://api.example.com",
  "headerEnv": { "authorization": "PAYMENTS_BEARER" },
  "headers": { "accept": "application/json" },
  "timeoutMs": 30000,
  "tools": [
    { "name": "customer.lookup", "method": "GET", "path": "/customers/{customer_id}", "inputSchema": { "type": "object", "properties": { "customer_id": { "type": "string" } }, "required": ["customer_id"] } },
    { "name": "stripe.refund", "method": "POST", "path": "/refunds", "body": "json", "description": "Refund a customer" }
  ]
} }
```

`{name}` segments in `path` are filled from the call's arguments; the remaining arguments go to the query string on GET and DELETE and to a JSON body otherwise, or `query` names the ones for the query and `body: "none"` sends no body; `body: "form"` sends `application/x-www-form-urlencoded` instead, nesting objects and arrays as `a[b]` and `a[0]` and leaving out nulls, which is what Stripe's v1 API reads. An argument fills its `{name}` in the path and nothing else. The gateway reads an argument for a path parameter as NFKC text, and it percent-decodes that text until the text does not change (a `%` that is no escape is plain text; an argument that still changes after four passes is refused, and so is an argument with an escape that is not UTF-8). The gateway refuses the argument when that text, before or after a decode, holds `/`, `\`, `;`, or a character of Unicode category C (control, format, surrogate, private use, unassigned), or when that text without white space is empty, `.`, or `..`. An id that holds `/` or `;` cannot fill a path parameter. The gateway also refuses an argument for a `{name}` that is not well-formed Unicode text, in the path and after the `?`. The gateway also refuses a request that does not have the origin of `baseUrl`, the segment count of the template, the literal segments of the template, and a non-empty segment for each parameter. A `{name}` after the `?` of a template takes any text. A refused request is not sent: the call is `withheld` with the reason in the receipt, a lookup that is refused denies its call, and a financial operation closes as `failed` and holds no budget. `buildRequest` throws `RestRequestRefused` for each refusal. The response body is the tool result, JSON kept as JSON; a non-2xx status is a failed execution with the API's answer in the receipt.

With `credential`, a REST upstream, an MCP server over HTTP (`url`, with its `tools` declared in the config, since the gateway cannot list them at startup, when there is no caller, and no `tokenEnv`), or an A2A upstream is sent each caller's own token in place of a shared one:

```json
"credential": { "exchange": { "audience": "https://crm.example.com/api", "scope": "crm.read", "clientId": "agent-gateway", "clientSecretEnv": "CRM_EXCHANGE_SECRET", "timeoutMs": 3000 } }
```

For a session opened with an access token, the gateway exchanges that token (OAuth 2.0 Token Exchange, RFC 8693) at the token endpoint that the `oauth` issuer's metadata names (https, unless the issuer is http on loopback), as client `clientId` with the secret in `clientSecretEnv` over HTTP Basic, for an access token whose audience is `audience`, and sends it as `Authorization: Bearer`. `scope` is optional and `timeoutMs` defaults to 3000. The config needs `oauth`, and `headers` and `headerEnv` cannot set `Authorization`. The exchange follows no redirect, reads at most 64 KiB, and fails on anything but a 200 with a bearer access token of the type asked for; then nothing is sent, and the call is `withheld` (a lookup is denied) with the reason in the receipt. A call under a grant has no token to exchange and is refused the same way. A fact lookup on such an upstream exchanges before the policy decides, so a call the policy denies can still have exchanged a token. A call that its grant, its scopes, or a rate limit refuses exchanges nothing; a hold for an approval through the IdP comes before the call's own exchange; a fact, an AuthZEN service, and a decision on the result read the answer with an echoed token withheld; and a failed exchange is a refused call, never an OAuth challenge. The session keeps each exchanged token for its upstream until 30 seconds before it, or the caller's token, expires, and `close()` drops them. An answer from the upstream that repeats the exchanged token has each copy replaced with `[credential withheld]`: the token as it is, or with its `+`, `/`, and `=` written as JSON escapes (`\/`, `\u002B`), percent-encoded in upper or lower case, or as HTML entities (decimal, hex, or named); another transform, such as base64, is not caught. An operation's reconciliation tool cannot be on such an upstream. For an MCP server, each gateway session opens its own MCP session with the server on its first call to it, with the token in `Authorization` on every request; it opens no event stream and is closed with the session. An A2A upstream gets the token with each task and each read of the card through `<prefix>.card`, and `gateway --a2a` does not start with one. The receipt names the upstream in `credentials` (below). [Configuration](../../packages/receipts/docs/configuration.md#a-credential-per-user-by-token-exchange) has the details.

With `credential.vault`, the upstream is instead sent each user's own credential from the gateway's vault, for an upstream that does not trust the `oauth` issuer. `credential.vault.oauth` (`authorizationEndpoint`, `tokenEndpoint`, `clientId`, `clientSecretEnv`, `clientAuth?`, `scope?`, `resource?`, `redirectUri`, `timeoutMs?`) lets a user consent at the upstream through a single-use link that `agent-custody vault connect` prints, which opens a gateway page naming the subject, with a confirm button, before anything goes to the upstream; the gateway over HTTP serves the redirect, redeems the code with PKCE, and keeps the refresh token. An entry is for the `sub` of an access token from the `oauth` issuer, read on every call and refreshed within 30 seconds of its expiry, once for calls at the same time. A grant session, no entry, an entry that does not open, and a failed refresh send nothing: the call is `withheld` with the reason in the receipt, and a lookup is denied. The gateway's own credential is never sent in its place. [Configuration](/receipts/configuration#a-credential-per-user-kept-in-the-vault) has the details.

### Financial operations

`operations.database` is a SQLite path relative to the config, in an owner-only directory. `budgets` contains `{ id, currency, limit }`, with limits in integer minor units and UTC daily periods. Each entry of `tools` contains `{ tool, budget, amountField?, currencyField?, idempotencyHeader?, reconcile }`. Defaults: `amount`, `currency`, and `Idempotency-Key`.

`reconcile` is `{ tool, args, statusPath, identityPath?, confirmed, failed, pending? }`. Argument templates substitute `$operation.idempotencyKey` only. `identityPath` defaults to `idempotencyKey`; it and `statusPath` read own properties of the JSON provider record in its first text result. Terminal status mappings must be disjoint, the record must echo the exact idempotency key, and failed states must be final provider failures. A REST reconciliation tool must be a GET. Financial MCP upstreams must honor operation metadata; A2A financial tools are refused.

Financial calls require a retained lowercase UUID at `_meta[OPERATION_META_KEY]`, where the exported constant is `"agent-custody/operation"`. The gateway atomically binds it to identity, tool, full arguments, provider and budget before forwarding. REST receives the derived key in the configured header; MCP receives `{ id, idempotencyKey }` at that metadata key. Results expose `OperationEvidence` there: `{ id, idempotencyKey, lookupDigest, status, budget: { id, currency, period }, originalReceiptId, provenance: "observed" }`. `status` is `submitted`, `pending`, `unknown`, `confirmed`, or `failed`; `execution.status` continues to describe the API response. A retry returns the recorded logical call without another forward or reservation, and gets a `withheld` receipt of its own: its id is at `_meta["agent-custody/retry-receipt"]` (the exported constant `RETRY_RECEIPT_META_KEY`), and `operation.originalReceiptId` names the first receipt. Under a private capture rule `operation.id` is withheld; receipts link by `idempotencyKey`.

`serveConsole({ configFile, token, port?, host?, gatewayUrl?, stateDir? }): Promise<{ url, close() }>` is the admin console ([console](/receipts/console)).

`GatewayHost.flushOutbox(): Promise<{ sent, pending, setAside, foreign, refused?, error? }>` appends the receipts in `receipts/outbox/`, oldest signed statement first, and stops at a failure of the log (`error`). A receipt that the log refuses (`LogRefused`: a 400, 413, or 422) is the exception: it is written with the log's answer to `<id>.json.refused`, listed in `refused` as `{ receiptId, error }`, printed once, and not sent again, and the flush goes on. `setAside` counts the entries renamed to `<name>.bad` (a damaged file, a bad signature under this gateway's key id, or a receipt id that is not the file name). `foreign` counts the entries that another key signed; they stay in the outbox and are not appended. A lock file in the outbox keeps two flushers apart; when another process holds it, the call does nothing. The host runs the flush at start and every 30 seconds only when it opens with `createGatewayHost(cfg, { autoFlush: true })`, which `agent-custody gateway` sets in all three modes; `check` and `reconcile` do not. `close()` waits for a flush that runs. `GatewayHost.pendingReceipts()` counts them, and `GatewayHost.refusedReceipts()` counts the receipts set aside. `createIssuer(...).issue(predicate, ctx, retain, { deferLog: true })` keeps the receipt in the outbox and throws `ReceiptPending` when the log does not take it; without `deferLog` it throws the log's error as before.

`GatewayHost.policyDigest(): string` is the sha256 of the policy in force, the one the next call is evaluated under; reading it picks up a changed `policyFile` as a call would. `GatewayHost.tools(): string[]` lists every tool the upstreams offer, before a grant narrows them; `checkConfig(path, { connect? })` and `formatFindings(findings)` are what `agent-custody check` runs, returning findings `{ level: "ok" | "warn" | "error", check, message }` ([configuration](/receipts/configuration#check-it-before-you-start-it)).

`signAuthzenAnswer(answer, key, receiptId, tool, requestDigest): Envelope` is for an AuthZEN service or the adapter in front of it: it signs `answer` (`{ decision: boolean, context?, … }`, without `signature`) for the receipt named in `X-Request-ID` and the tool in `action.name`, where `requestDigest` is the sha256 of the request body as received. The service returns the envelope as the answer's `signature` member. `authzenContentDigest(requestDigest, answer)` is the digest that the signature covers. `checkAuthzenAnswer(body, key?, { receiptId, tool, requestDigest })` is the gateway's check of an answer: `{ answer, attestation? }`, or the reason it refuses it. `authzenRequest({ agentId, tool, context })` builds the access evaluation request the gateway sends, `authzenUrlProblem(url)` says why the gateway would refuse an endpoint URL (or returns `null`), and `createAuthzenPolicy(config)` is the client, whose `decide(request, receiptId)` never throws: anything but an accepted answer is a deny.

`GatewayHost.offered(): { upstream, definition, remote }[]` gives each tool's definition as it was when the gateway started; `remote` is false for a tool whose text is in the config. `GatewayHost.toolReports(): { name, upstream, findings, pin?, changed? }[]` gives what the [tool checks](/receipts/tool-checks) found in each remote one, and its state against `toolPins`.

`GatewayHost.reconcile(id): Promise<ReceiptBundle>` is an operator method, never an agent tool. It fetches the configured provider record and commits a terminal receipt linked to the original receipt or authorization before releasing failed budget. Pending/unknown provider responses reject and keep the amount reserved. A submitted call owned by a live process cannot be reconciled underneath its forward; the owner is the PID and its kernel start time, so a later process with the same PID is not the owner. A submitted call with a dead owner and no saved authorization was never forwarded: `reconcile` commits a `withheld` receipt with `operation.status: "failed"` and releases the amount. Completed calls return their cached reconciliation bundle. CLI: `agent-custody reconcile --config gateway.json --operation <uuid>`, returning `{ operation, status, receipt }` on stdout. It works after the original grant expires or is revoked.

`new OperationStore(path)` exposes `reserve(OperationReservation) -> { created, operation }`, `get(id) -> OperationRecord | undefined`, `list() -> OperationRecord[]`, `update(id, OperationUpdate) -> OperationRecord`, `claimReconciliation(id, candidate) -> unknown`, `prepareReconciliation(id, prepared) -> unknown`, and `close()`. It is a local operator API: `reserve` uses `BEGIN IMMEDIATE` to claim the binding and budget together; `update` is trusted and must only release failure after evidence commits. Terminal outcomes cannot change. `ownerAlive(record)` says whether the creator may still run, and `processStamp(pid)` returns the kernel start time that it compares (`undefined` when unreadable, which counts as alive). `ownerState(pid, start)` gives the three answers behind it: `"gone"` (no process has the PID, the process is a zombie, its start time shows another process, or the PID is not a positive 32-bit integer), `"alive"` (the start time matches), or `"unknown"` (the start times cannot be compared); `ownerAlive` is false only for `"gone"`. `saveAuthorization(id, original)` is a compare-and-set that the gateway calls before it forwards: it throws once the operation is closed or a reconciliation is claimed. `claimReconciliation(id, candidate, unsent?)` with `unsent` set throws when an authorization was saved. A record keeps `unsent`, the call as the gateway decided it, until its authorization is saved. Recovery data includes raw requests, responses, and private salts; keep the database private and retain its operation ids. Several gateway processes must share this database and use a remote receipt log.

For the complete config, outcome table, durable recovery behavior, and provider requirements, see [financial operations](../../packages/receipts/docs/financial-operations.md).

### Rate limits

```json
"rateLimits": { "agent": { "burst": 10, "minute": 60 }, "tools": { "stripe.refund": { "minute": 5, "day": 1000 }, "*": { "minute": 120 } } }
```

The gateway counts a call under a grant in force and in its scopes, twice: for the agent, and for the tool across every agent. The agent is the agent id that the principal's grant names, so for a delegated grant every agent below the first counts as the first. Two principals that grant the same agent id share one count. Under an access token, the agent is `oauth:<client_id>`, so every user of one client shares one count, and the token must be in force and the call in its scopes. A tool's limit counts the calls of every agent to it, whatever their ids, and is the backstop. A call outside the grant's scopes, or under a grant that has expired, is not yet valid, or was revoked, is not counted.

The windows slide. A call leaves `burst` 10 seconds after it was made, and `minute` 60 seconds after. `day` is counted by the minute, so an agent or a tool holds at most 1441 counts: a call leaves it once its whole minute is more than 24 hours old, between 24 hours and 24 hours and a minute after it was made.

A call that would take either count past a limit is refused with `isError`, before the approval check, the fact lookups, and the policy, and is not counted. Its receipt has `policy.decision: "deny"` with no `enforced: false`, and one message in `policy.errors` for each limit it would pass, such as `rate limit rateLimits.agent.minute is 60: 60 calls by agent "support-agent" in the last 60 seconds` (`in the last 24 hours` for `day`). `policy simulate` skips it as a non-policy gate. Every call let past the limits counts, whatever happens to it next: one the policy denies, one the upstream fails, one the log withholds, and one refused with `approval required`. That call's retry, once it is approved, counts again.

The counts are kept in the memory of the gateway process, one set for every connection of an HTTP gateway. They start from zero at start and survive a policy reload. Two gateway processes do not share them, and there is no shared store for them yet. `createGatewayHost(cfg, { now })` takes the clock they count by, in monotonic milliseconds (`performance.now` by default), for tests.

### Approvals in a channel

A tool rule with `channel` asks the approvers in Slack, Jira Service Management, or ServiceNow, and `approvals.channels` holds the shared settings (`consoleUrl`, `expiresSeconds`, `slack`, `jira`, `servicenow`). It needs `requests.dir`, and it does not combine with `idp`.

- **When.** The gateway asks only about a call that the grant, the rate limits, and the policy allow, in observe mode too, once for each round. It refuses the call as waiting: `approval required: request <id> is waiting for an approver in <vendor>`. The agent sends the same call again.
- **`nonce` and the round.** A request file for such a rule carries `nonce`, a fresh value for each asking. The round is the SHA-256 of `<requestId>:<nonce>`. A message links to the console by it, as `#tab=approvals&round=<round>`, and never carries the request id. Where and when the gateway asked are in `<usedDir>/asked/<round>.json`, not in the request directory.
- **`mode: "link"`** (the default): the approver signs in the console or with `approvals approve`, and the receipt is unchanged. A signature in `_meta` still works.
- **`mode: "answer"`**: the listed people answer in the vendor, and `minApprovers` distinct ones are needed. The gateway ignores an approval in `_meta`. The receipt's `approval.channel` is `{ observedBy: "gateway", via, ref, answeredBy, askedAt, expiresAt }`, with no envelope and no key ids. `answeredBy` is empty while the call waits. Jira answer mode is for Jira Cloud only: a Jira rule in `answer` mode needs `channels.jira.user`.
- **What the agent sees.** `_meta["agent-custody/approval-request"]` is `{ requestId, status: "pending" }` while the call waits and `"denied"` after a denial. A forwarded call carries none.

See [approvals in Slack, Jira, or ServiceNow](/receipts/approvals#ask-in-slack-jira-or-servicenow) for the keys, the message, and the receiver.

### An A2A agent as an upstream

```json
{ "a2a": {
  "url": "https://docs-agent.internal",
  "headerEnv": { "authorization": "DOCS_AGENT_BEARER" },
  "headers": { "accept": "application/json" },
  "timeoutMs": 120000,
  "prefix": "docs",
  "endpointOrigins": ["https://rpc.docs-agent.internal"]
} }
```

`url` is the agent's base URL, whose card the gateway fetches at startup from `/.well-known/agent-card.json` or `/.well-known/agent.json`, or the card's own URL when it ends in `.json`. `headers` and `headerEnv` are as for a REST upstream; `timeoutMs` is how long one delegated task may take, streamed or not, default 120000; `prefix` names the tools, default `a2a`, one per A2A upstream. `endpointOrigins` is optional: the gateway sends `headers` and `headerEnv` to the endpoint the card names, so that endpoint must be on the origin of `url` or on one of the origins listed here, and the gateway refuses to start on a card that names another. The card decides the wire format: A2A 1.0 (`supportedInterfaces`, `SendMessage`, `ROLE_USER`) or 0.3 (`url`, `message/send`, `kind`). The upstream offers one tool for each A2A method, and the card:

| tool | arguments | result |
| --- | --- | --- |
| `<prefix>.send` | `text` (the task; the gateway builds the message) or `message` (a full A2A message, forwarded as is); optional `taskId`, `contextId`, `configuration`, `metadata`. With `message`, the gateway sets `text`, `taskId`, and `contextId` from it, and `otherParts` to the number of parts that hold more than text; a call that gives another value is denied | the agent's task or message, as JSON text. A streamed delegation is relayed after the agent finishes, the events in `_meta["agent-custody/a2a-stream"]` and the final task as the result; a JSON-RPC error from the agent is `isError: true` with the error, recorded as `failed` |
| `<prefix>.card` | none | the agent card, fetched afresh; name it in `facts` (`{ "name": "card", "tool": "docs.card", "args": {}, "forTools": ["docs.send"] }`) so a policy reads `context.facts.card.name` |
| `<prefix>.get` | the params of `GetTask` (0.3: `tasks/get`), such as `id` | the task |
| `<prefix>.list` | the params of `ListTasks`; not offered for a 0.3 agent, which has no such method | the tasks |
| `<prefix>.cancel` | the params of `CancelTask` (0.3: `tasks/cancel`), such as `id` | the task |
| `<prefix>.subscribe` | the params of `SubscribeToTask` (0.3: `tasks/resubscribe`) | the task's final state once the stream ends, the events in `_meta["agent-custody/a2a-stream"]` |
| `<prefix>.push.set`, `<prefix>.push.get`, `<prefix>.push.list`, `<prefix>.push.delete` | the params of `CreateTaskPushNotificationConfig`, `GetTaskPushNotificationConfig`, `ListTaskPushNotificationConfigs`, `DeleteTaskPushNotificationConfig` (0.3: `tasks/pushNotificationConfig/set`, `/get`, `/list`, `/delete`) | the agent's answer |
| `<prefix>.card.extended` | the params of `GetExtendedAgentCard` (0.3: `agent/getAuthenticatedExtendedCard`) | the extended card |

Every tool but the first two forwards its arguments as the method's params, as they are. A call may name the wire method in `method`; it must be one of that tool's own, and a tool never sends another tool's method. Scope, policy, pre-commit, and a receipt apply to each tool as to any other, so a grant lists what its holder may do to the remote agent: `docs.send` alone neither cancels a task nor registers a webhook for its updates. These are all the methods the gateway sends to a remote agent.

Programmatically: `a2aUpstream(name, cfg, { fetch?, env? })` returns the upstream client with `resolved(): Promise<ResolvedCard>` and `callTool(params, credential?)`: with `credential` in the config, a call is sent only with the token that `credential()` gives, and refused with `RestRequestRefused` when there is none; `fetchAgentCard(url, headers, fetch, timeoutMs, endpointOrigins?): Promise<{ card, cardUrl, endpoint, legacy }>` is the lookup it uses, which rejects a card whose endpoint is on another origin than `url` and the ones listed; `textOf(message)` joins a message's text parts, which is what a policy reads as `context.args.text`.

### Private evidence

```json
"capture": {
  "stripe.refund": {
    "args": { "mode": "encrypted", "clear": ["customer_id", "amount"] },
    "result": { "mode": "digest" },
    "facts": { "mode": "encrypted" }
  },
  "*": { "facts": { "mode": "digest" } }
},
"captureKeyEnv": "AGENT_CUSTODY_CAPTURE_KEY"
```

A rule names a tool, or `"*"` for every tool without a rule of its own. Each side (`args`, `result`, `facts`) has a `mode` and, in `digest` or `encrypted` mode, the top-level fields to keep in `clear`; every other field goes into one commitment at `$rest`, so that neither values nor field names appear; a value that is not a plain object is withheld whole. The rule is applied by the issuer to the whole statement before it is signed: once any side is private, a side the rule does not set is withheld whole, field by field, and so is every value that is not structural (policy error messages, a denial reason, a thrown message, the result's `_meta` even beside a result left in clear, a provider delivery's body, signature, and bind, an upstream's signed envelope, the consumed fact ids, the session and model ids the agent supplied, a tool name no upstream offers), in the rule's mode (`encrypted` as soon as any side is). What stays in clear is a fixed list: ids, key ids, timestamps, the tool name, the grant, the digests, the decision and policy ids, the status, the provenance fields, and the note. On a result, `isError` stays in clear and `_meta` never does. A fact lookup's arguments follow the `args` side, by the call argument they copy. The policy decides on the real values and the agent gets the real result, error, and reason; only the receipt file, the log, and the exporters carry the view.

A withheld value holds a commitment, `{ "$custody": "withheld", "sha256": "<sha256 over a random 16-byte salt and the canonical value>" }`, or in mode `encrypted` `{ "$custody": "encrypted", "alg": "A256GCM", "keyid": "<sha256 of the key>", "iv", "ciphertext", "tag", "sha256" }` with the value and its salt under AES-256-GCM. A commitment has exactly these fields. The `iv` is canonical base64 of exactly 12 bytes, the `tag` of exactly 16 bytes, and the `ciphertext` is non-empty canonical base64; a verifier does not accept any other form as a commitment. The salt is never in the receipt: the issuer keeps it in `receipts/salts/<id>.json` (mode 0600, in a 0700 directory), which stays with the operator, is backed up with the receipts, and in mode `digest` is the only copy. The statement carries one note, `capture: { "mode", "withheld": [["request", "args", "$rest"], …] }`, naming every path that holds a commitment; `request.argsDigest` and `execution.resultDigest` are then salted from the salts of the values withheld under them, and each fact's `resultDigest` is a commitment to the lookup's full result. The fields are optional; the format stays v0.2. A verifier recomputes the digests when given the key or a disclosure and passes them as committed otherwise; `agent-custody reveal` writes the disclosure from the key. Both are on the [verify](./verify#reveal) page.

### A decision on the result

```json
"resultPolicy": {
  "customer.lookup": { "redact": ["email", "address.line1"] },
  "crm.export": {}
}
```

A decision before the call cannot know what the upstream will answer. For each tool named here, the policy decides a second time, after the upstream answers and before the agent gets the answer, with the same request, the call's [`rate`](#rate-limits) counts included, and the answer added as `context.result`:

```json
{ "isError": false, "value": { "id": "cust_123", "email": "alex@example.com", "verified": true } }
```

`value` is the answer's one text item, parsed as JSON when it parses and the text otherwise, or `structuredContent` when the upstream sends it; `null` when there is no item. **Provenance: observed.** An answer the policy would read only in part, or otherwise than the agent, is denied: more than one content item, an item that is not text, `structuredContent` that differs from the text, or JSON text with a key twice in one object, or with a number that is not finite once read, such as `1e400`, that is above 2^53 − 1 in magnitude, integer or not, where the integer part may have been rounded, or that has a non-zero digit before its exponent and reads as `0`, such as `1e-400`. JSON keeps the last of two equal keys and rounds such numbers, so the policy would decide on values the agent does not get. The rule compares values, not text: a number written another way with the same value, such as `12.50`, `1.0`, `1e2` or `-0`, is read as that value. Cedar reads the result as it reads a fact, and a float or a reserved form such as `__entity` in it denies. A float denies because results and facts are both values an upstream answered the gateway, and a fact already denies one; the door's `cedarArgs` turns a float in the agent's arguments into a string instead, a second pattern still to be reconciled. To pass on a result with a float the policy need not read, `redact` that field: the first deny runs the redact path, and the policy decides on what is left. A rule on the result tests `context has result` first, since the call itself is decided without one ([Policies](/receipts/policies#deciding-on-the-result)). Every agent of a delegation chain is decided on, as for the call.

| decision on the result | `redact` | what the agent gets | `resultPolicy.outcome` |
| --- | --- | --- | --- |
| allow | | the answer as the policy read it | `delivered` |
| deny | none, or none of its fields present | `Denied by policy: the call ran, and its result is withheld: <reasons> (receipt <id>)` | `withheld` |
| deny | fields removed, and the policy allows what is left | the answer without those fields | `redacted` |
| deny | fields removed, and the policy still denies | the error above | `withheld` |

An error in the decision, a policy that cannot be read, or an answer it cannot read, is a deny. The call has run, so the error says so, and the agent should not send it again. The reasons name the policy ids, never an error message, which can quote the result. A delivered or redacted result is rebuilt from what the policy read: one text item, `structuredContent` when the upstream sent it, `isError`, and the receipt id. The upstream's `_meta` and any other field are not passed on. A redacted text item is the remaining value written as JSON again. That changes no value, since no number in it was rounded, but it can change how a number is written: `12.50` comes back as `12.5`. In observe mode the decision is recorded with `enforced: false` and the agent gets the upstream's answer unchanged.

When the upstream throws in place of answering, there is no result to decide on, and its error message can quote what the policy would withhold. For a tool named here, the agent gets `Upstream error: see the receipt (receipt <id>)`, and the receipt commits the error at `execution.error`, under any capture rule or none. In observe mode the agent gets the message as it was. When the receipt of a call that went upstream cannot be issued, for any tool, the error the agent gets begins `the call ran`, or `the call was sent upstream` when the upstream threw, so that the agent does not send the call again.

The receipt records both decisions: `policy` on the call and `resultPolicy` on the result ([below](#the-receipt-bundle)). When the outcome is `withheld` or `redacted`, what the agent did not get stays out of the receipt in clear, under any capture rule or none: the result and the upstream's signed envelope are commitments, and so are the decision's errors and each removed field, at `resultPolicy.redaction.fields.<path>`. They are withheld in the capture rule's mode, `digest` when it has none, and the salts are kept as for [private evidence](#private-evidence). In mode `digest` the gateway keeps the salt and not the value; to keep what the agent did not get for a later review, give the tool a capture rule whose `result` side is in mode `encrypted`, and `reveal` and `policy simulate` read it back with the key. A fact an upstream declares it served with a withheld or redacted result is not counted as shown to the agent: the gateway cannot tell which facts a redaction removed, and counts none.

A tool under `operations` cannot have a decision on the result: a retry answers with the stored result, which no decision would see. Nor can a tool a fact looks up: a fact's answers reach the policy and the receipts of the calls it is for as `facts.<name>`, where no decision on the result sees them. A capture rule on those calls' `facts` keeps them out of receipts in clear.

### Content checks

The gateway's content checks are on by default. They read each call's arguments, after the facts are fetched and before the policy decides, and the result of each tool named in `resultPolicy`, before the decision on the result. What they find reaches the policy as `context.facts.argsFindings` and `context.facts.resultFindings`, and the receipt records it as `facts.argsFindings` and `resultPolicy.facts.resultFindings`. A finding names the detector and its version, the kind of thing found, and where (a JSON Pointer), never the text that matched. A finding alone refuses nothing: a policy that reads it does. The [content checks](/receipts/content-checks) guide has the rule set, the limits, and a worked policy.

```json
"contentChecks": { "enabled": true, "maxChars": 262144, "engine": { "name": "acme-dlp", "url": "https://dlp.internal/check", "keyFile": "keys/acme-dlp.pub", "timeoutMs": 1500, "onFailure": "deny" } }
```

| setting | how |
| --- | --- |
| off | `"contentChecks": { "enabled": false }`, or `--content-checks off`, or `GATEWAY_CONTENT_CHECKS=off` in the gateway image. The flag and the variable win over the config. Off, no detector runs, no engine is asked, and receipts carry no findings |
| `engine` | `{ name, url, keyFile, timeoutMs?, onFailure?, maxInFlight?, maxResponseBytes? }`. `url` is https, or http to localhost, with no credential in it. For each call's arguments, and for each result, the gateway POSTs `{ receiptId, tool, side, content }` (`side`: `args` or `result`) within `timeoutMs` (default 1500), never following a redirect, reading at most `maxResponseBytes` (65536); at most `maxInFlight` (64) wait at once. The answer is `{ verdict, signature }`: a verdict of exactly `detector` (equal to `name`), `version`, `side`, `complete`, `categories`, `kinds`, and `findings`, each `at` a pointer that resolves in the content sent, and `signature` the upstream attestation envelope over `{ receiptId, tool, contentDigest: digestOf(verdict) }` (`signFindings`), verifying under `keyFile` with nothing else in it. The fact is then `attested`. A missing key file stops the start |
| no verified verdict | `onFailure: "deny"` (default): a call the policy would forward is withheld (`execution.status` `withheld`, with the reason), and a result is withheld, never redacted. `"absent"`: the policy decides without the fact. Observe mode never withholds. One line goes to stderr for each failure |

The start line names the setting in force, and `agent-custody check` reports it.


## Grants

A grant is a DSSE envelope over this payload, signed by a principal's key:

```json
{ "version": "0.1", "principal": "user_456", "agent": "support-agent", "scopes": ["customer.lookup", "stripe.refund"], "issuedAt": "2026-09-21T09:27:30.384Z", "expiresAt": "2026-09-21T10:27:31.384Z", "agentKey": "-----BEGIN PUBLIC KEY-----…", "parent": { "payloadType": "…", "payload": "…", "signatures": [] } }
```

`agentKey` (*optional*, SPKI PEM) names the agent's own key so it may delegate; `parent` (*optional*) is the grant this one was delegated from. See [delegation chains](#delegation-chains).

```bash
agent-custody grant --key keys/principal.key --principal user_456 --agent support-agent --scopes customer.lookup,stripe.refund --ttl-hours 24 --agent-key keys/agent.pub --out grant.json
```

Programmatically: `createDelegation(principalKey, payload): Envelope`, `verifyDelegation(envelope, trustedPrincipalKeys): { ok: true, delegation, keyid, chain } | { ok: false, error }`, `delegationValidAt(delegation, isoInstant): boolean`.

**An agent named by its key.** `--did-key` with `--agent-key` and no `--agent` sets the grant's `agent` to the [did:key](https://w3c-ccg.github.io/did-key-spec/) of that Ed25519 key (`did:key:z6Mk...`), and keeps the key in `agentKey`. `didKeyOf(publicKey): string` derives it and `publicKeyFromDidKey(did): PublicKeyRef` decodes it, throwing when it does not name an Ed25519 key or names one whose signatures anyone could forge (a point of small order, off the curve, or not canonically encoded). `verifyDelegation` checks the identifier on every link of the chain: it must decode to an Ed25519 key, and it must be the key in that link's `agentKey` when there is one. The gateway refuses a grant that fails when the session opens, with the reason (`delegation grant rejected: ...`). The door makes the arrival `claimed` ([a did:key agent](/receipts/door#a-did-key-agent)). The verifiers fail `delegation signature (principal key)`. A did:key names a key; a grant for one is still bearer-grade, and nothing here checks that the sender holds the key.

### Delegation chains

An agent whose grant names its key delegates a narrower grant to a sub-agent:

```bash
agent-custody delegate --key keys/agent.key --parent grant.json --agent refunder --scopes stripe.refund --ttl-hours 2 --out refunder.json
```

`delegateFrom(parentEnvelope, agentKeyPair, { agent, scopes, issuedAt?, expiresAt?, agentKey? }): Envelope` refuses, before signing, a scope the parent lacks or a window outside the parent's. The verifier walks the chain to a trusted principal key, three delegations deep at most: every link signed by the key its parent names, no scope the parent lacks, a window inside the parent's, the same principal throughout. A receipt issued under a chained grant names the sub-agent as `agent`, the principal as `principal`, and carries the whole chain in `delegation.envelope`.

The principal's signature attests only the first agent of a chain. Each agent below gets its id from the agent above it. The gateway therefore applies these rules to a delegated grant:

- The policy decides one time for each agent in the chain, root first, with the same action, resource, and context. The call is allowed only when every decision is an allow. `chainDecision(agents, decisions): PolicyDecision` from `src/policy.ts` combines the decisions: the first agent that is not allowed decides, and `errors` names it when it is not the last agent. See [delegated grants](/receipts/policies#delegated-grants).
- `context.grant.chain` (Rego: `input.context.grant.chain`) holds the agent ids of the chain, root first. A direct grant has one id.
- The call that the gateway forwards carries the same list as `_meta["agent-custody/chain"]` (`CHAIN_META_KEY`), on a direct grant too, beside `agent-custody/agent`, which is its last id. The gateway builds the list from the verified grant, never from the call. The [memory server](/reference/memory) records its first id as the actor. An upstream gives rights by the first id only: each id after it is a name that the agent above it chose.
- A tool under an [approval rule](#human-approvals) is denied, and no approval request opens.
- A delegated grant that names its agent by a did:key gets no session: `delegation grant rejected: the grant is delegated and names its agent by a did:key, and the gateway cannot check that the caller holds that key`.

`grantChainAgents(envelope): string[]` reads the agent ids of a chain, root first, without verifying it.

## Running it

The grant is checked on every call, in every mode, and again just before the forward; over HTTP a session whose grant has expired or been revoked is closed on its next request with `403` and must initialize again with a current grant. `Gateway.grantProblem(at?)` says why a grant is not in force (`"has expired"`, `"is not yet valid"`, `"has been revoked"`), `Gateway.grantDigest` (sha256 over the grant's signed payload, `grantDigest(envelope)` from the package) is what `GatewayHost.revoke(digest)` and `agent-custody revoke` name, and `GatewayHost.revoked()` lists them. Revoking a grant revokes every grant delegated from it. `revokeGrant(path, digest)` from the package adds one digest to the file and returns `{ already, count }`. It does the read, the change, and the write under the lock file `<path>.lock`, so two revocations at the same time both stay in the file. `agent-custody revoke`, the console, and `GatewayHost.revoke` use it. `writeRevokedGrants(path, digests)` replaces the whole list under the same lock: a digest that is not in `digests` is no longer revoked. Both write the file by rename, so a running gateway never reads half of it.

An operator's stop ([stop an agent](/receipts/stop-an-agent)) is checked at the same points. `stopAgent(path, { agent, reason, by })` and `resumeAgent(path, { agent, reason, by })` from the package write it, with `agent: null` for every agent, `readStops(path)` lists the stops in force, and `stopsFile(receiptsDir)` is the path that the gateway reads. A stop does not close an HTTP session, and `Gateway.problem(at?)` does not report it: `listTools()` throws and each call is denied with a receipt.

**One agent, over stdio.** The agent's MCP host spawns the gateway; the config's `grantFile` is the grant.

```bash
agent-custody gateway --config gateway.json
```

**Many agents, over HTTP.** One process; each connection presents its own grant on `initialize`, base64url of the envelope's JSON, as `Authorization: Bearer <value>` or `X-Agent-Custody-Grant: <value>`.

```bash
agent-custody gateway --config gateway.json --http --port 8790 --host 127.0.0.1 --idle-minutes 30
```

`--content-checks on|off` (any form of the gateway) sets the [content checks](#content-checks) for the run, over `contentChecks.enabled`; they are on when neither says. The start line ends with the setting in force.

| route | meaning |
| --- | --- |
| `POST /mcp` | MCP Streamable HTTP. The first request of a session must be `initialize` with the grant; the response carries `mcp-session-id`, sent back on every later request. The credential need not be sent again. A later request that does carry one must carry the session's own or a renewed one: valid, for the same principal and agent, and for at least the session's tools. Any other gets `403`, and the session goes on. Treat the session id as a secret: whoever has it can call as the session's agent |
| `GET /mcp`, `DELETE /mcp` | the session's event stream and its termination, per the MCP transport |
| `GET /health` | `{ "ok": true, "sessions": 2, "keyid": "9d44…", "pendingReceipts": 0, "refusedReceipts": 0 }`; `pendingReceipts` counts the receipts in the outbox that the log has not taken yet, and `refusedReceipts` the receipts set aside because the log refused them ([when the log fails](/receipts/usage#when-the-log-fails)) |
| `GET /.well-known/oauth-protected-resource/mcp` | with `oauth` only: the RFC 9728 metadata, `{ "resource", "authorization_servers": [issuer], "scopes_supported" }`, where `scopes_supported` is the scope that names each tool (`scopePrefix` and the tool's name, leaving out a name that cannot be a scope). The path is the one RFC 9728 makes from `resource`: `/.well-known/oauth-protected-resource` followed by the resource's path. It is served on `GET` at that path, with any query string, to anyone, with no CORS headers; another method, or a trailing or encoded slash, is 404. Its `Host` is checked as for `/mcp`, and its `Origin` is not ([Origin and Host](#origin-and-host)) |
| `GET <path of a vault upstream's redirectUri>?link=<secret>` | with `credential.vault.oauth` only: the page of a consent link. `200` HTML that names the upstream and the person and has one button; it redirects nowhere and does not use the link up. `400` for a link that is not valid, was used, has expired, or is for another upstream. `no-store`, `Referrer-Policy: strict-origin`, `X-Frame-Options: DENY`, a CSP of `default-src 'none'` and `frame-ancestors 'none'`. The `Host` is checked |
| `POST <the same path>` | the button: a form post with `link` in the body. The `Origin` must be the origin of that upstream's `redirectUri`, else `403`; `Sec-Fetch-Site` must be `same-origin` if sent; the body is `application/x-www-form-urlencoded` (`415`) of at most 4 KiB (`413`). `303` to the upstream's authorisation endpoint, with a `Set-Cookie` for that link (`HttpOnly`, `SameSite=Lax`, no longer than the link), and `no-referrer`. `400` for a link that is not valid |
| `GET <the same path>?code=…&state=…` | the callback, from the browser that pressed the button: completes the link once. `200` stored, `400` the link is not valid, was used, or has expired, or consent was refused, or the browser did not press the button (no cookie for the link: nothing is stored, the code is not redeemed, and the link is spent), `502` the upstream issued no credential, `500` it could not be stored. `text/plain`, `no-store`, `no-referrer`; the cookie is removed. The `Host` is checked, the `Origin` is not |

A grant signed by a stranger, an expired one, or none gets `403` with the reason in a JSON-RPC error body, for example `{ "jsonrpc": "2.0", "error": { "code": -32000, "message": "delegation grant rejected: no trusted key matches keyids [19b2…]" }, "id": null }`. With `oauth` in the config, the first request may carry a JWT access token in `Authorization: Bearer <token>` instead of a grant, and a refusal that a token could change gets `401` with a challenge (RFC 6750, RFC 9728) that points to the metadata, so that an MCP client can fetch a token itself. A first request with no credential at all, no `Authorization` header of any scheme and no grant header, gets `401` and `WWW-Authenticate: Bearer resource_metadata="<metadata URL>"`. A token from `issuer` that fails a check gets `401`, `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="<metadata URL>"`, and `access token rejected: <reason>`; the reason never holds the token. Anything else that was sent and cannot be used gets `403` with the reason and no challenge: a grant that fails, as without `oauth`, a grant or Bearer value that does not decode, another `Authorization` scheme, a token from another issuer, and a token that cannot be checked because the authorisation server's metadata or keys cannot be read. A session opened with a token ends at the token's `exp` plus `clockSkewSeconds`, with `401`, `error="invalid_token"`, and `the access token for this session has expired; initialize again with a current token`. The body is the same JSON-RPC error with or without the challenge. Sessions share the upstreams, the policy, the key, and the log; each has its own tools, its own receipts, and its own consumed facts. Idle sessions close after `--idle-minutes`. Before any of this, a request's `Origin` and `Host` are checked: [Origin and Host](#origin-and-host).

**Request size, over HTTP.** The gateway looks at the credential before it reads a body: a first request with no credential, or one that is refused, gets the answer above whatever its body holds. A body is then read up to 4 MiB (4,194,304 bytes), and a larger one gets `413`, as does one whose `Content-Length` says so, without a read. A body that is not JSON gets `400`. A body that holds more JSON values than the limit, counting every object, array, string, number, boolean, and `null`, gets `413` before any schema reads it: the limit is 100,000 when every message in the body is a `tools/call` request, a single one or a batch of only those, and 1,000 for any other body (`initialize`, `tools/list`, a notification, a response, or a batch that mixes them). A body that nests objects and arrays more than 128 levels deep gets `413` too, in a first request and in a session alike. A message with a top-level member that JSON-RPC does not define gets `400`, as the SDK would answer, but before its schema builds an error. These checks come before the SDK's own, so they also come before its `406` and `415`. A first request that is not an `initialize` request with an `id` gets `400`. None of the limits is an option. Keep a tool's arguments well under them: a call with a very long list in its arguments is refused the same way.

From JavaScript:

```ts
import { createGatewayHost, serveHttp, grantHeader, loadConfig } from "@agent-custody/receipts";
const host = await createGatewayHost(loadConfig("gateway.json"));   // shared: key, policy, issuer, upstreams
const running = await serveHttp(host, { port: 8790 });               // { url, sessions(), close() }
// a client:
new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: `Bearer ${grantHeader(grantEnvelope)}` } } });
```

`host.open(grantEnvelope): Gateway` opens a session by hand; `createGateway(cfg): Promise<Gateway>` is the single-grant form. A `Gateway` has `kind: "grant"`, `agentId`, `delegation`, `listTools(): Promise<Tool[]>` (the tools in the grant's scopes, less those that a Cedar policy denies for every call, as [what the agent sees](#what-the-agent-sees) says; it throws `delegation grant <problem>` when the grant is revoked, expired, not yet valid, or cannot be checked against the revocation file, as a call is refused), `handleCall({ name, arguments, _meta? }): Promise<CallToolResult>`, `problem(at?)` (why the session's authority is not in force at an instant, or null; `grantProblem` is the same function under its older name), and `close()`. `host.open` refuses a grant whose principal or any agent in its chain starts with `oauth:`, the namespace of access tokens.

`host.vaultConsent?: { paths, originOf(path), page(path, query), confirm(path, form), complete(path, query, cookies) }` is the page, the button, and the redirect that `serveHttp` serves for a consent into the vault; it is absent when no upstream takes one.

`host.openToken(accessToken): Promise<TokenGateway>` opens a session with a JWT access token. It rejects with an `AccessTokenRejected`, message `access token rejected: <reason>`, when the config has no `oauth`, when the token fails a check, or when the authorisation server cannot be used; its `outcome` is `"unavailable"` in that last case and `"invalid"` in the others, and for `unavailable` the error's `cause` says why, for a log, and the message does not. A `TokenGateway` has what a `Gateway` has, except `delegation` and `grantDigest`, with `kind: "token"`; its `agentId` is `oauth:<client_id>`. It also has `token`, the checked record (`{ issuer, subject, clientId, scopes, scopePrefix?, audience, issuedAt, expiresAt, notBefore?, jti?, clockSkewSeconds, keyid }`), and `accessToken(): string`, which returns the token itself. The token is held in a closure for the length of the session: it is not a property, so no JSON or inspection of the session shows it, it is never written to a receipt or a log, and after `close()` the method throws. `close()` also drops the tokens the session exchanged for its upstreams, and the session exchanges no more. The session's `problem()` says `"has expired"` from `exp` plus `clockSkewSeconds`. `host.oauth` is the `oauth` block of the config, or undefined, and `host.accessTokens` is the verifier `openToken` uses, so its `metadata()` answers from what the sessions already read; the door's core has the same `accessTokens`. `createGatewayHost(cfg, { fetch })` takes the fetch that reads the authorisation server, as the door's options do.

From the package: `createAccessTokenVerifier(options, fetch, now?)` returns `{ verify(token): Promise<{ ok: true, token } | { ok: false, outcome: "invalid" | "unavailable", error, detail? }>, metadata(): Promise<{ ok: true, doc } | { ok: false, error }> }`, the check the gateway and the door use. `error` never holds the token; for `unavailable` it says only that the server cannot be used, and `detail` says why. `metadata()` returns a copy of the server's metadata document (RFC 8414, or OpenID discovery), read with the keys and kept as long as they are, so `token_endpoint` or `scopes_supported` need no second read. `bearerAccessToken(header)` takes a JWT out of an `Authorization` value; `accessTokenIssuer(token)` reads a JWT's `iss` without checking it, to route a token, never to trust it; and `accessTokenProblem(token, at)` says why a checked token is not in force at an instant (`"has expired"`, `"is not yet valid"`), or null. `scopeOf(tool, prefix)` and `toolOf(scope, prefix)` map a tool to its scope and a scope to its tool, or null; `OAUTH_ID_PREFIX` is `"oauth:"`. `resourceMetadata(oauth, names)` returns `{ url, path, metadata }`: the `ResourceMetadata` (`{ resource, authorization_servers, scopes_supported }`) of the resource that an `oauth` block protects, with the scope of each of `names` (tools, or a door's routes), and the URL and path that RFC 9728 gives it. `bearerChallenge(metadataUrl, error?, scope?)` is the `WWW-Authenticate` value that points there, with `error` `invalid_token` or `insufficient_scope`, and the URL quoted as RFC 9110 asks. On each upstream call of a token session the gateway sets `_meta[AUTHORITY_META_KEY]`, `"agent-custody/authority"`, to `"token"`.

**As an A2A agent.** The gateway speaks A2A itself in front of the config's one `a2a` upstream (exactly one is required, or the command refuses to start). An A2A client, Google ADK's `RemoteA2aAgent` for one, is given the gateway's card URL instead of the remote agent's.

```bash
agent-custody gateway --config gateway.json --a2a --port 8790 --host 127.0.0.1
```

| route | meaning |
| --- | --- |
| `GET /.well-known/agent-card.json`, `GET /.well-known/agent.json` | the remote agent's card with the gateway's own address as its endpoint (`supportedInterfaces[0].url` on a 1.0 card, `url` on a 0.3 card) and its `signatures` removed, since they signed a card that named another address |
| `POST /` | JSON-RPC. Each method becomes a call of its tool in the [table above](#an-a2a-agent-as-an-upstream), under the grant's scopes and the policy, with a receipt: `SendMessage` and `SendStreamingMessage` (0.3: `message/send`, `message/stream`) a `<prefix>.send` call, `GetTask` a `<prefix>.get` call, `CancelTask` a `<prefix>.cancel` call, and so on. A method with no tool is answered `-32601` and is not sent to the remote agent. Without a grant in force, `403` with the reason, and the body is not read. The [`Origin` and the `Host`](#origin-and-host) are checked first, and the `Content-Type` must be JSON (`application/json`, `application/a2a+json`), or the answer is `415`. A body over 16 MB, of more than 100,000 JSON values, or nested deeper than 128 levels gets `413` |
| `POST /message:send`, `POST /message:stream` | the 1.0 HTTP+JSON binding of the same two methods, the request in the body and the task or message answered without the JSON-RPC wrapper |
| `GET /health` | `{ "ok": true, "agent": "document_agent", "keyid": "9d44…" }` |

A delegation runs under the grant in `grantFile` or, when the request carries one, the grant in `Authorization: Bearer <base64url envelope>` or `X-Agent-Custody-Grant`, as for `--http`; one session per distinct grant. Without a `grantFile` a grant header is required, and a request without one, or with an envelope that does not verify, gets `403` with the reason. `<prefix>.send` receives `text` (the message's text parts joined), `message`, `method`, and the `taskId`, `contextId`, `configuration`, and `metadata` the request carried, so a policy reads `context.args.text`, and `context.args.otherParts` when parts of the message hold more than text. Every other tool receives the request's `params` and its `method`, so a policy on `docs.cancel` reads `context.args.id`.

The gateway follows no redirect to the agent card, and none from the agent's endpoint on a call of any of its tools, so the `headerEnv` credentials go to the configured URL and to no `Location` there: a card URL that redirects stops the gateway at start, and a redirect from the endpoint is a failed call.

What the client gets back, in the remote agent's wire format:

| outcome | answer |
| --- | --- |
| allowed | the remote agent's task or message, with `metadata["agent-custody/receipt"]` set to the receipt id; a stream is relayed after the remote agent finishes, each event carrying the key |
| denied by scope or policy, or withheld because the log refused the pre-commit | a task in state `TASK_STATE_REJECTED` (0.3: `rejected`) with the request's `taskId` and `contextId` or fresh ones, the status message `agent-custody: <reason> (receipt <id>)`, and the receipt id in `metadata`; nothing reached the remote agent |
| the remote agent could not be reached | a task in state `TASK_STATE_FAILED` (0.3: `failed`), the same shape |
| the remote agent answered a JSON-RPC error | that error, with `data.receipt` set to the receipt id; the receipt records the call as `failed` |
| a method other than a send, denied by scope or policy, or withheld | HTTP 403 and the JSON-RPC error `{ "code": -32000, "message": "agent-custody: <reason> (receipt <id>)", "data": { "receipt": "<id>" } }`; nothing reached the remote agent. HTTP 502 with the same shape when the remote agent could not be reached |
| a method the gateway has no tool for | `{ "code": -32601, "message": "the gateway does not send the A2A method \"<name>\"" }`, a line in the gateway's log, and no receipt; nothing reached the remote agent |
| `params` that are not an object | `{ "code": -32602, "message": "params must be an object" }` |
| the gateway failed in a way none of the above covers | HTTP 500, `{ "jsonrpc": "2.0", "id": null, "error": { "code": -32603, "message": "internal error" } }`; the cause goes to the gateway's log, not to the client |

```json
{ "jsonrpc": "2.0", "id": "1", "result": { "id": "0f3c…", "contextId": "7a1e…", "status": { "state": "TASK_STATE_REJECTED", "message": { "role": "ROLE_AGENT", "messageId": "…", "parts": [{ "text": "agent-custody: Denied by policy: no permit policy matched (receipt 36c85dc9-…)" }] }, "timestamp": "2026-10-10T09:27:31.401Z" }, "metadata": { "agent-custody/receipt": "36c85dc9-43c1-46a9-9be7-9210210a7aa1" } } }
```

An allowed `GetExtendedAgentCard` answers the extended card with the gateway's address as its endpoint and without its signatures, like the public card. From JavaScript, `serveA2a(host, cfg.a2a, { port, host?, grant?, log?, allowedOrigins?, allowedHosts? }): Promise<{ url, close() }>` is the same server; `A2A_CARD_PATH`, `A2A_RECEIPT_METADATA_KEY` (`"agent-custody/receipt"`), and `A2A_STREAM_META_KEY` (`"agent-custody/a2a-stream"`) are the constants. Example 25 in the repository runs it in front of a stand-in agent.

### Origin and Host

With `--http`, a request to `/mcp`, and with `--a2a` each `POST`, is checked before its session is looked up and before its grant or access token is read, so a refused request never reaches the authorisation server. This is the defence against DNS rebinding that the MCP transport requires. `GET /health` is not checked, so a health probe that reaches the gateway by its address keeps working. With `oauth`, a `GET` of the OAuth metadata has its `Host` checked and not its `Origin`, so a page on another origin may read it; a refused `Host` there gets `403` with `{ "error": "the Host … is not a name of this gateway: …" }`. With `--a2a`, a `GET` of the agent card has its `Host` checked and not its `Origin`.

- **Origin.** A request without an `Origin` header is served: SDK and command-line MCP clients send none. A request whose `Origin` is in `allowedOrigins` is served. The `Origin` must be as a browser sends it: the scheme, the host, and the port only when it is not the default, in any case. Any other `Origin` gets `403`: one with a path, a query, or a fragment, and `null`. Only `http` and `https` origins can be listed, so a client whose `Origin` is of another scheme, or is `null`, cannot be allowed: a browser extension, a VS Code webview, or a page opened from a file (`file://`). Unset or empty, `allowedOrigins` refuses every request that has an `Origin`. The gateway sends no CORS headers, so a page on another origin also needs a proxy in front of the gateway that answers the browser's preflight.
- **Host.** On a loopback bind (an address in `127.0.0.0/8`, or `::1`; the default is `127.0.0.1`), the `Host` must be `127.0.0.1`, `localhost`, `[::1]`, or the bound address, at the gateway's port, or a name in `allowedHosts`. On any other bind, such as the image's `0.0.0.0`, the gateway checks the `Host` only when `allowedHosts` is set, and then serves only its names: a container or a reverse proxy reaches such a gateway under names it cannot know. Names are compared without case, and a port of 80 or 443 counts as none.

A refusal is `403` with a JSON-RPC error body:

```json
{ "jsonrpc": "2.0", "error": { "code": -32000, "message": "the origin https://site.example may not use this gateway: a browser client's origin must be in allowedOrigins in the gateway config" }, "id": null }
{ "jsonrpc": "2.0", "error": { "code": -32000, "message": "the Host site.example:8790 is not a name of this gateway: a name that clients use must be in allowedHosts in the gateway config" }, "id": null }
```

`agent-custody check` reports both settings, and says when the `Host` check is off. From JavaScript, `serveHttp(host, { port, host?, path?, idleMs?, log?, allowedOrigins?, allowedHosts? })` takes the same two lists, with the same defaults; `gateway --http` passes them from the config.

## What the agent sees

`tools/list` returns the upstreams' tools in the session's scopes, those of its grant or its access token, unchanged, less each tool that a Cedar policy denies for every call. For each tool the gateway evaluates the policy in force by Cedar's partial evaluation, with the call's `args` and `facts` unknown, and its `rate` too under [rate limits](#rate-limits), since a listing is not a call and has no counts. The principal, the action, the resource, and `grant`, or `token` for a session opened with an access token, are those that a call would have, and for a [delegated grant](#delegation-chains) each agent in the chain is asked, as for a call. A tool is hidden only when no call to it can be allowed: no `permit` can apply, a `forbid` always applies, or a rule always fails to evaluate, which denies the call. A tool with a `permit` that some arguments meet stays, and each call to it is still decided in full. The context has no `result`, as in the decision on the call, so a [decision on the result](#a-decision-on-the-result) takes no tool out of the list. A tool that needs a [human approval](#human-approvals) is listed when the policy could allow it, and a listing asks no approver. `couldAllow(policyText, { agentId, tool, context }, unknownKeys?)` from `src/policy.ts` is the check for one agent and one tool; it sets the context keys in `unknownKeys` unknown, by default `args` and `facts`. Cedar marks partial evaluation as experimental, so on an answer that the gateway does not expect, or an error, it lists the tool, and the call decides.

In observe mode the list keeps every tool in scope, because a call that the policy denies is forwarded. So does a Rego file, an OPA server, or an AuthZEN service. The OPA WebAssembly SDK, which runs a Rego file, evaluates only a whole input. An OPA server evaluates partially only through its Compile API, whose answer is the Rego that is left, and the gateway would have to read that Rego itself. An AuthZEN service decides a whole request, the call's arguments included, so a listing does not ask it. A listing is not a decision on a call, so it gets no receipt. The gateway sends no `notifications/tools/list_changed`, so a client sees a changed policy when it next lists the tools.

`tools/call` returns the upstream's result with one addition, `_meta["agent-custody/receipt"]`, the receipt id. For a tool with a [decision on the result](#a-decision-on-the-result), the result is rebuilt from what the policy read, or withheld:

```json
{ "content": [{ "type": "text", "text": "{\"refund_id\":\"re_cf4d8b16\",\"status\":\"succeeded\"}" }], "_meta": { "agent-custody/receipt": "36c85dc9-43c1-46a9-9be7-9210210a7aa1" } }
```

A refused call is a tool error, never an exception, so the agent can carry on:

| execution status | tool result text | what happened |
| --- | --- | --- |
| `denied` | `Denied by policy: <reasons> (receipt <id>)` | the grant, a [rate limit](#rate-limits), or the policy refused it; nothing went upstream |
| `withheld` | `Not executed: the log did not commit the authorization… (receipt <id>)` | a pre-committed tool whose authorization the log refused; nothing went upstream |
| `error` | `Upstream error: <message> (receipt <id>)` | the upstream threw or could not be reached |
| `failed` | the upstream's own error result | the upstream answered `isError: true` |
| `executed` | the upstream's result | forwarded and answered |
| `executed` or `failed` | `Denied by policy: the call ran, and its result is withheld: <reasons> (receipt <id>)` | forwarded and answered; the policy refused the result |

When the log did not take the receipt, the result also carries `_meta["agent-custody/log-pending"]: true` (the exported constant `LOG_PENDING_META_KEY`). The outcome is real; the receipt waits in `receipts/outbox/` and its bundle appears when the log takes it. A financial operation never gets this mark: its receipt append still fails the call, and `reconcile` finishes it.

The agent may set `_meta["agent-custody/model"]` on a call to have a model id recorded, as `claimed`.

## The policy's view

Each call becomes a Cedar request: principal `Agent::"<agent>"`, action and resource the tool name, and a context:

```json
{ "args": { "customer_id": "cust_123", "amount": 50000 }, "facts": { "customer": { "id": "cust_123", "verified": true } }, "grant": { "principal": "user_456", "scopes": ["customer.lookup", "stripe.refund"], "chain": ["support-agent"] } }
```

`args` is what the agent sent (`claimed`); `facts` is what the gateway fetched itself (`observed`); in a session opened with an access token, `token` takes the place of `grant`: `{ issuer, subject, clientId, scopes }` (`observed`, the token's own values), with the principal `Agent::"oauth:<clientId>"`; `grant` is the signed delegation (`attested`), and `grant.chain` holds the agent id of each grant in the chain, root first. With [`rateLimits`](#rate-limits) the context also has `rate`, the gateway's own counts (`observed`), this call included: `{ "agent": { "burst": 3, "minute": 12, "day": 140 }, "tool": { "burst": 1, "minute": 4, "day": 37 } }`, so a rule such as `forbid(principal, action, resource) when { context.rate.agent.minute > 30 };` can decide by the pace of calls, and observe mode can try it before it becomes a limit. For a [delegated grant](#delegation-chains) the policy decides one time for each agent in the chain, and every decision must be an allow. No match is a deny; a `forbid` beats every `permit`; an evaluation error is a deny recorded in the receipt. For a tool with a [decision on the result](#a-decision-on-the-result), a second request adds `result` to the context once the upstream has answered. The decision object in the receipt:

Unless the [content checks](#content-checks) are off, `facts` also holds `argsFindings` (`observed`, or `attested` when an outside engine signed it): `{ detector, version, side, complete, categories, kinds, findings: [{ kind, at }] }`, what the checks found in `args`. In the decision on a result, `facts` also holds `resultFindings`, the same for the result. A rule tests `context.facts has argsFindings` first.

```json
{ "decision": "allow", "reasons": ["policy1"], "errors": [], "policyDigest": "ba4e4461…", "provenance": "observed" }
```

## The receipt bundle

`receipts/<receiptId>.json`, self-contained apart from public keys:

```json
{
  "envelope": { "payloadType": "application/vnd.in-toto+json", "payload": "<base64 statement>", "signatures": [{ "keyid": "9d44…", "sig": "…" }] },
  "treeHead": { "payloadType": "application/vnd.agent-custody.treehead+json", "payload": "<base64 { treeSize, rootHash, timestamp, log? }>", "signatures": [{ "keyid": "6ddd…", "sig": "…" }] },
  "inclusion": { "leafIndex": 0, "treeSize": 1, "hashes": [] }
}
```

The statement inside `envelope.payload` is an in-toto Statement whose predicate is the receipt:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{ "name": "tool-call:stripe.refund:36c85dc9-…", "digest": { "sha256": "<args digest>" } }],
  "predicateType": "https://agent-custody.dev/receipt/v0.2",
  "predicate": {
    "receiptId": "36c85dc9-43c1-46a9-9be7-9210210a7aa1",
    "timestamp": "2026-09-21T09:27:31.401Z",
    "issuer": { "kind": "gateway", "keyid": "9d44…", "version": "0.1.0" },
    "principal": { "id": "user_456", "keyid": "19b2…", "provenance": "attested" },
    "agent": { "id": "support-agent", "provenance": "attested" },
    "delegation": { "envelope": { "…": "the grant" }, "provenance": "attested" },
    "session": { "id": null, "toolUseId": null, "provenance": "claimed" },
    "model": { "id": "vector-model", "provenance": "claimed" },
    "tool": { "name": "stripe.refund", "provenance": "observed", "upstream": "payments" },
    "request": { "args": { "customer_id": "cust_123", "amount": 50000 }, "argsDigest": "33fc…", "provenance": "claimed" },
    "facts": { "customer": { "tool": "customer.lookup", "args": { "customer_id": "cust_123" }, "value": { "id": "cust_123", "verified": true }, "resultDigest": "8a47…", "provenance": "observed" } },
    "consumed": { "factIds": [], "provenance": "observed" },
    "policy": { "decision": "allow", "reasons": ["policy1"], "errors": [], "policyDigest": "ba4e…", "provenance": "observed" },
    "authorization": { "envelope": { "…": "the authorization statement, pre-committed tools only" }, "treeHead": { "…": "" }, "inclusion": { "leafIndex": 0, "treeSize": 1, "hashes": [] } },
    "execution": { "status": "executed", "result": { "content": [{ "type": "text", "text": "…" }] }, "resultDigest": "d650…", "provenance": "observed", "upstream": { "envelope": { "…": "the upstream's signature, when it signs" } } }
  }
}
```

`execution` is one of `{ status: "executed" | "failed", result, resultDigest, upstream? }`, `{ status: "denied", reason }`, `{ status: "withheld", reason }`, or `{ status: "error", error }`. `tool.upstream` appears when several upstreams are configured. `rate` appears when the config has [`rateLimits`](#rate-limits), for a call under a grant in force and in its scopes: `{ agent: { burst, minute, day }, tool: { burst, minute, day }, provenance: "observed" }`, the counts the policy saw; on a call a limit refused, the counts it would have made. For a tool with a [decision on the result](#a-decision-on-the-result), an executed or failed call adds `resultPolicy`: the decision object above with `outcome` (`delivered`, `withheld`, or `redacted`), and for `redacted`, `redaction: { fields, decision: "allow", reasons, policyDigest }`, the removed fields as commitments beside the policy's allow on what was left:

```json
"resultPolicy": { "decision": "deny", "reasons": ["policy2"], "errors": [], "policyDigest": "ba4e…", "provenance": "observed", "outcome": "redacted",
  "redaction": { "fields": { "email": { "$custody": "withheld", "sha256": "9cae…" } }, "decision": "allow", "reasons": ["policy0"], "policyDigest": "ba4e…" } }
```

With the [content checks](#content-checks) on, `facts.argsFindings` is the findings on the arguments, and `resultPolicy.facts` is `{ resultFindings: <a fact> }`, the findings on the result, in clear when the agent got the result and one commitment, named in the `capture` note, under a capture rule or when the result was kept from the agent. The findings on the arguments are withheld whenever the arguments or the facts are. Neither holds the text that matched.

 `credentials` appears when the gateway asked for a caller's credential for an upstream by [token exchange](#a-rest-api-as-an-upstream), or from the [vault](/receipts/configuration#a-credential-per-user-kept-in-the-vault): one `{ upstream, kind: "exchange", issuer, audience, subject, provenance: "observed" }`, or `{ upstream, kind: "vault", issuer, subject, id?, source?, provenance: "observed" }` with the entry's `id` and its `source` (`consent` or `operator`) when an entry was found, for each such upstream, the lookups' included, recorded before the exchange so that a failed one is named too, and never the token. Under a [capture rule](#private-evidence), withheld values hold commitments and the statement's `capture` note names their paths; `rate` is withheld whole.

## Exporters

Both run after the receipt is written and never block or fail it; a collector that is down costs a line on stderr.

| config | what is sent |
| --- | --- |
| `otel: { url, headersEnv?, serviceName? }` | `POST <url>/v1/traces`, OTLP/HTTP JSON, one span per receipt: trace id = receipt id without hyphens, span name = tool, kind = `SERVER` for a door receipt (an inbound request) and `CLIENT` for every other issuer, attributes `agent_custody.receipt_id`, `.issuer.kind`, `.tool`, `.agent`, `.principal`, `.execution.status`, `.policy.decision`, `.policy.digest`, `.operation.status`, `.operation.original_receipt_id`, `.log.leaf_index`, `.log.tree_size`, `.consumed.count`, `.model`, `.session`; status error only for `failed` and `error`. A reconciliation receipt has the span name `<tool> reconciliation`, `agent_custody.reconciliation` and `.reconciliation.lookup_tool`, the status `reconciled`, and no policy attributes; its span status is an error when `operation.status` is `failed` |
| `splunk: { url, tokenEnv, index?, source?, sourcetype?, host? }` | `POST <url>/services/collector/event` with `Authorization: Splunk <token>`, one event `{ time, source: "agent-custody", sourcetype: "agent-custody:receipt", index?, host?, event: { receipt_id, issuer_kind, issuer_keyid, tool, upstream, agent, agent_provenance, principal, status, reason, policy_decision, policy_digest, policy_reasons, args_digest, log_leaf_index, log_tree_size, authorization_leaf_index, consumed_count, model, session, reconciliation, reconciliation_lookup_tool, operation_status, operation_original_receipt_id } }`; a reconciliation receipt has `status: "reconciled"` and null policy fields |

Programmatically: `otlpExporter(cfg)`, `splunkExporter(cfg)`, `openExporter(config)` (every configured exporter as one), each a `ReceiptExporter` with `exported(predicate, bundle): Promise<void>`; `createGateway(cfg, { exporter })` and `createGatewayHost(cfg, { exporter, log })` accept one for tests.

## As an AgentCore Gateway interceptor

`@agent-custody/receipts/agentcore` is a Lambda handler that Amazon Bedrock AgentCore Gateway invokes at its REQUEST and RESPONSE interception points, for MCP targets; [the guide](/receipts/agentcore) says how to set it up, how the two invocations meet, and its limits. It decides each `tools/call` from the grant in the `X-Agent-Custody-Grant` header and the Cedar policy, as the gateway does, with its I/O from the function's environment:

| variable | kind | meaning |
| --- | --- | --- |
| `KEY_SECRET_ID` | Secrets Manager secret id | the signing key, PKCS8 PEM (Ed25519) |
| `LOG_TOKEN_SECRET_ID` | Secrets Manager secret id, optional | the log token |
| `POLICY` | variable | the Cedar policy |
| `TRUSTED_PRINCIPAL_KEYS` | variable | principal keys (SPKI PEM) whose grants are accepted |
| `REVOKED_GRANTS` | variable, optional | a JSON array of revoked grant digests |
| `PRECOMMIT` | variable, optional | a JSON array of the tools committed to the log before they are forwarded, by the gateway's names (`<target>___<tool>`); `["*"]` for every tool |
| `LOG_URL`, `LOG_KEYS` | variables | the log, and its public keys (SPKI PEM), pinned |
| `LOG_ID`, `LOG_HASH_ONLY` | variables, optional | the log id every tree head must name; `"true"` to send leaf hashes only |
| `RECEIPTS_BUCKET`, `RECEIPTS_PREFIX` | variables | the S3 bucket, with no dot in its name (it is reached as `<bucket>.s3.<region>.amazonaws.com`), and a key prefix (default none) with no `.` or `..` segment: `<prefix><id>.json`, `<prefix><id>.authorization.json`, `<prefix>outbox/<id>.json`, and `<prefix>pending/<key>.json`, the signed decision of a call that was forwarded and is not yet answered |
| `PENDING_MAX_AGE_SECONDS` | variable, optional | how long a forwarded call's decision stands, in whole seconds; default `3600`. An older decision is not put into a receipt, and the same call made again replaces it |
| `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | set by Lambda | the region, and the function's credentials for S3 and Secrets Manager |

The receipt's `issuer` is `{ "kind": "gateway", "keyid": "…", "version": "0.1.0", "framework": "agentcore-gateway" }`. `session.id` is the `Mcp-Session-Id` header and `session.toolUseId` the JSON-RPC id, both `claimed`; `facts` is empty and `model.id` is `null`. The policy's view is the gateway's, with an empty `context.facts`. A refusal at REQUEST is the gateway's answer to the agent, HTTP 200, and the target never runs:

```json
{ "jsonrpc": "2.0", "id": 7, "error": { "code": -32000, "message": "agent-custody: Denied by policy: no permit policy matched (receipt 3d07950b-…)", "data": { "receipt": "3d07950b-…", "signature": "…" } } }
```

`data.signature` is the function's Ed25519 signature, base64, of the DSSE payload type `application/vnd.agent-custody.agentcore-refusal+json` and the canonical JSON `{ "id", "key", "message" }`: the JSON-RPC id, the call's key in the bucket, and the message. The RESPONSE passes on unchanged only a refusal whose signature checks for this call. A `tools/list` is forwarded only under a grant that verifies and is not revoked or out of its window, and is refused otherwise, with no receipt. Other methods pass. A body that is not one JSON-RPC request is refused.

At RESPONSE the result gets `_meta["agent-custody/receipt"]`, and `_meta["agent-custody/log-pending"]: true` when the receipt waits in the outbox. An EventBridge `Scheduled Event` appends the outbox and returns the flush's counts.

In code, from `src/agentcore.ts`: `handler`, the function's entry point; `createAgentCoreHandler({ env?, fetch? })`, a handler over the given environment and fetch; `agentCoreIO(env, fetch?)`, which reads the secrets and builds the issuer and the bucket; `createAgentCoreInterceptor(load)`, the two points over any `AgentCoreIO`; `AGENTCORE_FRAMEWORK`, `AGENTCORE_VERSION`, and `AGENTCORE_ERROR_CODE` (`-32000`). `PENDING_MAX_AGE_SECONDS` is the default, `3600`. From `src/aws.ts`, with no AWS SDK: `s3Store(bucket, { region, credentials, fetch?, timeoutMs? }, { endpoint? })`, an `ObjectStore` over S3 whose `create(key, text)` writes only where no object is, reached by path at `endpoint` when it names an S3-compatible server; `readSecret(id, target)`, a secret's `SecretString`; `signV4(request)`, Signature Version 4 headers; `awsFromEnv(env)`, Lambda's region and credentials.
