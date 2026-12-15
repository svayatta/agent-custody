# Writing policies

Policies are written in [Cedar](https://www.cedarpolicy.com/), the language AWS uses for AgentCore and Verified Permissions, or in [Rego](https://www.openpolicyagent.org/docs/policy-language), the language of Open Policy Agent. There is no home-grown policy language here. Cedar is the default and most of this page uses it; [Rego](#rego) has its own section, including the choice between a Rego file the gateway compiles and an OPA server you already run. A gateway can also ask [an AuthZEN decision service](#an-authzen-decision-service) that holds your rules. Every example on this page is executed against the real evaluator in the test suite.

## How a tool call becomes a Cedar request

For an intercepted call to tool `T` by the agent named in the grant:

| Cedar slot | value |
| --- | --- |
| `principal` | `Agent::"<agent id from the grant>"`, or `Agent::"oauth:<client_id>"` for an [access token](configuration.md#an-oauth-access-token-instead-of-a-grant). A grant never names an id that starts with `oauth:`, so a rule on a grant's agent never matches a token whose `client_id` has the same name. For a [delegated grant](#delegated-grants), the policy decides one time for each agent in the chain. |
| `action` | `Action::"<T>"` |
| `resource` | `Tool::"<T>"` |
| `context.args` | the call's arguments, exactly as the agent sent them. **Provenance: claimed.** |
| `context.facts` | results of the gateway's own upstream lookups configured in `facts`. In Cedar, a `null` field is left out, because Cedar has no null, so `context.facts.payment has description` is false when Stripe returned `"description": null`; a `null` inside a list denies the call, because leaving it out would move the elements after it. The receipt keeps the result as returned, and Rego and OPA policies see it unchanged. **Provenance: observed.** |
| `context.facts.argsFindings` | unless the [content checks](content-checks.md) are turned off: what they found in the call's arguments, `{ detector, version, side, complete, categories, kinds, findings }`, where `findings` lists `{ kind, at }` with `at` a JSON Pointer to the field. Never the text that matched. Absent when the checks are off or an outside engine gave no verdict, so a rule tests `context.facts has argsFindings` first. **Provenance: observed**, or attested when an outside engine signed it. |
| `context.facts.resultFindings` | the same, for the result of a tool named in `resultPolicy`, in the decision on the result only. |
| `context.grant` | `{ principal, scopes, chain }` from the signed delegation. `chain` holds the agent id of each grant in the chain, and has one id for a grant that the principal signed. **Provenance: attested**; in `chain`, the principal attests only the first id. |
| `context.rate` | only when the gateway config has [`rateLimits`](usage.md#rate-limits): `{ agent: { burst, minute, day }, tool: { burst, minute, day } }`, the calls in the last 10 seconds, 60 seconds, and 24 hours by this agent (the first of a delegated chain, or `oauth:<client_id>` for a session opened with an access token) and to this tool by every agent, this call included. `day` is counted by the minute. `context has rate` is false without `rateLimits`. **Provenance: observed.** |
| `context.result` | only when the policy decides a second time, on what the upstream answered, for a tool the config names in `resultPolicy`: `{ isError, value }`. See [Deciding on the result](#deciding-on-the-result). **Provenance: observed.** |
| `context.token` | `{ issuer, subject, clientId, scopes }` from an [access token](configuration.md#an-oauth-access-token-instead-of-a-grant), present instead of `context.grant` when the session opened with a token. The values are the token's own, without `oauth:`, and `scopes` are as the token has them, `scopePrefix` included. **Provenance: observed**: the gateway checked the authorisation server's signature, and the receipt does not hold the token. |

No entity hierarchy or schema is loaded yet, so policies reason about `context` and the three identifiers above.

Three things happen before Cedar runs and cannot be overridden by policy:

1. If `T` is not in the grant's scopes, the call is denied. No facts are fetched.
2. If the call would take a count past a limit in `rateLimits`, it is denied, in observe mode too. No facts are fetched.
3. Each configured fact for `T` is fetched from upstream. If any lookup fails, the call is denied.

## The rules Cedar applies

- **Default deny.** With no matching `permit`, the decision is deny.
- **`forbid` wins.** A matching `forbid` overrides every `permit`.
- **Errors deny.** If evaluating any policy raises an error, such as a missing attribute or a float, the gateway denies regardless of what other policies said. The errors are recorded in the receipt.
- **The policy is pinned.** The receipt carries the sha256 of the policy file, so a verifier knows which text produced the decision.
- **The tool list follows the policy.** The agent's `tools/list` leaves out a tool that the policy denies for every call, whatever its arguments and facts: its only `permit` names another agent, a `forbid` always applies, or a rule always fails to evaluate. A rule on `context.args`, `context.facts`, or, with [rate limits](usage.md#rate-limits), `context.rate` keeps the tool listed, because some call could meet it, and each call is still decided in full. Observe mode, a Rego file, an OPA server, and an AuthZEN service list every tool in the session's scopes ([what the agent sees](../../../site/reference/gateway.md#what-the-agent-sees)).

## Examples

Each of these is a complete, valid policy file.

**Permit a read to any agent holding the scope.**

```cedar
permit(principal, action == Action::"customer.lookup", resource);
```

**Cap an amount.** Amounts are integer minor units. 100000 pence is £1,000.

```cedar
permit(principal, action == Action::"stripe.refund", resource)
when { context.args.amount <= 100000 };
```

A call without `amount` is an error, hence a deny. That is the behaviour you want from a payments policy.

**Require a fact the gateway fetched, not something the agent asserted.** This is the pattern the whole project exists for.

```cedar
permit(principal, action == Action::"stripe.refund", resource)
when {
  context.args.amount <= 100000 &&
  context.facts has customer &&
  context.facts.customer.verified == true
};
```

With the matching `facts` entry in the gateway config, `context.facts.customer` is whatever `customer.lookup` returned for the customer id in the call. An agent that sends `{ "verified": true }` in its arguments changes nothing, because the policy never reads `context.args.verified`.

**Restrict to a named agent.**

```cedar
permit(principal == Agent::"support-agent", action == Action::"stripe.refund", resource);
```

**Several tools in one rule.**

```cedar
permit(principal, action in [Action::"customer.lookup", Action::"customer.search"], resource);
```

**A hard block that no permit can override.**

```cedar
permit(principal, action == Action::"stripe.refund", resource)
when { context.args.amount <= 100000 };

forbid(principal, action == Action::"stripe.refund", resource)
when { context.facts has customer && context.facts.customer.flagged == true };
```

**Pattern-match a string argument.**

```cedar
permit(principal, action == Action::"github.merge", resource)
when { context.args.repo like "acme/*" && context.args.base == "main" };
```

**`unless` reads better for exceptions.**

```cedar
permit(principal, action == Action::"stripe.refund", resource)
unless { context.args.currency != "GBP" };
```

**Reach the grant itself.**

```cedar
permit(principal, action, resource)
when { context.grant.principal == "user_456" };
```

## Policies for memory

The memory server in `@agent-custody/state` is an upstream like any other, so its tools are governed by the same policy file with the same request shape. What differs is what is in the context:

| for | `context.args` carries | `context.facts` can carry |
| --- | --- | --- |
| `memory.write` | `subject`, `predicate`, `value`, `space`, and optionally `supersedes` and `evidence` | `target`, the fact being superseded, when the gateway is configured to look it up with `memory.get` |
| `memory.read` | the query, and `includeClaimed` or `requireVerified` when the caller asks for them | |
| `memory.retract`, `memory.forget`, `memory.hold`, `memory.release` | `factId` and `reason` | `target`, the fact being changed |
| `memory.sweep` | `before`, `space`, `reason` | |
| `memory.repair` | `reason`, and optionally `before` (an earlier cutoff) | |
| `memory.confirm` | `factId` | |

A looked-up `target` has `space`, `actor`, `provenance` (`claimed`, `attested`, or `verified`), `subject`, `predicate`, `value`, and `retracted`. Fields that would be null are absent, so test with `has`. The lookup config that makes `target` available is in the [state package README](../../state/README.md#the-memory-server).

**Confine an agent to its team's space.** Reads anywhere, writes only to one space.

```cedar
permit(principal, action == Action::"memory.read", resource);
permit(principal, action == Action::"memory.write", resource)
when { context.args.space == "team:support" };
```

**Keep quarantine closed.** Only a named reviewer may read claimed facts or lift them out of quarantine.

```cedar
permit(principal, action == Action::"memory.read", resource)
unless { context.args has includeClaimed && context.args.includeClaimed == true && principal != Agent::"reviewer" };
permit(principal == Agent::"reviewer", action == Action::"memory.confirm", resource);
```

**Require evidence for org memory.** A write to the org space must cite a fact the gateway fetched itself; the memory server then checks the value against it and writes it as verified, or refuses.

```cedar
permit(principal, action == Action::"memory.write", resource)
when { context.args.space != "org" || context.args has evidence };
```

**Protect attested org facts from being displaced or retracted.** Needs the `target` lookup. A self-reported org note can be replaced; an attested one cannot.

```cedar
permit(principal, action in [Action::"memory.write", Action::"memory.retract"], resource);
forbid(principal, action in [Action::"memory.write", Action::"memory.retract"], resource)
when { context.facts has target && context.facts.target.space == "org" && context.facts.target.provenance == "attested" };
```

**Erasure and holds belong to named roles.** Everyone else is denied by default.

```cedar
permit(principal == Agent::"privacy-officer", action in [Action::"memory.forget", Action::"memory.sweep"], resource);
permit(principal == Agent::"legal", action in [Action::"memory.hold", Action::"memory.release"], resource);
```

**A complete policy for a support agent.** The pieces above, together: read anywhere but not into quarantine, write team memory freely, write org memory only with evidence, retract only claimed facts, and no erasure or holds at all.

```cedar
permit(principal, action == Action::"memory.read", resource)
unless { context.args has includeClaimed && context.args.includeClaimed == true };
permit(principal, action == Action::"memory.write", resource)
when { context.args.space == "team:support" || (context.args.space == "org" && context.args has evidence) };
permit(principal, action == Action::"memory.retract", resource)
when { context.facts has target && context.facts.target.provenance == "claimed" };
```

## Rego

A gateway decides by Rego in one of two ways. Give `policyFile` a path ending in `.rego`, and the gateway compiles the file itself. Or give `opa` instead of `policyFile`, and the gateway asks an OPA server you run. Both read the same request and the same rules, so a policy moves between them unchanged.

### The request and the rules

The input is the Cedar request with plain strings for the three identifiers:

| Rego | value |
| --- | --- |
| `input.principal` | the agent id from the grant. For a [delegated grant](#delegated-grants), the policy decides one time for each agent in the chain. |
| `input.action` | the tool name |
| `input.resource` | the tool name |
| `input.context.args` | the call's arguments. **Provenance: claimed.** |
| `input.context.facts` | the gateway's own upstream lookups. **Provenance: observed.** |
| `input.context.grant` | `{ principal, scopes, chain }` from the signed delegation. `chain` is the list of agent ids in the chain, root first. **Provenance: attested**; in `chain`, the principal attests only the first id. |
| `input.context.rate` | with `rateLimits` only: the gateway's call counts, as for Cedar. **Provenance: observed.** |
| `input.context.token` | `{ issuer, subject, clientId, scopes }` from an access token, present instead of `input.context.grant` when the session opened with one, with the token's own values. The agent is `oauth:<client_id>`. **Provenance: observed.** |

The policy declares `package agentcustody` and defines two rules:

- **`allow`**, a boolean. **Default deny:** the call is permitted only when `allow` is exactly `true`.
- **`deny`**, a set of strings. Any entry wins over `allow`, as a Cedar `forbid` wins over a `permit`. The receipt's `reasons` name the rule, `data.agentcustody.deny`, as Cedar's policy ids do. The strings are in the receipt's `errors` and in the message the agent gets. A string can quote the arguments or the facts, so a private [capture rule](usage.md) withholds `errors`; it never withholds `reasons`.
- **Errors deny.** A policy that fails while it evaluates, or whose `allow` is not a boolean or whose `deny` is not a set of strings, denies the call. The receipt records the error.
- **The scope check, the rate limits, and the fact lookups run first**, exactly as for Cedar, and no policy can override them.
- **The tool list is the session's scopes.** Unlike a Cedar policy, a Rego policy takes no tool out of the agent's `tools/list`. The OPA WebAssembly SDK evaluates only a whole input, and an OPA server evaluates partially only through its Compile API, whose answer is the Rego that is left, which the gateway would have to read itself. A tool that the policy refuses for every call is listed, and each call to it is denied.

The fixture policy from the top of this page, in Rego:

```rego
package agentcustody

# Reads of customer records are permitted to any agent holding the scope.
allow if input.action == "customer.lookup"

# Refunds: a whole number of pence from 1 to 100000 (£1,000), and only for customers the gateway itself verified.
allow if {
	input.action == "stripe.refund"
	amount := input.context.args.amount
	is_number(amount)
	amount == floor(amount)
	amount > 0
	amount <= 100000
	input.context.facts.customer.verified == true
}

deny contains "this customer is flagged for review" if {
	input.action == "stripe.refund"
	input.context.facts.customer.flagged == true
}
```

A missing attribute is *undefined* in Rego, not an error: the rule does not hold when there is no `amount`, so the call is denied. That is the same outcome as Cedar's error, reached a different way. Rego has floats, which Cedar does not, so `amount <= 100000` alone would hold for `0.5`, and for `0` and `-1` as well. Amounts are integer minor units: `amount == floor(amount)` holds only for a whole number, and `amount > 0` sets the floor.

### A Rego file, or an OPA server

| | `policyFile: "policy.rego"` | `opa: { "url": ... }` |
| --- | --- | --- |
| where the policy lives | a file beside `gateway.json`, as with Cedar | in the bundles of an OPA server your platform team runs |
| how it is evaluated | compiled to WebAssembly by `opa build` when the file loads or changes, then evaluated inside the gateway | an HTTP query to the server's Data API for every call |
| what it needs | the `opa` binary on `PATH` when the policy loads or changes. The gateway notices a change on the first call after it and compiles the file then, synchronously: the whole process waits for `opa build`, typically a few hundred milliseconds, so `/health` and every other call wait too. The compile has no deadline, so an `opa` that hangs stalls the gateway until it exits or the process is killed. A file that does not compile is compiled once, not again on each call, until it changes. The gateway image includes `opa` | a reachable server at an `https` URL, or `http` on a loopback address. A call it cannot answer within `timeoutMs` (default 2000) is denied |
| what `policyDigest` in a receipt is | the sha256 of the file's text, as for Cedar. The portal can name it, and anyone with the file can check it | the sha256 of the decision URL and the revision of every bundle the server reports. Map it back with `receipts/policy-reloads.jsonl`. A call the server did not answer is denied under the URL's own "unanswered" digest, never under a revision that did not decide it |
| changing the policy | write the file by rename. It applies from the next call, and a file that does not compile is refused while the policy in force stays | publish a new bundle revision. The first call under it records the new digest |
| builtins | those the WebAssembly runtime supports. `http.send`, `time.now_ns`, and other builtins it cannot run are refused when the file loads | everything the server allows, including `http.send` |
| best for | a gateway that should decide on its own, with the policy text pinned in every receipt | an organisation that already governs policy centrally in OPA and wants agents under the same bundles |

**What a receipt can prove differs.** With a file, the receipt pins the exact text that decided, so a verifier holding the file can show it was this policy. With a server, the receipt pins only what the server *said* it was running: the bundle revisions in its `provenance` answer. The gateway asks for provenance on every query, records each new combination in `policy-reloads.jsonl` with the bundle names and revisions, and prints it. Serve the policy from a bundle built with `opa build --revision <id>`, so the revision names a version you can find again. A server that reports no revision still works, but the gateway warns at start and on each new answer that its receipts cannot name the policy. `agent-custody check` warns about it as well.

**A server outside the policy also decides.** A Rego file is evaluated where the gateway runs, under the operator's control. An OPA server's answer is trusted as it comes back over HTTP. Run it where only your platform team can change it, and give the gateway a token with `tokenEnv` when the server requires one. Each query carries the call's arguments and that token, so the gateway refuses a plain `http` URL unless the host is a loopback address, and it never follows a redirect: a 3xx answer denies the call. The gateway refuses to start when it cannot reach the server, or when the server does not define the package.

A gateway config with an OPA server:

```json
"opa": {
  "url": "http://localhost:8181",
  "decision": "agentcustody",
  "tokenEnv": "OPA_TOKEN",
  "timeoutMs": 2000
}
```

`decision` is the package path under `/v1/data`, such as `authz/agents` for `package authz.agents`, and defaults to `agentcustody`. The document at that path must have the `allow` and `deny` rules above. The gateway posts `{ "input": ... }` to `<url>/v1/data/<decision>?provenance=true`.

### Testing and simulating a Rego policy

`opa test` runs Rego unit tests as usual. `evaluateRego` and `compileRego` from `@agent-custody/receipts` evaluate a policy exactly as the gateway does, with the same decision and digest:

```ts
import { compileRego, evaluateRego, policyDigest } from "@agent-custody/receipts";

const text = readFileSync("policy.rego", "utf8");
const { policy, errors } = compileRego(text); // errors: why it cannot load
const d = evaluateRego(policy!, policyDigest(text), { agentId: "support-agent", tool: "stripe.refund", context: { args: { amount: 50000 }, facts: { customer: { verified: true } } } });
```

`agent-custody policy simulate --policy proposed.rego ...` replays recorded receipts against a Rego policy, including receipts a Cedar policy decided, so a move from Cedar to Rego can be checked against history before it is enforced. `agent-custody check` compiles a `.rego` file, or queries the OPA server once. An SDK issuer reads a `.rego` `policyFile` the same way. The console's policy editor, the deny report, and `init claude-code` work with Cedar only for now.

## An AuthZEN decision service

When your rules already live in a decision service, such as PingOne Authorize or any service that implements the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html), the gateway can ask that service instead of reading a policy file. The rules stay where they are. Set `authzen` in place of `policyFile`:

```json
"authzen": {
  "url": "https://pdp.example.com/access/v1/evaluation",
  "tokenEnv": "AUTHZEN_TOKEN",
  "timeoutMs": 2000,
  "keyFile": "keys/authzen.pub"
}
```

`url` is the service's access evaluation endpoint itself. `tokenEnv` names an environment variable that holds a bearer token, and the gateway sends it as `Authorization: Bearer`. `timeoutMs` (default 2000) bounds the whole exchange, the answer included. `keyFile` is optional: the service's public key, for a service that signs its answers (below). The endpoint must be `https`, or `http` on a loopback address, since each request carries the call's arguments and the token. The URL is written into every receipt, so the gateway refuses one with a user name, a password, or a query string: give a credential with `tokenEnv`.

**The request.** For each agent that the call names, the gateway posts one access evaluation request. With a delegated grant, it asks about each agent in the chain in turn, as it does with Cedar.

```json
{
  "subject": { "type": "agent", "id": "support-agent", "properties": { "principal": "user_456" } },
  "action": { "name": "stripe.refund" },
  "resource": { "type": "tool", "id": "stripe.refund" },
  "context": { "args": { "customer_id": "cust_123", "amount": 5000 }, "facts": { "customer": { "verified": true } }, "grant": { "principal": "user_456", "scopes": ["customer.lookup", "stripe.refund"], "chain": ["support-agent"] } }
}
```

The context is the one a Cedar policy reads: the call's arguments, the facts the gateway fetched itself, the grant, and, with [`rateLimits`](usage.md#rate-limits), the call counts as `rate`. For a session opened with an [access token](configuration.md#an-oauth-access-token-instead-of-a-grant), the subject is the agent `oauth:<client_id>` with the principal `oauth:<sub>`, and the context holds `token`, `{ issuer, subject, clientId, scopes }` with the token's own values, in place of `grant`. A verifier rebuilds that request from the receipt's `token` record. The body is canonical JSON (keys sorted, no spaces), and the `X-Request-ID` header carries the receipt id.

**The tool list.** The agent's `tools/list` holds every tool in the session's scopes, and a listing asks the service nothing. The service decides a whole request, the call's arguments included, and a listing has no arguments to send.

**What leaves the gateway.** The service receives the arguments, the facts, and the grant or the access token's record (never the token itself) in clear, in every request. A [capture rule](../../../site/reference/gateway.md#private-evidence) hides values in the receipt, not from the service: under `"args": { "mode": "digest" }` the service still reads each argument. The service's answer goes into the receipt as it came, including any free text in its `context`, so under the default capture rule, which keeps everything in clear, anyone who can read a receipt can read the answer.

**The answer.** The gateway allows the call only when the service answers 200 with a JSON object whose `decision` is `true`. Anything else is a deny: an error status, a timeout, a redirect (never followed), an answer larger than 64 KiB or nested more than 32 levels deep, one that is not JSON, a `decision` that is not a boolean, or a `context` that is not an object. The gateway keeps members that the API does not define, because the API asks a client to ignore them rather than refuse them.

**What the receipt records.** `policy.authzen` holds `url`, `requestDigest` (the sha256 of the request body as sent), and `answer` (the service's answer without its `signature`; absent when the gateway accepted no answer). `policy.reasons` is `["authzen"]` when the service answered. When it did not, `reasons` is empty and `errors` says why. `policy.policyDigest` is the sha256 of the endpoint URL: the rules live in the service, so the receipt cannot pin their text, and the digest names the service that decided. Under any private capture rule, `policy.authzen` is withheld whole. The answer is the service's own text and may repeat a value from the call, and the request digest is over the arguments. With a delegated grant, the gateway asks about every agent of the chain under the same `X-Request-ID`, and the receipt records one exchange: the last agent's when the call is allowed, or else that of the first agent the service refused or did not answer. The others are not recorded.

**A signed answer.** With `keyFile` set, the gateway counts only an answer that the service signed for this call, and the decision is `attested` instead of `observed`. The service adds a member `signature` to its answer: a DSSE envelope in the upstream attestation format (payload type `application/vnd.agent-custody.upstream+json`, Ed25519), as [a signed upstream result](verification.md#attested-execution) and the door's partner verdict use. Its payload is `{ receiptId, tool, contentDigest }`. `receiptId` is the `X-Request-ID` the service was sent, `tool` is `action.name`, and `contentDigest` is the digest of `{ request: <sha256 of the body received>, answer: <the answer without signature> }`. `signAuthzenAnswer` from `@agent-custody/receipts` makes one. An unsigned answer is a deny, and so is a signature under another key or one made for another call or another answer. The receipt carries the envelope as `policy.authzen.attestation`. A reader checks it again with `verify --policy-key <the service's public key>`, the `policy signature (policy key)` check. An upstream key does not count here: it checks only a result that an upstream signed. Without a policy key, an attested decision fails the check; it does not pass unchecked. The console checks these receipts with the key that `authzen.keyFile` names.

**What the check binds.** The signature covers `requestDigest`, so the verifier does not take that digest from the receipt on trust. It rebuilds the request from the call that the receipt records: the agent and the grant's principal as the subject, the tool as the action and the resource, and as the context the receipt's arguments, the value of each fact, the grant's principal, scopes, and chain, and the counts in `rate` when the receipt has them. For a session opened with an access token, the receipt's `token` record stands in for the grant: the subject is `oauth:<clientId>` with the principal `oauth:<subject>`, and the context holds the record's issuer, subject, client, and scopes. The check passes only when the digest of that request is `requestDigest` and the signature holds. A receipt re-signed with other arguments, facts, grant, or token record under the same receipt id fails it. With a delegated grant, the request of an allow is the last agent's, and the request of a deny may be any agent's. When a capture rule withholds the arguments, a fact, or the grant, and they are neither disclosed nor opened with the capture key, the verifier cannot rebuild the request. It then reports `policy signature not checked`, as it does for a withheld fact value, and does not pass the signature check.

**Commands that take no policy key.** `verify` and `policy simulate` take the service's key with `--policy-key`, and the console reads it from `authzen.keyFile`. These commands verify receipts but take no policy key: `export`, `completeness`, and the GitHub Action, which runs `verify --markdown` with no upstream or policy key; and in the state package, `review` with the case files it writes, `explain`, and `pack --verify`. They report an attested decision as failing `policy signature (policy key)`, so the receipt counts as not verified, and `export` refuses it. Most of them already report an attested door partner fact the same way, since they take no upstream key. `review` and its case files take `--upstream-key`, but an upstream key does not count for a decision. Check these receipts with `agent-custody verify --policy-key`. Under a private capture rule, where `policy.authzen` is withheld, the commands report `policy signature not checked` instead.

**Not asked at start.** The gateway does not probe the service when it starts, because a question to the service is a decision about a call. A call the service does not answer is denied. `agent-custody check` checks the URL, the key file, and the token variable, and does not ask the service either.

**No decision on the result.** A gateway with `authzen` refuses [`resultPolicy`](#deciding-on-the-result) at start. The service is asked about the call, and the gateway does not ask it about the result, so no policy would be there to decide the second time. Decide on results with a policy file or an OPA server.

**What a receipt can prove.** As with an OPA server, the receipt records what the service said, not the rules behind it. An observed decision is the gateway's account of the answer. An attested decision is the service's own statement, bound to the receipt, the tool, and the request. A reader who holds the service's logs can match `requestDigest` to the request that the service received.

**What a chain's receipt cannot show.** For an allowed call under a delegation chain, the receipt evidences only the last agent's exchange. The earlier agents' answers are not in it. A gateway that set aside an earlier agent's refusal and recorded the last agent's allow would still pass `policy signature (policy key)`. Only the service's own records of the requests under the receipt's `X-Request-ID` would show the refusal. With a service that gives the same answer to the same request, this is the one way left for a gateway to set aside the service's refusal without the receipt showing it. A service whose answer to the same request can change could also be asked again until it allows, and the receipt would not show that either.

**Simulation.** `policy simulate` cannot replay a decision that the service made. The service's rules are not in the receipt, and asking the service again would be a new decision, not a replay. The command never asks the service. It replays those receipts against a proposed Cedar or Rego file, with the recorded decisions as the baseline, so a move from the service to a local file can be checked against history. Give it the service's key with `--policy-key` when the decisions are attested. The console's policy editor edits Cedar files, so it does not apply to a gateway that asks a service. Nor does [`policy check`](#checking-a-draft-against-the-configured-tools): the command and the console refuse such a config, because the gateway runs no local policy to check a draft against.

## Saying why a rule denies

Put a `@reason("...")` annotation before a `forbid` rule. The Claude Code hook shows the text to the agent and to the person who reads the session, and `agent-custody report` prints it before the rule.

```cedar
@reason("force push rewrites shared history")
forbid(principal, action == Action::"Bash", resource)
when { context.args has command && context.args.command like "*git push*--force*" };
```

The hook text is `agent-custody denied this call: force push rewrites shared history (rule policy1, receipt <id>)`. A rule with no annotation shows its id. The annotation is part of the policy file, so it changes the policy digest, but it never changes the decision or the receipt format. Keep the reason short and say what the rule forbids, not what the agent did. Only the Claude Code hook and the report read it today.

## Gotchas

- **Integers only.** `12.50` is not a Cedar value. Send `1250`.
- **Test `has` before reading an optional attribute.** `context.facts.customer.verified` errors if there is no `customer` fact, and an error is a deny. Sometimes that is what you want. When it is not, guard with `context.facts has customer`. `policy check` reports a read of an optional fact without `has` as an error; to deny when the fact is absent, say so: `when { context.facts has customer && … }` in a `permit`, or `unless { context.facts has customer && … }` in a `forbid`.
- **The gateway decides without a schema.** A policy that reads `context.args.ammount` never matches and every refund is denied. Fail-closed hides typos as denials. `policy check` validates the policy against a schema built from the config and names the typo ([below](#checking-a-draft-against-the-configured-tools)); test your policies as well.
- **Scope is enforced outside Cedar.** You cannot use a policy to grant a tool the delegation did not include.

## Testing a policy

The evaluator is a pure function, so a policy test is a unit test. See [test/policy.test.ts](../test/policy.test.ts).

```ts
import { evaluate } from "../src/policy.ts";
import { readFileSync } from "node:fs";

const policy = readFileSync("policy.cedar", "utf8");
const d = evaluate(policy, {
  agentId: "support-agent",
  tool: "stripe.refund",
  context: {
    args: { customer_id: "cust_123", amount: 50000 },
    facts: { customer: { verified: true } },
    grant: { principal: "user_456", scopes: ["customer.lookup", "stripe.refund"] },
  },
});
// d.decision  "allow" | "deny"
// d.reasons   ids of the policies that decided it
// d.errors    evaluation errors, non-empty always means deny
// d.policyDigest  sha256 of the policy text, the same value a receipt will carry
```

Write one case per branch of every `when` clause, plus one for the missing-attribute path.

## Checking a draft against the configured tools

A replay shows how a draft changes the calls already made. It cannot show a permit that is wider than you meant for calls not made yet, an argument name that the tool does not have, or a tool that no rule reaches. `policy check` checks the policy against the tools that the gateway config describes, with Cedar's own validator. It involves no model, no upstream, and no running gateway.

```bash
agent-custody policy check --config gateway.json                        # the config's policyFile
agent-custody policy check --config gateway.json --policy draft.cedar   # a draft, before you save it
```

The command builds a Cedar schema in the shape of the request that the gateway builds (see [How a tool call becomes a Cedar request](#how-a-tool-call-becomes-a-cedar-request)). Each tool is an action on `Agent` and `Tool`. Its `inputSchema` is `context.args`, the fact lookups configured for it are `context.facts`, and the grant is `context.grant` (`principal`, `scopes`, `chain`). With [`oauth`](configuration.md#an-oauth-access-token-instead-of-a-grant), a session holds a grant or an access token, so `context.grant` and `context.token` (`issuer`, `subject`, `clientId`, `scopes`) are each optional, and a rule tests `context has grant` or `context has token` before it reads one; without `oauth` there is no `context.token`. With [`rateLimits`](usage.md#rate-limits), the counts are `context.rate`, each a `Long`; without `rateLimits` the gateway puts no counts in the context, so a rule that reads them is an error. For a tool that [`resultPolicy`](#deciding-on-the-result) names, the same policy decides again on the result, so `context.result` is there too, with `isError` a `Boolean`; it is optional, because the call is decided without it, and a rule tests `context has result` before it reads it. Other tools have no `context.result`. A JSON Schema `string` is a `String`; `integer` and `number` are a `Long`, because Cedar has no floats; `boolean` is a `Boolean`; an `array` with `items` is a `Set`; and an `object` with `properties` is a record. An argument that the schema's `required` list does not name may be absent, so a rule tests it with `has` before it reads it. A fact that is not `optional` is always there; an optional fact needs `context.facts has <name>` first. Then the command validates the policy in Cedar's strict mode and reports:

| Check | Level | What it reports |
|---|---|---|
| `validation` | error | A rule reads an argument that the tool's `inputSchema` does not have, a fact that no lookup gives the tool, a grant field or a count that does not exist (`context.token` without `oauth`, `context.rate` without `rateLimits`), `context.result` on a tool that `resultPolicy` does not name, or an attribute that may be absent without `has` first; compares values of different types; or names a tool that the config does not have. Such a rule either fails to evaluate, and the gateway denies the call, or never matches. Cedar's message names the line and often a fix, such as ``did you mean `amount`?`` |
| `validation` | warn | A rule can never apply, for example one guarded by a fact name that no lookup gives the tool (`context.facts has ordr`), or by `context has result` on a tool that `resultPolicy` does not name |
| `ids` | warn | A rule names an agent `Agent::"oauth:…"` and the config has no `oauth`, so no call has that agent. Or it compares `context.grant.principal` or `context.grant.chain` with a string that starts with `oauth:`, which a grant never names, or `context.token.subject` or `context.token.clientId` with one, which the token's own values never start with. Such a comparison never matches, so a `forbid` on it never applies: the receipt's principal for a token is `oauth:<sub>`, but `context.token.subject` is `<sub>` |
| `precommit` | warn | A permit with no condition on a tool the gateway treats as consequential (named in `precommit` or `operations`, or every tool under `precommit: ["*"]` or `strict`): the call is allowed with any arguments. Under `precommit: ["*"]` or `strict`, a permit with no action and no condition is reported for every tool an MCP server offers, including those the check does not know by name |
| `reach` | warn | No permit names the tool, and no permit applies to every action, so every call that an agent makes to the tool is denied; in observe mode the gateway records the denial and forwards the call. The gateway's own fact lookups through it are not affected, because the policy does not decide them |

The gateway leaves a tool that its Cedar policy denies for every call out of an agent's [tool list](../../../site/reference/gateway.md#what-the-agent-sees), so a tool that `reach` reports is left out of every session's list. The list leaves out more, because it is decided for each session with the agent and its grant or token known: a tool whose permits name other agents, or test the grant, is left out of that session's list, and so is a tool that a `forbid` with no condition denies. The check knows no session, and a forbid states on purpose what it denies, so it reports neither. In observe mode, and under Rego, an OPA server, or an AuthZEN service, the list leaves nothing out.

The command exits 1 when any finding is an error, so it can gate a pull request that changes the policy. `--json` prints the findings as `{ level, check, message }`. The command reads Cedar only; for Rego, see [Testing and simulating a Rego policy](#testing-and-simulating-a-rego-policy). It refuses a config with `authzen`, as the console's editor does: the service decides each call, so there is no local policy to check, and the command never asks the service.

The check types what the config does not describe from how the rules read it: a fact's value, the `value` of a result, the arguments of a tool whose `inputSchema` has no `properties`, an A2A tool's arguments, and the tools of an MCP server. Only the rules that can apply to a tool type what it leaves open, so two tools may read one argument name as different types; rules on one tool that read a value as two different types are an error. An MCP server lists its own tools, so the check knows only the tool names that the config (`precommit`, `facts`, `approvals`, `operations`, `rateLimits.tools`, `resultPolicy`) and the policy use. It cannot catch a misspelt argument of a tool it has no `inputSchema` for, or a misspelt field inside a fact, because the config does not describe a fact's value. A REST tool's `inputSchema` is in the config, so describe the arguments there. When something is left open, the `validation` line names what was not checked for spelling.

The console runs the same check whenever it validates a draft. It shows the report under the editor, and asks before it saves a draft with any error or warning; see [the console](console.md). It asks rather than refuses, even for an error, because strict mode is stricter than evaluation: for example, Cedar reports an error for `ip(...)` or `decimal(...)` on an argument that is not a literal, such as `decimal(context.facts.order.rate)`, though such a policy runs. [Tutorial 72](../examples/72-policy-check.ts) checks the shipped example config with three drafts.

## Simulating a policy against recorded history

Use `policy simulate` before enforcing a tighter policy. It verifies local receipt bundles with your public keys, then evaluates the proposed Cedar text against the arguments and fact values each receipt recorded at call time. Gateway receipts also supply the principal and scopes from their signed delegation as `context.grant`, or from their access token record as `context.token`, and the call counts they recorded as `context.rate`; SDK receipts keep their original context of `args` and `facts: {}`. Replay runs offline, without fetching new facts or executing tools.

```bash
agent-custody policy simulate --policy proposed.cedar --receipts receipts \
  --issuer-key keys/gateway.pub --principal-key keys/principal.pub \
  --out simulation.json
```

For SDK receipts, use the application's public key as `--issuer-key`; no principal key is needed. Add `--log-key keys/log.pub` when another key signed the log's tree heads. Add `--approval-key keys/approver.pub` when the history holds calls that a human approved: `verify` needs those keys for a forwarded call that carries an approval, and the command fails without them. Add `--policy-key keys/authzen.pub` when [an AuthZEN service](#an-authzen-decision-service) signed the decisions: `verify` needs it for an attested decision, and the command fails without it. The command never asks the service, so it replays such a call against the proposed policy, with the service's recorded decision as the baseline. Add `--findings-key keys/engine.pub` when a [content engine](content-checks.md) signed findings: `verify` needs it for an attested finding, and the command fails without it. Each key flag may be repeated when the history spans several keys. The report counts, as `withoutFindings`, the receipts that had no content-check findings to read, those made without the checks or when an engine gave no verdict, and those whose findings are withheld while the draft does not name them; a rule that reads findings was not tested on them. The directory is read in filename order, without recursion, one bundle at a time, so it never holds the tool results of the whole history in memory. A malformed or unverifiable bundle, or invalid Cedar syntax in the proposed policy, fails the command.

A gateway that dies after it forwards a `precommit` call leaves `<id>.authorization.json` and no `<id>.json`. The command verifies each such file as an authorization statement (the issuer key, the tree head, and the inclusion proof) and lists the call under `skipped`, so the report is `INCOMPLETE`. An authorization that does not verify fails the command. An authorization that sits beside its receipt is not read twice.

The command also checks that each `<id>.json` holds receipt `<id>`. A receipt under another file name fails the command, so a copy over the name of another receipt cannot hide that call.

A receipt under a capture rule needs its withheld arguments and fact values to replay. Give `--capture-key-env NAME` to decrypt the values that mode `encrypted` withheld, as `verify` does. Give `--disclose <file>`, which you can repeat, for the values that mode `digest` withheld. Each file is a disclosure as `reveal` writes it, and it applies only to the receipt that its `receiptId` names. A key or a disclosure that does not match a commitment skips that receipt as malformed. The [content checks](content-checks.md) make the findings on the arguments private whenever a capture rule keeps the arguments or the facts private. A draft that names `argsFindings` skips such a receipt unless the key or a disclosure opens it. A draft that does not name it replays the receipt as it would without the checks. The key comes from the environment, never from a flag value.

The report lists every call whose `allow` or `deny` decision changes, grouped by tool and the proposed decision's policy ids or evaluation errors, with the receipt ids and both decisions. A call executed in observe mode may already have a recorded deny: replay compares that recorded decision, not whether the tool ran. Calls with the same decision stay unchanged even when different policy ids match. Cedar evaluation errors remain denials. A receipt with a [decision on the result](#deciding-on-the-result) is replayed twice: once for the call, and once with its result, and a change in the second is listed as phase `result`. When the recorded result was redacted and the proposed policy agrees on the result, the redacted result is replayed too, as phase `redacted result`. A change on the result gives the policy ids of both decisions, what the agent got as `outcome`, and the names of the fields a redaction removed as `redacted`. It never gives a value the agent did not get, even when the key opens it, nor an evaluation error, which can quote the result: like the agent, the report says that the policy could not decide.

Every run records a `runId`, `timestamp`, the proposed text's sha256 as `policyDigest`, and the original digests as `previousPolicyDigests`. `--out` saves the full JSON report, and `--json` prints it to stdout. Changes alone exit 0. A report that cannot replay every call says `INCOMPLETE` and exits 1: `skipped` names each receipt and why. This includes record-only receipts with no policy baseline, withheld arguments or fact values, calls whose receipt is missing, and calls stopped before Cedar could evaluate. Grant failures cannot become permits through a policy change, and neither can an approval refusal or a rate limit refusal: the gateway checks both before Cedar runs, so the call is skipped as a non-policy gate. A receipt whose `rate` a private rule withholds is skipped too. The approval record says so even under a private rule. Withheld results alone do not prevent replay, except where the receipt has a decision on the result: that decision is skipped, and the report is `INCOMPLETE`, until the key or a disclosure gives the result back. A result the gateway kept from the agent is always withheld in its receipt. A reconciliation receipt is a provider read, so no policy decision exists to replay. The report counts it in `reconciliations`, not in `evaluated` or `skipped`, and it does not make the report incomplete. A reconciliation whose original receipt is missing is the exception: the call that it settles cannot be replayed, so the report skips that call and says `INCOMPLETE`. The library trusts a reconciliation receipt only after `verifyBundle` accepts it; the CLI and the console verify first.

The report is an analysis of the supplied receipt directory; it does not prove that the directory contains the whole history. Keep the report beside the proposed policy and review the changed receipt ids before switching from observe mode to enforcement. [Tutorial 28](../examples/28-policy-simulation.ts) records three refunds, stops the gateway, and replays them against a lower limit.

## How an arrival at the door becomes a Cedar request

The [door](door.md) uses the same evaluator for arrivals at your own HTTP surface. `principal` is `Agent::"<agent>"` for the agent a verified grant names (each agent of the chain in turn for a [delegated grant](#delegated-grants)), and `Agent::"unknown"` for every other arrival: a declared name is a claim and stays in the arrival fact. `action` and `resource` are the route the arrival fell under. `context.args` is the request (`method`, `path`, `query`, `headers`, a JSON `body` when small, `bodyBytes`, `bodyDigest`; `bodyOversized: true` and no digest when the body passed `maxBodyBytes`), claimed. The policy reads it with `null` members dropped and numbers that are not safe integers as strings, since Cedar refuses both. `context.facts.arrival` is the door's own observation of the arrival: its `class` (`verified`, `claimed`, `unknown`), `subject`, what became of its `grant`, and its `remote` address. `context.grant` is present only for a verified arrival. A policy that lets `unknown` through on a route lets everything through on that route.

```cedar
permit(principal, action == Action::"catalogue", resource);

permit(principal, action == Action::"refund", resource)
when {
  context.facts.arrival.class == "verified" &&
  context.args.body.amount > 0 &&
  context.args.body.amount <= 5000
};
```

A bound on an amount needs both ends: `amount <= 5000` alone lets a negative refund through, and the door relays the body as it came. A permit that names an agent, `principal == Agent::"shopping-agent"`, is satisfied only by a verified grant for that agent: a declared name never reaches the principal slot. `agent-custody check` still warns on a permit that names an agent without requiring `context.facts.arrival.class == "verified"`, because a policy copied from the gateway reads as if it did.

## Delegated grants

A principal signs the first grant of a chain. That signature attests only the first agent. Each agent below gets its id from the agent above it, which signs its grant. So a policy does not take the id of a sub-agent as proof of who the sub-agent is.

The gateway and the door apply one rule: authority gets smaller along the chain, and never larger.

- The policy decides one time for each agent in the chain, from the first agent to the last. Each decision has that agent as `principal` and the same `action`, `resource`, and `context`.
- The call is allowed only when every decision is an allow. A `forbid` that names an agent applies to every agent below it. A `permit` that names a sub-agent is not sufficient: each agent above the sub-agent must also be permitted.
- When an agent above the last one is not allowed, the receipt records the deny with the rules of that decision in `reasons`, and `errors` names the agent: `the policy does not allow agent "planner", which is above "refunder" in the delegation chain`.
- `context.grant.chain` holds the agent ids of the chain. Cedar reads a list as a set, so use `contains`. Rego and OPA read the list in order, root first.

```cedar
permit(principal, action == Action::"customer.lookup", resource);

permit(principal, action == Action::"stripe.refund", resource)
when { context.args.amount <= 100000 };

forbid(principal == Agent::"intern-agent", action == Action::"stripe.refund", resource)
when { context.args.amount > 1000 };

forbid(principal, action == Action::"stripe.refund", resource)
when { context.grant.chain.contains("contractor-agent") };
```

With this policy, a sub-agent of `intern-agent` refunds at most 1000, whatever id its grant names. A grant with `contractor-agent` at any position in its chain refunds nothing. `policy simulate` applies the same rule when it replays a receipt.

Two more rules apply to a delegated grant at the gateway:

- A tool under an [approval rule](approvals.md) is denied. An approval names one agent, and the approver reads that id. Give the agent a grant that the principal signs.
- A delegated grant that names its agent by a did:key gets no session, because the gateway cannot check that the caller holds the key. The [door](door.md#a-did-key-agent) accepts such a grant only on a request that the key signed.

## Deciding on the result

A decision before the call cannot know what the upstream will answer: a customer lookup that returns an email the agent must not see, or an export with a field it may not hold. For a tool named in the gateway's [`resultPolicy`](../../../site/reference/gateway.md#a-decision-on-the-result), the same policy decides a second time, after the upstream answers and before the agent gets the answer, with the answer in `context.result`: `isError`, and `value`, the answer's one text item parsed as JSON when it parses, or its structured content. On a deny the agent gets an error; with `redact`, it gets the answer without the named fields, when the policy allows what is left. The policy is a Cedar or Rego file or an OPA server; a gateway that asks an [AuthZEN service](#an-authzen-decision-service) refuses `resultPolicy`.

```cedar
permit(principal, action == Action::"customer.lookup", resource);

forbid(principal, action == Action::"customer.lookup", resource)
when { context has result && context.result.value has email };
```

The call is decided without `context.result`, so a rule on the result tests `context has result` first: without it, the call itself is an error and denied. The agent's [tool list](../../../site/reference/gateway.md#what-the-agent-sees) is decided as the call is, so a rule on the result alone takes no tool out of it. The rest of the context is the call's: the arguments, the facts, the grant, or `context.token` for a session opened with an [access token](configuration.md#an-oauth-access-token-instead-of-a-grant), and the counts in `rate`. The `permit` decides both times, so a tool whose call is allowed is allowed its result unless a `forbid` on the result matches. A value that is not an object makes `has` an error, which denies: a lookup that answers plain text is withheld under this policy. Cedar reads the result as it reads a fact, so a `null` field is left out, and a `null` inside a list, a float, or a reserved form such as `__entity` denies. A float denies because results and facts are both values an upstream answered the gateway, and a fact already denies one. The gateway's front door reads floats the other way: its `cedarArgs` turns a float in the agent's arguments into a string, a second pattern still to be reconciled. To pass on a result with a float the policy need not read, `redact` that field: the first deny runs the redact path, and the policy decides on what is left. A Rego or OPA policy reads `input.context.result` unchanged.

The policy must read the value the agent gets. JSON text with a key twice in one object, where JSON keeps the last, is an answer the policy cannot read, and denies. So is a number that is not finite once read, such as `1e400`; one above 2^53 − 1 in magnitude, integer or not, since its integer part may have been rounded; and one with a non-zero digit before its exponent that reads as `0`, such as `1e-400`, since a rule such as `value > 0` would answer otherwise than the text. The rule compares values, not text: `12.50`, `1.0`, `1e2` and `-0` are read as the values they write.

A tool that a fact looks up cannot also have a decision on its result. A fact's answers reach the receipts of the calls it is for as `facts.<name>`, where no decision on the result sees them; give those calls a capture rule on `facts` to keep them out of receipts in clear.

## Deciding on content findings

The gateway's [content checks](content-checks.md) read each call's arguments, and the result of each tool named in `resultPolicy`, for secrets, personal data, and instructions aimed at the model. What they find is a fact: `context.facts.argsFindings` when the call is decided, and `context.facts.resultFindings` when the result is. A finding refuses nothing by itself. A rule that reads it does.

```cedar
// a secret in the arguments refuses the call, whatever the tool
forbid(principal, action, resource)
when { context.facts has argsFindings && context.facts.argsFindings.categories.contains("secret") };

// an instruction aimed at the model in a customer record
forbid(principal, action == Action::"customer.lookup", resource)
when { context.facts has resultFindings && context.facts.resultFindings.categories.contains("instruction") };

// a card number in a customer record
forbid(principal, action == Action::"customer.lookup", resource)
when { context.facts has resultFindings && context.facts.resultFindings.kinds.contains("personal.card-number") };

permit(principal, action == Action::"customer.lookup", resource);

permit(principal, action == Action::"stripe.refund", resource)
when { context.args has amount && context.args.amount <= 100000 };
```

With `"facts": []` and `"resultPolicy": { "customer.lookup": { "redact": ["notes", "card"] } }` in the config:

- A refund whose `memo` holds a token is refused (`Denied by policy: policy0`) before the tool hears anything. The receipt records `secret.jwt` at `/memo`, not the token.
- A lookup is decided without `resultFindings`, so the first two rules on the result do not apply to the call, and it goes. A record whose `notes` carries an instruction and whose `card` holds a card number is denied on the result, `notes` and `card` are removed, and what is left has only an email finding, so the policy allows it. The agent gets the record without those two fields. With no `redact`, the agent gets `Denied by policy: the call ran, and its result is withheld: policy1; policy2` (the two ids in either order, because the evaluator does not sort them).

Three things to know when you write such a rule:

- Cedar reads `categories` and `kinds` as sets, so use `contains`. `findings` is there for a rule that names an exact `{ kind, at }`, and for a reviewer.
- A finding that stays after a redaction is one the removed fields did not hold. The second decision sees the findings without those at or under the removed fields. A finding in a field's *name* sits at the object that holds the field, so removing the field does not drop it.
- A limit can stop the reading. Then the fact says `complete: false`, and `kinds` still holds every kind found in what was read. A policy that must not pass content it could not read denies on it: `forbid(principal, action, resource) when { context.facts has resultFindings && !context.facts.resultFindings.complete };`.
