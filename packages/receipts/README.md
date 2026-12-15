# agent-custody

**Proof of what your AI agents did.** Give your agents real power, without losing control of them.

Chain of custody for AI agents: a signed receipt for every tool call, checkable with public keys alone. What each check proves, and against whom, is [a table below](#what-a-receipt-proves-and-what-it-does-not).

Five producers, one receipt format, one verifier.

- **The gateway** is an MCP proxy between an agent and the systems it can affect: MCP servers, REST APIs described as tools, and other agents it delegates to over A2A. For every tool call, allowed or denied, it checks a delegation grant signed by the human principal (or, over HTTP, an OAuth access token from your authorisation server) and any required human approval of the exact arguments, gathers the facts the policy needs by calling upstream itself, evaluates a Cedar or Rego policy that fails closed (Rego from a file or from your own OPA server), or asks your own decision service over the OpenID AuthZEN API, forwards the call only on allow, can have the policy decide again on the tool's result before the agent gets it, and emits a signed receipt appended to a Merkle transparency log. Behind Amazon Bedrock AgentCore Gateway, the same grant check and policy run as a Lambda interceptor at the gateway's REQUEST and RESPONSE points, with receipts to S3 ([the AgentCore Gateway interceptor](docs/agentcore.md)).
- **The door** is the gateway turned around: a reverse proxy in front of your own website, API, or forms. Every arrival, a browser, an API client, a crawler, or an agent, is classified by what it presented (a grant signed by a principal you trust, an OAuth access token from your authorisation server, a Web Bot Auth signature checked against the signer's key directory, or a passport from an [agent registry](docs/agent-registry.md) you trust under its agent's signature, makes it `verified`; an assertion the door cannot check is `claimed`; nothing is `unknown`), decided by a Cedar policy for its route, relayed or refused, and receipted either way with the same receipt. A Node site can run the same loop in its own process: `app.use(door("door.json"))` in Express, or a wrapper around a Next.js route handler ([the door in your Node app](docs/door-middleware.md)). A site in Go, Rails, Django, or Spring asks a door in authz mode from a middleware ([the door in Go, Rails, Django, and Spring](docs/door-languages.md)). A site already on Cloudflare runs the same decision at the edge, as a Worker that receipts to an R2 bucket and the hosted log ([the door as a Cloudflare Worker](docs/door-worker.md)). A partner detection engine (Cloudflare Bot Management, HUMAN, DataDome, PingOne Protect, behind an adapter that holds a key) can sign its verdict for each arrival, and the policy reads it and the receipt carries it, attested; `scripts/pingone-protect.ts` is the adapter for PingOne Protect. With `behaviour` in its config the door adds its own behaviour and fingerprint signals to each arrival: nine flags that the policy reads as reasons to ask for a challenge or a grant. Each flag is wrong for some arrivals, and the door refuses nothing because of one ([door signals](docs/door-signals.md), [door error rates](docs/door-error-rates.md)). It is the first piece of an agent front door; it does not yet detect agents in web traffic itself, and says so ([the door](docs/door.md)).
- **The egress witness** covers the calls that go around the gateway. Under egress lockdown, a locked-down agent's network reaches only the gateway and the witness. The witness is a forward proxy: it identifies the agent by the proxy credential it checked, lets a Cedar or Rego policy decide per destination, relays or refuses the connection, and receipts it either way (issuer kind `egress`). It records the destination, the times, and the byte counts. It never records a payload, because there is no TLS interception. It sees nothing when lockdown is off, and it relays no protocol other than HTTP. A receipt is an observed bypass, not a record of what was done.
- **The ACS Guardian**, a spike, answers an agent that asks before it acts over the OWASP Agent Control Standard: it decides `steps/toolCallRequest` and `steps/toolCallResult` by a Cedar policy and receipts each decision (issuer kind `guardian`). It carries out nothing, and the agent chooses to ask and to obey, so a receipt proves the decision, not that the call ran or did not ([the ACS Guardian](docs/acs.md)).
- **The SDK** is an interceptor inside the agent's own process, hooked into the framework's tool-call callbacks: Claude Code, the Claude Agent SDK, the OpenAI Agents SDK, the Vercel AI SDK, OpenClaw, DeepSeek Harness, Hermes, Google ADK, LangChain, or any function you wrap. It reaches everything the gateway cannot see and issues the same receipts, labelled as self-reported.

Anyone holding the public keys can verify a receipt offline. The agent is not trusted. The layer around it is, and the receipt says exactly how far that trust extends, starting with who issued it. What the receipt file carries of a call is a choice per tool: a field can be withheld as a commitment or encrypted under your key, and the verifier recomputes the digests when it is shown the values.

- [Reference](https://docs.agent-custody.dev/reference/): every function, endpoint, MCP tool, and command with its request and response
- [Tutorials](docs/tutorials.md): runnable examples, one per aspect of the code, all executed by the test suite
- [Put the door in front of a site](docs/door-quickstart.md): a fifteen-minute quick start for a site owner, from keys to verified receipts.
- [The door](docs/door.md): a receipted reverse proxy in front of your own site or API; what it knows about an arrival, how an arrival becomes a Cedar request, what the arrival gets back, behind stock nginx or Envoy as their authz check (receipts of the decision, not the result), a partner engine's signed verdict with the adapter for PingOne Protect, and what it does not do yet
- [The egress witness](docs/egress.md): a receipted forward proxy for calls that go around the gateway; lockdown, how the witness knows the agent, the Cedar request (or Rego input) per destination, the receipt, and what it cannot see: payloads, traffic when lockdown is off, and non-HTTP protocols
- [Writing egress policies](../../site/guide/egress-policies.md): per-agent allow lists, wildcard hosts and the `*.example.com` trap, ports, IP literals, why a provider that needs a credential stays in the gateway, `forbid`, and rolling out from observe mode with `egress draft-policy`; every example is tested
- [The ACS Guardian](docs/acs.md): agent-custody as an OWASP Agent Control Standard Guardian for `steps/toolCallRequest` and `steps/toolCallResult`; each decision a receipt a third party can check, the ACS sections it relies on, and what it does not implement
- [The door in your Node app](docs/door-middleware.md): the same decision loop in-process, as Express middleware or a Next.js route-handler wrapper; quick starts for both, what the app receives, and what the receipt records of its answer and what it does not
- [The door in Go, Rails, Django, and Spring](docs/door-languages.md): standard-library middleware for `net/http`, Rack, Django and WSGI, and the JDK `HttpServer`, with a Spring filter snippet, each a client of the door's authz check that fails closed when the door does not answer
- [Door signals](docs/door-signals.md): every field of the arrival fact and of a partner engine's signed verdict, and the door's own behaviour and fingerprint signals, labelled checked, observed, or a claim, with what each does and does not mean, who gets flagged wrongly, and how a policy should read it
- [The agent registry](docs/agent-registry.md): an organisation registers its agents on the portal by their did:keys and the portal signs each a passport; a door that holds only the registry's key admits them as `verified`, and its policy reads their owner and capabilities
- [Admission lists](docs/admission-lists.md): a site's own named lists of agents (by registry entry, ERC-8004 identity, or key) that its door matches and its policy reads, and the registry's search by capability that fills them
- [Door error rates](docs/door-error-rates.md): how `agent-custody door measure` measures how often each flag of the door's signals is wrong, and the measured rates
- [An OAuth access token instead of a grant](docs/configuration.md#an-oauth-access-token-instead-of-a-grant): the gateway and the door accept a JWT access token (RFC 9068) from the authorisation server their config names; how a client finds that server (RFC 9728 metadata and a 401 challenge), what is checked, what the receipt says of it, and what is not supported
- [A credential per user, by token exchange](docs/configuration.md#a-credential-per-user-by-token-exchange): the gateway exchanges the caller's access token (RFC 8693) for a token whose audience is a REST, MCP-over-HTTP, or A2A upstream, so the upstream sees the user and not the gateway; how it fails closed, what is kept, and what the receipt says
- [A credential per user, kept in the vault](docs/configuration.md#a-credential-per-user-kept-in-the-vault): for an upstream with its own OAuth or API keys, each user's credential is kept encrypted, put there by an operator or by the user's consent at the upstream, refreshed when it expires, and never sent for anyone else
- [Financial operations](docs/financial-operations.md): durable operation ids, provider idempotency keys, atomic daily budget reservations, and reconciliation receipts for uncertain outcomes
- [The gateway console](docs/console.md): an admin service for the person who runs a gateway: config, tools, receipts with a verdict each, a policy editor that checks a draft against the configured tools and replays recorded calls before it saves, grant revocation, and an audit trail
- [The AgentCore Gateway interceptor](docs/agentcore.md): receipts for tool calls through Amazon Bedrock AgentCore Gateway, from one Lambda function at its REQUEST and RESPONSE points; setting it up, what the agent sees, how the two invocations meet, and its limits. Not yet run in an AWS account
- [Configuring the gateway](docs/configuration.md): who may use which tools and where the tools live, a worked example with two agents, the Docker image, and `agent-custody check` to validate a config before it starts
- [Usage guide](docs/usage.md): gateway setup, wiring into Claude Desktop, Claude Code, or your own agent loop, and the gateway as an A2A agent between agents that delegate to each other, private evidence: what the receipt file carries of each call, and searching receipts and exporting offline cases with the state package's review console
- [Live Codex recovery demo](docs/codex-recovery.md): a real support agent, incorrect CRM memory, operator-reviewed compensation, and verified receipts; an opt-in live run with offline regression coverage
- [Human approvals](docs/approvals.md): short-lived signatures over the exact action, two-person thresholds, single-use enforcement, offline verification, approval requests that the gateway leaves for a person to sign from the command line, and approvals through the enterprise IdP by OpenID CIBA
- [The interceptor SDK](docs/sdk.md): Claude Code hooks, the Claude Agent SDK, adapters for the OpenAI Agents SDK, Vercel AI SDK, LangChain, OpenClaw and DeepSeek Harness, a Hermes Agent plugin and Google ADK callbacks through the Python package, and wrapping tool functions in anything else
- [Writing policies](docs/policies.md): how a tool call becomes a Cedar request or Rego input, with tested examples, a Rego file against an OPA server, asking an AuthZEN decision service instead, checking a draft against the configured tools with `policy check`, and replaying history against a proposed policy with `policy simulate`
- [Verifying a receipt](docs/verification.md): what each check means and what a verified receipt does and does not prove
- [What the evidence satisfies](docs/compliance.md): the receipts, packs, and certificates mapped to SOC 2, ISO 27001, UK GDPR, the EU AI Act, FINRA, MAS, Colorado, DORA, the CSA AI Controls Matrix, the OWASP agentic guidance, and ISO/IEC 42001. Each regulation has a primary source, an "as of" date, and a list of what a receipt does not supply
- [Anchoring the log on a chain](docs/anchoring.md): the log's checkpoints committed to Ethereum mainnet, or another EVM chain the installation picks, from a published address, what that proves and what it does not, running the anchor, and `log-check` against the chain
- [Receipts on a pull request](docs/github-action.md): the GitHub Action that verifies a directory of receipt bundles and posts one table on the pull request, the workflow file to copy, the `export` command that copies the receipts into the branch, and why a committed receipt publishes the call unless a capture rule withholds it
- [Completeness](docs/completeness.md): an auditor's read-only key lists the provider's objects and matches each to a verified receipt, so an action taken outside the gateway shows up, for Stripe and for GitHub. A Stripe object that a site behind the door made is matched to its door receipt
- [Payment mandates and agent identity](docs/mandates.md): the design for fitting grants and receipts to Google's AP2 mandates, Visa's Trusted Agent Protocol and Mastercard Agent Pay; not yet built
- [Threat model](docs/threat-model.md): every party who could make a receipt false, the move, what stops it, and whether that is a property of the evidence or of the deployment; and what is not defended
- [What a receipt costs](docs/performance.md): each step of the issuer's hot path in microseconds, measured with `bun run bench`, what is and is not fsynced, and where the time goes
- [Aligning with IETF SCITT](docs/scitt.md): the receipt as a SCITT signed statement, the log as a transparency service, our RFC 9162 proofs as COSE Receipts (RFC 9942), what differs and the options for each, an agent-action profile, and the steps toward the working group
- [Reading a Perathos log](docs/perathos.md): `verify-perathos` checks another project's agent records, a Perathos session log, against its spec; what a valid log proves and does not, and how its fields map onto an agent-custody receipt

## Getting started

```bash
npm install @agent-custody/receipts        # or bun add, pnpm add
```

Published on npm as [`@agent-custody/receipts`](https://www.npmjs.com/package/@agent-custody/receipts): compiled JavaScript with type declarations, Node 22 or later, Apache-2.0.

Record receipts from inside your own agent, no gateway needed. Generate a signing key, point a config at it, wrap the functions the agent calls:

```bash
npx @agent-custody/receipts keygen --dir keys --name app
```

```json
{ "agentId": "billing-bot", "identity": { "keyFile": "keys/app.key" }, "receiptsDir": "receipts", "logFile": "log.jsonl" }
```

```ts
import { createSdkIssuer, loadSdkConfig, loadPublicKey, verifyBundle } from "@agent-custody/receipts";

const issuer = createSdkIssuer(loadSdkConfig("./sdk.json"));
const refund = issuer.wrap("stripe.refund", async (args: { amount: number }) => stripe.refund(args));
await refund({ amount: 5000 });                 // one signed receipt in receipts/, one leaf in log.jsonl

const bundle = JSON.parse(readFileSync("receipts/<id>.json", "utf8"));
verifyBundle(bundle, { issuerKeys: [loadPublicKey("keys/app.pub")], logFile: "log.jsonl" }).ok;   // true
```

To put the gateway in front of Stripe refunds instead, with a refund policy and a test-mode refund verified end to end, run `npx -y @agent-custody/receipts init refunds --dir refunds`, then the same with `--run` ([getting started](../../site/guide/getting-started.md#stripe-refunds-in-one-command)).

To see first what it would have caught, `npx -y @agent-custody/receipts audit-sessions --since 7d` reads your past Claude Code transcripts against the starter policy and writes nothing ([docs/sdk.md](docs/sdk.md#before-you-install-your-past-sessions)). For your own Claude Code sessions, one command does the whole setup (key, config in observe mode, starter deny policy, hooks), and `agent-custody report` lists the calls the policy would have denied: `npm install -g @agent-custody/receipts`, then `agent-custody init claude-code`, then see [docs/sdk.md](docs/sdk.md#claude-code).

Framework hooks and adapters, including Claude Code, the OpenAI Agents SDK, the Vercel AI SDK, LangChain, OpenClaw, DeepSeek Harness, Hermes and Google ADK, are in [docs/sdk.md](docs/sdk.md). To enforce rather than record, put the gateway between the agent and its tools: `npx @agent-custody/receipts gateway --config gateway.json`, set up in [docs/usage.md](docs/usage.md); between an agent and the agents it delegates to over A2A, `--a2a` serves the gateway as an A2A agent itself. The gateway is listed in the [MCP Registry](https://registry.modelcontextprotocol.io/) as `io.github.svayatta/agent-custody`; its entry is [server.json](server.json), published after each npm release by running the `mcp-registry` workflow from the Actions tab (GitHub OIDC, no token).

## How it fits together

The [architecture guide](../../site/guide/architecture.md) adds the customer-side and hosted split, the data model, and sequence diagrams for onboarding, revocation, and verification.

```mermaid
flowchart LR
    P["Principal<br/>(human or org, holds a signing key)"]
    A["Agent host<br/>Claude Desktop, Claude Code,<br/>LangGraph, custom loop"]
    S["SDK interceptor<br/>inside the agent process:<br/>hooks or wrapped tools"]
    G["agent-custody gateway<br/>scope check → fact lookups → Cedar policy"]
    U["Upstream MCP server<br/>Stripe, database, GitHub, ..."]
    R[("receipt bundles<br/>receipts/*.json")]
    L[("Merkle log<br/>local file, or a remote log<br/>run by someone else")]
    V["Verifier<br/>auditor, counterparty, CI job"]
    O["Observability<br/>OTel, Splunk, LangSmith, Arize"]

    P -- "signed delegation grant" --> G
    A -- "MCP tools/call" --> G
    G -- "only on allow" --> U
    U -- "result" --> G
    G -- "result + receipt id, or denial + receipt id" --> A
    G -- "signed receipt (issuer: gateway)" --> R
    G -- "leaf hash" --> L
    A -. "in-process tool calls" .-> S
    S -- "signed receipt (issuer: sdk)" --> R
    S -- "leaf hash" --> L
    R --> V
    L -. "copy of the log (optional)" .-> V
    P -. "public key" .-> V
    G -. "public key" .-> V
    A -. "traces (unchanged)" .-> O
    G -. "one span per receipt, OTLP" .-> O
    S -. "one span per receipt, OTLP" .-> O
```

Three parties hold keys. The **principal** signs a grant saying which agent may use which tools until when. The **issuer**, gateway or SDK, signs every receipt and every tree head. The **verifier** holds only public keys and needs no access to the issuer, the agent, or the upstream system.

## Five producers, one receipt

| | gateway | door | egress witness | ACS Guardian | SDK |
| --- | --- | --- | --- | --- | --- |
| where it runs | separate process between agent and tools | separate process between the world and your own site or API, or in-process in a Node site | forward proxy in a locked-down agent's network path | separate process the agent asks, one JSON-RPC document at a time | inside the agent's process |
| what it sees | MCP tool calls | every HTTP arrival, by route | each connection that does not go to the gateway: destination, times, byte counts, never the payload | the tool-call requests and results the agent chooses to send | whatever the framework's hooks expose |
| enforcement | yes, denied calls never reach upstream | yes, refused arrivals never reach the origin | yes, refused connections are never opened; only under lockdown, since an agent can ignore the proxy | no: it decides, and the agent honours the answer or not | only where a hook can block |
| provenance of its fields | `attested` and `observed` | `observed`; `attested` only when the arrival presented a grant, else `claimed` | `observed`; the agent is `observed` only through a proxy credential the witness checked, else `claimed` | the decision and the policy `observed`; the agent, the tool, and the arguments `claimed` | `claimed`, all of them |
| what a verifier learns | the agent could not skip or forge this | the arrival could not skip or forge this; who it was is proven only with a grant | the agent connected to this destination around the gateway; not what it sent | the Guardian made this decision on this request under this policy; not that the call ran | the agent's process reported this and it has not changed since |
| install | one line in the host's MCP config | a reverse proxy in front of the origin, or `app.use(door(...))` in Express and `guard.route(handler)` in Next.js | a forward proxy plus egress lockdown (`deploy/gateway/lockdown`) | `agent-custody acs --config acs.json`, or `createAcsGuardian` in code | a hook entry or a wrapped function |

Every receipt names its issuer, and the verifier prints what that issuer kind is worth before anything else. A dashboard full of `sdk` rows is the reason to route the consequential calls through the gateway. The door is the gateway turned around ([the door](docs/door.md)). The egress witness receipts the connections that go around the gateway ([the egress witness](docs/egress.md)). The ACS Guardian receipts the decisions it gives an agent that asks ([the ACS Guardian](docs/acs.md)).

### Supported hosts and frameworks

| host or framework | producer | enforce + record | record only | tested against |
| --- | --- | --- | --- | --- |
| any MCP host: Claude Desktop, Claude Code, Cursor, custom | gateway | yes | | a real MCP client and upstream over stdio |
| Codex CLI (headless) | gateway | yes | | a manual `codex exec` run and offline MCP recovery checks; [guide](docs/codex-recovery.md) |
| Claude Code | SDK | `hook` command, PreToolUse deny; `init claude-code` sets it up | PostToolUse | the documented hook contract, via stdin; `init` and `report` against a temporary home |
| Claude Agent SDK | SDK | `claudeAgentHooks` | same | the same handler |
| OpenAI Agents SDK (JS) | SDK | `wrapTools` | `observeRunner` | a real `Runner` with a scripted model |
| Vercel AI SDK | SDK | `wrapTools` | | a real `generateText` loop over the SDK's mock model |
| LangChain / LangGraph (JS) | SDK | `tool(issuer.wrap(fn))` | `ReceiptCallbackHandler` | real `StructuredTool` invocations |
| OpenClaw | SDK | `registerOpenClaw` / `openclawHooks`: `before_tool_call` deny | `after_tool_call` | OpenClaw's documented hook contract, in the plugin's process |
| DeepSeek Harness | SDK | the module is the plugin: `tools/pre-execute` deny | `tools/post-execute` | the harness's tool waterfall types, driven as the harness drives them |
| Hermes Agent | sidecar + [Python package](../python/README.md) | `agent_custody.hermes`: `pre_tool_call` block | `post_tool_call` | the documented hook contract, against a live sidecar |
| Google ADK | sidecar + [Python package](../python/README.md) | `adk_callbacks`: `before_tool_callback` skips | `after_tool_callback` | the real package, ADK's runner with a scripted model |
| anything else | SDK | `issuer.wrap(name, fn)` | `issuer.record` | plain functions |
| Python: LangChain, OpenAI Agents SDK, CrewAI, Claude Agent SDK | sidecar + [Python package](../python/README.md) | `wrap_tools` (OpenAI Agents, CrewAI), `claude_hook` PreToolUse deny, `client.wrap` | `ReceiptCallbackHandler` | the real Python packages, receipts checked by this verifier |
| Go, Java, Rust, any language with HTTP | sidecar | decide then record | record | [examples/languages](examples/languages), each run against a live sidecar |
| any MCP host in any language: Claude Agent SDK Python, OpenAI Agents Python | gateway | yes | | the gateway is an MCP server; [usage.md](docs/usage.md#python-hosts) |
| any REST API, as tools the agent reaches through the gateway | gateway, `rest` upstream | yes | | a stand-in HTTP API; [usage.md](docs/usage.md#setup-step-by-step) |
| any MCP host whose tools sit behind Amazon Bedrock AgentCore Gateway | gateway, as a Lambda interceptor at the gateway's REQUEST and RESPONSE points | `export { handler } from "@agent-custody/receipts/agentcore"` | | the interceptor events AWS documents for MCP targets, with stand-ins for S3, Secrets Manager, and the log; its SigV4 signer against AWS's published S3 examples, and its S3 store against MinIO in CI; not yet run in an AWS account; [guide](docs/agentcore.md) |
| any agent reached over A2A (Google ADK `RemoteA2aAgent`, or any A2A client) | gateway, `a2a` upstream and `gateway --a2a` | yes | | stand-in A2A agents in both wire formats; ADK's own `to_a2a` and `RemoteA2aAgent` in the Python suite; [usage.md](docs/usage.md#the-gateway-as-an-a2a-agent) |
| a site any agent arrives at, built on Express or Connect | door, in-process | `app.use(door("door.json"))` | | Express 5.2.1 with `express.json()`, `express.urlencoded()`, and a raw stream read after the door; [guide](docs/door-middleware.md) |
| a site any agent arrives at, built on Go `net/http`, Rails (Rack), Django (or WSGI), or Spring | door, authz mode, asked by a middleware | `Door(url, timeout)(handler)`, `AgentCustody::Door`, `DoorMiddleware` / `DoorWSGI`, `CustodyDoor` with a filter | | each example against a live door: Go through `ServeHTTP`, Rack with a Rack env, WSGI under `wsgiref`, Django with a stand-in request and `HttpResponse`, the JDK `HttpServer` filter; the Spring filter is a doc snippet, not compiled; [guide](docs/door-languages.md) |
| a site any agent arrives at, served through Cloudflare | door, as a Worker at the edge | `deploy/door/cloudflare-worker`, `wrangler deploy` | | the Worker bundle `wrangler deploy` builds, run in workerd (Miniflare) with stand-ins for the origin, the log, and a key directory; `wrangler deploy --dry-run` by hand; not yet a deployment to Cloudflare itself; [guide](docs/door-worker.md) |
| a WordPress site: its comments, login, registration, and other forms | door, as a plugin in PHP | `deploy/door/wordpress`, a zip uploaded in the WordPress admin | | the door class under the PHP command line, its receipts through `verifyBundle` and its presets against Cedar; by hand, `smoke.sh` on a stock WordPress 7.1.5 container; it checks no grant, signature, or passport; [guide](docs/door-wordpress.md) |
| a site any agent arrives at, built on Next.js (App Router) | door, in-process | `guard.route(handler)` on each route handler | | fetch `Request` and `Response` objects in the tests; by hand, a fresh `create-next-app` (Next.js 16.4.6) under `next dev` and `next start`; [guide](docs/door-middleware.md) |

The framework packages, `pg`, and `@node-saml/node-saml` (for SAML sign-in to the portal) are optional peer dependencies. Each adapter imports only from its own package.

## One tool call, end to end

```mermaid
sequenceDiagram
    participant Agent
    participant Gateway
    participant Upstream as Upstream MCP server
    participant Log as Merkle log

    Agent->>Gateway: tools/call stripe.refund {customer_id, amount}
    Gateway->>Gateway: tool in signed grant's scopes?
    Gateway->>Upstream: tools/call customer.lookup {customer_id}
    Upstream-->>Gateway: {verified: true}
    Note over Gateway: facts.customer = that result, labelled "observed"
    Gateway->>Gateway: Cedar: permit if amount ≤ limit and facts.customer.verified
    alt allow
        Gateway->>Upstream: tools/call stripe.refund {customer_id, amount}
        Upstream-->>Gateway: {refund_id, status}
    else deny
        Note over Gateway: no upstream call is made
    end
    Gateway->>Gateway: build in-toto statement, sign (DSSE, Ed25519)
    Gateway->>Log: append canonical envelope
    Log-->>Gateway: leaf index, inclusion proof, root
    Gateway->>Gateway: sign tree head, write bundle to receipts/
    Gateway-->>Agent: result or denial, _meta["agent-custody/receipt"] = id
```

Denied calls get receipts too. "The agent tried to pay out funds and was refused" is evidence worth keeping.

## Anatomy of a receipt bundle

```mermaid
flowchart TB
    B["receipt bundle (one JSON file)"]
    B --> E["envelope: DSSE, signed by gateway key"]
    B --> T["treeHead: DSSE, signed by gateway key<br/>{treeSize, rootHash, timestamp}"]
    B --> I["inclusion: {leafIndex, treeSize, hashes[]}"]
    E --> S["in-toto Statement v1"]
    S --> SU["subject: tool-call:&lt;tool&gt;:&lt;id&gt;<br/>digest = sha256(args)"]
    S --> PR["predicate"]
    PR --> P0["issuer: gateway or sdk, keyid, framework"]
    PR --> P1["principal, agent, delegation<br/><b>attested</b>: signed by principal key (gateway)"]
    PR --> P2["tool, facts, policy decision, execution<br/><b>observed</b>: gateway obtained it (gateway)"]
    PR --> P3["args, model id, session<br/><b>claimed</b>: agent-supplied, unchecked (both)<br/>every field, when issued by the sdk"]
```

Every field carries a provenance label. This is the design decision that matters most, and it is what a verifier reads back.

| provenance | meaning | today's examples |
| --- | --- | --- |
| `attested` | signed by a key other than the issuer's | principal id, agent id, the delegation grant (gateway receipts) |
| `observed` | the issuer obtained it deterministically, outside the agent's control | upstream tool results, fact lookups, the policy decision, execution status (gateway receipts) |
| `claimed` | originated from the agent, the model, or the agent's own process, no independent check | tool arguments, the model id, session ids, and every field of an SDK receipt |

## Quick start

```bash
bun install                              # from the repository root, once for the workspace
cd packages/receipts
node scripts/demo.ts                     # gateway: keys, grant, policy, four tool calls, verification, a tampering attempt; then the SDK wrapping the same tool
node examples/01-keys-and-signing.ts     # first of the step-by-step examples, see docs/tutorials.md
bun run test                             # this package; `bun run test` at the root runs every package
```

Everything runs on plain Node 22 or later. No build step, no `npx`, no `tsx` needed on the command line.

The demo leaves everything in `demo-out/`, including receipts from both producers. Verify a receipt by hand:

```bash
node src/cli.ts verify demo-out/receipts/<id>.json \
  --issuer-key demo-out/keys/gateway.pub \
  --principal-key demo-out/keys/principal.pub \
  --log demo-out/log.jsonl
```

Exit code 0 means every check passed. See [docs/verification.md](docs/verification.md) for what the report means.

To issue receipts from your own agent code, without a gateway:

```ts
import { loadSdkConfig } from "./src/config.ts";
import { createSdkIssuer } from "./src/sdk/index.ts";

const issuer = createSdkIssuer(loadSdkConfig("./sdk.json"));
const refund = issuer.wrap("stripe.refund", async (args: { amount: number }) => stripe.refund(args));
```

[docs/sdk.md](docs/sdk.md) has the config file and the per-framework adapters.

## What a receipt proves, and what it does not

| claim | verifier | adversary | mechanism | status |
| --- | --- | --- | --- | --- |
| receipt was not altered after issue | anyone | later editor | DSSE signature over canonical JSON | done |
| receipt was issued in sequence, none removed | auditor with a log copy | operator rewriting history | Merkle inclusion proof + recomputed root | done |
| the principal really delegated this scope to this agent | anyone with the principal's key | operator, agent | grant signed by principal key, checked for scope and validity window | done |
| the policy decision was made against this exact policy | anyone | operator swapping policies | sha256 of policy text in the receipt | done |
| facts the policy relied on were not asserted by the agent | anyone reading the receipt | agent | facts fetched by the gateway, recorded with their own digests, labelled `observed` | done |
| the side effect was committed to the log before it happened | anyone with a log copy | operator, log outage | for tools in `precommit`, or every tool under `strict`, a signed authorization logged first, embedded in the receipt with its leaf position, checked to precede the receipt | done |
| the upstream system actually executed the action | anyone with the upstream's key or the provider's secret | operator | the upstream signs its result for the receipt, or the provider's own delivery signature (Stripe, GitHub) is embedded and checked | done, for upstreams that sign |
| the operator itself cannot mint a false receipt | regulator, counterparty | operator | needs a TEE gateway with an attested build ([#179](https://github.com/svayatta/agent-custody/issues/179)), and the provider's own records to catch actions outside the gateway ([#178](https://github.com/svayatta/agent-custody/issues/178)) | **not done** |
| which model produced the call | anyone | operator | no hosted provider signs model identity | **not possible today**, labelled `claimed` |
| an SDK receipt reflects what the tool really did | anyone | agent's own process | none; the SDK shares a process with the agent | **by design not claimed**; issuer kind `sdk` says so |

If a vendor tells you their receipts prove more than the first five rows, ask them which key signed it.

## Layout

```
src/config.ts      gateway and SDK config schemas, path resolution
src/crypto.ts      canonical JSON, sha256, Ed25519 keys, DSSE sign/verify
src/merkle.ts      RFC 6962 / RFC 9162 Merkle hashing, inclusion and consistency proofs and their checks: pure functions, re-exported by log.ts
src/log.ts         Merkle log: append, root, inclusion and consistency proofs, verify, JSONL persistence, each line fsynced before the append returns; a lock file makes an append safe when several processes share one log file, and a partial last line from a killed writer is moved to `<file>.torn`
src/log-lines.ts   reads a log file one line at a time, so the log, `prune`, and `log-admin import` never make the whole file one string
src/lock.ts        the one lock file design (owner token, liveness check by PID and start time, `<lock>.break` around a break and around the release of an old lock) that the local log, prune, the gateway outbox, the witness, the revocation file, and the state package's JSONL ledger share
src/log-check.ts   the outside monitor: verifies the head, checkpoints, witness, and anchor of a running log; and the operator's check that every stored head is in the log's history
src/design.ts      the design tokens and shared components (button, select, card, dialog, headings) that the site, the portal, and the consoles share; the app pages inline DESIGN_CSS
src/portal.ts      the tenant portal: register, first key, usage against plan, activity, keys with last use, Stripe billing, export, member roles, password reset and change, TOTP MFA with a QR code and recovery codes, single sign-on, on the log's Postgres
src/sso.ts         enterprise sign-in for the portal: OIDC (code and PKCE, id_token checked against the IdP's key set) and SAML 2.0 (signed assertions only, through @node-saml/node-saml)
src/log-export.ts  a tenant's export of their own log, self-checked, as a log file the verifier reads
src/witness.ts     the witness: countersigns the log's checkpoints from another operator's machine, or refuses with an alarm
src/anchor.ts      the anchor: commits a Merkle root over new checkpoints to a chain, or refuses with an alarm; checks a record against JSON-RPC
src/anchor-evm.ts  the anchor's transactions on Ethereum or another EVM chain, through the optional dependency viem
src/completeness.ts  completeness from the provider's side: the provider's own list, matched against verified receipts
src/pr-summary.ts  `verify --markdown`: a directory of bundles verified into one Markdown table, for the GitHub Action
src/export.ts      `export`: verified receipt bundles that keep their values private, copied byte for byte into a directory for a pull request
src/signer.ts      the signer: the log's key in its own process, the key document verifiers fetch
src/checkpoints.ts signed heads published on a schedule, to files and to Postgres
src/log-store.ts   the log server's backends: the file, and Postgres with tenants, hashed tokens, one writer per tenant, the tree as subtree hashes in a table, rate limits
src/log-http.ts    the sink interface and a remote log over HTTP, every answer checked before it is taken, and `LogRefused` for a refusal of the receipt itself; apart from the file log so a Worker can append
src/log-sink.ts    where leaves go: the local file, or a remote log over HTTP (log-http.ts); plus the reference log server
src/policy.ts      Cedar evaluation wrapper, fail-closed
src/denies.ts      denies(policy): whether an adapter acts on a decision; a deny in observe mode is recorded, not acted on
src/policy-rego.ts Rego: compiled with opa build, evaluated in-process with the OPA WebAssembly SDK, fail-closed
src/opa-server.ts  an OPA server's Data API as the policy, with bundle revisions as the digest
src/authzen.ts     an OpenID AuthZEN service as the policy: one access evaluation per agent, no answer a deny, its answer (signed, with a key) in the receipt
src/simulate.ts    replay recorded policy decisions against a proposed Cedar or Rego policy, grouped changes and run digest
src/policy-check.ts `policy check`: a Cedar policy against a schema built from the gateway config's tools, facts, and grant, by Cedar's validator; the console runs it before it saves
src/delegation.ts  signed delegation grants
src/did-key.ts     did:key identifiers for Ed25519 keys (base58btc, multicodec 0xed01): an agent named by its key in a grant
src/access-token.ts OAuth JWT access tokens (RFC 9068) as a grant: the authorisation server's metadata and keys, read with a timeout and kept for a bounded time, the token's checks, and the resource's own metadata (RFC 9728) and challenge
src/token-exchange.ts a credential per caller for a REST, MCP, or A2A upstream: the caller's access token exchanged at the token endpoint (RFC 8693), failing closed, kept per session and upstream until it or the caller's token expires
src/mcp-upstream.ts an MCP server over HTTP that takes the caller's own credential: one MCP session per gateway session, the credential on every request, no event stream
src/vault.ts       the vault: one encrypted file per upstream and user (AES-256-GCM, key from the environment, owner bound in), locked writes, key rotation
src/vault-oauth.ts a user's consent at an upstream's own OAuth (authorization code with PKCE) into the vault, and refresh before expiry
src/vault-cli.ts   agent-custody vault put, connect, list, remove, rekey
src/revocation.ts  the revoked-grants file the gateway and the door share: re-read when it changes, written under its lock by rename
src/approval.ts    exact-action human approvals, distinct trusted signatures, persistent single-use consumption
src/approval-requests.ts human in the loop: the requests a gateway leaves for calls with no approval, signed by an approver and picked up on retry
src/approval-idp.ts approvals through the enterprise IdP: the OpenID CIBA client and the check of the IdP's signed ID token
src/receipt.ts     receipt and authorization statement types and provenance labels
src/issue.ts       sign, log, and write a receipt, or commit an authorization first; shared by every producer
src/receipt-pending.ts what an issuer throws when a receipt's log append is pending, and what a flush of the outbox did
src/gateway.ts     the MCP proxy: a host (key, policy, upstreams, log) and a session per grant; scope check, facts, policy, forward, receipt
src/operations.ts  SQLite operation claims and daily budget reservations, retained across retries and process crashes
src/gateway-http.ts the gateway over Streamable HTTP: one process, a session per connection, each under the grant it presents
src/grant-header.ts how an agent presents a grant over HTTP (`X-Agent-Custody-Grant` or `Authorization: Bearer`), shared by the HTTP gateway and the door
src/door-core.ts   the door's decision apart from where it runs: classify, decide, relay with fetch, receipt; its key, policy, revocation list, secrets, and issuer come in a `DoorIO`, so the same code runs in Node and at the edge
src/door.ts        the door in Node: a reverse proxy in front of your own HTTP surface, or the authz check behind nginx and Envoy, over door-core.ts with a `DoorIO` read from the config's files; every arrival classified, decided per route, relayed or refused, receipted as issuer kind door; its decision loop is shared with door-app.ts
src/door-worker.ts the door as a Cloudflare Worker: its DoorIO from the Worker's bindings (key secret, policy and config variables, R2 and the log), the fetch and cron handlers, Cloudflare Bot Management as an observed fact, and the Durable Object (`DoorNonce`) that keeps Web Bot Auth nonces for every isolate
src/object-issuer.ts the receipt issuer over an object store (R2): bundles, authorizations, salts, and the outbox, by the file issuer's rules
src/agentcore.ts   the AgentCore Gateway interceptor: a Lambda handler that decides each `tools/call` at REQUEST and receipts its answer at RESPONSE, with its I/O from the function's environment
src/aws.ts         AWS without the SDK: Signature Version 4, an S3 bucket (or an S3-compatible server) as an object store, and a Secrets Manager read, over fetch
src/door-form.ts   the form protector: the script the door serves at /.well-known/agent-custody-door/form.js, from its challenge config
src/door-error-rates.ts the door's error rates from labelled receipts: the labels file, the questions, verified reading, per-kind rows with Wilson intervals
src/door-test-set.ts the published labelled test set: arrivals of twelve known kinds decided by the door core in memory, with their labels
src/door-app.ts    the door in-process (`@agent-custody/receipts/door`): Express or Connect middleware and a fetch route-handler wrapper (Next.js), over the same decision loop
src/web-bot-auth.ts the door's Web Bot Auth check: RFC 9421 signature base, RFC 8941 dictionaries, Ed25519, the signer's key directory fetched and cached, nonces in a store (one process's memory unless the door is given another); a did:key keyid checked against its own key
src/door-signals.ts the door's behaviour and fingerprint signals: the header fingerprint, the TLS fingerprint, the pace, the navigation, and the form report, each a pure function of one observation and the history of its source; the bounded history tracker; the nine flags
src/door-measure.ts the measure behind `door measure` and `door labels`: replays labelled arrivals through the signal functions of door-signals.ts and counts how often each flag is wrong
src/admission.ts   admission lists: the lists file, compiled for lookup, and the match of a verified arrival against it by registry entry, ERC-8004 identity, or subject
src/erc8004.ts     the ERC-8004 link check: reads ownerOf and tokenURI at one block over JSON-RPC, fetches the registration file (never from an internal address), and matches its registrations and DID service
src/erc8004-link.ts the ERC-8004 link's names and shapes, apart from the chain reads, so a door needs nothing that reads a chain
src/passport.ts    the agent registry's passport and its check: what a door needs, apart from the registry's table, so the door imports no database code
src/registry.ts    the agent registry: registrations with the key's proof, the registry's table, passport issuance, and its key document
src/door-partner.ts the door's partner engine slot: asks a detection engine about an arrival, accepts only a verdict signed for that receipt and route (the upstream attestation format), and `signVerdict` for engines
src/egress.ts      the egress witness: a forward proxy (CONNECT and plain HTTP, no TLS interception) for calls around the gateway; agent by proxy credential, decided per destination, receipted as issuer kind egress
src/egress-draft.ts `egress draft-policy`: a first egress policy from verified observe-mode receipts, one permit per agent and scheme over the destinations it used, for review
src/acs.ts         an OWASP ACS Guardian: steps/toolCallRequest and steps/toolCallResult over JSON-RPC, decided by Cedar, each decision receipted as issuer kind guardian
src/sdk/index.ts   the interceptor: policy decision, record, wrap(tool fn)
src/sdk/claude.ts  Claude Code command hook and Claude Agent SDK in-process hooks
src/sdk/openai-agents.ts, vercel-ai.ts, langchain.ts   framework adapters, tested against the real packages
src/sidecar.ts     the SDK issuer behind a local HTTP API, for agents in other languages
src/otel.ts        OpenTelemetry export: one OTLP/HTTP span per receipt, after the receipt, no SDK dependency
src/splunk.ts      Splunk export: one HTTP Event Collector event per receipt, token from the environment, beside or instead of otel
src/rest.ts        the REST connector: an HTTP API described as tools, standing where an MCP upstream stands
src/a2a.ts         agents delegating to agents: a remote A2A agent as an upstream, and the gateway serving A2A itself in front of it
src/upstream.ts    attested execution: an upstream signs its result for the receipt; the verifier checks it with the upstream key
src/capture.ts     private evidence: per-tool capture rules applied by the issuer to the whole statement, withheld values as salted commitments or encrypted under the customer's key, restore and reveal
vectors/           conformance vectors: receipts, keys, logs, proofs, and expected verdicts; `bun run vectors` regenerates them; `interop/` holds other projects' records, copied as they wrote them and never regenerated
src/verify.ts      offline verification, the human-readable report, and the audit that a later log extends an earlier one
src/claude-init.ts `init claude-code`: the agent key, the observe-mode config, the starter policy with a rule for its own directory, and the three hooks merged into the settings file with absolute paths
src/claude-hook.ts the Claude Code hook as a process: the event, the answer, and an exit code for every failure; a hook that cannot decide refuses; `hook --check`
src/hook.ts        the entry point the hooks run: the hook alone, without the rest of the CLI
src/deny-report.ts `report`: verifies the receipts of an SDK config and lists the calls the policy would have denied
templates/         the starter Cedar policy that `init claude-code` copies (shipped in the package)
src/cli.ts         keygen, grant, gateway, door, door measure, door labels, egress, egress draft-policy, acs, init, report, hook, serve, log, prune, verify, reveal, audit, policy check, policy simulate
src/retention.ts   pruning the log: leaves become their hashes, bundles are removed, proofs survive
src/index.ts       the package's public surface; adapters are exported on ./sdk/<framework> subpaths
tsconfig.build.json  emits dist/ (JavaScript plus declarations) for consumers; the repo itself runs the .ts directly
scripts/           fake Stripe upstream (signs its results with --key), a second fake upstream, a fake partner detection engine for the door (`fake-partner.ts`, signs its verdicts), the PingOne Protect adapter for the door's partner slot (`pingone-protect.ts`) and a loopback stand-in for Protect that answers a recorded evaluation (`pingone-protect-standin.ts`), a fake AuthZEN decision service (`fake-authzen.ts`, signs its answers when given a key), the door Worker's build for workerd (`build-door-worker.ts`, also wrangler's build command), fixture builders for gateway, SDK, door (with a stand-in origin), and the egress witness (with a stand-in destination), a stand-in OAuth authorisation server that mints access tokens with keys of its own and exchanges them at its token endpoint (`oauth-issuer.ts`), a stand-in REST API that takes only a bearer token its server issued for it (`token-api.ts`), the replay builder (`replay.ts`: example 27 and state example 07 as a folder of receipts and public keys anyone can verify with the published packages), demo, the site's numbers (`bench.ts`), and the per-step hot-path benchmark (`hot-path-bench.ts`, `bun run bench`), and the measured blocks of the door error-rate page (`door-error-rates-page.ts`)
labelled/          the labelled arrivals that `door measure` reads, their manifest, the measured results, and the counts that the adapter scripts wrote (docs/door-error-rates.md)
examples/          runnable tutorials, plus examples/languages/: Python, Go, Java, and Rust clients of the sidecar, and in door/ the Go, Rack, Django and WSGI, and JDK middleware clients of the door's authz check, run by the test suite, one per aspect; each is run by the test suite
test/              unit tests per module, end-to-end gateway test, SDK and hook tests,
                   adapter tests against the real packages, and tests that run every policy in docs/policies.md and site/guide/egress-policies.md
docs/              tutorials, usage (gateway), codex-recovery (live demo), approvals, sdk, policies, verification, performance
```

## Plan

The design is several producers feeding one verifier. The SDK is the top of the funnel: cheap to install, wide reach, honest about being self-reported. The gateway is what a security or compliance owner mandates for consequential actions. The door turns the gateway around, in front of the business's own surface. The egress witness receipts what goes around the gateway. The ACS Guardian, a spike, receipts the decisions it gives an agent that asks before it acts. All five exist; the work is widening each, and the door's next step is AP2 mandates as a passport.

**Done**

- PingOne Protect in the door's partner slot (#516): `scripts/pingone-protect.ts` is an adapter that the door asks about each arrival on its partner routes. It asks Protect's risk evaluation about the arrival's address, user agent, and route, with the worker application's credentials from the environment, and signs Protect's `result.level` (and `result.score`, from 0 to 1000, rounded up) for the receipt and route the door named. The address and the user agent are personal data, and they go to Ping, a third party, in the region that `--region` names. Ping keeps the evaluations under its own retention terms, and the site needs its own basis for sending them. The verdict reaches the policy as `context.facts.partner`, and the receipt carries it as attested, which the three verifiers accept with the adapter's key as `--upstream-key`. Anything short of a level and a score from Protect is no verdict, so the door follows `onFailure`. The verdict is Ping's claim, checked only by the adapter's signature. Through this adapter, Protect does not detect agents. It judges the address and the user agent: its Bot Detection, which finds agentic AI automation and computer-using agents, needs the Signals SDK, whose data the door's question does not carry. The tests run against a recorded evaluation on loopback; a run against a live PingOne environment is still to be recorded ([the door](docs/door.md#pingone-protect), tutorial 66).
- Receipts for Amazon Bedrock AgentCore Gateway (#515): `@agent-custody/receipts/agentcore` is a Lambda handler for the gateway's REQUEST and RESPONSE interception points. At REQUEST it checks the grant, decides with the Cedar policy, commits a consequential call to the log, and answers a refused call with a JSON-RPC error, so the target never runs; at RESPONSE it receipts the answer. The key is in Secrets Manager, receipts go to S3 and the log, and no AWS SDK is used. A receipt records the interceptor's decision, never AgentCore Policy's. Tested with the events AWS documents, against stand-ins; not yet run in an AWS account ([the AgentCore Gateway interceptor](docs/agentcore.md), tutorial 67).
- Rate limits (#511): with `rateLimits`, the gateway counts each agent's calls and each tool's calls over the last 10 seconds, 60 seconds, and 24 hours, gives the counts to the policy as `context.rate` and to the receipt as `rate`, and refuses a call that would pass a limit, in observe mode too, with a receipt that names the limit. The counts live in the memory of one gateway process ([usage](docs/usage.md#rate-limits)).
- Approvals through the enterprise IdP (#513): a tool rule with `idp` holds a call that the grant, the rate limits, and the policy allow, and asks the approver that the config names through the IdP, by OpenID CIBA, with the digest of the exact action in `authorization_details` or a short summary in `binding_message`. The IdP's signed ID token is the approval, checked against the IdP's key set and the action digest and used once; the receipt labels it as attested by the IdP's key, and all three verifiers check it against the IdP they trust by issuer (`--idp-issuer`, `--idp-keys`). A refusal, an expiry, or no answer is a denial receipt. [Guide](docs/approvals.md#ask-through-the-enterprise-idp-openid-ciba), tutorial 68.
- An outside decision service over the OpenID AuthZEN API (#514): with `authzen` in the gateway config in place of `policyFile`, the gateway asks the service's access evaluation endpoint about each call: the agent and its principal as the subject, the tool as the action and the resource, and the arguments, facts, and grant as the context. Only a well-formed answer whose `decision` is `true` allows the call; an error, a timeout, a redirect, or a malformed answer is a deny. The receipt records the endpoint, the sha256 of the request, and the answer in `policy.authzen`. With `authzen.keyFile`, only an answer the service signed for the receipt and tool in the upstream attestation format counts, the decision is `attested`, and all three verifiers check the signature again under `--policy-key` (`policy signature (policy key)`), against the request rebuilt from the receipt's arguments, facts, and grant. `policy simulate` never asks the service; it takes `--policy-key` to read attested decisions as its baseline (tutorial 69).
- An OAuth access token as a grant (#396): with `oauth` in its config, the gateway over HTTP and the door accept a JWT access token (RFC 9068) in `Authorization: Bearer` from the named authorisation server. The token is checked against the server's keys, found through its RFC 8414 or OpenID metadata, and its issuer, audience, window, and scopes, read through `oauth.scopePrefix`. An unreachable server is a refusal. The receipt names the token's subject and client as observed, as `oauth:<sub>` and `oauth:<client_id>`, names a grant cannot use, and its scopes, and never holds the token; all three verifiers check it. Tutorial 70.
- How a client finds the authorisation server (#507): with `oauth`, the gateway over HTTP and the door publish protected resource metadata (RFC 9728) at the path made from `oauth.resource`, which defaults to `audience`: the resource, the issuer, and the scope of each tool or route. A request that sent no credential answers 401 with `WWW-Authenticate: Bearer resource_metadata="…"`, a token from the issuer that failed a check 401 with `error="invalid_token"`, and at the door a token without the route's scope 403 with `error="insufficient_scope"`, so an MCP client with a client id and secret fetches a token itself. Any other credential that cannot be used, an unreachable authorisation server, and every config without `oauth` keep their 403.
- Per-user credentials to upstreams, by token exchange (#508): a REST upstream with `credential.exchange` is sent the caller's own token in place of the gateway's. For a session opened with an access token, the gateway exchanges that token at the `oauth` issuer's token endpoint (RFC 8693), as a client with a secret from the environment, for a token whose audience is the upstream. A failed exchange sends nothing and refuses the call with a receipt; a grant session has no token to exchange and is refused the same way. Exchanged tokens are kept per session and upstream, and dropped when the session ends. The receipt names the upstream and the subject in `credentials`, observed, failed exchanges included, and never holds a token. Tutorial 71.
- Per-user credentials for MCP and A2A upstreams, and the vault (#533): `credential.exchange` now also goes on an MCP upstream over HTTP, whose tools the config declares, and on an A2A upstream; each session opens its own MCP session with the caller's token on every request. `credential.vault` takes each user's own credential from an encrypted vault, for upstreams that cannot exchange: an operator puts it with `vault put`, or the user consents at the upstream through a single-use link from `vault connect`, and the refresh token is kept. A call with no credential sends nothing and is withheld with a receipt, and the receipt names the credential's kind, entry, and subject, never its value. stdio is left out. Tutorial 74.
- Checking a draft policy against the configured tools (issue #512): `agent-custody policy check --config gateway.json [--policy draft.cedar]` builds a Cedar schema from the config, each tool's `inputSchema` as `context.args`, its fact lookups as `context.facts`, the grant (or the access token under `oauth`), the counts under `rateLimits`, and the result of each tool that `resultPolicy` names, and runs Cedar's own validator in strict mode. An argument or fact the tool does not have, a type mismatch, or an unknown tool is an error and exits 1; a rule that can never apply, an `oauth:` id that no call can have, a permit with no condition on a precommitted tool, and a tool that no permit reaches are warnings. A config with `authzen` runs no local policy, so it is refused. The console shows the same report when it validates a draft and asks before it saves one with any finding. No model is involved. [Tutorial 72](examples/72-policy-check.ts).
- The door as a WordPress plugin (svayatta/pm#15): `deploy/door/wordpress` is a door in PHP for a stock WordPress site. The owner installs a zip, connects it to the hosted log, and chooses a preset (Watch, Humans, Strict). The plugin decides each comment, login, registration, and lost-password request, commits an allowed one to the log before WordPress acts on it, and signs a door receipt for each with a key that stays on the site. It checks no grant, signature, or passport: such an arrival is `claimed` ([the door as a WordPress plugin](docs/door-wordpress.md)).
- Demo 3, agent admitted (svayatta/pm#43): `bun run demo:admitted` (tutorial 65) puts the door in front of a marketplace's order API, admitting only its partners. An agent-commerce company's agent is blocked with only its signature, registers and gets a passport, is blocked again as a known agent the marketplace has not listed, and is admitted once the marketplace finds it in the registry by capability and lists it, with no restart of the door. The merchant verifies each receipt with the door's key and reads who the agent was, who owns it, and what it did. `test/admitted-demo.test.ts` runs it cold twice.
- Agent versions and declared endpoints (svayatta/pm#79): a registry entry carries the agent's `version` and the tool `endpoints` it says it calls, with the history of its versions and keys; passports and the arrival fact carry both, and an admission list entry may name a version or a range, so an arrival at a version the site has not listed is recorded with that version and on no list ([the agent registry](docs/agent-registry.md#versions-and-declared-endpoints)).
- Registry keys bound to their registry: a `trustedRegistryKeys` entry `{ "key", "registry" }` (in a Worker, a JSON list in `TRUSTED_REGISTRY_KEYS`) admits only passports that name its registry, so a door that trusts two registries does not let one vouch for the other's agents; `check` warns about keys bound to none ([the agent registry](docs/agent-registry.md#admit-registered-agents-at-a-door)).
- Capability index and admission lists (svayatta/pm#22): the registry answers `GET /registry/agents?capability=` with its active agents, a page at a time. A door with `admissionLists` reads a site's named lists of agents, each entry a registry entry, an ERC-8004 identity, or a verified subject, and records in `arrival.admission` the lists a verified arrival's agent is on and the digest of the lists in force; the policy decides what each list means, and the decision is a receipt. A claim, or a passport the signer is not bound to, puts no agent on a list. The file is re-read when it changes, and a broken one leaves the lists in force ([admission lists](docs/admission-lists.md), tutorial 64).
- The agent registry (svayatta/pm#21): with a registry key, `agent-custody portal` also runs an agent registry. A tenant registers each agent by its own Ed25519 did:key, with the key's proof that it holds it, a contact, capabilities, and an expiry, and the portal signs it a passport that lives a day. The registry publishes its key document at `/.well-known/agent-custody-registry.json`, each agent's entry and key, and fresh passports to anyone. A door with the registry's key in `trustedRegistryKeys` admits an agent that sends its passport and signs the request with that did:key, covering the passport, the method, the path, and a digest of the body, as `verified`, with no setup per agent and no call to the registry; the passport's entry is in the arrival fact for the policy, and under another key it is `wrong-sender`. Revocation stops new passports and reaches the door when the last one expires. With an RPC per chain, the registry also links an agent to its ERC-8004 identity, only when the token's registration file lists the agent's did:key, and the passport carries the link for the door's policy; the door reads no chain ([the agent registry](docs/agent-registry.md), tutorials 62 and 63).
- Demo 1, the refund, API leg (svayatta/pm#41): `bun run demo:refund` (tutorial 59) puts the door in front of a shop's refund API and pays through two gateway lanes. A passport holder is paid once; over the limit or with a forged passport it is refused at the door; an agent with no passport waits for a person to approve the exact refund; an auditor verifies every receipt and finds a refund made in Stripe directly. It runs cold twice in a row in the tests. The phone leg waits for the tells service and the Twilio hook.
- Door error rates (svayatta/pm#12): `agent-custody door error-rates` scores door receipts against a labels file (from an operator, a built test set, or passed challenges), one row per kind and label source with a 95% Wilson interval, never pooled, and only over receipts that verify. `--test-set` builds the published labelled set of twelve kinds in memory. [door-error-rates.md](docs/door-error-rates.md) publishes the first rates with the method: `verified` went to the genuine agents only, and a program that presents nothing is `unknown` like a person, which credentials alone cannot change. Tutorial 58.
- The door's behaviour and fingerprint signals: with `behaviour` in the door config, each arrival fact also carries `fingerprint` (what the `User-Agent` states, a hash of the header order, and the TLS fingerprint that your proxy or Cloudflare gives) and `behaviour` (the pace of the source, whether a page load came before a write, and the form report of the form protector script). Nine flags mark an arrival that does not look or act as its `User-Agent` states. The door refuses nothing because of a signal: only the policy reads them, as reasons to ask for a challenge or a grant. The history behind them is one process's memory, and the form report is a claim. `agent-custody door measure` replays a labelled set through the same functions, and `agent-custody door labels` exports one from a door's own receipts ([door signals](docs/door-signals.md), [door error rates](docs/door-error-rates.md), tutorials 60 and 61).
- The door as a Cloudflare Worker (#387): `deploy/door/cloudflare-worker` puts the door's own decision loop at Cloudflare's edge. The key is a Worker secret; the config and the policy are variables; receipts go to an R2 bucket and the hosted log. A request that can change something reaches the origin only once both have its authorization. A safe request's receipt waits in the bucket's outbox when the log is down, and a cron trigger appends it. Web Bot Auth and grants are checked as at any door, with each nonce in a Durable Object that every isolate reaches, so a signature replayed to another isolate is refused; Cloudflare Bot Management enters as an observed fact. The bundle `wrangler deploy` builds is tested in workerd, and its receipts verify with `agent-custody verify` ([the door as a Cloudflare Worker](docs/door-worker.md), tutorial 56). A run against Cloudflare itself is still to be recorded.
- did:key identity on grants (#255): a grant may name its agent by the did:key of its Ed25519 key (`grant --agent-key agent.pub --did-key`). The door checks that the identifier decodes and agrees with the grant's `agentKey`; a grant that does not is `claimed`, one that does is `verified` with the did:key as the agent ([a did:key agent](docs/door.md#a-did-key-agent), tutorial 55). The gateway and the three verifiers run the same check (#405): the gateway refuses such a grant when the session opens, and a verifier fails `delegation signature (principal key)`. A request signature (RFC 9421) whose `keyid` is the did:key binds the grant to its sender (#406, [a did:key signature](docs/door.md#a-did-key-signature)).
- The form protector (svayatta/pm#14): with `challenge` configured, the door serves `/.well-known/agent-custody-door/form.js`, and one script tag on a page puts the Turnstile or hCaptcha widget in its same-origin POST forms. The script sends each form with the token in the door's header and follows the answer as a form post would, so a static site's form reaches its backend with a receipt id, and a direct post with no token is refused ([protecting a form with one line](docs/door.md#protecting-a-form-with-one-line), tutorial 54).
- The door for sites that are not Node (svayatta/pm#4): standard-library middleware for Go `net/http`, Rack (Rails), Django and WSGI, and the JDK `HttpServer`, in `examples/languages/door/`, each a client of the door's authz check. It forwards the method, path, query, and headers, runs the app only on the door's 200 with the receipt id and class in the request and the grant removed, returns any refusal as the door gave it, and answers 503 when the door cannot be reached or does not answer in time. A Spring `OncePerRequestFilter` around the same Java client is a doc snippet, not compiled by the tests ([the door in Go, Rails, Django, and Spring](docs/door-languages.md)).
- The door's partner engine slot (svayatta/pm#13): with `partner` in the door config, the door asks a detection engine (Cloudflare Bot Management, HUMAN, DataDome, behind an adapter that holds an Ed25519 key) about each arrival on the listed routes, naming the receipt it is writing. The engine signs its verdict for that receipt and route in the upstream attestation format; only a verdict whose signature verifies under the configured key reaches the policy, as `context.facts.partner`, and lands in the receipt as an attested fact, checked again by all three verifiers with `--upstream-key`. A verdict for another arrival is refused, and an engine that is down, slow, or signs wrongly never becomes an allow: the arrival is refused with 503 (`onFailure: "deny"`, the default) or the policy decides without the fact (`"absent"`) ([the door](docs/door.md#a-partner-engines-verdict), tutorial 52).
- The door in-process: `@agent-custody/receipts/door` runs the door's decision loop inside a Node site, the proxy's own code path split out of it. Express takes `app.use(door("door.json"))`; a Next.js App Router route takes `export const POST = guard.route(handler)`. An allowed request reaches the app with the receipt id and the class in its headers, the grant removed, and the body the policy read handed on to the app's own parsers; a refused one never reaches it; a request that can change something is in the log before the app runs; and the receipt records the app's status and a digest of its body. Neither framework is a dependency. Next.js pages, Server Actions, and its middleware file are not covered ([the door in your Node app](docs/door-middleware.md), tutorial 48).
- The door checks Web Bot Auth signatures (svayatta/pm#18): with `webBotAuth`, an RFC 9421 signature tagged `web-bot-auth` is checked against the Ed25519 key the `Signature-Agent` origin publishes in its directory, fetched over https from that origin only, for origins listed in `agents`, with a timeout, a size cap, and a cache. It must cover `@authority` (one of `authorities`) and the `Signature-Agent` member, be at most five minutes old, and carry a nonce that serves one request. A signed arrival without a grant is `verified` as its origin; a grant under its agent's signature is bound to its sender, and under another agent's it is `wrong-sender` ([the door](docs/door.md#web-bot-auth-signatures), tutorial 47).
- A cheaper receipt hot path: a Cedar policy is parsed once per text instead of on every decision (a few slots, evicted oldest first), and the local log keeps one descriptor open for its appends, reopened when a prune replaces the file. The log lock reads its owner's start time once per process instead of running `ps` on every append on macOS. The receipt format, the decisions, and what is fsynced are unchanged. `bun run bench` times each step, Cedar and Rego both; [docs/performance.md](docs/performance.md) has the numbers.
- The egress witness decides by Rego as well as Cedar: a `policyFile` ending in `.rego` is compiled with `opa build` as the gateway compiles one, the input is the Cedar request with plain strings, and a file that does not compile is not loaded. An OPA server is not supported for egress yet ([the egress witness](docs/egress.md#the-same-policy-in-rego), tutorial 44).
- Drafting an egress policy: `agent-custody egress draft-policy --receipts <dir> --issuer-key <witness.pub>` verifies each egress receipt, keeps the connections the witness relayed for a verified agent, and prints one `permit` per agent and scheme over the `host:port` destinations it used, sorted, with a count and the first and last time seen for each. The output starts with a warning that it permits whatever the agents did, bad destinations included. [Writing egress policies](../../site/guide/egress-policies.md) is the guide, and its examples are tested; tutorial [42-egress-draft.ts](examples/42-egress-draft.ts).
- An OWASP Agent Control Standard Guardian, as a spike: `agent-custody acs` answers `steps/toolCallRequest` and `steps/toolCallResult` with the Cedar policy's allow or deny, and every decision is a receipt with the new issuer kind `guardian`, signed with the Guardian's key and logged, which ACS's HMAC baseline cannot attribute (ACS §8.6). It publishes the ACS chain head, and its receipts in a log someone else runs answer two of the three directions in ACS issue #18 (a signed checkpoint of `chain_hash`, and signed heads in an external append-only log; Guardians exchanging heads is not done). Handshake, ACS signatures, the other hooks, modify/ask/defer, and provenance are not implemented; [the list](docs/acs.md#what-it-does-not-implement). Example 43.
- The egress witness: `agent-custody egress` is an HTTP forward proxy for a locked-down agent's connections that do not go to the gateway. It relays CONNECT and plain HTTP with no TLS interception. It identifies the agent only by a per-agent proxy credential it checks, lets the Cedar policy decide per `host:port`, commits each connection to the log before any byte moves, never dials an internal address for a host name, nor for an IP literal unless `internalAddresses` in its config names it (in observe mode as in enforce mode), and receipts each connection, relayed or refused, as issuer kind `egress`, with the destination observed and the byte counts each way. `deploy/gateway/lockdown` gives the agent default-deny egress (a Kubernetes NetworkPolicy, an internal docker network). All three verifiers know the new kind, and ten conformance vectors pin it. It cannot see payloads, traffic when lockdown is off, or non-HTTP protocols ([the egress witness](docs/egress.md), [credential custody and lockdown](../../site/guide/credential-custody.md), tutorial 41).
- An incident replay: `node examples/38-incident-replay.ts` plays a Claude Code session against the starter deny set in enforce mode. `terraform destroy` and `rm -rf ~` are denied before they run, and the denial receipts verify offline with the public key only. The site page [An incident replay](../../site/guide/incident-replay.md) shows the output and the limit: a credential in the agent's environment goes around the hook (tutorial 38).
- One command for Claude Code (issue #204): `agent-custody init claude-code` makes the agent key, writes `sdk.json` in observe mode with no log, writes a starter deny policy, and merges the three hooks into `.claude/settings.local.json` or `~/.claude/settings.json` with absolute paths, safe to run two times. `agent-custody report` verifies the receipts and prints the calls the policy would have denied, with the reason, the rule, and the receipt id; removing the `mode` line enforces. The default local log takes a lock for each append, so hooks that run at the same time keep one log; `--log-url` needs `--log-key`; a second run keeps the pinned log key and warns about log flags it does not apply; `init` warns when git does not ignore the project settings file ([sdk.md](docs/sdk.md#claude-code), tutorial 36).
- The Claude Code hook answers when it cannot decide: the hooks run `hook.js`, the hook alone, and in enforce mode a config, key, policy file, or log token variable it cannot read is a deny that names the kind of failure, never exit code 1. `init --enforce` writes `--enforce` into the hook command, a config that cannot be read refuses, `hook --check` says whether the hook can decide, the starter policy gets a rule for the hook's own directory, and SDK `decide` returns a deny when the evaluator throws ([sdk.md](docs/sdk.md#when-the-hook-cannot-decide), tutorial 08).
- `agent-custody export`: copies the receipt bundles of a session into a directory for a pull request, byte for byte. It verifies each receipt against the issuer key, refuses one that carries plain arguments, results, or facts (unless `--allow-clear`), reads only `<id>.json` at the top level (never `salts/`, `outbox/`, or `*.authorization.json`), and keeps only the receipts issued at or after `--since`; [guide](docs/github-action.md), tutorial 39.
- A GitHub Action (`action.yml` at the repository root) that runs `verify --markdown` on a directory of receipt bundles, posts one table as a pull request comment that it edits on each push, writes the same table to the job summary, and fails when a receipt does not verify or none exists; [guide](docs/github-action.md). [Issue #205](https://github.com/svayatta/agent-custody/issues/205).
- The door behind stock nginx and Envoy: with `"authz": true` the door relays nothing and answers nginx `auth_request` and Envoy `ext_authz` (HTTP mode) checks from `X-Original-Method` and `X-Original-URI`: 200 with the receipt id and class for the proxy to pass upstream, or 403, and a request that can change something is committed to the log before the 200. It never sees the body or the origin's answer, so its receipts say `issuer.framework: "authz"`, an allow is `withheld`, and all three verifiers run `door authz decided, relayed nothing`. `deploy/door/` has the stock configs and `demo.sh`, which CI runs ([the door](docs/door.md#behind-nginx-or-envoy-authz-mode), tutorial 49).
- The door, step one of the agent front door: `agent-custody door` is a reverse proxy in front of a business's own site or API. Every arrival is classified by what it presented (`verified` by a grant from a trusted principal in scope for its route, `claimed`, or `unknown`), decided by the Cedar policy for its route with the door's own arrival fact in context (the Cedar principal is a verified agent or `unknown`, never a declared name), committed to the log before any request that can change something is relayed, relayed to the origin or refused with 403, and receipted either way as issuer kind `door`; both verifiers, the Python verifier, and `policy simulate` accept the receipts, and five conformance vectors pin them. A Turnstile or hCaptcha token is verified with the provider and recorded as the `challenge` signal, so a policy can admit a person on a route that refuses `unknown`. It does not yet detect agents in web traffic or check HTTP message signatures ([the door](docs/door.md), [door signals](docs/door-signals.md), tutorial 40).
- Strict mode: `"strict": true` refuses a local log, a log that is not hash-only, and a log without pinned keys; precommits every tool, in observe mode too; and turns the outbox off. No call the agent makes is forwarded before its authorization is in a log the operator does not run, every receipt says `issuer.strict`, and `verify --require-strict` requires it and a tree head that the log's key signed, given with `--log-key` or `--log-url` ([usage](docs/usage.md#strict-mode), tutorial 34). [Issue #177](https://github.com/svayatta/agent-custody/issues/177).
- Policy reload: the gateway re-reads `policy.cedar` whenever it changes and applies it from the next call, with no restart and no dropped session; a policy that does not parse is refused and the one in force stays, and every change or refusal is recorded in `receipts/policy-reloads.jsonl` ([usage](docs/usage.md)).
- Live Codex support recovery demo: model-selected MCP calls, incorrect CRM memory, a reviewed recovery plan, simulated credit compensation, and verified evidence; [guide](docs/codex-recovery.md), with offline regression coverage.
- Human in the loop (issue #428): a protected call with no approval leaves a request; the console's Approvals tab or `agent-custody approvals` lists it, shows the exact arguments, and signs it with the approver's own key, in their browser or at the command line; the same call sent again is forwarded once, and the receipt carries the approval. The request directory is untrusted: only an envelope that verifies and binds the call is used. [Guide](docs/approvals.md#ask-a-person-approval-requests), tutorial 57.
- Payload-bound human approvals: short-lived signatures over the principal, agent, tool, full arguments, amount, currency, and beneficiary; configurable one- or two-key thresholds, enforced even in observe mode, a configurable lifetime cap, persistent atomic single-use consumption before forwarding, and independent approval-key verification. [Guide](docs/approvals.md), tutorial 30.
- Gateway: MCP proxy, signed delegation, gateway-fetched facts, Cedar policy, denial receipts, Merkle log, offline verifier.
- Receipt schema carries the issuer kind, so a verifier reads gateway versus SDK before anything else.
- SDK core: policy decision, record, and a generic `wrap(tool, fn)` for any framework whose tools are functions.
- Claude Code command hook for PreToolUse, PostToolUse, and PostToolUseFailure, with blocking on deny.
- Claude Agent SDK in-process hooks over the same handler.
- Provider-native deliveries: an upstream wrapping Stripe or GitHub attaches the signed webhook or delivery for the call; a verifier with the shared secret checks the HMAC, the timestamp, and the binding to the result, and reports the execution as attested by shared secret.
- Logarithmic appends: the Merkle log caches complete subtrees, so issuing a receipt costs the same at the millionth leaf as at the first; measured at 0.15 ms per receipt and about half a millisecond per gateway call including policy, a fact lookup, and the upstream signature. A remote log adds one network round trip plus about five milliseconds of server work per call, two for a pre-committed call; the [deployment guide](https://agent-custody.dev/guide/deployment) has the measurements against the live log.
- Retention on the log: `prune` replaces leaves older than a cutoff with their hashes and removes their bundles, so proofs still verify and the content is gone.
- Several upstreams under one gateway and one grant, each tool owned by exactly one, with the receipt naming which served the call; consumed facts flow across them.
- Attested execution: an upstream that holds a key signs its result for the receipt, the gateway embeds it, and a verifier given the upstream key reports the execution as attested rather than observed. The memory server and the demo upstream sign.
- HTTP upstreams: the gateway reaches an already-running MCP server over Streamable HTTP with a bearer token from the environment, as well as spawning one over stdio.
- Optional fact lookups: a lookup that references a call argument the call does not carry is skipped rather than denying, so policy can see the fact a write is about to supersede without refusing writes that supersede nothing.
- Consumed facts: an upstream declares the facts it served in its result `_meta`, and every later gateway receipt in the session carries those ids as `consumed`, observed, so what the agent had been shown before each call is on the record.
- The forwarded call carries the receipt id, the attested agent and principal, and the agent ids of the delegation chain in `_meta`, so a stateful upstream can cite the receipt; the memory server in `@agent-custody/state` runs this way.
- Conformance vectors, generated by the test suite and published with the spec, and a browser verifier on agent-custody.dev that passes all of them.
- Sidecar: the SDK issuer behind a local HTTP API (`serve`), with a Python package on PyPI-ready footing and Go, Java, and Rust clients, so agents in any language get the same receipts from one signing implementation.
- Consistency proofs between tree heads (RFC 9162), served by the log and checked by the `audit` command, so an auditor holding an old tree head can prove nothing before it was rewritten.
- Remote log: the issuer can append to a log run by someone else over HTTP, whose key then signs the tree heads, so a verifier learns the receipt was in a log the operator could not rewrite. Includes the reference log server, bearer-token auth, and a root endpoint for auditors.
- Framework adapters, each tested against the real package with a scripted model and no network: OpenAI Agents SDK (`wrapTools` enforces, `observeRunner` records from lifecycle events), Vercel AI SDK (`wrapTools` over a real `generateText` loop), LangChain (`ReceiptCallbackHandler` records, `issuer.wrap` enforces).

- Plans and the tenant portal: every tenant is on a plan (free, ten thousand appends a month; team, a million; enterprise, no allowance) enforced at append with a clear 429; the portal at the operator's `PORTAL_HOST` lets a team register, get its tenant and first key, watch usage against the plan, mint and revoke keys, buy the team plan through Stripe, and copy the export command, with every action in the audit trail.
- An audit trail of administrative actions: every tenant created or disabled and every token minted or revoked is recorded with who did it, from the admin page or the command line, shown on the page and carried in the tenant's export.
- Operator accounts: the admin page is served on a host of its own (`--admin-host`), and each operator signs in with a token of their own, made with `log-admin operator add` and revoked with `operator revoke`, so the audit trail names an account and not a name typed at a prompt; a refused request is recorded as well.
- A tenant's export: `log-export` takes, with the tenant's own token, every leaf hash, the signed head, the published keys, the checkpoints, and their usage, checks that they add up, and writes a log copy the verifier reads offline; the evidence never depends on the operator staying in business.
- Monitoring and metering: `log-check`, the outside probe that verifies the head, the checkpoints, and the witness and exits 1 on trouble, run every ten minutes by the `monitor` workflow; `GET /health`; and usage per tenant per month on the admin page and as CSV.
- The witness: a second signer on a machine the log's operator does not control countersigns each checkpoint after proving it extends the last one it signed, refuses a rewritten or forked history with an alarm, and publishes its key; `audit --witness-url` requires it. Phase 6 of [issue #6](https://github.com/svayatta/agent-custody/issues/6).
- The signer, keys, and checkpoints: the key in its own process (`signer`, `--signer-url`), the key document at `/.well-known/agent-custody-log.json` fetched and pinned by `verify --log-url` and `audit --log-url`, and signed checkpoints per log published to a directory and a table for a verifier who was not watching. Phase 3 of [issue #6](https://github.com/svayatta/agent-custody/issues/6).
- The log over Postgres: `log --db-env`, leaves as hashes in one table keyed by tenant, one writer per tenant by advisory lock, tenants and hashed tokens in tables managed by `log-admin`, rate limits and a body cap, retries in the sink, and `import` for an existing file log. Phase 2 of [issue #6](https://github.com/svayatta/agent-custody/issues/6).
- A log for someone else: `hashOnly` sends leaf hashes so the log never holds a receipt; the reference server runs several tenant logs at `/t/<tenant>/` with their own tokens and ids; tree heads name their log and the verifier checks it with `--log-id`. Phase 1 of the hosted log, [issue #6](https://github.com/svayatta/agent-custody/issues/6).
- OpenTelemetry export: with `otel` in either config, every receipt is also one span at the collector the team already runs, trace id equal to the receipt id, attributes for tool, agent, principal, status, decision, and log position; after the receipt, best effort, never on the evidence path. A door receipt is a `SERVER` span, since it records an inbound request, and every other receipt is a `CLIENT` span. A reconciliation receipt is marked and carries no policy decision, so a dashboard never counts it as a second allowed call.
- Delegation chains for sub-agents: a grant that names the agent's key lets it delegate a narrower grant, with the parent embedded, up to three deep; the verifier and the gateway walk the chain to the principal, refusing any link that escalates scope, widens the window, changes the principal, or is signed by the wrong key; the receipt names the sub-agent and the principal and carries the chain. The policy decides for every agent in the chain, and every decision must be an allow, so a sub-agent gets no more than each agent above it. Pinned by the `gateway-chain-*` vectors and mirrored in the browser verifier.
- One gateway for many agents: `gateway --http` serves the gateway over Streamable HTTP, one session per connection under the grant that connection presents, sessions sharing the upstreams and the policy and nothing else; a platform team runs one gateway in front of the tools instead of one process per agent.
- Splunk export: with `splunk` in either config, every receipt is also one event at the HTTP Event Collector, with the receipt id, tool, agent, principal, status, decision, and log position as searchable fields and the token from the environment; the same best-effort rule.
- The REST connector: a plain HTTP API described as tools in the gateway config, credentials from the environment, so an agent's direct API calls become receipted, policy-checked tool calls through the gateway.
- Pre-commit authorization for consequential tools: named in `precommit`, a call is signed and logged before it is forwarded, withheld if the log will not take it, and its receipt carries the committed authorization with proof that it precedes the execution.
- The grant on every call (issue #97): expiry and revocation are checked on every call and again before the forward, in every mode, on the MCP, HTTP, and A2A fronts; `agent-custody revoke` revokes a grant and every grant delegated from it. The remote log's answer is verified against pinned keys before a pre-committed call goes upstream (issue #99). The portal verifies an address only from the account's own session before a provider sign-in can link to it (issue #103). The verifier recomputes the execution result digest (issue #104). The Stripe webhook ignores a repeated or out-of-order event (issue #105).
- Agent-to-agent delegation under custody: the A2A upstream and the gateway's A2A front; receipts per delegation with the delegate's card as a fact. Every other A2A method (reading, listing, cancelling and following a task, the push notification configs, the extended card) is a tool of its own, so a grant's scopes and the policy decide each and each leaves a receipt. A Google ADK `RemoteA2aAgent`, or any A2A client, is pointed at the gateway and a refused delegation comes back as a rejected task the delegate never saw. The delegate does not yet countersign its answer; the receipt attests what the gateway sent and observed, not what the delegate did with it.
- Private evidence: per-tool capture rules, applied by the issuer to the whole statement so nothing outside a fixed structural list is in clear under a private rule; withheld values as salted commitments whose salts never enter the receipt, encrypted under the customer's key, revealed and recomputed by the verifier; the commitments do not confirm a guess of a withheld value. A human approval envelope carries the action fields and an unsalted argument digest, so a private rule withholds it as a commitment; the [privacy limits](docs/approvals.md#privacy-limits) apply.
- Enterprise identity for the hosted portal: member roles (`owner`, `admin`, `reviewer`, `readonly`) with invites, TOTP MFA with single-use codes and an operator reset (`log-admin user mfa-reset`), and single sign-on per tenant through the tenant's own IdP, OIDC or SAML 2.0, set by the operator (`log-admin sso set`), with an enforce mode that closes the password, GitHub, and Google paths to members. Revoking an agent's authority mid-session already shipped (`agent-custody revoke`, example 27); example 31 shows the enterprise sign-in and the roles.
- The [state review console](../state/README.md#explain-one-action): search receipts by transaction, customer, agent or time, read the ten answers, and hand over a portable HTML/JSON case whose signatures, authorizations and inclusion proofs can be verified offline.
- A log outage after an ordinary call (issue #149): the signed receipt waits in `receipts/outbox/` and the gateway appends it when the log is back, the agent gets the real outcome marked `log-pending`, `GET /health` counts the pending receipts, and `requirePrecommit` refuses a remote log with an empty `precommit`. A receipt that the log refuses (svayatta/pm#128) is set aside with the log's answer, so it does not hold back the receipts behind it, and `GET /health` counts it as `refusedReceipts`. The [failure table](docs/usage.md#when-the-log-fails) gives each case.
- The anchor (issue #176): `agent-custody anchor` proves each new checkpoint extends the last one it anchored, then commits a Merkle root over them in one transaction from its address to itself, on Ethereum by default or on Base, Arbitrum, Optimism, Polygon, or any EVM chain by id (`--chain`), with a fee cap sized per chain. It publishes each log's record and inclusion proof, sends nothing for an idle log, skips a run above a fee cap, and never has two transactions in flight. Every transaction covers every watched log, and a transaction counts only once its block is finalized, following reorgs. `log-check --anchor-url` checks the record against one or more JSON-RPC endpoints, requires the log id the verifier pinned and the address's newest transaction, and checks the log's head against the anchored checkpoint, so a rewritten or rolled-back tree is caught from the chain alone ([anchoring](docs/anchoring.md), example 33).
- Completeness from the provider's side (issue #178): `agent-custody completeness` lists Stripe's refunds, payouts, or transfers over a window with the auditor's own read-only key, and matches each to a verified receipt by the provider's object id. It reports actions with no receipt, receipts the provider does not have, amount, currency, and beneficiary mismatches, calls forwarded without an outcome receipt, and receipts it cannot match ([completeness](docs/completeness.md), example 35). `--provider github` does the same check over one repository's pushes, merged pull requests, or releases, matched by the commit or the release id that the receipt's result carries (example 53). A Stripe object made through a door-protected site is matched to its door receipt by the receipt id that the origin copies into the object's metadata, and each match names the receipt kind (issue #262).
- The Postgres log's tree in the database: the hashes of its perfect subtrees in a table beside the leaves, written in the append's transaction, so that an append, a root, or a consistency proof reads the few rows it is made of and no instance keeps a tenant's tree in memory. Before the log server signs a head (an append's, `GET /head`, a checkpoint), it proves that the head and the last head it signed are one history; it keeps that last head with the log, so the proof holds after a restart and for every instance. `log-admin heads check` verifies every stored checkpoint under the log's keys and compares it with the table.
- A decision on the result: for a tool named in `resultPolicy`, the policy decides a second time, on what the upstream answered, before the agent gets it. On a deny the agent gets an error that says the call ran; with `redact`, it gets the result without the named fields once the policy allows what is left. The receipt records both decisions, keeps what the agent did not get as commitments only, and all three verifiers hold the outcome to the decision and check that what the agent did not get is not in clear; `policy simulate` replays both ([gateway reference](../../site/reference/gateway.md#a-decision-on-the-result)).

**Next, in the order it pays off**
<!-- #region receipts-next -->
The first three close the gap between a log the operator cannot rewrite and a record the operator cannot shape.

1. Run the anchor for log.agent-custody.dev on mainnet: a funded key held only by the anchor service on the host, its records served beside the checkpoints, its address and each tenant's log id published in the welcome sheet and on the security page, and the monitor checking it. The code is done. [Issue #176](https://github.com/svayatta/agent-custody/issues/176).
2. Completeness beyond Stripe and GitHub: the same check over on-chain transfers out of an agent's wallet, where the chain itself lists every transfer. [Issue #178](https://github.com/svayatta/agent-custody/issues/178).
3. A TEE gateway: a confidential container with a reproducible, attested build, the signing key generated and kept in the enclave, TLS ending inside it, and both verifiers checking the path from the receipt key, through the attestation, to the release. It replaces the TEE-hosted signer planned before. [Issue #179](https://github.com/svayatta/agent-custody/issues/179).
4. Run the witness for log.agent-custody.dev on a machine and under an account that is not ours, and require it in the welcome sheet. The code is done; what it needs is a second operator. [Issue #116](https://github.com/svayatta/agent-custody/issues/116).
5. Post-quantum signatures: ML-DSA beside Ed25519 in the same DSSE envelope, hybrid by default when a PQ key is present, in every signed artefact and in the browser verifier. [Issue #11](https://github.com/svayatta/agent-custody/issues/11).
6. Receiver attestation for agent-to-agent calls: the delegate signs its answer for the receipt, as a signing upstream does today.
7. SD-JWT redaction, then ZK proofs of policy compliance. Not before.
<!-- #endregion receipts-next -->
