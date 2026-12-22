# Configuring the gateway

> A walk through the gateway's config files. Every field, with its type, is in [the gateway reference](../../../site/reference/gateway.md).

Who may use which tools, and where those tools live, is set in three files and a few environment variables. This page is the map: what each one decides, how they fit together, a worked example with two agents on one shared gateway, how it all works in the Docker image, and how to check a config before you start. The full list of config keys is in [the gateway reference](/reference/gateway); the Cedar and Rego languages are in [policies.md](policies.md).

## What you configure, and where

| what | file | written by | decides |
| --- | --- | --- | --- |
| **The grant** | `<agent>.grant.json`, signed | the principal (the person or organisation delegating), with `agent-custody grant` | which agent may use which tool names, until when |
| **The policy** | `policy.cedar` | the operator or security owner | whether this particular call, with these arguments and these facts, is allowed |
| **The gateway config** | `gateway.json` | the operator | where the tools live (the upstreams), what the gateway looks up for itself (facts), which tools are consequential (`precommit`), where receipts and the log go, and, over HTTP, which browser origins and host names it serves |
| **Credentials** | environment variables, and the gateway's vault | the operator, and each user by consent | the tokens the gateway uses to reach the tools. The gateway's own come from environment variables, never from a file or an agent. A user's own come by exchange, or from the vault, encrypted under a key from the environment |

The agent configures none of them. It connects to the gateway as an MCP server, presents its grant, and sees only the tools the grant names.

A complete, usable layout, one config directory with a policy, is in [deploy/gateway/example](https://github.com/svayatta/agent-custody/tree/main/deploy/gateway/example).

**The config's version.** A config can name the version of its format: `"version": 1`. A config without it is version 1. This release reads version 1 only, so every config that loaded before still loads. It refuses any other version at start, and the error says which versions it reads: `version: this release reads config version 1, not 2`. A later release that renames or removes a key will read a new version, so that a config written for one release is never read as another's. The door, egress witness, ACS guardian, and SDK configs work the same way.

## How a call is decided

For each call, in this order, and a refusal at any step is a signed receipt:

1. **The grant** is valid, signed by a trusted principal, inside its window, and not revoked, and no operator has [stopped the agent](stop-an-agent.md).
2. **The tool** is one of the grant's scopes.
3. **The rate limits** in `rateLimits`, when there are any, have room for the call ([usage.md](usage.md#rate-limits)).
4. **The tool's definition** is the one that was reviewed, when `toolPins` is set ([tool checks](tool-checks.md)).
5. **The build** that the grant names has passed its tests, for a tool in `testedBuilds` ([tested builds](tested-builds.md)).
6. **Facts** the policy needs are fetched by the gateway from an upstream (`facts` in the config), and the content checks read the call's arguments ([content checks](content-checks.md)).
7. **The policy** permits the call: Cedar, a Rego file, an OPA server ([policies.md](policies.md#rego)), or an AuthZEN decision service ([policies.md](policies.md#an-authzen-decision-service)). Nothing permitting it means deny, and so does a service that does not answer.
8. **For `precommit` tools**, the authorization is committed to the log before anything is forwarded.
9. **The call** is forwarded to the upstream that owns the tool.

The one thing that ties all of it together is the **tool name**. The grant's scopes, the policy's `action == Action::"..."`, `facts`, and `precommit` all name the tools the upstreams offer, so a name that is spelled differently in one place is a rule that never applies.

## Tool names

- A **REST** upstream's tool names are the ones you give them in `tools[].name`.
- An **A2A** agent offers `<prefix>.send`, `<prefix>.card`, and one tool for each other A2A method (`<prefix>.get`, `<prefix>.cancel`, `<prefix>.push.set` and the rest, listed in the [usage guide](usage.md)), with the prefix you choose.
- An **MCP** server (stdio or HTTP) offers whatever names the server defines. Run `agent-custody check --config gateway.json --connect` to print them.
- **One owner per tool.** If two upstreams offer the same name the gateway refuses to start. Give REST and A2A tools a prefix (`billing.refund`, `docs.send`) and the collision cannot happen.

## A worked example: two agents, one shared gateway

A support agent may look customers up and refund them up to 1,000.00, and only for customers the gateway itself found to be verified. A reporting agent may only read. Both reach the same tools through one gateway.

**1. The principal issues one grant per agent.** On the principal's machine, with a key that never goes near the gateway:

```bash
agent-custody grant --key principal.key --principal acme-support --agent support-agent \
  --scopes customer.lookup,billing.refund,kb.search,docs.send --ttl-hours 8 --out support-agent.grant.json
agent-custody grant --key principal.key --principal acme-support --agent report-agent \
  --scopes customer.lookup,kb.search --ttl-hours 8 --out report-agent.grant.json
```

The grants limit *which tools*. The report agent's grant has no `billing.refund`, so it never sees that tool and the policy is not even asked.

**2. The operator writes one policy for both.** It limits *how* a tool may be used:

```cedar
// anything in a grant's scopes may read
permit(principal, action == Action::"customer.lookup", resource);
permit(principal, action == Action::"kb.search", resource);

// refunds: only the support agent, a positive amount of at most 1,000.00 (integer minor units), and only for a
// customer the gateway itself found to be verified. The gateway does not enforce a tool's inputSchema, so the policy
// bounds the amount from below as well. context.facts comes from the gateway's own lookup, never from the agent.
permit(principal == Agent::"support-agent", action == Action::"billing.refund", resource)
when {
  context.args.amount > 0 &&
  context.args.amount <= 100000 &&
  context.facts has customer &&
  context.facts.customer.verified == true
};

// delegating a task to the docs agent: the support agent only
permit(principal == Agent::"support-agent", action == Action::"docs.send", resource);
```

**3. The operator writes the gateway config.** One file, four kinds of upstream, one remote log:

```json
{
  "identity": { "keyFile": "/data/keys/gateway.key" },
  "upstreams": [
    {
      "name": "billing",
      "rest": {
        "baseUrl": "https://billing.internal.example.com",
        "headerEnv": { "authorization": "BILLING_API_AUTHORIZATION" },
        "tools": [
          { "name": "customer.lookup", "method": "GET", "path": "/v1/customers/{customer_id}",
            "inputSchema": { "type": "object", "properties": { "customer_id": { "type": "string" } }, "required": ["customer_id"] } },
          { "name": "billing.refund", "method": "POST", "path": "/v1/refunds",
            "description": "Refund a customer. amount is in minor units.",
            "inputSchema": { "type": "object", "properties": { "customer_id": { "type": "string" }, "amount": { "type": "integer" } }, "required": ["customer_id", "amount"] } }
        ]
      }
    },
    { "name": "github", "url": "https://mcp.internal.example.com/github", "tokenEnv": "GITHUB_MCP_TOKEN" },
    { "name": "kb", "command": "kb-mcp-server", "args": ["--root", "/srv/kb"], "env": { "KB_MODE": "read-only" } },
    { "name": "docs", "a2a": { "url": "https://docs-agent.internal.example.com", "headerEnv": { "authorization": "DOCS_AGENT_BEARER" }, "prefix": "docs" } }
  ],
  "trustedPrincipalKeys": ["keys/principal.pub"],
  "policyFile": "policy.cedar",
  "facts": [
    { "name": "customer", "tool": "customer.lookup", "args": { "customer_id": "$args.customer_id" }, "forTools": ["billing.refund"] }
  ],
  "precommit": ["billing.refund", "docs.send"],
  "revokedGrants": "/data/revoked.json",
  "receiptsDir": "/data/receipts",
  "log": { "url": "https://log.agent-custody.dev/t/acme/", "tokenEnv": "AGENT_CUSTODY_LOG_TOKEN", "hashOnly": true, "keys": ["keys/log.pub"] }
}
```

What each part does:

| key | what it says here |
| --- | --- |
| `identity.keyFile` | the gateway's signing key, in `/data` because the gateway writes and keeps it. Verifiers check receipts against its public half. |
| `upstreams` | four tool sources behind one gateway: a REST API described as tools, an MCP server over HTTP, an MCP server the gateway starts, and another agent over A2A. |
| `…headerEnv`, `tokenEnv`, `signingSecretEnv`, `passwordEnv` | the **name** of an environment variable holding the credential. The gateway reads it at startup and refuses to start without it. The secret is never in the file. The approval channels (`approvals.channels`) use `tokenEnv`, `signingSecretEnv`, and `passwordEnv`. |
| `kb.env` | what the started MCP server gets. A stdio upstream gets a minimal environment and nothing of the gateway's own, so it cannot read the other upstreams' tokens. |
| `trustedPrincipalKeys` | the public keys whose grants this gateway accepts. Only public keys go here. |
| `facts` | before a refund, the gateway calls `customer.lookup` itself with the customer id from the call, and the policy reads the answer as `context.facts.customer`. |
| `precommit` | the consequential tools: the gateway commits the authorization to the log before it forwards, and withholds the call if the log will not take it. |
| `requirePrecommit` | with a remote log, the gateway does not start when `precommit` is empty. Without it, the gateway prints a warning. |
| `revokedGrants` | the file `agent-custody revoke` appends to; the gateway re-reads it on every call. `revoke`, the console, and `GatewayHost.revoke` add a digest under the lock file `<file>.lock`, so two revocations at the same time both stay in the file. |
| `receiptsDir`, `log` | full receipts stay on the gateway's disk. The hosted log receives only their hashes (`hashOnly`), and its public key is pinned (`keys`), which `precommit` with a remote log requires. |

Paths in `gateway.json` are resolved relative to the file, so `keys/principal.pub` sits beside it, and absolute paths are left as they are.

**4. Each agent presents its own grant** when it connects: the grant file, base64url-encoded, as `Authorization: Bearer <value>` or `X-Agent-Custody-Grant`. [The gateway guide](usage.md#one-gateway-for-many-agents-over-http) and [wiring it into an agent host](usage.md#wiring-it-into-an-agent-host) show how for each host. Adding a third agent is issuing it a grant. The gateway config does not change.

**Retries and money.** This config does not use `operations`, so the gateway cannot tell a retry from a second refund: an agent that repeats `billing.refund` after a timeout sends a second POST. For real money, configure [financial operations](financial-operations.md): each refund gets a durable identity and an idempotency key your API must honor, its amount is reserved against a daily budget before it is forwarded, and an uncertain outcome is closed by reading your API's own record. It needs the calling agent to send a persistent operation id in the call's `_meta`, an API that honors the idempotency key, and a read tool that returns the refund by that key.

## The principal's key

A grant is only as good as the key that signed it, so this is the key to handle with the most care. There are several keys in a deployment, and they are different:

| key | who holds the private half | what the public half is for |
| --- | --- | --- |
| **The principal's key** | the person or organisation delegating authority, on their own machine | the gateway's `trustedPrincipalKeys`: it recognises a grant as genuine because this key signed it. A verifier also takes it, as `--principal-key`. |
| **The gateway's key** | the gateway only, in `/data/keys` | verifiers check receipts against it (`--issuer-key`) |
| **The log's key** | the log's signer | a verifier or a gateway pins it (`log.keys`, `--log-key`) |

**Make it where grants are issued, not where the gateway runs.**

```bash
agent-custody keygen --dir ./principal --name principal
```

This writes `principal.key`, the private key, in PEM (PKCS#8) with mode 0600, and `principal.pub`, the public key, in PEM (SPKI), and prints the **key id**, the sha256 of the public key. Write the key id down: it is how you confirm, after copying, that the gateway holds the key you made.

**Keep the private key off the gateway.** The gateway never needs it, and a gateway that held it would let anyone who broke into the gateway sign grants for any agent and any tool. So `principal.key` does not go in the gateway's config directory, the image, a ConfigMap, the repository, or CI. Keep it on the machine of whoever issues grants, on an encrypted disk or in a password or secrets manager, and back it up encrypted. `agent-custody grant --key principal.key` reads it from a file, so run that command where the file is.

**Give the gateway the public key only.** Copy `principal.pub` into the gateway's config and list it:

```json
  "trustedPrincipalKeys": ["keys/principal.pub"]
```

In the Docker image that is `/config/keys/principal.pub`, mounted read-only; on Kubernetes it can sit in the ConfigMap, because it is public. List several keys to trust several principals: a grant is accepted when any listed key signed it, and one gateway can serve more than one organisation. A grant signed by a key that is not listed is refused when the agent connects (`delegation grant rejected`). The `--principal` name in a grant (`acme-support`) is only a label that receipts record; the trust is in the key.

**Rotating it.** The gateway reads `trustedPrincipalKeys` when it starts, so a rotation is: make the new key pair; add the new public key to the list beside the old one and restart the gateway; issue new grants with the new key; when the old key's grants have expired or been revoked (grants last hours, so this is short), remove the old public key and restart. Verifiers need the new `--principal-key` as well, and accept both while old receipts matter.

**If it is lost,** nothing already issued stops working, but no new grant can be signed: make a new pair and add its public key as above. **If it leaks,** remove its public key from `trustedPrincipalKeys` and restart the gateway, which ends open sessions and refuses every grant it signed from then on, and revoke any grant you want refused before that (`agent-custody revoke`). Then make a new pair.

`agent-custody init` in the Docker image writes a *demo* principal key under `/config/demo` so that you can try the gateway in a minute. Delete that directory before production, and make the real key where grants are issued.

## An OAuth access token instead of a grant

An agent that holds an OAuth access token from your authorisation server can present it when it connects, in place of a grant. Name the server in `oauth`:

```json
"oauth": {
  "issuer": "https://auth.example.com",
  "audience": "https://tools.example.com/mcp",
  "algorithms": ["RS256"],
  "scopePrefix": "tools:"
}
```

The agent sends the token as `Authorization: Bearer <token>`. Grants still work beside it, and a gateway without `oauth` accepts grants only. When one request carries both a grant and a token, the grant is the session's authority and the token is not checked. [The door](door.md#an-oauth-access-token) takes the same block.

**The profile.** The gateway accepts JWT access tokens as RFC 9068 defines them (JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens, October 2021). That is the profile this release follows, as of 14 December 2026. It finds the server's keys through the server's RFC 8414 metadata at `/.well-known/oauth-authorization-server`, or else through OpenID discovery at `/.well-known/openid-configuration`. The metadata must name the configured issuer exactly.

| key | default | meaning |
| --- | --- | --- |
| `issuer` | required | the authorisation server's issuer identifier: an https URL, or http to a loopback address. A token must carry it as `iss`. |
| `audience` | required | this gateway's resource identifier. A token's `aud` must include it. |
| `resource` | `audience` | this gateway's URL as a protected resource (RFC 9728): an https URL, or http to a loopback address, with no credentials, query, or fragment, in normal form: as `new URL(resource).href` writes it (a lower-case host, no default port, no dot segments), or without the trailing slash when it has no path. The [metadata](#how-a-client-finds-the-authorisation-server) names it, and its address is made from it. Leave it out when `audience` is such a URL, as it is when your server puts the resource a client asks for in `aud` (RFC 8707). Set it when `audience` is not one, as with Microsoft Entra, whose audience is an application id or an `api://` name. A config whose `audience` is not such a URL and that has no `resource` is refused. |
| `algorithms` | `["RS256"]` | the signing algorithms accepted, from RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, and EdDSA. `none` and the HMAC algorithms are never accepted. |
| `clockSkewSeconds` | `60` | the allowance for a difference between clocks on `exp`, `nbf`, and `iat`; at most 300. |
| `timeoutMs` | `3000` | how long one read of the metadata or the keys may take. |
| `cacheSeconds` | `300` | how long the metadata and the keys are kept; at most 3600. A token signed by a key that is not in the kept set makes the gateway read them again, at most once every 30 seconds. |
| `scopePrefix` | `""` | the start of a scope that names a tool. With `tools:`, the scope `tools:customer.lookup` names the tool `customer.lookup`, and a scope without the prefix, such as `openid`, names none. We recommend `tools:`: without a prefix, every scope is read as a tool name, so a scope that your server issues for another purpose names a tool that happens to share its name. |

**What is checked.** The token is signed by a key from the server's key set, with an algorithm that `algorithms` allows. Its `typ` is `at+jwt`. Its `iss` is `issuer`, its `aud` includes `audience`, `exp` has not passed, `nbf` (when present) has, and `iat` is not in the future, each with `clockSkewSeconds` allowed. It names a `sub` and a `client_id`. Its `scope` names the tools the session may call, as a grant's scopes do, through `scopePrefix`; a token with no `scope` names none. The session ends at the token's `exp` plus `clockSkewSeconds`: the next request answers 401 with `error="invalid_token"`, and the agent connects again with a new token. Approvals work as they do under a grant.

**The keys.** The gateway uses a key from the key set only when its type, curve, and `alg` fit the token's algorithm, and its `kid` matches the token's when the token names one. An RSA key must be at least 2048 bits, with a public exponent of at least 65537. The metadata's `jwks_uri` must be https, unless the issuer is itself on a loopback address. A read of the metadata or the keys that answers with a redirect, takes longer than `timeoutMs`, or is larger than 256 KiB is refused.

**It fails closed.** When the metadata or the keys cannot be read in time, are malformed, or name another issuer, the token is refused, and no session opens. The answer says only that the authorisation server cannot be used; the gateway's log says why. Keys already read stay in use until `cacheSeconds` has passed, also when a read for a new key fails. A token never appears in a receipt, a log line, or an error.

**How a client finds the authorisation server.** <a id="how-a-client-finds-the-authorisation-server"></a>With `oauth`, the gateway publishes protected resource metadata (RFC 9728, as the MCP authorization specification asks) at the path that RFC 9728 makes from `resource`: for `https://tools.example.com/mcp`, `GET /.well-known/oauth-protected-resource/mcp`. It answers `{ "resource": "https://tools.example.com/mcp", "authorization_servers": ["https://auth.example.com"], "scopes_supported": ["tools:customer.lookup", "tools:stripe.refund"] }`: the resource, the issuer, and the scope that names each of the gateway's tools. Anyone may read it, so it lists every tool's name. It is served on `GET` at that path, with any query string; another method, or the path with a trailing or encoded slash, is not found. Its `Host` is checked as for `/mcp` ([browsers and host names](#browsers-and-host-names-over-http)), and its `Origin` is not, so a page on another origin may read it. An MCP client that signs its user in asks the authorisation server for the scope that a challenge names, or else for every scope in `scopes_supported`, and the gateway's challenge names none; a client with a client id and secret asks for the scope it was configured with. So limit the scopes each client may be granted at the authorisation server. A first request that carries no credential at all answers 401 with `WWW-Authenticate: Bearer resource_metadata="https://tools.example.com/.well-known/oauth-protected-resource/mcp"`. An MCP client that holds a client id and secret, or that can sign its user in, follows it: it reads the metadata, then the authorisation server's, asks the server for a token for the resource (RFC 8707), and connects again with it. Behind a proxy, route the metadata's path to the gateway as well, and set `resource` to the URL that clients use.

| what the first request carries | answer |
| --- | --- |
| no credential: no `Authorization` header of any scheme, and no grant header | 401, `WWW-Authenticate: Bearer resource_metadata="…"` |
| a token from `issuer` that fails a check: expired, another audience, a bad signature | 401, `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="…"`, and the reason in the body |
| a credential the gateway cannot use: a grant or Bearer value that does not decode, another `Authorization` scheme such as Basic, or a token from another issuer | 403 with the reason |
| a token while the authorisation server cannot be read | 403, `access token rejected: the authorisation server … cannot be used`: a new token would fail the same way |
| a grant that fails | 403 with the reason, as without `oauth` |

The body is the JSON-RPC error it always was, with the reason, never the token. A tool outside the token's scopes is not an HTTP refusal: the call is denied with a receipt, as under a grant, so the gateway never answers `insufficient_scope`. Without `oauth`, nothing changes: a request without a grant answers 403, and nothing is served at the metadata's path.

**Token identities.** A token's agent is `oauth:` and its `client_id`, and its principal is `oauth:` and its `sub`: a token for the client `support-agent` and the user `user_456` acts as the agent `oauth:support-agent` for the principal `oauth:user_456`. Names that start with `oauth:` are kept for tokens, and a grant that names one is refused. So a token whose `client_id` is the name of a grant's agent gets none of that agent's permits or approvals. A Cedar policy names a token's client as `Agent::"oauth:<client_id>"`, and reads the token's own values in `context.token` ([policies](policies.md#how-a-tool-call-becomes-a-cedar-request)). An approval for a token's call names the agent `oauth:<client_id>` and the principal `oauth:<sub>`.

**What the receipt says.** The principal and the agent are the `oauth:` names above, both labelled `observed`. The `token` record names the issuer, the subject, the client, the scopes as the token has them, the scope prefix when there is one, the audience, the time the token was issued, its window, its `jti` when it has one, the clock skew allowed, and the id of the key that signed the token. It does not hold the token. The authorisation server's signature attests the subject, but a reader of the receipt cannot check that signature again without the token, so the receipt reports what the gateway checked. No principal key signed anything.

**The subject is in clear.** The token's `sub` is in the receipt, in the principal and in the `token` record, and a [capture rule](usage.md#private-evidence) never withholds it, since the checks need it. It is also in the gateway's log line for each session it opens. If your authorisation server can issue a pairwise `sub`, one that differs for each client, prefer it: the receipts then hold no identifier that is the same at other services.

**Upstreams see the authority.** On each call of a token session, the gateway sets `_meta["agent-custody/authority"]` to `"token"` beside the agent and the receipt id. The memory server of `@agent-custody/state` then records the session's writes as claimed, and refuses `memory.confirm` and any supersede or retract of an attested fact from it, since no principal key signed for it.

**Not supported.** Encrypted tokens (JWE). Opaque tokens and token introspection (RFC 7662). Revoking a token before it expires: the gateway admits a token until its `exp`, and `revokedGrants` does not apply to it. [`agent-custody stop`](stop-an-agent.md) refuses every call of the client, with each token it has. Sender-constrained tokens (DPoP, RFC 9449; mutual TLS, RFC 8705): a token is a bearer credential, and anyone who holds it is its client until it expires. The `act` and `may_act` claims of a token the agent presents. The HMAC algorithms. Scopes given in `scp`, or in any form but the space-separated `scope` string. A replay check on `jti`. Tokens through the A2A server and the stdio gateway, which take grants only. CORS: the metadata, like the MCP endpoint, carries no CORS headers, so a client in a web page on another origin cannot read it. The gateway config still needs `trustedPrincipalKeys`, even when every agent presents a token.

## A credential per user, by token exchange

A REST upstream, an MCP server over HTTP, or an A2A upstream can be sent the user's own credential, in place of one the gateway shares across every caller. Give it `credential.exchange`, beside an `oauth` block:

```json
"upstreams": [
  {
    "name": "crm",
    "rest": {
      "baseUrl": "https://crm.example.com/api",
      "credential": {
        "exchange": { "audience": "https://crm.example.com/api", "scope": "crm.read", "clientId": "agent-gateway", "clientSecretEnv": "CRM_EXCHANGE_SECRET" }
      },
      "tools": [{ "name": "crm.contact", "method": "GET", "path": "/contacts/{id}" }]
    }
  }
]
```

**An MCP server over HTTP.** The gateway cannot list such a server's tools at startup, when there is no caller, so `tools` declares them, and `tokenEnv` cannot be set beside `credential`:

```json
"upstreams": [
  { "name": "tickets", "url": "https://tickets.example.com/mcp",
    "credential": { "exchange": { "audience": "https://tickets.example.com/mcp", "clientId": "agent-gateway", "clientSecretEnv": "TICKETS_EXCHANGE_SECRET" } },
    "tools": [{ "name": "tickets.create", "description": "Open a ticket", "inputSchema": { "type": "object", "properties": { "title": { "type": "string" } }, "required": ["title"] } }] }
]
```

Each tool has a `name`, a `description`, and an `inputSchema` (default: any object). [`policy check`](policies.md) reads them. Each session opens its own MCP session with the server on its first call to it. The user's token goes in `Authorization` on every request, and the MCP session closes with the gateway session. Two users never share one. The gateway opens no event stream (`GET`), so it does not receive the server's notifications; it never relayed them to agents. The server should accept only tokens whose audience is its own, as the MCP authorization specification asks, and the gateway never sends it the caller's own token. A server that refuses the token when the session opens gets no call, and the call is `withheld`.

**An A2A agent.** Put `credential` in the `a2a` block. The token goes with each task and with each read of the card through `<prefix>.card`. The card read at startup is read with `headers` and `headerEnv` only, so it must be readable without the user's token. `gateway --a2a` does not start with such an upstream, because it opens sessions under grants only.

For each call to the upstream, the gateway trades the caller's access token at the token endpoint of the `oauth` issuer for a token whose audience is the upstream, and sends that token as `Authorization: Bearer`. The upstream then sees the user the agent acts for, and its own permissions for that user apply. The gateway asks as an OAuth client of its own, with HTTP Basic authentication.

**The profile.** OAuth 2.0 Token Exchange, RFC 8693 (January 2020), as of 14 December 2026. The gateway posts `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, the caller's token as `subject_token` of type `urn:ietf:params:oauth:token-type:access_token`, the same type as `requested_token_type`, the `audience`, and the `scope` when it is set. It sends no actor token. It finds the token endpoint as `token_endpoint` in the metadata it already reads for `oauth`, and it must be https unless the issuer itself is http on a loopback address.

| key | default | meaning |
| --- | --- | --- |
| `audience` | required | the upstream's identifier at the authorisation server: the exchanged token's audience. |
| `scope` | none | the scopes to ask for, space-separated. Without it, the authorisation server decides. |
| `clientId` | required | the gateway's client id at the authorisation server. |
| `clientSecretEnv` | required | the **name** of the environment variable that holds the gateway's client secret. The gateway reads it at startup and does not start without it. |
| `timeoutMs` | `3000` | how long one exchange may take. |

`headers` and `headerEnv` cannot set `Authorization` on such an upstream; their other headers, such as an API key that names your application, are still sent beside the user's token. The upstream needs `oauth` in the same config, since only a session opened with an access token has a token to exchange.

**It fails closed.** An exchange that does not get a bearer access token of the type asked for sends nothing to the upstream, not even with the gateway's own headers, and the call is refused with a receipt: an error status, no answer within `timeoutMs`, a redirect (never followed), an answer over 64 KiB or that is not JSON, no `access_token`, an `issued_token_type` other than an access token, or a `token_type` other than `Bearer`. The receipt's execution is `withheld`, with the reason: the policy allowed the call and the gateway did not send it, as for every refusal after an allow. In a fact lookup, the lookup fails and the policy denies the call. A call under a grant has no access token to exchange, so the same refusal applies to it, and that upstream serves token sessions only. A reconciliation runs with no caller, so a reconciliation tool cannot be on such an upstream; the gateway does not start.

**What is kept.** An exchanged token is held in the memory of the session that asked for it, for that upstream only. The gateway uses it again until 30 seconds before its `expires_in` runs out, or before the caller's token expires, whichever is first, and then exchanges again. An answer without `expires_in` serves its own call only. When the session closes, the kept tokens are dropped, and the session exchanges nothing more. No two sessions share a token, and the gateway never writes one to disk.

**What the receipt says.** A credential from the [vault](#a-credential-per-user-kept-in-the-vault) is recorded as `kind: "vault"`. Each upstream for which the gateway asked for the user's credential for the call is named in `credentials`: the upstream, `kind: "exchange"`, the issuer, the audience, and the `sub` of the caller's token as `subject` (as in the `token` record; the principal is `oauth:` and that `sub`), labelled `observed`. The record is made before the exchange, so a failed exchange is named too, and the execution says whether anything was sent. A fact lookup on such an upstream exchanges the user's token before the policy decides, so a call the policy denies can still have exchanged a token, and its receipt records that credential. The receipt holds neither token, so a reader cannot check what was issued: this is the gateway's report, not an attestation. The gateway never withholds the record under a capture rule; the verifiers do not yet check that. Neither token, nor the client secret, appears in a receipt, a log line, or an error. An answer from the upstream that repeats the exchanged token has each copy replaced with `[credential withheld]`, in the result the agent gets and in the receipt: the token as it is, or with its `+`, `/`, and `=` written as JSON escapes (`\/`, `\u002B`), percent-encoded in upper or lower case, or as HTML entities (decimal, hex, or named). Another transform of the header, such as base64, is not caught.

**With the rest of the gateway.** The gateway exchanges at the two steps of [how a call is decided](#how-a-call-is-decided) that reach the upstream: a fact lookup, before the policy, and the forward. So a call that its grant, its scopes, or a rate limit refuses exchanges nothing, and its receipt has no `credentials`. A hold for an approval through the IdP comes after the policy, so the call's own exchange waits for the approver; a lookup's exchange comes before it. Every decision reads the upstream's answer with an echoed token already withheld: a fact that Cedar, Rego, OPA, or an AuthZEN service reads, and a decision on the result (`resultPolicy`). A failed exchange is a refused call with a receipt, in the same session, and never an OAuth challenge: the 401 is still only for a request that sent no credential, or a token that failed its check ([how a client finds the authorisation server](#how-a-client-finds-the-authorisation-server)).

**Not supported.** A stdio MCP server: it reads its credential from its environment once, when it starts, for every user, so it cannot be given each user's. Serve it over Streamable HTTP with `credential`, or run one stdio gateway per user with that user's credential in `env`. Client authentication other than HTTP Basic (`client_secret_post`, `private_key_jwt`, mutual TLS). An actor token, or a token endpoint other than the one the issuer's metadata names. The `resource` parameter. An upstream token that is not an access token, such as a JWT assertion or a SAML token.

## A credential per user, kept in the vault

For an upstream that does not trust the `oauth` issuer, such as a SaaS API with its own OAuth, or a server that takes an API key, a token exchange cannot work. The gateway can keep each user's own credential for it in a vault instead. Name the vault once, and give the upstream `credential.vault`:

```json
"vault": { "dir": "/data/vault", "keyEnv": "VAULT_KEY" }
```

```json
"upstreams": [
  { "name": "wiki", "url": "https://wiki.example.com/mcp",
    "credential": { "vault": { "oauth": {
      "authorizationEndpoint": "https://wiki.example.com/oauth/authorize", "tokenEndpoint": "https://wiki.example.com/oauth/token",
      "clientId": "agent-gateway", "clientSecretEnv": "WIKI_CLIENT_SECRET", "redirectUri": "https://gateway.example.com/vault/wiki" } } },
    "tools": [{ "name": "wiki.search" }] }
]
```

| `vault` key | default | meaning |
| --- | --- | --- |
| `dir` | required | the directory, relative to the config file. Created owner-only, and kept apart from `receiptsDir`. |
| `keyEnv` | required | the **name** of the environment variable that holds the key: 32 bytes as 64 hex digits or 44 characters of base64. Read at startup. The key is never in the file. |
| `previousKeyEnvs` | none | names of variables that hold earlier keys, used only to open entries written under them. |

| `credential.vault.oauth` key | default | meaning |
| --- | --- | --- |
| `authorizationEndpoint`, `tokenEndpoint` | required | the upstream's own authorisation server. Each is https, or http to a loopback address, with no user name or password. Keep any query the endpoint needs, such as Google's `access_type=offline&prompt=consent`, which gets a refresh token. |
| `clientId` | required | the gateway's client id at that server. |
| `clientSecretEnv` | required | the **name** of the variable that holds the gateway's client secret. A missing variable stops the gateway at start. |
| `clientAuth` | `basic` | `basic` (HTTP Basic, RFC 6749 section 2.3.1) or `post` (`client_id` and `client_secret` in the form). |
| `scope` | none | the scope to ask for. |
| `resource` | the upstream's `url`, for an MCP server | the RFC 8707 resource, sent with the authorization request, the redemption, and each refresh. For a REST or A2A upstream there is no default. |
| `redirectUri` | required | where the authorisation server sends the browser back. `gateway --http` serves its path. Register it at the upstream, with no query or fragment. Each upstream needs its own path. |
| `timeoutMs` | `3000` | one request to the token endpoint, at most 60000. |

Without `oauth`, only an operator puts entries in. `credential.vault` works on a REST upstream, an MCP server over HTTP (with declared `tools`, as above), and an A2A upstream.

**Whose credential it is.** An entry is for one upstream and the `sub` of an access token from `oauth.issuer`. So `credential.vault` needs `oauth`, and a session under a grant cannot use it: a grant's principal is a name that any trusted principal key can write, and it must not select a person's stored credential.

**How a credential gets in.**

- `agent-custody vault put --config gateway.json --upstream wiki --subject user_456 --value-env WIKI_TOKEN` stores the token that the variable holds, for that user. The value never comes from a flag.
- `agent-custody vault connect --config gateway.json --upstream wiki --subject user_456 [--name "Alex Doe"]` prints a single-use link on stdout, and on stderr: `send this link to user_456 only, and tell them to open only a link they asked for and never to forward it: the page it opens names user_456 and asks for a confirmation, and whoever confirms and signs in at wiki binds that account to user_456 in this gateway's vault. It works once, until <time>.` It lasts 15 minutes unless `--expires` says otherwise (24 hours at most). The link is on the gateway: the `redirectUri` with `?link=` and a secret. It opens a page of the gateway headed "Give the AI agents of user_456 access to your account at wiki?", which names the upstream and the person, says to go on only if that is you and to stop if you do not recognise the name or ID as yours, and warns never to open a link you did not ask for. It does not redirect, and opening it, in a browser or in a tool that fetches a link to preview it, does not use it up. Only the button on the page sends the browser to the upstream. The user consents there, the browser returns to the gateway, which redeems the code with PKCE (S256), and keeps the access token and the refresh token. `connect` needs no client secret.
- **Give `--name` when the subject is an opaque ID.** The subject is the `sub` of the person's access token, which is often an ID such as `auth0|66f1c8a2e4b0`, and an ID tells the reader nothing. `--name` is at most 100 characters, and has no control characters, text-direction marks, or zero-width spaces (U+200C and U+200D stay, for names in scripts such as Sinhala and Persian). It is kept sealed with the link, and the page shows it beside the ID, escaped. It only helps the reader to recognise the link: it is not checked.
- **Pass on two rules.** A user opens a link only if they asked for it, and never forwards it. An operator never forwards a link either, and sends it to the user it names, by a channel that reaches only them. The page makes a reader see whose agents the account is for, but a reader who confirms anyway binds the account to that subject.
- **Finish in the browser where you pressed the button.** The button's answer sets a cookie for that link alone (`HttpOnly`, `SameSite=Lax`, `Path=/`, a lifetime no longer than the link's, `Secure` and `__Host-` on https). It holds a MAC of the link's secret under the vault key. A callback from a browser that does not send it stores nothing, never redeems the code, and spends the link, because the address of that page still holds a live code for the person's account: a second person must not be able to open it in the right browser. So someone cannot press the button on their own link and send the address it leads to, past the page, to a colleague. The header is read as the browser wrote it, and the cookie counts only as a whole `; `-separated pair: a byte that hides a name from the browser's `__Host-` rule does not make it count. A callback is also refused when the same quote mark (`"` or `'`) stands before and after the gateway's cookie in the header, because another site on the same domain can set a cookie whose quoted value holds a pair that looks like ours, and some browsers send such a value whole. The gateway does not try to follow the quotes. Every callback spends the link, whatever it answers, because the address of that page holds a live code. The person who presses the button must sign in at the upstream in that browser and not in another one. A refused callback says that the sign-in did not start in this browser, that nothing was stored, that the link can no longer be used, and to ask for a new link and finish it in one browser. The callback removes the cookie.
- **The page.** It is plain HTML with no script and nothing loaded from outside, every value on it is escaped, and it is sent with `Cache-Control: no-store`, `Referrer-Policy: strict-origin`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and a `Content-Security-Policy` of `default-src 'none'` with `frame-ancestors 'none'`, because its address holds the link's secret. The policy is `strict-origin` and not `no-referrer` because a browser sends `Origin: null` with a form post under `no-referrer`, and the gateway cannot tell that from another site. The page's own post is accepted only with the origin of that upstream's `redirectUri`, so a proxy that rewrites the `Host` does not break it. There is no `form-action`: a browser checks each redirect after the post against it, and an authorisation endpoint may redirect to a login page on another origin. A link that is spent, expired, or made up shows a short refusal with no button.
- Register `redirectUri` at the upstream. `gateway --http` serves the redirect, the page, and its confirmation at that path (`GET` and `POST`); only the `Host` check applies to the redirect and the page, since a browser navigation carries no `Origin`; the confirmation also needs the `Origin` of the page. The page says only one of these: it is done; the link is not valid, used, or expired; the sign-in did not start in this browser (which must accept cookies from the gateway); consent was not given; the upstream issued no credential; or the credential could not be stored. It never echoes the query, and no log line holds a code or a state.
- Only an operator can mint a link, for one named user. A link in a refusal that the model reads would let anyone who got it bind their own upstream account to someone else's subject. A new consent replaces an older entry for the same user and upstream, with a new id.

**Use and refresh.** The entry is read on each call, so `vault remove` takes effect on the next call. An entry within 30 seconds of its `expires_in` is refreshed under a file lock, once for calls at the same time, and a rotated refresh token is kept. A token without a lifetime is used until the upstream refuses it.

**It fails closed.** These send nothing, and the call is `withheld` with the reason in the receipt. A fact lookup that fails this way denies the call. The gateway's own credential is never sent in its place.

| the reason | when |
| --- | --- |
| `…takes the caller's own credential from the vault, and this call has no access token that names the caller` | a session under a grant |
| `the vaulted credential for upstream U cannot be used: the vault holds none for this caller; …` | no entry for this user |
| `… its vault entry does not open: it names another upstream or user`, `it does not authenticate under its key`, `it was written under a key that the vault does not hold`, `its content is not a credential`, `it is not a vault entry` | an entry that cannot be used |
| `… it has expired, and the vault keeps no refresh token for it` | an expired entry with nothing to refresh it |
| `… the refresh failed: the token endpoint answered 400 (invalid_grant)`, or `did not answer within N ms` | a refresh that fails |
| `… another process is refreshing it`, `it was removed`, `the session has closed` | a busy lock, a removed entry, a closed session |

**On disk.** One file per entry, mode 0600, in a 0700 directory that must not be a symbolic link. The file is AES-256-GCM under the key, with a fresh IV on every write, and the upstream, the issuer, the subject, the entry's id, and its source bound in as additional data: a file copied to another user's name does not open. In clear: the id, the upstream, the issuer, the subject, the source, the times, and a key id. Keep the vault apart from `receiptsDir`, which reviewers and exports read; the gateway does not start when one is inside the other. Back up the directory and the key separately. Run every `vault` command as the OS user that the gateway runs as.

**The key.** `openssl rand -hex 32`. To rotate it: set the new key in `keyEnv`, put the old variable's name in `previousKeyEnvs`, restart, run `agent-custody vault rekey --config gateway.json`, then remove the old variable. Nothing is rewritten on a read.

**What the receipt says.** `{ "upstream", "kind": "vault", "issuer", "subject", "id", "source", "provenance": "observed" }`: `id` is the entry's, the same across refreshes, and `source` is `consent` or `operator`. Both are absent when the vault held none for the caller, or the entry did not open. The record is made before the credential is asked for, so a refused call is named too. It never holds a token. It is the gateway's report, not an attestation.

**Not supported.** A stdio MCP server (see above). The vault for a session under a grant. Self-service consent, where the user signs in at the gateway first (the page asks for a confirmation but does not sign anyone in). Revoking at the upstream when an entry is removed: remove the entry, then revoke at the upstream. Discovering the upstream's authorisation server, and dynamic client registration. A refresh after a 401 from the upstream. A KMS or HSM for the key. `private_key_jwt` or mutual TLS client authentication. A console view of the vault.

## In the Docker image

The same `gateway.json` works in the [gateway image](https://github.com/svayatta/agent-custody/blob/main/deploy/gateway/README.md), with these rules:

- **Mount the config read-only at `/config`** (`gateway.json`, `policy.cedar`, and the principals' and log's **public** keys) and a **volume at `/data`**. Relative paths in the file resolve against `/config`.
- **Anything the gateway writes needs an absolute path under `/data`**: the key, `receiptsDir`, `logFile`, `revokedGrants`, `vault.dir`. `/config` is read-only, so `"receiptsDir": "receipts"` fails.
- **Credentials come from the container's environment** (`--env-file`, a compose `.env`, a Kubernetes Secret), under the variable names the config gives.
- **The gateway key is created on the first start** at the path `identity.keyFile` names, if the file is absent. Keep the volume.
- **The content checks are on by default.** `GATEWAY_CONTENT_CHECKS=off` in the container's environment turns them off for the run, over the config's `contentChecks.enabled`; `on` turns them on over a config that says off. Any other value stops the start. See [content checks](content-checks.md#turning-them-off).
- **REST, A2A, and MCP-over-HTTP upstreams work as they are.** A **stdio** MCP server (`command`) has to be inside the image. Build on it:

  ```dockerfile
  FROM ghcr.io/svayatta/agent-custody-gateway:<version>
  USER root
  RUN npm install -g kb-mcp-server
  USER custody
  ```

- `docker run ... <image> init` writes a starter config into an empty `/config`. [The gateway README](https://github.com/svayatta/agent-custody/blob/main/deploy/gateway/README.md) has the whole run, and the limits of a shared gateway.

## Browsers and host names over HTTP

With `--http`, the gateway checks two headers of every request to `/mcp` before it reads the grant, against DNS rebinding. With `--a2a` it checks them on every `POST`, and the `Host` also when the agent card is read. Both are in the config, and both are read at start.

- **`allowedOrigins`**: the origins of the browser pages that may use the gateway, such as `"allowedOrigins": ["https://app.example.com"]`. A browser sends an `Origin` header; SDK and command-line MCP clients send none, and are served as before. A request whose `Origin` is not in the list gets `403`. Without the list, every request with an `Origin` gets `403`, so a browser-based MCP client works only once its origin is listed. The `Origin` must be as a browser sends it: the scheme, the host, and the port only when it is not the default, in any case. One with a path, a query, or a fragment gets `403`. Only `http` and `https` origins can be listed, so a client whose `Origin` is of another scheme, or is `null`, cannot be allowed: a browser extension (`chrome-extension://…`), a VS Code webview (`vscode-webview://…`), or a page opened from a file (`file://`), which sends `null`. The gateway sends no CORS headers: a page on another origin also needs a proxy in front of the gateway that answers the browser's preflight.
- **`allowedHosts`**: the `Host` values the gateway serves, such as `"allowedHosts": ["gateway.example.com", "gateway:8790"]`, each a name or address with its port when the clients' URL has one. An entry with a scheme, a path, a wildcard, or a space is a config error. When the gateway binds a loopback address (`--host 127.0.0.1`, the default), it serves `127.0.0.1`, `localhost`, and `[::1]` at its port, and the names in `allowedHosts`. When it binds any other address, as the image does with `0.0.0.0`, it checks the `Host` only when `allowedHosts` is set. Set, the list is enforced on any bind, so it must name every host that clients use: in the compose example, `gateway:8790` for agents on the compose network and `127.0.0.1:8790` for the published port.

A reverse proxy on the same machine as a gateway bound to loopback may pass the client's `Host` on; Caddy and Traefik do by default. Add that name to `allowedHosts`, or have the proxy send the gateway's own address as the `Host`. `GET /health` is not checked, so health probes are not affected. With `oauth`, a request for the [metadata](#how-a-client-finds-the-authorisation-server) has its `Host` checked and not its `Origin`.

## Check it before you start it

`agent-custody check --config gateway.json` reads the config the way the gateway would and reports what would go wrong at startup:

```bash
agent-custody check --config gateway.json --connect
docker run --rm -v "$PWD/config:/config:ro" -v gateway-data:/data --env-file .env <image> check --config /config/gateway.json --connect
```

| it checks | an error or a warning |
| --- | --- |
| the config parses, with each problem and its path | **error** |
| a `version` that this release does not read (it reads 1; a config without `version` is 1) | **error**, named before any other problem in the config |
| a key that is not in the schema, at any depth (a typo such as `precomit` or `log.hashonly`), which the gateway refuses at start | **error**, with its path and the key it nearly is; the other checks run once the config loads |
| `contentChecks`: whether they are on or off, and for an engine, that its key file loads. A URL that is http to another host, or that carries a credential, is refused at start, as is a fact named `argsFindings` or `resultFindings`, which the checks keep for their own | error for an engine key that does not load; the checks' state is reported under `content checks` |
| the gateway key loads, and is not readable by other users | error, and a warning |
| every trusted principal key loads | error |
| the Cedar policy parses, and has at least one `permit` rule (a `permit(` in a comment does not count); a `.rego` file compiles; an OPA server answers for the package, and reports a bundle revision; an AuthZEN endpoint is `https` or `http` on a loopback address, with no user name, password, or query string, and its `keyFile` loads (the service is not asked: a question to it is a decision) | error, and a warning |
| every credential variable the config names is set: upstream tokens and headers, the token exchange and vault client secrets, the vault keys, the log's token, the capture key, the Splunk token, the OpenTelemetry headers, and the AuthZEN service's token | **error**: the gateway does not start without it |
| a stdio `command` exists, and a script argument exists | error, and a warning |
| the receipts, log, revocation, operations database, approvals, and vault paths can be written, the revocation file is a JSON array, and the vault is not inside `receiptsDir` | error |
| the grant the config names verifies, and is inside its window | error, and a warning near expiry |
| a remote log with an empty `precommit` | warning: a log outage after a call puts its receipt in the outbox, so the side effect is in the log only after the outbox is appended. Not reported under `strict`, which precommits every tool |
| what [strict mode](usage.md#strict-mode) would refuse: a local log, a remote log that is not `hashOnly`, one without `keys` | with `"strict": true`, **error**: the gateway does not start; without it, listed under `strict` as what turning it on would refuse |
| what the HTTP gateway does with a browser's `Origin` and with the `Host` (`allowedOrigins`, `allowedHosts`), and that the `Host` check is off on a bind that is not loopback while `allowedHosts` is not set | reported under `allowedOrigins` and `allowedHosts`; an entry that is not an origin, an entry that is not a host, or an empty `allowedHosts`, is a config **error** |

With **`--connect`** it also starts the upstreams, which is where an unreachable server or **two upstreams offering the same tool** shows up, prints the tools they offer, and compares every tool name in `precommit`, `facts`, `approvals`, `operations`, `resultPolicy`, and the grant's scopes with that list. A name in `precommit`, `facts`, `approvals`, `operations`, or `resultPolicy` that no upstream offers is an **error** (for `precommit` it means the tool you meant is forwarded before it is logged); a grant scope that names nothing is a warning. `--connect` starts your stdio upstreams and may create the receipts directory. It exits 1 on any error, so it can gate a deploy.

**A console for all of this.** [The gateway console](console.md) shows the same config, the tools, and the check in a browser, and edits the policy with a replay of recorded calls before it saves.

## When the gateway does not start

| the message | the cause | the fix |
| --- | --- | --- |
| `environment variable X is not set` | a `tokenEnv`, `headerEnv`, `clientSecretEnv`, `log.tokenEnv`, or `captureKeyEnv` names a variable the process does not have | set it where the gateway runs |
| `tool "t" is offered by both upstream "a" and upstream "b"` | two upstreams offer one name | rename one (give REST and A2A tools a prefix) |
| `unknown key "k" (did you mean "key"?)` | a key that the schema does not know, at any depth, after the path of the object that holds it. Earlier releases dropped such a key, and the setting it was meant for kept its default | correct the spelling or remove the key, then see what the corrected setting does |
| `version: this release reads config version 1, not 2` | the config names a version of the format that this release does not read, such as a config written for a later release | run a release that reads that version, or write the config for this release and set `version` to 1 |
| `exactly one of upstream or upstreams is required` | both, or neither | use `upstream` for one source and `upstreams` for several |
| `exactly one of logFile or log is required` | both, or neither | a local file, or a remote log |
| `exactly one of policyFile, opa, or authzen is required` | none of them, or more than one | a policy file, an OPA server, or an AuthZEN service |
| `precommit with a remote log needs log.keys` | a remote log gating consequential calls without a pinned key | add the log's public key file to `log.keys` |
| `requirePrecommit is set and precommit is empty` | a remote log with no consequential tools named | name them in `precommit`, or `["*"]` |
| `strict mode needs a remote log` | `"strict": true` with `logFile`, a log the operator can rewrite | set `log.url` to a log someone else runs |
| `strict mode needs log.hashOnly` | `"strict": true` with a log that would receive whole receipts | add `"hashOnly": true` to `log` |
| `strict mode needs log.keys` | `"strict": true` with the log's key not pinned | add the log's public key file to `log.keys` |
| `an upstream's credential.exchange needs oauth` | an upstream exchanges the caller's token, and no `oauth` block says whose tokens the gateway accepts | add `oauth`, or remove `credential` |
| `an upstream's credential.vault needs oauth` or `needs vault` | an upstream keeps a user's credential in the vault, and no `oauth` block says whose tokens the gateway accepts, or no `vault` block says where to keep them | add `oauth` and `vault`, or remove `credential` |
| `vault: environment variable X is not set`, or `the variable X does not hold a 32-byte key` | the variable that `keyEnv` or `previousKeyEnvs` names is missing, or is not 32 bytes as 64 hex characters or 44 of base64 | set it, for example to `openssl rand -hex 32` |
| `vault: the directory D is inside receiptsDir`, or `D is a symbolic link` | the vault shares a directory with the receipts, or a link stands where it should be | give `vault.dir` a directory of its own |
| `vault: two upstreams share the redirect path` | two upstreams have a `redirectUri` with one path | give each its own path |
| `an MCP server that takes the caller's credential is not asked for its tools at startup` | a `url` upstream has `credential` and no `tools` | declare its tools |
| `with credential, the exchanged token goes in Authorization` | `headerEnv` or `headers` on that upstream sets `Authorization` | remove that header; the exchanged token takes its place |
| `reconciliation tool t is on upstream u, which takes the caller's exchanged credential` (or `credential from the vault`) | an operation's reconciliation reads through an upstream that has no credential without a caller | serve the reconciliation tool from an upstream with a credential of its own |
| `fact "f" uses tool t, which precommit names as consequential` | a fact lookup must be a read | use a read tool for the fact |
| `resultPolicy names "t", which no upstream offers` | a tool in `resultPolicy` that no upstream offers; the tool meant would answer with no decision on its result | correct the name |
| `resultPolicy cannot name a financial operation tool` | a tool in both `resultPolicy` and `operations`: a retry answers with the stored result, which no decision on the result would see | take the tool out of one of them |
| `fact "f" looks up t: its answers reach receipts as a fact, which no decision on the result sees` | a tool in `resultPolicy` that a fact looks up: the fact's answers go into the policy's context and the receipts of the calls it is for, unseen by the decision on the result | take the tool out of `resultPolicy`, or give the fact its own tool; a capture rule on the calls' `facts` keeps the answers out of receipts in clear |
| `resultPolicy needs policyFile or opa` | `resultPolicy` beside `authzen`: the AuthZEN service decides the call, and the gateway does not ask it about the result | decide the result with a policy file or an OPA server, or remove `resultPolicy` |
| `ENOENT … gateway.key` | the key file does not exist | `agent-custody keygen`, or let the container create it |
| `EROFS` or a permission error on `receipts` | a writable path points into the read-only `/config` | use an absolute path under `/data` |
| `403 delegation grant rejected: …` (an agent's connection) | the grant is expired, revoked, not signed by a trusted principal, or missing | issue a new grant, and check `trustedPrincipalKeys` |
| `allowedOrigins.0: an origin is http or https, …` | an entry with a path, a query, or credentials; one of another scheme, such as `chrome-extension://…`; or `null` | write the origin alone: `https://app.example.com`. An origin of another scheme cannot be listed |
| `allowedHosts.0: a Host is a name or an address, …` | an entry with a scheme (`https://…`), a path, a wildcard (`*.example.com`), or a space | write the name alone, with the port if clients send one: `gateway.example.com`, `gateway:8790` |
| `allowedHosts: list at least one Host, or leave allowedHosts out` | an empty list | name the hosts that clients use, or remove the key |
| `403 the origin … may not use this gateway` (a browser client's connection) | the client sends an `Origin` that `allowedOrigins` does not list. A browser extension, a VS Code webview, or a page opened from a file sends one that cannot be listed | add the origin to `allowedOrigins`, and restart |
| `403 the Host … is not a name of this gateway` (a connection) | on a loopback bind, the `Host` is not a loopback name at the gateway's port; or `allowedHosts` does not list it | add the name that clients use to `allowedHosts`, and restart. Behind a proxy, you can instead have the proxy send the gateway's own address |
| `401 access token rejected: …` (an agent's connection) | a token from `issuer` that is expired, for another audience, or signed with an algorithm `algorithms` does not allow | have the agent get a new token, and check `oauth` |
| `403 access token rejected: …` (an agent's connection) | a token from another issuer, or a Bearer value that is not a JWT | check which server the agent's token comes from, and `oauth.issuer` |
| `403 access token rejected: the authorisation server … cannot be used` (an agent's connection) | the authorisation server's metadata or keys could not be read; the gateway's log says why | check that the server answers at its metadata URL |
| `oauth.resource: the audience is not an https URL …` | `audience` is not a URL that can name the resource in its metadata, as an Entra application id is not | set `resource` to the gateway's URL |

The gateway image runs the static check every time it starts and does not start on an error (`GATEWAY_CHECK=advisory` prints the findings and starts anyway; `off` skips it), and the command exits 1 on an error, so it can gate a deploy. Run `agent-custody check --connect` first: it reports most of these together, instead of one at a time.
