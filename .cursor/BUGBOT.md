# Review rules for agent-custody

agent-custody produces signed receipts of what AI agents did, and verifiers that check them. A bug that makes a check pass when it should fail is worse than a crash. Review with that in mind, and report only what you can point to in the diff.

The full rules are in `CLAUDE.md` (every change) and `CONTRIBUTING.md` (by area). Its "Security invariants" section is the most important part.

## Flag as a bug

- **Fail-open paths.** An error, timeout, parse failure, or unreachable dependency that leads to allow, relay, forward, or a check passing. The gateway, the door, the egress witness, and the ACS Guardian must refuse when they cannot decide. A policy engine that throws must deny.
- **A weakened security invariant** from `CONTRIBUTING.md`, especially: the grant checked on every call and again before forwarding; `precommit` withholding when the authorization append fails; `strict` refusals; capture rules applied once, before signing; no salt in a receipt; an upstream signature covering `{ content, isError }` only; a tree head accepted under an issuer key when a log key is given, or under `requireStrict`; a public key that is not Ed25519, or is of small order, loaded as a trusted key; a provider delivery bound on a boolean, an inherited property, or a key of the result. The door's Web Bot Auth check fetching a directory for an origin not in `webBotAuth.agents`, over http, or after a redirect; accepting an `@authority` not in `authorities` or a signature that does not cover the `Signature-Agent` member; or verifying a grant under another agent's signature.
- **The door's authz mode trusting the client.** An authz-mode door that answers 2xx for anything but an allow it has recorded, or before a non-safe request's authorization is in the log. A config in `deploy/door` that lets the client's own `X-Original-Method`, `X-Original-URI`, or `X-Forwarded-For` reach the door, passes the client's `X-Agent-Custody-Receipt` or `-Class` to the origin, sets `failure_mode_allow: true`, or publishes the door's port.
- **Verifiers out of step.** A check added or changed in `packages/receipts/src/verify.ts` without the same change in `packages/state/src/verify-web.ts` and `packages/python/agent_custody/verify.py`. A change to `verifyInclusion` or `verifyConsistency` in `log.ts` without the matching change in those verifiers and in `spec/lean`.
- **Vectors regenerated without a format or check change.** `packages/receipts/vectors/` changes only when the receipt format or a check changes, never to make a test pass.
- **A memory tool that a direct caller reaches.** In `packages/state/src/server.ts`: a tool that runs before the `MIN_CALLER` check; a tool that confirms, forgets, holds, releases, sweeps or repairs listed as `"direct"`; a retraction by a direct caller of a fact that is not claimed; `trustMeta` true by default without `requireGateway: true`.
- **A copy of the log's tree.** A field in `PostgresLog` (`packages/receipts/src/log-store.ts`) that holds leaves, hashes, or a root between calls, or an append answered from anything but the rows its own transaction read and wrote under the tenant's lock. A head signed in `packages/receipts/src/log-sink.ts` before the proof that it extends the last head signed. A file log append in `packages/receipts/src/log.ts` that returns before its line is fsynced, a line taken into the tree before it is synced, or a reader of a log file that makes the whole file one string.
- **An A2A relay outside the call path.** In `packages/receipts/src/a2a.ts`: a request to the remote agent's endpoint from `serveA2a`, or anywhere outside `a2aUpstream`'s `callTool`; a method sent that is not in `A2A_TOOLS`; a tool that sends another tool's method; an endpoint used without the origin check in `fetchAgentCard`.
- **A registry write or passport from a stale read.** In `packages/receipts/src/registry.ts` and the registry routes of `src/portal.ts`: an agent `UPDATE` without the `xmin` guard; an agent write whose transaction does not read the owner with `PostgresTenancy.enabled`; a passport returned without a new read of the owner and the agent after it was signed; a link or a passport `erc8004` for a contract that is not in the resolver's `registries`; a registration proof checked without its `proofIssuedAt` window.
- **A dial that skips the guard.** In `packages/receipts/src/egress.ts` and `src/erc8004.ts`: a `connect`, `http.request`, or `https.request` to a host that an agent or a token owner chose, made without `dialGuard`; `publicOnlyLookup` used alone, which never sees an address literal; a mode or a policy decision that lets an internal address be dialled when `internalAddresses` does not name it; a host name allowed to resolve to an internal address because the list names that address.
- **A hook that breaks open.** In `packages/receipts/src/claude-hook.ts`: a path on which a `PreToolUse` in enforce mode, or with a config that cannot be read, ends with an exit code other than 0 and 2, or with exit code 0 and no deny on stdout when the hook could not decide; a static import other than `node:` modules; the text of an error, a path, or a variable name in a deny reason or on stderr beside exit code 2; an await outside the `try`. In `packages/receipts/src/sdk/index.ts`: a `decide` that can throw.
- **An ambient admin credential.** In `packages/receipts/src/log-admin.ts`: a `WWW-Authenticate` challenge, a cookie, or a token kept in storage; an admin write accepted without `application/json` or from another origin; `/admin` answered under a host other than `--admin-host`; an audit actor taken from the request and not from the operator account the token belongs to; an operator account created through a route.
- **Secrets.** A secret read from a flag value instead of the environment, a token written to a log or a receipt, or a fixed credential in a test, where tests should mint their own.
- **Network calls.** An outbound fetch in `packages/receipts` without `AbortSignal.timeout`. A test that uses the network.
- **Money as a float.** Money is integer minor units. Cedar has no floats.
- **Unescaped output in the portal and admin pages**, which are template literals. A value placed in HTML without escaping, or a page script that writes data other than with `textContent`.
- **A request that can end a server.** `timingSafeEqual` on values whose byte lengths were not compared, request input read before a handler's `try`, or a handler promise with no `catch`.
- **A portal route that changes a tenant it did not create**, or that decides a tenant id is free from `PostgresTenancy.tenant()`, which answers from a cache. The portal creates tenants with `createTenant` only.
- **Caches and shared state** that can give one caller's decision, policy, or session to another. For example, an id reused while a live entry still holds it, or a session keyed only by a value the caller chooses.
- **A memory actor that the principal did not attest.** The memory server recording, as the `actor` of a fact or an event, an agent id of a delegation chain other than the first; believing `_meta["agent-custody/chain"]` from a caller that is not the gateway; or ignoring a chain that is not well formed instead of refusing the call. The gateway building that chain from anything but the verified grant.
- **Deploy secrets.** A compose service other than `log-file` that loads the whole `.env`, `SIGNER_TOKEN` or the `signer` network given to a service other than `signer` and `log`, a signer that signs more than its one payload type, a backup that leaves the VM without age encryption, or a deploy script that writes a token to a default path or prints it.

## Flag as a gap

- New or changed behaviour without a test that would fail if it broke. A test that cannot fail is not a test.
- A new command, flag, public function, route, or MCP tool without docs in `packages/receipts/docs/` and `site/reference/`, or a change that leaves a README stale.
- No `CHANGELOG.md` entry under `## Unreleased`.
- Node 22 type stripping: no enums, no parameter properties, and `.ts` import specifiers.

## Do not flag

- Style and naming that match the code around them.
- Long, plain sentences in docs and comments: that is the house style.
- The absence of a code comment where the code explains itself.
