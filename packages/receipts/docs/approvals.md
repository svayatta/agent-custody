# Human approvals

A delegation lets an agent use a tool. A human approval authorizes one exact call: this principal, this agent, this tool, and every argument, until a short expiry. The gateway requires the signed approval before forwarding a protected call. A flag such as `approved: true` in the arguments has no authority.

The approval is a DSSE envelope signed with an approver's Ed25519 key. Its payload carries `approvalId`, `principal`, `agent`, `tool`, a SHA-256 digest of the complete arguments, `issuedAt`, `expiresAt`, and the action's `amount`, `currency`, and `beneficiary` when those fields exist. Money is an integer in minor units: `2500` means £25.00 for `GBP`, never `25.00`. Extra arguments are covered by the digest too; changing a note or adding a field invalidates the approval.

## Configure the gateway

An approval names one agent, and the approver reads that id. So a tool under an approval rule needs a grant that the principal signed. Under a [delegated grant](policies.md#delegated-grants) the gateway denies the tool, opens no approval request, and records the reason in the receipt.

Generate approver keys with `agent-custody keygen --dir keys --name approver`, keep their private halves with the people approving actions, and add their public halves to the gateway:

```json
{
  "approvals": {
    "trustedKeys": ["keys/approver.pub", "keys/second-approver.pub"],
    "usedDir": "approvals-used",
    "maxLifetimeSeconds": 900,
    "tools": [
      { "tool": "stripe.refund", "minApprovers": 2 }
    ]
  }
}
```

This is an addition to the [gateway config](usage.md#setup-step-by-step), with paths relative to that file. `maxLifetimeSeconds` caps the approval lifetime, `expiresAt` minus `issuedAt`. The default is `3600`. The signer chooses the expiry, so the gateway refuses an approval with a longer lifetime, in every mode. This keeps an unused approval, which the agent holds, from staying usable for years. `minApprovers` is `1` by default, or `2` for two distinct trusted signing keys. A repeated signature or the same key listed twice counts once. The operator must assign those keys to distinct people; signatures establish possession of keys, not independent human identities.

`tool: "*"` protects every agent call, with an exact tool rule taking precedence. Wildcard rules do not require approvals for the gateway's internal fact lookups. A named fact-lookup tool cannot also have an exact approval rule: startup rejects that configuration. The gateway does not start with an empty tools list or duplicate tool rules, or with an empty trust list while a rule takes signed approvals. A rule that asks [through the IdP](#ask-through-the-enterprise-idp-openid-ciba), or [in a channel in `answer` mode](#ask-in-slack-jira-or-servicenow), needs no trusted key.

The default action argument names are `amount`, `currency`, and `beneficiary`. For a refund whose recipient is `customer_id`, map it explicitly:

```json
{ "tool": "stripe.refund", "minApprovers": 1, "fields": { "beneficiary": "customer_id" } }
```

Pass the same `fields` when creating the approval. These are top-level argument names, not dot paths. Each present amount must be a safe integer; a present currency or beneficiary must be a nonempty string. An omitted action field is still covered by the complete argument digest, but the approval cannot establish a business meaning for a differently named field unless it is mapped.

## Sign the exact action and send it

Use the TypeScript API from the process where the human reviews the action. Show the complete arguments before signing, including any fields beyond the displayed amount and recipient.

```ts
import {
  APPROVAL_META_KEY, createApproval, dsseCountersign, loadPrivateKey,
} from "@agent-custody/receipts";

const args = { customer_id: "cust_123", amount: 2500, currency: "GBP" };
const fields = { beneficiary: "customer_id" };
const first = createApproval(loadPrivateKey("keys/approver.key"), {
  principal: "user_456",
  agent: "support-agent",
  tool: "stripe.refund",
  args,
  fields,
  expiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
});
// For a two-person rule, the second person reviews and signs the same payload.
const approved = dsseCountersign(first, loadPrivateKey("keys/second-approver.key"));
const result = await agent.callTool({
  name: "stripe.refund",
  arguments: args,
  _meta: { [APPROVAL_META_KEY]: approved },
});
```

`createApproval` supplies a UUID `approvalId` and the current `issuedAt` unless given explicitly. `expiresAt` is required and must follow `issuedAt`. The window is half open: the approval is valid at issuance and invalid at expiry. `dsseCountersign` preserves the payload and adds a signature; it does not issue a different approval.

The gateway reads `agent-custody/approval` from the call's `_meta` and removes that key before forwarding. It checks the trusted signatures, threshold, lifetime cap, validity window, principal, agent, tool, complete argument digest, and action fields before fact lookups and Cedar evaluation. Missing, malformed, expired, or mismatched approval denies the call even in observe mode. A valid approval still needs a valid grant and an allowing policy.

After facts and any pre-commit authorization have completed, the gateway checks the approval again and atomically consumes its id immediately before forwarding. An approval that expired during those waits, or lost a concurrent race to use the same id, leaves the call `withheld`. Every refusal gets a signed receipt with its reason.

## Ask a person: approval requests

Signing with `createApproval` in your own review tool works when you already have one. Without one, the gateway can run the loop: it asks, a person signs, and the agent picks the signature up. Add `requests` to `approvals`:

```json
{ "approvals": { "trustedKeys": ["keys/approver.pub"], "usedDir": "approvals-used", "requests": { "dir": "approval-requests" }, "tools": [{ "tool": "stripe.refund" }] } }
```

A protected call that arrives with no approval in `_meta`, from an agent whose grant covers the tool, is refused as before. The gateway also writes a request to `requests.dir`: the principal, the agent, the tool, the complete arguments, the field mapping, and the number of approvers the rule requires. A rule that asks [in a channel](#ask-in-slack-jira-or-servicenow) adds a `nonce`, a fresh value for each asking, from which the round is derived. The agent's refusal names it:

```
Denied by policy: approval required: request b41a90c4… is waiting for an approver; send the same call again once it is approved
```

The same id is in the result's `_meta` under `agent-custody/approval-request`, as `{ requestId, status }`. One exact call has one request: the same principal, agent, tool, mapping, and arguments always name the same id, so an agent that retries does not open a second one. The id is the SHA-256 digest of those, 64 hex characters.

The approver works in the [console](console.md)'s **Approvals** tab, which signs in their browser, or from the command line with their own key:

```bash
agent-custody approvals list --config gateway.json
agent-custody approvals show <id> --config gateway.json
agent-custody approvals approve <id> --config gateway.json --key keys/approver.key --expires 10m
agent-custody approvals deny <id> --config gateway.json --reason "refunded by phone"
```

`show` prints the complete arguments, not a summary: they are what the approver signs. `approve` signs locally, so the private key never leaves that machine, and writes only the signed envelope, after checking it as the gateway will: a key the gateway does not trust is refused. `--expires` takes `90s`, `10m`, or `1h`, and is refused if it is longer than `maxLifetimeSeconds`. The first signature sets the expiry; a countersignature keeps it, and `approve` prints it. Under a two-person rule, the first `approve` signs and the request stays pending. A second approver's `approve`, with a different key, countersigns it. A first signature that expires before the second approver signs is dropped: the next `approve` starts a new approval, and the same call from the agent opens the request again and says so. `list` shows pending requests; `--all` shows decided ones too; `--json` prints them whole.

When the agent sends the same call again with no approval in `_meta`, the gateway takes the envelope from the approved request. It checks it exactly as one sent in `_meta`, and consumes it before forwarding. The call after that finds the approval used, opens a new request, and its refusal says so. A call with any argument changed is a different request. A denied request keeps that exact call refused until the request file is deleted. The refusal says that an approver denied it. The reason stays in the request, for `show` and the console: the gateway does not repeat the file's free text to the agent or into the receipt.

The request directory is untrusted storage. A request file counts only when its id and its argument digest are those of the call it holds. The gateway, `list`, `show`, and the console skip a file that fails this check, `approve` and the console's signing refuse it with an error that names it, and the gateway opens the request again on the next call. `list`, `show`, and the console take the number of approvers from the tool's rule in the gateway config, and name as signers only the keys whose signature verifies with a trusted key over the statement of the call. The other fields of a request (`createdAt`, `receiptId`, and the `reason` of a denial) are the directory's word: no code checks them, and no signature covers them. `--json` prints each file as it is. The directory carries requests and signed envelopes, and the gateway uses an envelope from it only if it verifies against `trustedKeys` and binds this exact call. A forged file, an envelope signed by another key, or one for other arguments is not used. The refusal says why, and a new request is opened. The same holds for signing: `approve` and the console sign only the statement that they build from the call the request names, never a payload copied from the directory. They add a second signature only to an envelope whose first signature already verifies with a trusted key, binds that call, is within `maxLifetimeSeconds`, and whose payload is exactly the statement of that call. A planted envelope is refused, never countersigned. A single-approver request that carries a signature while pending is refused too. A write to the directory can do no more than an agent can do by sending `_meta`. It can deny, which an operator who can write there could do anyway by not approving.

A request holds the complete arguments in clear, because the approver must see what they sign. A capture rule withholds arguments from receipts, not from the request directory. Keep it with the gateway's other private state, mode `0700` as the gateway creates it, and delete requests once they are decided. [Tutorial 57](../examples/57-approval-requests.ts) runs the loop end to end.

## Ask through the enterprise IdP: OpenID CIBA

An approver can answer on the device their identity provider already reaches, such as Okta, Ping, or Entra, instead of holding a signing key. The gateway holds the protected call and asks the IdP, by [OpenID CIBA](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html) in poll mode, to authenticate the approver named in the config. The IdP's signed ID token is the approval. It is attested by the IdP's key, not by the approver's own, and the receipt and the verifier say so.

```json
{
  "approvals": {
    "usedDir": "approvals-used",
    "idp": {
      "issuer": "https://login.example.com",
      "backchannelEndpoint": "https://login.example.com/oauth2/bc-authorize",
      "tokenEndpoint": "https://login.example.com/oauth2/token",
      "jwksUri": "https://login.example.com/oauth2/keys",
      "clientId": "agent-custody-gateway",
      "clientSecretEnv": "CIBA_CLIENT_SECRET",
      "binding": "authorization_details"
    },
    "tools": [
      { "tool": "stripe.refund", "idp": { "approver": "alice@example.com", "subject": "00u1a2b3c4d5e6f7" } }
    ]
  }
}
```

The endpoints come from the IdP's discovery document. They are `https`, or `http` to `localhost` for a local IdP. The client secret is read from the environment variable that `clientSecretEnv` names, never from the config file, and the gateway does not start without it. The gateway authenticates with `client_secret_basic`. `approver` is the IdP's `login_hint`: the person who is asked, fixed by the config. `subject` is optional: the IdP's stable id for that person, the token's `sub`. With it, only a token for that subject approves, and the receipt records it. The approver is never the caller. The gateway refuses, without asking, a rule whose approver is the call's principal or agent, and a token whose subject is either of them. Under a session opened with an [access token](configuration.md#an-oauth-access-token-instead-of-a-grant), the principal and the agent are `oauth:<sub>` and `oauth:<client_id>`, and each also counts as the `sub` or `client_id` it carries, whatever the issuer: an IdP that issues both the access tokens and the approvals knows the user as the same `sub`, so that user is never asked to approve their own agent's call, and their approval never counts for it. A rule with `idp` has one approver (`minApprovers` is `1`) and ignores an approval the agent sends in `_meta`.

The request carries the digest of the exact action: the principal, the agent, the tool, the digest of the full arguments, and the amount, currency, and beneficiary. With `binding: "authorization_details"` it goes in an [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396) `authorization_details` entry of type `agent_custody_action` (`authorizationDetailsType` changes the type), with the action fields beside the digest, so that the IdP can show them. The IdP must return the granted entry in the ID token, which it signs. The gateway refuses a token whose claims do not carry the digest, and it does not read the `authorization_details` of the unsigned token response. Where the IdP does not do that, use `binding: "binding_message"`. The approver then reads a short summary and the start of the digest, such as `stripe.refund 25.00 GBP to cust_123 #3f2a9c1b`: the tool, the amount in the currency's major units, and the beneficiary when the call has them, then `#` and the first 8 hex digits of the digest. The message is at most 64 characters of letters, digits, spaces, and `+-_.,:`, because IdPs limit both; any other character of the summary becomes `_`. The receipt keeps the full digest. No token carries a binding message, so under `binding_message` the token cannot prove what was approved.

The gateway asks only about a call that the grant, the rate limits, and the policy allow. The facts are read and the policy decides before the hold, and nothing is decided again after it. A call over a rate limit, or one that the policy denies, reaches nobody, and its receipt says that the approver was not asked. Under an [AuthZEN service](policies.md#an-authzen-decision-service) the policy is the service: the approver is asked only after it allows. When the approver then refuses, the receipt records the gateway's own deny, observed, without the service's answer. At most `maxPending` calls are held at once, 5 by default and 100 at most. A call past that is denied at once, and the IdP is not asked. The gateway polls the token endpoint at the interval the IdP gives (5 seconds by default, plus 5 on each `slow_down`) and holds the call for at most `holdSeconds`, 50 by default and 600 at most. That is below the 60-second request timeout of most MCP clients. Every request to the IdP ends within the hold, the key set's included, and each answer is read up to 256 KiB. The call is denied, with a denial receipt, when the approver refuses (`access_denied`), when the request expires at the IdP (`expired_token`), when nobody answers within `holdSeconds`, and when the IdP answers anything else or cannot be reached. The reason is in the gateway's own words, with the IdP's error code at most. No text that the IdP sends reaches a receipt.

A token is an approval only when it verifies under a key from the IdP's `jwksUri`, names the IdP as its issuer and the gateway's client as its audience, has a subject, and is in its time window (`iat` less 60 seconds of clock skew, up to `exp`). The key is RSA for RS256, with a modulus of at least 2048 bits and exponent 65537, or P-256 for ES256. A key whose `use` or `key_ops` rules out checking signatures is never used. The token must also answer this request. It was issued no earlier than 60 seconds before the gateway asked, and when it carries CIBA's `urn:openid:params:jwt:claim:auth_req_id` claim, that claim is this request's id. It is then used once: the gateway consumes it in `usedDir` under the SHA-256 of its signed part, as it consumes a signed approval, so a token the IdP answers again is refused before anything is forwarded.

The receipt's approval record carries `idp`: `attestedBy: "idp-key"`, the issuer, the client id, the approver who was asked, the subject when the rule names one, where the digest went, the action digest, and the ID token itself. The access token is never kept: it is a credential, and receipts are read by others. Verify with the IdP's issuer and its key set, as its `jwksUri` serves it:

```bash
agent-custody verify receipts/<id>.json \
  --issuer-key keys/gateway.pub --principal-key keys/principal.pub \
  --idp-issuer https://login.example.com --idp-keys idp-jwks.json \
  --idp-client agent-custody-gateway
```

The keys are trusted for that issuer only. Both the token's `iss` and the receipt's issuer must be the issuer you name. Some IdPs, such as Entra, sign every tenant's tokens with the same keys, so the issuer, not the key, says whose approval it is. `--idp-client` pins the gateway's client id; without it, the receipt's is used. `approval signature (IdP key)` checks the token against the keys and says that the IdP's key attested the approval, not the approver's own. It fails without a trusted IdP, because the gateway's key and human approval keys never stand in for it. It also fails when the token's subject is the caller, or is not the subject that the receipt records. `approval valid at forward time` checks the token's window. `approval payload binding` recomputes the action digest from the receipt and finds it in the token's signed `authorization_details`. A token that names another action fails it, and so does a token without the digest under `authorization_details`. Under `binding_message` the token cannot prove what was approved. The verifiers then report `approval payload binding not checked`, not a passed binding, and say that only the gateway's record names the call. The Python verifier takes the same flags. The browser verifier takes `idp: { issuer, keys, clientId? }` in code.

The token carries the action digest unsalted, and the action fields when the IdP copies them. So a tool under an IdP rule takes no capture rule that withholds, for that tool or for `*`: the gateway does not start with one. The ID token is also personal data, and it cannot be redacted: its signature covers every claim. It goes to the log whole, in the receipt and in a precommit. The gateway asks for the `openid` scope only, so that the IdP puts as few claims in the token as it allows. An IdP can still add `sub`, `sid`, `auth_time`, `amr`, `acr`, and claims of its own, such as a tenant id or groups. Check what yours sends before you turn this on, and keep the receipts and the log where that personal data may be kept. The IdP also learns the action it is asked about. The gateway supports poll mode, `client_secret_basic`, and endpoints set in the config; push and ping modes, `private_key_jwt`, and discovery are not supported. [Tutorial 68](../examples/68-ciba-approvals.ts) runs the loop against a fixture IdP.

## Ask in Slack, Jira, or ServiceNow

An approver can be asked where they already work. A tool rule with `channel` makes the gateway post a message in Slack, or open a request in Jira Service Management or a record in ServiceNow, once for each round of a request. The config names who counts, and `mode` says where the answer is given.

```json
{
  "approvals": {
    "trustedKeys": [],
    "usedDir": "approvals-used",
    "requests": { "dir": "approval-requests" },
    "channels": {
      "consoleUrl": "https://console.example.com/",
      "slack": { "tokenEnv": "SLACK_BOT_TOKEN", "signingSecretEnv": "SLACK_SIGNING_SECRET", "teamId": "T0123ABCD" }
    },
    "tools": [
      { "tool": "stripe.refund", "minApprovers": 1, "channel": { "mode": "answer", "slack": { "to": "C0123ABCD", "approvers": ["U0ALICE1", "U0BOB123"] } } }
    ]
  }
}
```

| Key | Meaning |
| --- | --- |
| `approvals.channels.consoleUrl` | The console as approvers reach it. Each message links to its request there, as `#tab=approvals&round=<round>`. `https`, or `http` to `localhost`, with no user name, password, query, or fragment. |
| `approvals.channels.expiresSeconds` | How long an answer counts after the message. Default: `maxLifetimeSeconds`, else 3600. It is at most `maxLifetimeSeconds`. |
| `channels.slack` | `tokenEnv` (the bot token), `signingSecretEnv` and `teamId` (needed by a rule in `answer` mode), `apiUrl` (default `https://slack.com/api`), `timeoutMs` (default 5000, at most 30000). |
| `channels.jira` | `url`, `tokenEnv`, `user` (set: Basic `user:token`, for Jira Cloud; unset: Bearer, for Data Center, in link mode only), `timeoutMs`. `answer` mode is for Jira Cloud only: it reads Cloud account ids, which Data Center does not have. A Jira rule in `answer` mode needs `user`, the Cloud account's email, or the gateway does not start, and an approval that names an approver without an account id is refused when it is read. Use `link` mode on Data Center. `link` mode works on Data Center. |
| `channels.servicenow` | `url`, `user`, `passwordEnv`, `table` (the table of the record the gateway creates; it must extend `task`), `timeoutMs`. |
| rule `channel.mode` | `link` (the default) or `answer`. |
| rule `channel.slack` | `to`, the channel id; `approvers`, the Slack user ids that count. |
| rule `channel.jira` | `serviceDeskId`, `requestTypeId`, `approvers` (Jira account ids), `approversField` (the custom field, `customfield_<n>`, that the request type's approval step reads). |
| rule `channel.servicenow` | `approvers`, ServiceNow user `sys_id`s. |

Tokens, the signing secret, and the password come from the environment variables that these keys name, never from the file. The gateway does not start without them, and `agent-custody check` names them. A rule names exactly one vendor. It has `requests` and the vendor's settings, and it asks through the channel or through the IdP, not both. A rule in `answer` mode lists at least `minApprovers` approvers, takes no signature from `_meta`, and needs no trusted key. A rule in `link` mode needs `trustedKeys`. A rule without `channel` behaves as before.

**What the message says.** The agent and the principal, the tool, a code (the first 8 hex digits of the round) that the console shows beside the request, and a link to the request in the console. It shows the amount, the currency, and the beneficiary only when the capture rule keeps those arguments in clear. It shows the action digest only when the rule keeps every argument in clear, because the digest is unsalted and would confirm a guess of a private one; otherwise it says that some arguments are private. A tool that no upstream offers is not named, because its name is text the agent chose. It never carries the request id or any other argument value. In Slack each value is in a code span on its own line, with line breaks and control characters shown as escapes, so that a value cannot add a line, format text, or mention anyone. Jira and ServiceNow text keeps only letters, digits, and `+-_.,:@/ `. Each value is cut at 200 characters.

**When the gateway asks.** Only about a call that the grant, the rate limits, and the policy allow, as for the IdP, and in observe mode too. It asks once for each round. A round is one asking of one request. A new round begins when the request is new, and, in `answer` mode, when its round was used, when its window ended, or when the rule asks in another channel. In `link` mode the approver's signature carries its own expiry, and a new round begins when the request is new or its last approval was used. A retry of a call that waits posts nothing. The round is a digest of the request id and a nonce in the request file, never the request id, which is an unsalted digest of the arguments. Where and when the gateway asked are kept in `usedDir/asked`, not in the request directory, which is untrusted.

**`link` mode.** The message only links to the console. The approver signs there, or with `agent-custody approvals approve`, as in [Ask a person](#ask-a-person-approval-requests). The evidence is the approver's own signature, and the receipt is unchanged.

**`answer` mode.** The approver answers in the channel, and the receipt records what the gateway observed.

- *Slack.* The message has Approve and Deny buttons. Create a Slack app with a bot token that can `chat:write` (and invite the bot to the channel, or give it `chat:write.public`), turn on interactivity, and set its Request URL to the receiver, `agent-custody approvals serve --config gateway.json [--port 8796] [--host 127.0.0.1]`, behind TLS: `https://<host>/slack/actions`. Put the bot token and the signing secret in the environment of the receiver and of the gateway. The receiver takes a press only when Slack's signature (`v0`, HMAC-SHA256 over `v0:<timestamp>:<body>`, compared in constant time) verifies and the timestamp is within five minutes. It stores the press exactly as received, only for a listed user of the configured workspace and channel, and updates the message. It never follows a URL that a payload names. The gateway does not trust it. At the retry it verifies every stored press again, and counts one only when it names this call's round, the configured workspace and channel, the gateway's own message, and a listed approver who is not the caller, inside the window (from a minute before the message to its expiry). Distinct people count; a denial by anyone denies. A press that someone wrote into the directory by hand fails the HMAC. Rotating the signing secret invalidates the stored presses, which is safe.
- *Jira.* The gateway opens a request in the service desk, with the listed approvers in `approversField` when it is set, and reads `/rest/servicedeskapi/request/<key>/approval` when the agent sends the call again. A listed approver's `approved` counts. A `declined` by a listed approver, or a final decision of `declined`, denies. Someone the config does not list counts for nothing.
- *ServiceNow.* The gateway creates a record in `table` and one `sysapproval_approver` row for each listed approver, then reads the rows back on retry. The integration user needs the right to create records in `table` and in `sysapproval_approver`.

A request answered in a channel keeps its file pending after the call is forwarded, so `approvals list` and the console show it as `used` once the round is consumed. Approvals are read only on retry. There is no poller and no webhook, so Jira and ServiceNow need no inbound endpoint, and a read is cached for five seconds so that a looping agent does not hammer the vendor. Only people the config lists by id count, in every vendor, and the caller never does: a listed person who is the call's principal or agent is skipped. A vendor group, such as a Jira group or a ServiceNow assignment group, is not supported.

**Single use, threshold, expiry.** The round is consumed in `usedDir` before the call is forwarded, as a signed approval is. `minApprovers` is the number of distinct listed people. The window is `[askedAt - 60 s, expiresAt)`, with `askedAt` the vendor's time of the message, and a vendor time more than five minutes from the gateway's refuses the ask. A call is refused with a denial receipt while nobody has answered, when an approver denied it, when the window ended (the next call asks again), when the approval was used (the same), and when the vendor failed. The refusal is in the gateway's own words. Every request to a vendor ends within `timeoutMs` (a whole ask or read within three times that), follows no redirect, and reads at most 256 KiB, and no text that a vendor sends reaches a receipt.

**The receipt.** In `answer` mode the approval record carries `channel`: `{ observedBy: "gateway", via, ref, answeredBy, askedAt, expiresAt }`. `ref` is `<channel>/<ts>` in Slack, the issue key in Jira, the `sys_id` in ServiceNow. `answeredBy` lists the approvers who approved, or the ones who denied once it is denied, and is empty while the call waits. The record has no envelope, no IdP token, and no key ids. It stays in clear under a private capture rule: it holds the config's names, the vendor's id, the people the config lists, and times. A note that withholds `approval.channel` fails `structural parts in clear`. Verifiers run `approval answer (observed by the gateway)`, which names who answered where and says that no approver's or IdP's signature attests it, `approval payload binding not checked`, which says that only the gateway's record ties the answer to this call, and `approval valid at forward time`. This is weaker than a signature or an IdP's token: the vendor and the gateway are trusted, and a reviewer can compare `ref` with the vendor's own record. Where that is not enough, use signatures or the IdP. Approver ids are personal data, and they are in clear in the receipt.

Not built: a hold that keeps the call open while the approver answers, Slack Socket Mode, webhooks from Jira or ServiceNow, Microsoft Teams, and vendor groups. [Tutorial 73](../examples/73-slack-approvals.ts) runs the Slack loop against a stand-in on loopback. The clients are tested against stand-ins of the three APIs, not against a live Slack workspace, Jira site, or ServiceNow instance.

## Consumption and failure recovery

`usedDir` is part of the enforcement boundary. Keep it persistent across restarts and share the same directory between all gateway processes that accept the same approvals. The filesystem must support exclusive file creation consistently across those processes, and durable file and directory synchronization. A synchronization failure withholds the call. The gateway synchronizes the consumption record and `usedDir`. When it creates `usedDir`, it also synchronizes each directory that it creates and the directory that holds the first of them. It opens no directory above those, so `usedDir` can be a writable volume in a container whose root filesystem is read-only. Create `usedDir` before more than one gateway starts: a gateway does not synchronize the parent of a directory that another process created a moment before. Separate directories let each gateway consume the same approval once.

Consumption is conservative: the id is burned before forwarding. A crash, a log error, or an unknown upstream outcome after consumption does not release it. Obtain a fresh approval after checking the upstream's actual state; retry and exactly-once outcome handling are separate work. Do not delete consumption records while their approvals can still be valid. There is no automatic pruning.

An offline receipt verifier checks the signed action and the gateway's recorded consumption time. It cannot prove that another gateway never used that approval: single use depends on this shared persistent store and the gateway enforcing it.

## Verify the evidence

An approval answered in a channel, and not signed, is described [above](#ask-in-slack-jira-or-servicenow). The receipt's optional `approval` record embeds the envelope, the required threshold, checked time, status, observed signer keyids, configured field mapping when any, and consumption time when consumed. A missing, malformed, or untrusted approval envelope on a refused call is omitted. Only signature entries that verify against trusted approval keys are retained in an embedded envelope. Under a private capture rule the envelope and the reason are withheld as commitments; see [Privacy](#privacy-limits). Its provenance is `observed`: the gateway records what it checked; the embedded envelope supplies the independent approver signatures.

```bash
agent-custody verify receipts/<id>.json \
  --issuer-key keys/gateway.pub --principal-key keys/principal.pub \
  --approval-key keys/approver.pub --approval-key keys/second-approver.pub
```

In code, give `verifyBundle` an `approvalKeys` array of `PublicKeyRef`s, separate from `issuerKeys` and `principalKeys`. Those other keys never implicitly authorize an approval. For a forwarded call carrying an approval record, verification requires trusted approval signatures, the exact action binding, validity at the recorded check and consumption times, and an approved, consumed record. A call that the gateway did not forward needs none of these, and so needs no approval key. This covers a call that Cedar denied, a call outside the grant, and a call withheld after consumption, even when the approval was valid. The record of such a call is an authentic refusal. Verification does not turn its approval into an authorization.

`verifyApproval(envelope, trustedKeys, binding, { at?, minApprovers?, maxLifetimeSeconds? })` checks an envelope directly and returns either `{ ok: true, approval, approverKeyids }` or `{ ok: false, error }`. It does not consume it. `consumeApproval(usedDir, approvalId, receiptId, at)` creates the exclusive consumption marker and throws if the id has already been used. The gateway combines these steps; callers building another enforcement boundary must preserve their order.

## Privacy limits

The approval envelope arrives in the agent's `_meta`. It carries the amount, currency, beneficiary, and an **unsalted digest of the full arguments**. Under a private capture rule the receipt withholds the whole envelope as one commitment at `approval.envelope`. It is salted, and encrypted in mode `encrypted`. The precommit authorization carries the same commitment. A refusal `reason` can quote the statement, so it is withheld too. Without this, the receipt would publish the action fields, and the digest would confirm a guess of the arguments (issue #126).

The record keeps the gateway's own observations in clear: the status, the required threshold, the check and consumption times, the signer key ids, and the configured field mapping. A reviewer sees that an approval was checked and when. To check the signatures and the binding, the reviewer restores the envelope and the arguments with the capture key or a disclosure (`approval.envelope` and `request.args.$rest` in the disclosure file). Without them, the verifier passes the approval checks as committed, as it does for `request args digest`, and says so. A tool with a private rule and an approval therefore proves the approval only to a reviewer who holds the key or a disclosure. The browser verifier cannot restore them.

When the issuer withholds nothing under `request.args`, an approved envelope stays in clear. This happens when `args` is in mode `clear` with a private `result`. It also happens when a private `args` rule lists every argument of the call in `clear`, or the call has no arguments. The envelope payload then equals the public call, and the gateway checked that. A denied envelope is still withheld, because it can carry another call's fields. So is the envelope of a call whose tool name is masked. The verifiers use the same test: a forwarded, approved call whose note withholds the envelope, but withholds nothing under `request.args`, fails `approval signatures (human keys)`. Otherwise an issuer could skip the binding check whenever the arguments are public.

### What the receipt can prove about the approval

- The receipt proves the signatures, the binding, and the window only to a reviewer who has the envelope. Under a private rule that is the capture key (mode `encrypted`) or a disclosure of `approval.envelope`.
- In mode `digest` the gateway keeps no copy of the envelope. The salts file holds only salts. A disclosure can then come only from whoever kept the approval: the agent or the approver. If nobody kept it, the human approval cannot be proven afterwards. Use mode `encrypted` when you must prove it later.
- The receipt does not record `maxLifetimeSeconds`. The offline verifier cannot check the lifetime cap. Only the gateway enforces it, when it admits the approval.
- Single use is also not provable offline. See above.

[Tutorial 30](../examples/30-payload-bound-approvals.ts) runs a real gateway with two approvers, refuses changed arguments, an expired approval and an insufficient threshold, forwards the exact approved call, refuses its replay, and verifies every receipt.
