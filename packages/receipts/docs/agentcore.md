# The AgentCore Gateway interceptor

> For agents whose tools sit behind Amazon Bedrock AgentCore Gateway. How the gateway decides a call is in [the usage guide](usage.md); every variable and function is in [the reference](../../../site/reference/gateway.md#as-an-agentcore-gateway-interceptor).

AgentCore Gateway does not log its policy decisions, and a call that its policy denies leaves no record of the request or the response. Its CloudTrail data events leave out the contents of both. The interceptor gives each tool call through the gateway a receipt that anyone with the public keys can verify.

It is one Lambda function, which the gateway invokes at both of its interception points:

- **REQUEST**, before the gateway calls the target. The function checks the agent's grant, decides with your Cedar policy, and commits a consequential call to the log. An allowed call goes on unchanged. A refused call gets a denial receipt, and the function answers it with a JSON-RPC error, so the target never runs.
- **RESPONSE**, before the gateway answers the agent. The function records what the gateway answered, issues the receipt, and adds the receipt id to the result.

The receipts are gateway receipts: issuer kind `gateway`, framework `agentcore-gateway`. They go to the log over HTTP and to an S3 bucket, under the names a receipts directory uses. `agent-custody verify` checks them with the function's public key, the principal's, and the log's, as it checks any gateway receipt.

The function has no AWS SDK. It signs its requests to S3 and Secrets Manager itself, with Signature Version 4 and the credentials that Lambda gives it.

## Our decision, not AgentCore's

When the gateway has an AgentCore Policy engine, that policy runs after the REQUEST interceptor. A receipt records this function's decision only. If AgentCore Policy refuses a call that the function allowed, the gateway answers `isError: true` with AgentCore's text (`AuthorizeActionException - Tool Execution Denied: …`). The receipt records that answer as a `failed` call under the function's `allow`. It never says what AgentCore decided.

## Set it up

1. **The key.** Make the function's signing key, and store the private key as a Secrets Manager secret. Hand `interceptor.pub` to whoever verifies the receipts. If the log needs a token, store it as a second secret.

   ```bash
   agent-custody keygen --dir keys --name interceptor
   aws secretsmanager create-secret --name agent-custody/interceptor-key --secret-string file://keys/interceptor.key
   ```

2. **The function.** Node.js 22, with `@agent-custody/receipts` installed beside one file:

   ```js
   // index.mjs; the handler is index.handler
   export { handler } from "@agent-custody/receipts/agentcore";
   ```

   Its environment names the key's secret, the Cedar policy, the principal keys it trusts, the bucket, and the log. [The reference](../../../site/reference/gateway.md#as-an-agentcore-gateway-interceptor) lists each variable.

   Its role needs `secretsmanager:GetSecretValue` on the secrets; `s3:PutObject`, `s3:GetObject`, and `s3:DeleteObject` on the bucket's objects; and `s3:ListBucket` on the bucket. The outbox is listed, and without `s3:ListBucket`, S3 answers 403, not 404, for an object that is not there.

   Raise its timeout. Lambda's default of 3 seconds is too short: the first event in a new execution environment reads the secrets and loads the Cedar engine, and one log append can take seconds. Set the timeout to 60 seconds and the memory to 1024 MB. Neither value was measured, and a run in an AWS account should check both.

3. **The gateway.** One interceptor configuration names the function for both points and passes the request headers, which carry the grant:

   ```json
   "interceptorConfigurations": [{
     "interceptor": { "lambda": { "arn": "arn:aws:lambda:eu-west-2:111122223333:function:agent-custody-interceptor" } },
     "interceptionPoints": ["REQUEST", "RESPONSE"],
     "inputConfiguration": { "passRequestHeaders": true }
   }]
   ```

   The gateway's role needs `lambda:InvokeFunction` on the function.

4. **The outbox.** An EventBridge rule on a schedule, `rate(1 minute)`, with the function as its target. On each scheduled event the function appends the receipts that wait in the bucket's `outbox/`.

5. **The agent** sends its grant in the `X-Agent-Custody-Grant` header of every request to the gateway, as it would to the HTTP gateway. The gateway's own inbound token stays in `Authorization`. A grant names tools by the gateway's names, `<target>___<tool>`.

## What the agent sees

| what happened | the answer |
| --- | --- |
| allowed and answered | the gateway's answer, with `_meta["agent-custody/receipt"]` in the result, and `_meta["agent-custody/log-pending"]: true` when the receipt waits in the outbox |
| refused by the grant or the policy | a JSON-RPC error, code `-32000`, message `agent-custody: Denied by policy: <reasons> (receipt <id>)`, `data.receipt` the receipt id, and `data.signature` the function's signature of the refusal |
| allowed, and not forwarded | the same error, with `Not executed: <why>`: the log did not take the authorization, the grant ran out, the bucket could not keep the decision, or the same call is already in flight |
| no grant, or one that does not verify | the same error with the reason, and no receipt: a receipt needs a verified grant |
| `tools/list` with no grant that verifies, or one revoked or out of its window | the same error, and no receipt |
| answered, and the receipt could not be issued | a JSON-RPC error in place of the answer: the call ran, and its answer is withheld |

A JSON-RPC error from the target reaches the agent unchanged, and the receipt records it as `error`. A target cannot pass its answer off as the function's refusal, to keep its call out of the receipts. A refusal of a `tools/call` carries in `data.signature` the function's signature over the call's key in the bucket, its JSON-RPC id, and the message. The RESPONSE takes an answer for a refusal only when that signature checks, and receipts any other answer as the target's.

A `tools/list` passes only under a grant that verifies and is not revoked or out of its window. The grant's scopes are not checked, and no receipt is issued. `initialize`, `ping`, notifications, and every other method pass both points unchanged. A body that is not one JSON-RPC request, such as a batch, is refused, and so is an event with no `gatewayRequest`.

## How the two invocations meet

The REQUEST and the RESPONSE are separate invocations, perhaps in separate execution environments. For a call it forwards, the REQUEST writes the decision to `<prefix>pending/<key>.json`, with S3's conditional write, before it lets the call go. The key is a SHA-256 of the grant as presented, the `Mcp-Session-Id`, and the request body as the caller sent it, which both points see. The decision is signed with the function's key, and names its own bucket key. The RESPONSE reads it, checks both, issues the receipt, and deletes it. So a write to the bucket cannot put a decision into a receipt, and a decision moved to another call's key is refused: the answer is withheld. A decision stands for `PENDING_MAX_AGE_SECONDS`, an hour by default, far past the 15 minutes that a Lambda target can run. An older one is not put into a receipt either. The REQUEST never changes the request, so both points see the same body.

Two identical calls, with the same grant, session, JSON-RPC id, and arguments, could not be told apart at the RESPONSE. So while one is in flight, the function refuses the other. Under `PRECOMMIT`, it does so before the authorization is appended, so the log holds none for the refused call. The MCP specification does not let a client reuse a request id within a session, so this refuses nothing that a client following it sends. A decision whose call never got an answer stays in `pending/`, and refuses the same call until it is older than `PENDING_MAX_AGE_SECONDS`. Then the next such call replaces it. Set a lifecycle rule that deletes `pending/` objects after a day, for the ones that no call replaces.

An answer for which no decision was written is withheld: the gateway forwarded a call that the function did not allow, or the RESPONSE could not see the headers. This is why both points need `passRequestHeaders`.

## When S3 or the log is unavailable

A call is forwarded only after its decision is in the bucket. A consequential call, one named in `PRECOMMIT`, is forwarded only after its authorization is in the log and in the bucket. If either fails, the call is refused with a withheld receipt.

At the RESPONSE, a receipt that the log does not take waits in `outbox/`, the answer carries `_meta["agent-custody/log-pending"]: true`, and the scheduled event appends it once the log is back. A receipt that the log refuses (a 400, 413, or 422) is set aside as `outbox/<id>.json.refused`, as in [the Worker](door-worker.md#when-r2-or-the-log-is-unavailable). If neither the log nor the bucket takes the receipt, the agent gets an error in place of the answer, and the error says the call ran, so that nobody sends it again unchecked.

AWS does not document what the gateway does when the function fails or times out on a buffered MCP call: whether it fails the call, retries the invocation, or goes on without it. This was not checked, and a run in an AWS account should check it. If the gateway retries:
- a retried REQUEST finds the first one's decision in the bucket, and is refused as a call in flight;
- a retried RESPONSE whose receipt was issued, but whose decision was not yet deleted, issues the same receipt again: the log holds it twice, and either inclusion proves it;
- a RESPONSE retried after the decision was deleted finds none, and its answer is withheld.

## What is stored, and where

- **The bucket.** A receipt, `<prefix><id>.json`, holds the call's arguments and the result in clear, with the grant, the principal, the agent, and the policy's decision and reasons. A consequential call's authorization, `<prefix><id>.authorization.json`, holds the arguments too. No capture rule can withhold them here.
- **Pending decisions.** A forwarded call's decision, `<prefix>pending/<hash>.json`, holds its arguments from the REQUEST until the RESPONSE deletes it. One that no answer took stays until the same call replaces it, or the lifecycle rule deletes it.
- **The outbox.** A receipt that waits for the log is in `<prefix>outbox/`.
- **The log.** The log gets the whole receipt, unless `LOG_HASH_ONLY` is `true`, when it gets the leaf hash only. Set `LOG_HASH_ONLY=true` for a log that someone else runs.
- **What the agent sees.** The agent gets the receipt id in `_meta`. A refusal also shows it the policy's reasons and errors, in Cedar's words, and the refusal's signature.
- **Protecting the bucket.** Keep the bucket private, with S3 Block Public Access on and default encryption. With SSE-KMS, the function's role also needs `kms:Decrypt` and `kms:GenerateDataKey` on the key. Give read access only to the people who need the receipts' contents.

## Limits

- **Not yet run in an AWS account.** The tests feed the handler the events that AWS documents, against stand-ins for S3, Secrets Manager, and the log. A run against a real gateway, with the receipts it produced, is a later step.
- **MCP targets only.** An HTTP or inference target sends an `http` payload, with bodies in base64. The function throws on any event that is not an MCP payload of input version `1.0`, and the gateway fails the call.
- **Grants only.** No token-based identity, no facts fetched before the decision, no rate limits, no human approvals, no financial operations, no observe mode, no capture rules, and no decision on the result: what the call sent and got back is in the receipt in clear. The policy's context has `args`, `grant`, and an empty `facts`, so a policy that reads `context.rate`, as a gateway with `rateLimits` gives it, denies every call here.
- **Response streaming** is untested. A server's request on a stream, such as an elicitation, reaches the agent. The agent's answer to it is refused, because it is not a JSON-RPC request.
- **Time.** Each log append waits up to 10 seconds, three times. AWS does not document how long the gateway waits for an MCP interceptor, or what it does when one fails or times out. Neither was measured.
- **Commercial AWS regions only.** The function reaches S3 at `<bucket>.s3.<region>.amazonaws.com`, and Secrets Manager at `secretsmanager.<region>.amazonaws.com`. So the China regions, at `amazonaws.com.cn`, are not supported. A bucket name with a dot is refused, because S3's certificate covers one label there.
- **An agent and a target together** can keep one call out of the receipts, as follows:
  1. The agent sends the same call twice.
  2. The function forwards the first and refuses the second.
  3. The agent hands the second's signed refusal to the target, and the target gives it as the first call's answer.
  4. The refusal checks for that call's key and JSON-RPC id, so the first call gets no receipt, and its decision stays in `pending/`.
- **An unsigned refusal.** When the function cannot load its configuration or its key at REQUEST, it refuses without a signature. If the same call is in flight at that moment, the RESPONSE takes that refusal for the other call's answer. The other call is then receipted as an `error`, and its own answer is withheld.
- **The policy and the revocation list are variables.** A change is a new configuration of the function.

## The signing key

The key is in Secrets Manager, readable by the function's role. Anyone who can change the function, or read the secret, can sign receipts as the interceptor. Give those rights to as few people as you would give a gateway's key file, and rotate the key the same way: a new key, a new public key to whoever verifies, and the old public key kept for older receipts.

## What was checked, and how

- `test/agentcore.test.ts` feeds the handler events built from AWS's documented interceptor payloads, with AWS's example tool call and AgentCore Policy's documented answers. It checks the following:
  - an allowed call goes on unchanged, and its answer gets a receipt that `verifyBundle` and `agent-custody verify` accept;
  - a call the policy denies gets a JSON-RPC error and a denial receipt, and the RESPONSE passes the error back as it was;
  - a call with no grant, or one a stranger signed, is refused with nothing written; a call out of scope, under an expired grant, or under a revoked one gets a denial receipt;
  - a consequential call's authorization is logged before its receipt, and the call is refused when the log will not take it;
  - AgentCore Policy's refusal after an allow is a `failed` receipt under the function's `allow`;
  - of two identical calls in flight, one is forwarded and each answer meets its own call;
  - an answer with no decision, or one whose receipt cannot be recorded, is withheld; a call whose decision the bucket cannot keep is not forwarded;
  - a decision moved to another call's key, or edited in the bucket, gets no receipt, and the answer is withheld;
  - a target's answer in the shape of the function's refusal, or a signed refusal of another call, is receipted as the target's;
  - a decision past `PENDING_MAX_AGE_SECONDS` gives way at REQUEST and is not used at RESPONSE, while one within it still refuses the same call;
  - under `PRECOMMIT`, a call refused as in flight puts no authorization in the log;
  - with only the log down, the agent gets the answer with `log-pending`, and a scheduled event appends the receipt;
  - `tools/list` needs a grant that verifies; `initialize` and `ping` pass unchanged; a body that is not one request is refused; an incomplete configuration, a bucket name with a dot, or a prefix with a `.` or `..` segment refuses every call.
- `test/aws.test.ts` checks the signer against the signatures AWS publishes for its S3 examples. It checks the S3 store and the secret read against a stand-in, which checks each request's signature by signing it again.
- `test/s3-minio.test.ts` runs the S3 store against MinIO, which checks signatures itself, in the `minio` job of the test workflow. It uses keys with a space, unicode, `+`, `~`, and `%`, a conditional write that gets 412 the second time, a listing past one page, and deletes. It runs only there: the file skips without `TEST_S3_ENDPOINT`. Secrets Manager is checked against the stand-in only.
- [67-agentcore-interceptor.ts](../examples/67-agentcore-interceptor.ts) is the same handler as a tutorial.
