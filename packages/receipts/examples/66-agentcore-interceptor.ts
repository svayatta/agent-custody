// Aspect: receipts for Amazon Bedrock AgentCore Gateway. Source: src/agentcore.ts, src/aws.ts, src/object-issuer.ts
// One Lambda handler, which the gateway invokes at its REQUEST and RESPONSE interception points, fed the events AWS
// documents for an MCP target. S3 and Secrets Manager are answered in this process and the log runs locally, so the
// example makes no AWS call. A refund under the limit is forwarded unchanged and receipted with the answer; a refund
// over it is answered with a JSON-RPC error and a denial receipt, and the target never runs. Both receipts verify.
import { join } from "node:path";
import { createAgentCoreHandler, type InterceptorOutput } from "../src/agentcore.ts";
import { generateKeyPair, publicKeyToPem } from "../src/crypto.ts";
import { createDelegation } from "../src/delegation.ts";
import { grantHeader } from "../src/grant-header.ts";
import { serveLog } from "../src/log-sink.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { out, step } from "./_out.ts";

const dir = out("66-agentcore-interceptor");
step(1, "the function's environment, as Lambda gives it: the key in Secrets Manager, receipts to S3, the log over HTTP");
const interceptor = generateKeyPair();
const principal = generateKeyPair();
const logKey = generateKeyPair();
const log = await serveLog(join(dir, "log.jsonl"), logKey, { port: 0, tokens: ["log-token"] });
const objects = new Map<string, string>();
const secrets = new Map([["agentcore/signing-key", interceptor.privateKey.export({ type: "pkcs8", format: "pem" }).toString()], ["agentcore/log-token", "log-token"]]);
// S3 and Secrets Manager, answered here; anything else is the local log
const aws: typeof fetch = async (input, init) => {
  const url = new URL(String(input));
  if (!url.hostname.endsWith(".amazonaws.com")) return fetch(input, init);
  if (url.hostname.startsWith("secretsmanager.")) return Response.json({ SecretString: secrets.get((JSON.parse(String(init?.body)) as { SecretId: string }).SecretId) });
  const key = decodeURIComponent(url.pathname.slice(1));
  if (init?.method === "PUT") {
    if (new Headers(init.headers).get("if-none-match") === "*" && objects.has(key)) return new Response(null, { status: 412 });
    objects.set(key, String(init.body));
    return new Response(null);
  }
  if (init?.method === "DELETE") {
    objects.delete(key);
    return new Response(null, { status: 204 });
  }
  return objects.has(key) ? new Response(objects.get(key)) : new Response("<Error><Code>NoSuchKey</Code></Error>", { status: 404 });
};
const TOOL = "RefundTool___process_refund";
const handler = createAgentCoreHandler({
  fetch: aws,
  env: {
    AWS_REGION: "eu-west-2", AWS_ACCESS_KEY_ID: "AKIDEXAMPLE", AWS_SECRET_ACCESS_KEY: "example-secret", AWS_SESSION_TOKEN: "example-session",
    KEY_SECRET_ID: "agentcore/signing-key", LOG_TOKEN_SECRET_ID: "agentcore/log-token",
    POLICY: `permit(principal, action == Action::"${TOOL}", resource) when { context.args.amount <= 500 };`,
    TRUSTED_PRINCIPAL_KEYS: publicKeyToPem(principal.publicKey),
    PRECOMMIT: JSON.stringify([TOOL]),
    LOG_URL: log.url, LOG_KEYS: publicKeyToPem(logKey.publicKey),
    RECEIPTS_BUCKET: "example-receipts",
  },
});
const grant = grantHeader(createDelegation(principal, { version: "0.1", principal: "finance-team", agent: "refund-agent", scopes: [TOOL], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3_600_000).toISOString() }));
// AWS's documented interceptor input for an MCP target, with the agent's grant among the headers it passes
const event = (id: number, amount: number, gatewayResponse?: unknown) => {
  const body = { jsonrpc: "2.0", id, method: "tools/call", params: { name: TOOL, arguments: { orderId: "12345", amount, reason: "Defective product" } } };
  return { interceptorInputVersion: "1.0", mcp: { rawGatewayRequest: { body: JSON.stringify(body) }, gatewayRequest: { path: "/mcp", httpMethod: "POST", headers: { "Mcp-Session-Id": "session-1", "X-Agent-Custody-Grant": grant }, body }, ...(gatewayResponse ? { gatewayResponse } : {}) } };
};
const run = async (e: unknown) => (await handler(e)) as InterceptorOutput;
const show = (id: string) => {
  const bundle = JSON.parse(objects.get(`${id}.json`)!) as ReceiptBundle;
  const p = (JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
  const ok = verifyBundle(bundle, { issuerKeys: [interceptor], principalKeys: [principal], logKeys: [logKey] }).ok;
  console.log(`   receipt ${id.slice(0, 8)}: ${p.issuer.kind} / ${p.issuer.framework}, ${p.tool.name}, policy ${p.policy?.decision}, ${p.execution.status}; authorization ${p.authorization ? "committed first" : "none"}; ${ok ? "verified" : "FAILED"}`);
  return ok;
};

step(2, "REQUEST: a refund of 450 under the grant; the policy allows it, it is committed to the log, and the body goes on unchanged");
const allowed = await run(event(1, 450));
console.log(`   to the target: ${allowed.mcp.transformedGatewayRequest ? "the call, unchanged" : "nothing"}`);

step(3, "RESPONSE: the refund Lambda's answer; the receipt is issued and its id added to the result");
const answer = { jsonrpc: "2.0", id: 1, result: { isError: false, content: [{ type: "text", text: JSON.stringify({ refundId: "re_1", status: "succeeded" }) }] } };
const recorded = await run(event(1, 450, { statusCode: 200, headers: {}, body: answer }));
const executedId = (recorded.mcp.transformedGatewayResponse!.body as { result: { _meta: Record<string, string> } }).result._meta["agent-custody/receipt"]!;
console.log(`   the agent gets the refund, and _meta["agent-custody/receipt"] = ${executedId}`);

step(4, "REQUEST: a refund of 900; the policy refuses it, and the agent gets a JSON-RPC error instead of a call to the target");
const refused = await run(event(2, 900));
const error = (refused.mcp.transformedGatewayResponse!.body as { error: { code: number; message: string; data: { receipt: string } } }).error;
console.log(`   ${error.code}: ${error.message}`);

step(5, "both receipts, read from the bucket, verify with the interceptor's key, the principal's, and the log's");
const ok = [show(executedId), show(error.data.receipt)];
await log.close();
if (!allowed.mcp.transformedGatewayRequest || refused.mcp.transformedGatewayRequest || ok.includes(false)) throw new Error("the interceptor did not decide and receipt as described");
console.log("\nOK");
