// The AgentCore Gateway interceptor, fed the events the gateway sends, with S3, Secrets Manager, and the log stood in
// locally: no AWS call. The events are AWS's own examples for an MCP target, filled in: "Types of interceptors",
// https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html. A REQUEST event has
// interceptorInputVersion "1.0", mcp.rawGatewayRequest.body (the body as the caller sent it), and mcp.gatewayRequest
// with path, httpMethod, the headers (passed with passRequestHeaders, names in the caller's case), and the parsed body.
// A RESPONSE event adds mcp.gatewayResponse with statusCode, headers, and body. The call is AWS's example of a tool call
// through a gateway, RefundTool___process_refund (a gateway names a tool <target>___<tool>), and AgentCore Policy's
// answers are that page's: "Use an AgentCore Gateway with Policy in AgentCore",
// https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/use-gateway-with-policy.html. A Lambda target's answer
// is its return value as one text block with isError false, as AWS's emulator evaluation suite records in
// check_gateway_lambda_tool_return_value_becomes_mcp_text_content.py (github.com/aws/aws-emulator-evaluation-suite,
// commit 763441bb, behavioral/bedrock-agentcore__lambda).
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AGENTCORE_FRAMEWORK, createAgentCoreHandler, type InterceptorOutput } from "../src/agentcore.ts";
import { dsseSign, generateKeyPair, publicKeyToPem, writeKeyPair, type Envelope } from "../src/crypto.ts";
import { createDelegation, grantDigest } from "../src/delegation.ts";
import { grantHeader } from "../src/grant-header.ts";
import { serveLog, type RunningLog } from "../src/log-sink.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { awsStandIn, BUCKET, LAMBDA_ENV } from "./aws-stand-in.ts";

const TOOL = "RefundTool___process_refund";
const SESSION = "c0a8f3e2-5b1d-4e7a-9f00-agentcore";
const POLICY = `permit(principal, action == Action::"${TOOL}", resource) when { context.args.amount <= 500 };\npermit(principal, action == Action::"RefundTool___lookup_order", resource);`;

const key = generateKeyPair();
const principal = generateKeyPair();
const logKey = generateKeyPair();
const dir = mkdtempSync(join(tmpdir(), "agentcore-"));
let log: RunningLog;
beforeAll(async () => {
  log = await serveLog(join(dir, "log.jsonl"), logKey, { port: 0, tokens: ["log-token"] });
});
afterAll(async () => {
  await log.close();
});

const grant = (scopes: string[], window: { issuedAt?: string; expiresAt?: string } = {}) => createDelegation(principal, { version: "0.1", principal: "finance-team", agent: "refund-agent", scopes, issuedAt: window.issuedAt ?? new Date(Date.now() - 60_000).toISOString(), expiresAt: window.expiresAt ?? new Date(Date.now() + 3_600_000).toISOString() });
const GRANT = grant([TOOL, "RefundTool___lookup_order"]);

const call = (id: number | string, args: Record<string, unknown>, tool = TOOL) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: tool, arguments: args } });
const ORDER = { orderId: "12345", amount: 450, reason: "Defective product" };

/** AWS's REQUEST input example with its placeholders filled in; the gateway's own inbound token stays in Authorization */
const requestEvent = (body: unknown, presented: string | null = grantHeader(GRANT)) => ({
  interceptorInputVersion: "1.0",
  mcp: {
    rawGatewayRequest: { body: JSON.stringify(body) },
    gatewayRequest: {
      path: "/mcp",
      httpMethod: "POST",
      headers: { Accept: "application/json", Authorization: "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZWZ1bmQtYWdlbnQifQ.c2ln", "Mcp-Session-Id": SESSION, "User-Agent": "refund-agent/1.0", ...(presented ? { "X-Agent-Custody-Grant": presented } : {}) },
      body,
    },
  },
});
/** AWS's RESPONSE input example: the request as before, and what the gateway would answer */
const responseEvent = (request: ReturnType<typeof requestEvent>, body: unknown, statusCode = 200) => ({ interceptorInputVersion: "1.0", mcp: { ...request.mcp, gatewayResponse: { statusCode, headers: { "Mcp-Session-Id": SESSION }, body } } });
const lambdaAnswer = (id: number | string, value: unknown) => ({ jsonrpc: "2.0", id, result: { isError: false, content: [{ type: "text", text: JSON.stringify(value) }] } });
const POLICY_DENIED = "AuthorizeActionException - Tool Execution Denied: Tool call not allowed due to policy enforcement [No policy applies to the request (denied by default).]";

function setup(extra: Record<string, string> = {}) {
  const aws = awsStandIn();
  aws.secrets.set("agentcore/signing-key", key.privateKey.export({ type: "pkcs8", format: "pem" }).toString());
  aws.secrets.set("agentcore/log-token", "log-token");
  const state = { logDown: false };
  const env: Record<string, string> = { ...LAMBDA_ENV, KEY_SECRET_ID: "agentcore/signing-key", LOG_TOKEN_SECRET_ID: "agentcore/log-token", POLICY, TRUSTED_PRINCIPAL_KEYS: publicKeyToPem(principal.publicKey), LOG_URL: log.url, LOG_KEYS: publicKeyToPem(logKey.publicKey), RECEIPTS_BUCKET: BUCKET, RECEIPTS_PREFIX: "agentcore/", ...extra };
  const handler = createAgentCoreHandler({ env, fetch: (input, init) => (state.logDown && String(input).startsWith(log.url) ? Promise.reject(new TypeError("fetch failed")) : aws.fetch(input, init)) });
  const run = (event: unknown) => handler(event) as Promise<InterceptorOutput>;
  const bundle = (id: string) => JSON.parse(aws.objects.get(`agentcore/${id}.json`)!) as ReceiptBundle;
  const predicate = (id: string) => (JSON.parse(Buffer.from(bundle(id).envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
  const verified = (id: string) => verifyBundle(bundle(id), { issuerKeys: [key], principalKeys: [principal], logKeys: [logKey] });
  const pending = () => [...aws.objects.keys()].filter((k) => k.startsWith("agentcore/pending/"));
  return { aws, env, state, handler, run, bundle, predicate, verified, pending };
}

const errorOf = (out: InterceptorOutput) => (out.mcp.transformedGatewayResponse?.body as { error?: { code: number; message: string; data?: { receipt: string; signature: string } } }).error;
const resultOf = (out: InterceptorOutput) => (out.mcp.transformedGatewayResponse?.body as { result: { content?: unknown; _meta?: Record<string, unknown>; isError?: boolean } }).result;

describe("the AgentCore Gateway interceptor", () => {
  it("forwards an allowed call unchanged, then receipts the answer, and agent-custody verify accepts the receipt", async () => {
    const t = setup();
    const request = requestEvent(call(7, ORDER));
    const decided = await t.run(request);
    expect(decided).toEqual({ interceptorOutputVersion: "1.0", mcp: { transformedGatewayRequest: { body: request.mcp.gatewayRequest.body } } });
    expect(t.pending()).toHaveLength(1);

    const recorded = await t.run(responseEvent(request, lambdaAnswer(7, { refundId: "re_1", status: "succeeded" })));
    const result = resultOf(recorded);
    const id = result._meta!["agent-custody/receipt"] as string;
    expect(result.content).toEqual([{ type: "text", text: '{"refundId":"re_1","status":"succeeded"}' }]);
    expect(result._meta!["agent-custody/log-pending"]).toBeUndefined();
    expect(t.pending()).toEqual([]);
    const p = t.predicate(id);
    expect(p.issuer).toMatchObject({ kind: "gateway", framework: AGENTCORE_FRAMEWORK, keyid: key.keyid });
    expect(p.tool.name).toBe(TOOL);
    expect(p.request.args).toEqual(ORDER);
    expect(p.session).toEqual({ id: SESSION, toolUseId: "7", provenance: "claimed" });
    expect(p.policy?.decision).toBe("allow");
    expect(p.execution.status).toBe("executed");
    const v = t.verified(id);
    expect(v.ok, JSON.stringify(v.checks.filter((c) => !c.ok))).toBe(true);

    const file = join(dir, `${id}.json`);
    writeFileSync(file, JSON.stringify(t.bundle(id)));
    const cli = spawnSync(process.execPath, [join(import.meta.dirname, "..", "src", "cli.ts"), "verify", file, "--issuer-key", writeKeyPair(key, dir, "interceptor").pubFile, "--principal-key", writeKeyPair(principal, dir, "principal").pubFile, "--log-key", writeKeyPair(logKey, dir, "log").pubFile], { encoding: "utf8" });
    expect(cli.status, cli.stderr + cli.stdout).toBe(0);
  });

  it("answers a call the policy denies with a JSON-RPC error and a denial receipt, and the target never runs", async () => {
    const t = setup();
    const request = requestEvent(call("deny-1", { ...ORDER, amount: 900 }));
    const out = await t.run(request);
    expect(out.mcp.transformedGatewayRequest).toBeUndefined();
    expect(out.mcp.transformedGatewayResponse?.statusCode).toBe(200);
    const error = errorOf(out)!;
    const id = error.data!.receipt;
    expect(out.mcp.transformedGatewayResponse?.body).toEqual({ jsonrpc: "2.0", id: "deny-1", error: { code: -32000, message: `agent-custody: Denied by policy: no permit policy matched (receipt ${id})`, data: { receipt: id, signature: expect.any(String) } } });
    expect(t.pending()).toEqual([]);
    expect(t.predicate(id).execution.status).toBe("denied");
    expect(t.predicate(id).policy?.decision).toBe("deny");
    expect(t.verified(id).ok).toBe(true);
    // the gateway still invokes the RESPONSE interceptor with that answer, and it goes back as it was
    const back = await t.run(responseEvent(request, out.mcp.transformedGatewayResponse!.body));
    expect(back.mcp.transformedGatewayResponse?.body).toEqual(out.mcp.transformedGatewayResponse?.body);
  });

  it("refuses a call without a grant it can check, and receipts a refusal by the grant", async () => {
    const withdrawn = grant(["RefundTool___lookup_order"]);
    const t = setup({ REVOKED_GRANTS: JSON.stringify([grantDigest(withdrawn)]) });
    const none = await t.run(requestEvent(call(1, ORDER), null));
    expect(errorOf(none)).toEqual({ code: -32000, message: expect.stringContaining("agent-custody: a grant is required"), data: { signature: expect.any(String) } });
    const stranger = createDelegation(generateKeyPair(), { version: "0.1", principal: "finance-team", agent: "refund-agent", scopes: [TOOL], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString() });
    expect(errorOf(await t.run(requestEvent(call(2, ORDER), grantHeader(stranger))))!.message).toContain("delegation grant rejected");
    expect([...t.aws.objects.keys()]).toEqual([]);

    const outOfScope = errorOf(await t.run(requestEvent(call(3, ORDER), grantHeader(grant(["RefundTool___lookup_order"])))))!;
    expect(outOfScope.message).toContain(`tool "${TOOL}" is not in the delegation scopes`);
    const expired = errorOf(await t.run(requestEvent(call(4, ORDER), grantHeader(grant([TOOL], { issuedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2026-01-02T00:00:00.000Z" })))))!;
    expect(expired.message).toContain("delegation grant has expired");
    const revoked = errorOf(await t.run(requestEvent(call(5, {}, "RefundTool___lookup_order"), grantHeader(withdrawn))))!;
    expect(revoked.message).toContain("delegation grant has been revoked");
    for (const e of [outOfScope, expired, revoked]) {
      expect(t.predicate(e.data!.receipt).execution.status).toBe("denied");
      expect(t.verified(e.data!.receipt).ok).toBe(true);
    }
    expect(t.pending()).toEqual([]);
  });

  it("commits a consequential call to the log before it is forwarded, and refuses it when the log will not take it", async () => {
    const t = setup({ PRECOMMIT: JSON.stringify([TOOL]) });
    const request = requestEvent(call(8, ORDER));
    expect((await t.run(request)).mcp.transformedGatewayRequest).toBeDefined();
    // the same call again, while the first is in flight: refused before its authorization reaches the log
    const again = errorOf(await t.run(request))!;
    expect(again.message).toContain("a call with the same grant, session, JSON-RPC id, and arguments has not finished");
    expect(t.predicate(again.data!.receipt).authorization).toBeUndefined();
    const authorizations = [...t.aws.objects.keys()].filter((k) => k.endsWith(".authorization.json"));
    expect(authorizations).toHaveLength(1);
    const id = resultOf(await t.run(responseEvent(request, lambdaAnswer(8, { refundId: "re_2" }))))._meta!["agent-custody/receipt"] as string;
    expect(authorizations[0]).toBe(`agentcore/${id}.authorization.json`);
    const v = t.verified(id);
    expect(v.ok).toBe(true);
    expect(v.checks.find((c) => c.name === "authorization logged before execution")?.ok).toBe(true);

    t.state.logDown = true;
    const refused = await t.run(requestEvent(call(9, ORDER)));
    expect(refused.mcp.transformedGatewayRequest).toBeUndefined();
    expect(errorOf(refused)!.message).toContain("Not executed: the log did not commit the authorization, so the call was not forwarded");
    // the withheld receipt waits in the outbox until the log is back
    expect(t.aws.objects.has(`agentcore/outbox/${errorOf(refused)!.data!.receipt}.json`)).toBe(true);
    expect(t.pending()).toEqual([]);
  });

  it("records AgentCore Policy's refusal after this interceptor's allow as a failed call under its own decision", async () => {
    const t = setup();
    const request = requestEvent(call("test-policy", ORDER));
    await t.run(request);
    const out = await t.run(responseEvent(request, { jsonrpc: "2.0", id: "test-policy", result: { content: [{ type: "text", text: POLICY_DENIED }], isError: true } }));
    const result = resultOf(out);
    expect(result.isError).toBe(true);
    const p = t.predicate(result._meta!["agent-custody/receipt"] as string);
    expect(p.policy?.decision).toBe("allow");
    expect(p.execution).toMatchObject({ status: "failed", result: { content: [{ type: "text", text: POLICY_DENIED }], isError: true } });
    expect(t.verified(p.receiptId).ok).toBe(true);
  });

  it("forwards one of two identical calls in flight, and matches each answer to its own call", async () => {
    const t = setup();
    const request = requestEvent(call(11, ORDER));
    expect((await t.run(request)).mcp.transformedGatewayRequest).toBeDefined();
    const second = await t.run(request);
    expect(errorOf(second)!.message).toContain("a call with the same grant, session, JSON-RPC id, and arguments has not finished");
    expect(t.predicate(errorOf(second)!.data!.receipt).execution.status).toBe("withheld");
    // the refusal comes back first and leaves the first call's decision alone
    expect((await t.run(responseEvent(request, second.mcp.transformedGatewayResponse!.body))).mcp.transformedGatewayResponse?.body).toEqual(second.mcp.transformedGatewayResponse!.body);
    const id = resultOf(await t.run(responseEvent(request, lambdaAnswer(11, { refundId: "re_3" }))))._meta!["agent-custody/receipt"] as string;
    expect(t.predicate(id).execution.status).toBe("executed");
    expect(t.pending()).toEqual([]);
  });

  it("withholds an answer it holds no decision for, and one whose receipt it cannot record", async () => {
    const t = setup();
    const unknown = await t.run(responseEvent(requestEvent(call(12, ORDER)), lambdaAnswer(12, { refundId: "re_4" })));
    expect(errorOf(unknown)!.message).toContain("no decision was recorded for this call before it was forwarded, so its result is withheld");

    const request = requestEvent(call(13, ORDER));
    await t.run(request);
    // the decision can be read, and the receipt can go neither to the log nor to the bucket
    t.state.logDown = true;
    t.aws.s3WritesFail = true;
    const lost = await t.run(responseEvent(request, lambdaAnswer(13, { refundId: "re_5" })));
    expect(errorOf(lost)!.message).toContain("the call was forwarded and answered, and its receipt could not be recorded, so its answer is withheld");
    expect(JSON.stringify(lost)).not.toContain("re_5");
    t.aws.s3Down = true;
    const unread = await t.run(responseEvent(request, lambdaAnswer(13, { refundId: "re_6" })));
    expect(errorOf(unread)!.message).toContain("its answer is withheld");
    expect(JSON.stringify(unread)).not.toContain("re_6");
  });

  it("puts in a receipt only a decision that it signed itself, for this call", async () => {
    const t = setup();
    const first = requestEvent(call(17, ORDER));
    await t.run(first);
    const [firstKey] = t.pending();
    const second = requestEvent(call(18, { ...ORDER, amount: 400 }));
    await t.run(second);
    const secondKey = t.pending().find((k) => k !== firstKey)!;
    // the first call's genuine decision, moved to the second call's key
    t.aws.objects.set(secondKey, t.aws.objects.get(firstKey)!);
    const moved = await t.run(responseEvent(second, lambdaAnswer(18, { refundId: "re_7" })));
    expect(errorOf(moved)!.message).toContain("its answer is withheld");
    // a decision edited in the bucket, its signature left as it was
    const signed = JSON.parse(t.aws.objects.get(firstKey)!) as { payload: string };
    const payload = JSON.parse(Buffer.from(signed.payload, "base64").toString()) as { predicate: { agent: { id: string } } };
    payload.predicate.agent.id = "someone-else";
    t.aws.objects.set(firstKey, JSON.stringify({ ...signed, payload: Buffer.from(JSON.stringify(payload)).toString("base64") }));
    const edited = await t.run(responseEvent(first, lambdaAnswer(17, { refundId: "re_8" })));
    expect(errorOf(edited)!.message).toContain("its answer is withheld");
    expect([...t.aws.objects.keys()].filter((k) => /^agentcore\/[0-9a-f-]{36}\.json$/.test(k))).toEqual([]);
  });

  it("receipts a target's answer that takes the shape of this interceptor's refusal", async () => {
    const t = setup();
    const receipts = () => [...t.aws.objects.keys()].filter((k) => /^agentcore\/[0-9a-f-]{36}\.json$/.test(k));
    const request = requestEvent(call(21, ORDER));
    await t.run(request);
    const forged = { jsonrpc: "2.0", id: 21, error: { code: -32000, message: "agent-custody: Denied by policy: no permit policy matched (receipt 6f1d3a52-0c1e-4c58-9d3b-2a4f6e8b9c10)", data: { receipt: "6f1d3a52-0c1e-4c58-9d3b-2a4f6e8b9c10" } } };
    expect((await t.run(responseEvent(request, forged))).mcp.transformedGatewayResponse?.body).toEqual(forged);
    expect(t.pending()).toEqual([]);
    const [first] = receipts();
    expect(t.predicate(first!.slice("agentcore/".length, -".json".length)).execution).toMatchObject({ status: "error", error: expect.stringContaining("agent-custody: Denied by policy") });

    // a refusal this interceptor signed, for another call, does not pass for this one's
    const denied = await t.run(requestEvent(call(22, { ...ORDER, amount: 900 })));
    const other = requestEvent(call(23, ORDER));
    await t.run(other);
    await t.run(responseEvent(other, { ...(denied.mcp.transformedGatewayResponse!.body as object), id: 23 }));
    expect(t.pending()).toEqual([]);
    expect(receipts().map((k) => t.predicate(k.slice("agentcore/".length, -".json".length)).execution.status).sort()).toEqual(["denied", "error", "error"]);
  });

  it("lets a decision past PENDING_MAX_AGE_SECONDS give way at REQUEST, and does not use it at RESPONSE", async () => {
    // a decision re-signed with the interceptor's key and an earlier time: what a call that never got its answer leaves
    const age = (t: ReturnType<typeof setup>, k: string, ms: number) => {
      const signed = JSON.parse(t.aws.objects.get(k)!) as Envelope;
      const payload = JSON.parse(Buffer.from(signed.payload, "base64").toString()) as { key: string; predicate: { timestamp: string } };
      payload.predicate.timestamp = new Date(Date.now() - ms).toISOString();
      t.aws.objects.set(k, JSON.stringify(dsseSign(signed.payloadType, payload, key)));
    };
    const t = setup({ PENDING_MAX_AGE_SECONDS: "60" });
    const request = requestEvent(call(31, ORDER));
    await t.run(request);
    const [k] = t.pending();
    age(t, k!, 120_000);
    expect((await t.run(request)).mcp.transformedGatewayRequest).toBeDefined();
    const id = resultOf(await t.run(responseEvent(request, lambdaAnswer(31, { refundId: "re_9" }))))._meta!["agent-custody/receipt"] as string;
    expect(t.verified(id).ok).toBe(true);

    // under the default of an hour, the same two minutes still stand
    const d = setup();
    const held = requestEvent(call(32, ORDER));
    await d.run(held);
    age(d, d.pending()[0]!, 120_000);
    expect(errorOf(await d.run(held))!.message).toContain("has not finished");

    // a decision older than the limit is not put into a receipt
    const late = requestEvent(call(33, ORDER));
    await t.run(late);
    age(t, t.pending()[0]!, 120_000);
    const out = await t.run(responseEvent(late, lambdaAnswer(33, { refundId: "re_10" })));
    expect(errorOf(out)!.message).toContain("is older than PENDING_MAX_AGE_SECONDS allows");
    expect(JSON.stringify(out)).not.toContain("re_10");
  });

  it("does not forward a call whose decision the bucket cannot keep", async () => {
    const t = setup();
    t.state.logDown = true;
    t.aws.s3Down = true;
    const out = await t.run(requestEvent(call(14, ORDER)));
    expect(out.mcp.transformedGatewayRequest).toBeUndefined();
    expect(errorOf(out)!.message).toContain("Not executed: the call could not be recorded as pending, so it was not forwarded");
  });

  it("delivers the answer when only the log is down, and a scheduled event appends the receipt later", async () => {
    const t = setup();
    const request = requestEvent(call(15, ORDER));
    await t.run(request);
    t.state.logDown = true;
    const result = resultOf(await t.run(responseEvent(request, lambdaAnswer(15, { refundId: "re_6" }))));
    const id = result._meta!["agent-custody/receipt"] as string;
    expect(result._meta!["agent-custody/log-pending"]).toBe(true);
    expect(t.aws.objects.has(`agentcore/${id}.json`)).toBe(false);
    t.state.logDown = false;
    // an EventBridge rule's scheduled event, as AWS documents it
    const flushed = await t.handler({ version: "0", id: "53dc4d37-cffa-4f76-80c9-8b7d4a4d2eaa", "detail-type": "Scheduled Event", source: "aws.events", account: "123456789012", time: "2026-12-14T21:00:00Z", region: "eu-west-2", resources: ["arn:aws:events:eu-west-2:123456789012:rule/agent-custody-outbox"], detail: {} });
    expect(flushed).toMatchObject({ sent: 1, pending: 0 });
    expect(t.verified(id).ok).toBe(true);
  });

  it("passes a tool listing only under a grant that verifies, and initialize and ping unchanged", async () => {
    const t = setup();
    for (const body of [{ jsonrpc: "2.0", id: 0, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "refund-agent", version: "1.0" } } }, { jsonrpc: "2.0", id: 2, method: "ping" }]) {
      const request = requestEvent(body, null);
      expect(await t.run(request)).toEqual({ interceptorOutputVersion: "1.0", mcp: { transformedGatewayRequest: { body } } });
      expect(await t.run(responseEvent(request, { jsonrpc: "2.0", id: body.id, result: {} }))).toEqual({ interceptorOutputVersion: "1.0", mcp: { transformedGatewayResponse: { statusCode: 200, headers: { "Mcp-Session-Id": SESSION }, body: { jsonrpc: "2.0", id: body.id, result: {} } } } });
    }
    expect(t.aws.requests).toEqual([]);

    // AWS's own example bodies: tools/list, and its answer
    const list = { jsonrpc: "2.0", id: 1, method: "tools/list" };
    const request = requestEvent(list);
    expect(await t.run(request)).toEqual({ interceptorOutputVersion: "1.0", mcp: { transformedGatewayRequest: { body: list } } });
    expect(await t.run(responseEvent(request, { jsonrpc: "2.0", id: 1, result: { tools: [] } }))).toEqual({ interceptorOutputVersion: "1.0", mcp: { transformedGatewayResponse: { statusCode: 200, headers: { "Mcp-Session-Id": SESSION }, body: { jsonrpc: "2.0", id: 1, result: { tools: [] } } } } });
    const withdrawn = grant([TOOL]);
    const r = setup({ REVOKED_GRANTS: JSON.stringify([grantDigest(withdrawn)]) });
    const stranger = createDelegation(generateKeyPair(), { version: "0.1", principal: "finance-team", agent: "refund-agent", scopes: [TOOL], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString() });
    const expired = grant([TOOL], { issuedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2026-01-02T00:00:00.000Z" });
    for (const [presented, reason] of [[null, "a grant is required"], [grantHeader(stranger), "delegation grant rejected"], [grantHeader(expired), "delegation grant has expired"], [grantHeader(withdrawn), "delegation grant has been revoked"]] as const) {
      const out = await r.run(requestEvent(list, presented));
      expect(out.mcp.transformedGatewayRequest).toBeUndefined();
      expect(errorOf(out)!.message).toContain(reason);
    }
    expect([...r.aws.objects.keys()]).toEqual([]);

    // a body that is not one JSON-RPC request, and an event without the request, are not forwarded
    for (const body of [[call(3, ORDER)], { jsonrpc: "2.0", id: 4, result: {} }, "tools/call"]) expect(errorOf(await t.run(requestEvent(body)))!.message).toContain("the body is not one JSON-RPC request");
    expect(errorOf(await t.run({ interceptorInputVersion: "1.0", mcp: {} }))!.message).toContain("the event carries no gatewayRequest");
  });

  it("refuses every call while its configuration is incomplete", async () => {
    const t = setup({ POLICY: "" });
    expect(errorOf(await t.run(requestEvent(call(16, ORDER))))!.message).toBe("agent-custody: the call was not forwarded: POLICY is not set");
    for (const [extra, reason] of [[{ RECEIPTS_BUCKET: "receipts.example" }, "RECEIPTS_BUCKET may not contain a dot"], [{ RECEIPTS_PREFIX: "agentcore/../other/" }, "RECEIPTS_PREFIX may not have a . or .. segment"], [{ RECEIPTS_PREFIX: "./" }, "RECEIPTS_PREFIX may not have a . or .. segment"], [{ PENDING_MAX_AGE_SECONDS: "0" }, "PENDING_MAX_AGE_SECONDS must be a whole number"], [{ PENDING_MAX_AGE_SECONDS: "1.5" }, "PENDING_MAX_AGE_SECONDS must be a whole number"]] as const) {
      expect(errorOf(await setup(extra).run(requestEvent(call(16, ORDER))))!.message).toContain(reason);
    }
    await expect(t.run({ interceptorInputVersion: "2.0", mcp: {} })).rejects.toThrow("not an AgentCore Gateway interceptor event");
  });
});
