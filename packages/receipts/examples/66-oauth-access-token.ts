// Aspect: an OAuth access token in place of a grant, at the gateway over HTTP and at the door. Source: src/access-token.ts, src/gateway.ts, src/gateway-http.ts, src/door-core.ts
// Run:    node examples/66-oauth-access-token.ts
//
// A stand-in authorisation server on a loopback port publishes its metadata (RFC 8414) and its keys, and mints JWT
// access tokens (RFC 9068) for the user user_456 and the client support-agent. The gateway and the door name it in
// `oauth`, with the scope prefix `tools:`, so a scope such as `openid` names no tool. The gateway admits a token for the
// tools its scopes name and refuses the rest; the door verifies an arrival whose token's scopes name the route. Each
// receipt names the principal `oauth:user_456` and the agent `oauth:support-agent` as observed, since a reader cannot
// repeat the server's signature check, and none holds the token. They verify with the issuers' keys and no principal key.
import { readFileSync, writeFileSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { loadConfig, loadDoorConfig } from "../src/config.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { ARRIVAL_FACT, RECEIPT_HEADER, createDoorHost, serveDoor, type Arrival } from "../src/door.ts";
import { RECEIPT_META_KEY, createGatewayHost } from "../src/gateway.ts";
import { serveHttp } from "../src/gateway-http.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildDoorFixture, startOrigin } from "../scripts/door-fixture.ts";
import { buildFixture } from "../scripts/fixture.ts";
import { startIssuer } from "../scripts/oauth-issuer.ts";
import { out, step } from "./_out.ts";

const AUDIENCE = "https://tools.example/mcp";
const as = await startIssuer(AUDIENCE);
const dir = out("66-oauth-access-token");
const read = (receiptsDir: string, id: string) => JSON.parse(readFileSync(`${receiptsDir}/${id}.json`, "utf8")) as ReceiptBundle;
const predicate = (b: ReceiptBundle) => (JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;

step(1, "the gateway names the authorisation server and the audience its tokens must carry");
const fx = buildFixture(`${dir}/gateway`);
const oauth = { issuer: as.issuer, audience: AUDIENCE, scopePrefix: "tools:" };
writeFileSync(fx.configFile, JSON.stringify({ ...JSON.parse(readFileSync(fx.configFile, "utf8")), oauth }, null, 2));
const host = await createGatewayHost(loadConfig(fx.configFile));
const gateway = await serveHttp(host, { port: 0, idleMs: 60_000, log: () => {} });
console.log(`   oauth: ${JSON.stringify(oauth)}`);

step(2, "an agent connects with a token whose scopes are openid and tools:customer.lookup, and sees only customer.lookup");
const token = as.mint({ scope: "openid tools:customer.lookup" });
const client = new Client({ name: "support-agent", version: "1" });
await client.connect(new StreamableHTTPClientTransport(new URL(gateway.url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
const tools = (await client.listTools()).tools.map((t) => t.name);
console.log(`   tools: ${tools.join(", ")}`);

step(3, "the lookup runs; the refund is outside the token's scopes and is refused");
const gatewayKeys = { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [], upstreamKeys: [loadPublicKey(fx.upstreamPub)] };
const calls = [];
for (const [name, args] of [["customer.lookup", { customer_id: "cust_123" }], ["stripe.refund", { customer_id: "cust_123", amount: 2500 }]] as const) {
  const r = (await client.callTool({ name, arguments: args })) as CallToolResult;
  const bundle = read(fx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
  const p = predicate(bundle);
  const verified = verifyBundle(bundle, gatewayKeys).ok;
  calls.push({ name, status: p.execution.status, p, verified });
  const errors = Array.isArray(p.policy?.errors) ? p.policy.errors : [];
  console.log(`   ${name}: ${p.execution.status}${errors.length ? ` (${errors.join("; ")})` : ""}; receipt verifies: ${verified}`);
}
const first = calls[0]!.p;
console.log(`   principal ${first.principal.id} (${first.principal.provenance}), agent ${first.agent.id} (${first.agent.provenance}), scopes ${first.token?.scopes.join(" ")}, token from ${first.token?.issuer}`);
await client.close();
await gateway.close();
await host.close();

step(4, "at the door: a token whose scope tools:refund names the refund route is verified; an expired one is a claim, refused with 401 invalid_token");
const origin = await startOrigin();
const dfx = buildDoorFixture(`${dir}/door`, origin.url, { oauth });
const doorHost = await createDoorHost(loadDoorConfig(dfx.configFile));
const door = await serveDoor(doorHost, { port: 0, log: () => {} });
const arrivals: { status: number; arrival: Arrival; verified: boolean }[] = [];
for (const token of [as.mint({ scope: "tools:refund" }), as.mint({ scope: "tools:refund", claims: { exp: Math.floor(Date.now() / 1000) - 3600 } })]) {
  const res = await fetch(`${door.url}/refunds`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify({ order: "o_1", amount: 1000 }) });
  await res.arrayBuffer();
  const bundle = read(dfx.receiptsDir, res.headers.get(RECEIPT_HEADER)!);
  const arrival = predicate(bundle).facts[ARRIVAL_FACT]!.value as Arrival;
  const verified = verifyBundle(bundle, { issuerKeys: [loadPublicKey(dfx.doorPub)], principalKeys: [] }).ok;
  arrivals.push({ status: res.status, arrival, verified });
  console.log(`   ${res.status}: ${arrival.class}, token ${arrival.token}${arrival.tokenError ? ` (${arrival.tokenError})` : ""}; receipt verifies: ${verified}`);
}
const relayed = origin.seen.filter((s) => s.headers.authorization !== undefined).length;
console.log(`   requests that reached the origin with the token: ${relayed}`);
await door.close();
await doorHost.close();
await origin.close();
await as.close();

if (tools.join() !== "customer.lookup" || calls[0]!.status !== "executed" || calls[1]!.status !== "denied" || !calls.every((c) => c.verified) ||
  first.principal.id !== "oauth:user_456" || first.agent.id !== "oauth:support-agent" || first.principal.provenance !== "observed" || first.token?.subject !== "user_456" || JSON.stringify(calls).includes(token) ||
  arrivals[0]!.status !== 200 || arrivals[0]!.arrival.token !== "verified" || arrivals[1]!.status !== 401 || arrivals[1]!.arrival.token !== "invalid" || !arrivals.every((a) => a.verified) || relayed !== 0) {
  throw new Error("the access token did not behave as described");
}
console.log("\nOK");
