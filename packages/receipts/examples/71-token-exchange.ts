// Aspect: a credential per user for a REST upstream, by OAuth token exchange (RFC 8693). Source: src/token-exchange.ts, src/rest.ts, src/gateway.ts
// Run:    node examples/71-token-exchange.ts
//
// A stand-in authorisation server mints access tokens for two users' agents, and exchanges one for a token whose
// audience is a CRM API. The gateway names the server in `oauth`, and gives the CRM upstream `credential.exchange`:
// for each caller it trades the caller's token, as an OAuth client with a secret from the environment, and sends the
// API that token. The API checks it and sees the user. Each receipt names the upstream, the audience, and the subject
// as observed, and holds no token. A failed exchange sends nothing, and the call is refused with a receipt.
import { readFileSync, writeFileSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { randomBytes } from "node:crypto";
import { loadConfig } from "../src/config.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { RECEIPT_META_KEY, createGatewayHost } from "../src/gateway.ts";
import { serveHttp } from "../src/gateway-http.ts";
import type { ReceiptBundle, ReceiptPredicate, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture } from "../scripts/fixture.ts";
import { startIssuer } from "../scripts/oauth-issuer.ts";
import { startTokenApi } from "../scripts/token-api.ts";
import { out, step } from "./_out.ts";

const AUDIENCE = "https://tools.example/mcp";
const CRM = "https://crm.example/api";
// the gateway's client secret at the authorisation server: the gateway reads it from the environment, never from its config
process.env.EXAMPLE_EXCHANGE_SECRET = randomBytes(16).toString("hex");
const as = await startIssuer(AUDIENCE, { client: { id: "agent-gateway", secret: process.env.EXAMPLE_EXCHANGE_SECRET } });
const crm = await startTokenApi(as.issuer, CRM);
const dir = out("71-token-exchange");
const predicate = (b: ReceiptBundle) => (JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;

step(1, "the CRM upstream takes each caller's own credential, by exchange at the oauth issuer's token endpoint");
const fx = buildFixture(`${dir}/gateway`);
const crmUpstream = {
  name: "crm",
  rest: {
    baseUrl: crm.url,
    credential: { exchange: { audience: CRM, clientId: "agent-gateway", clientSecretEnv: "EXAMPLE_EXCHANGE_SECRET" } },
    tools: [{ name: "crm.whoami", method: "GET", path: "/v1/me" }],
  },
};
const config = { ...JSON.parse(readFileSync(fx.configFile, "utf8")), oauth: { issuer: as.issuer, audience: AUDIENCE }, upstream: undefined, upstreams: [crmUpstream], facts: [] };
writeFileSync(fx.configFile, JSON.stringify(config, null, 2));
writeFileSync(`${fx.dir}/policy.cedar`, 'permit(principal, action == Action::"crm.whoami", resource);\n');
const host = await createGatewayHost(loadConfig(fx.configFile));
const gateway = await serveHttp(host, { port: 0, idleMs: 60_000, log: () => {} });
console.log(`   credential: ${JSON.stringify(crmUpstream.rest.credential)}`);

step(2, "two users' agents call the same tool; the API sees each user, with the agent as the actor");
const keys = { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [] };
const calls: { who: string; answer: string; p: ReceiptPredicate; verified: boolean }[] = [];
for (const [sub, agent] of [["user_456", "support-agent"], ["user_789", "billing-agent"]]) {
  const client = new Client({ name: agent!, version: "1" });
  const token = as.mint({ scope: "crm.whoami", claims: { sub, client_id: agent } });
  await client.connect(new StreamableHTTPClientTransport(new URL(gateway.url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
  const r = (await client.callTool({ name: "crm.whoami", arguments: {} })) as CallToolResult;
  await client.close();
  const bundle = JSON.parse(readFileSync(`${fx.receiptsDir}/${String(r._meta?.[RECEIPT_META_KEY])}.json`, "utf8")) as ReceiptBundle;
  const p = predicate(bundle);
  calls.push({ who: sub!, answer: (r.content[0] as { text: string }).text, p, verified: verifyBundle(bundle, keys).ok });
  const c = p.credentials?.[0];
  console.log(`   ${agent} for ${sub}: the API answered ${calls.at(-1)!.answer}`);
  console.log(`      receipt: ${p.execution.status}; credential for ${c?.subject} to upstream ${c?.upstream} (audience ${c?.audience}, ${c?.provenance}); verifies: ${calls.at(-1)!.verified}`);
}
console.log(`   tokens the API was sent: ${new Set(crm.seen.map((s) => s.authorization)).size}, for ${crm.seen.map((s) => s.subject).join(" and ")}`);

step(3, "the token endpoint refuses an exchange: nothing is sent, and the call is refused with a receipt");
as.answer = () => ({ status: 400, body: JSON.stringify({ error: "invalid_target" }) });
const session = await host.openToken(as.mint({ scope: "crm.whoami" }));
const refused = await session.handleCall({ name: "crm.whoami", arguments: {} });
await session.close();
const refusedBundle = JSON.parse(readFileSync(`${fx.receiptsDir}/${String(refused._meta?.[RECEIPT_META_KEY])}.json`, "utf8")) as ReceiptBundle;
const r = predicate(refusedBundle);
console.log(`   ${r.execution.status}: ${r.execution.status === "withheld" ? String(r.execution.reason) : ""}; verifies: ${verifyBundle(refusedBundle, keys).ok}`);
console.log(`   requests that reached the API: ${crm.seen.length}`);
await gateway.close();
await host.close();
await crm.close();
await as.close();

const text = JSON.stringify(calls) + JSON.stringify(refusedBundle);
if (calls.map((c) => JSON.parse(c.answer).subject).join() !== "user_456,user_789" || !calls.every((c) => c.verified && c.p.execution.status === "executed" && c.p.credentials?.[0]?.subject === c.who && c.p.credentials[0].provenance === "observed") ||
  crm.seen.some((s) => text.includes(s.authorization!.slice("Bearer ".length))) || text.includes(process.env.EXAMPLE_EXCHANGE_SECRET) ||
  r.execution.status !== "withheld" || !verifyBundle(refusedBundle, keys).ok || crm.seen.length !== 2) {
  throw new Error("the token exchange did not behave as described");
}
console.log("\nOK");
