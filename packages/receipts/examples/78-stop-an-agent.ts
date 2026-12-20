// Aspect: an operator stops an agent with one command, whatever it holds. Source: src/stops.ts, src/gateway.ts
// Run:    node examples/78-stop-an-agent.ts
//
// A support agent holds two grants, and has delegated one to a sub-agent. It starts to refund one account again and
// again. One stop refuses the next call under each of them, while another agent works on. Each refusal has a receipt that
// names the stop. The operator then lifts it, and the sessions that were open go on.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadConfig } from "../src/config.ts";
import { generateKeyPair, loadPrivateKey, loadPublicKey, publicKeyToPem } from "../src/crypto.ts";
import { createDelegation, delegateFrom } from "../src/delegation.ts";
import { createGatewayHost, RECEIPT_META_KEY, type Gateway } from "../src/gateway.ts";
import type { ReceiptBundle } from "../src/receipt.ts";
import { resumeAgent, stopAgent, stopsFile } from "../src/stops.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture } from "../scripts/fixture.ts";
import { out, step } from "./_out.ts";

const fx = buildFixture(out("78-stop-an-agent"));
writeFileSync(join(fx.dir, "policy.cedar"), "permit(principal, action, resource);\n");
const agentKey = generateKeyPair();
const grant = (agent: string) => createDelegation(loadPrivateKey(join(fx.dir, "keys", "principal.key")), { version: "0.1", principal: "user_456", agent, agentKey: publicKeyToPem(agentKey.publicKey), scopes: ["customer.lookup"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString() });
const host = await createGatewayHost(loadConfig(fx.configFile));
const root = grant("support-agent");
const sessions: [string, Gateway][] = [
  ["support-agent, first grant", host.open(root)],
  ["support-agent, second grant", host.open(grant("support-agent"))],
  ["sub-agent, delegated", host.open(delegateFrom(root, agentKey, { agent: "sub-agent", scopes: ["customer.lookup"] }))],
  ["billing-agent", host.open(grant("billing-agent"))],
];
async function everyoneCalls(want: string[]): Promise<void> {
  for (const [i, [who, s]] of sessions.entries()) {
    const r = await s.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
    const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${String(r._meta![RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
    if (!verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], upstreamKeys: [loadPublicKey(fx.upstreamPub)], logFile: fx.logFile }).ok) throw new Error("a receipt does not verify");
    const got = r.isError ? "denied" : "executed";
    console.log(`   ${who}: ${r.isError ? (r.content as { text: string }[])[0]!.text : got}`);
    if (got !== want[i]) throw new Error(`expected ${want[i]}, got ${got}`);
  }
}

step(1, "every agent works");
await everyoneCalls(["executed", "executed", "executed", "executed"]);

step(2, "the operator stops support-agent (agent-custody stop --agent support-agent --reason ...)");
const order = { agent: "support-agent", by: "operator" };
stopAgent(stopsFile(fx.receiptsDir), { ...order, reason: "repeated refunds to one account" });
await everyoneCalls(["denied", "denied", "denied", "executed"]);

step(3, "the operator lifts the stop (agent-custody resume), and the same sessions go on");
resumeAgent(stopsFile(fx.receiptsDir), { ...order, reason: "the refunds were a test" });
await everyoneCalls(["executed", "executed", "executed", "executed"]);
console.log(readFileSync(stopsFile(fx.receiptsDir), "utf8").trim().replace(/^/gm, "   "));

await host.close();
console.log("\nOK");
