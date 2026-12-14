// Aspect: PingOne Protect as the door's partner engine: an adapter asks Protect about each arrival and signs its level. Source: scripts/pingone-protect.ts, src/door-partner.ts
// Run:    node examples/66-door-pingone-protect.ts
//
// A site that runs Ping already pays for PingOne Protect. The adapter (scripts/pingone-protect.ts) runs beside the door
// and holds the engine key. For each arrival on the API the door asks it, naming the receipt it is writing; the adapter
// asks Protect's risk evaluation about the arrival's address, user agent, and route, and signs Protect's level and
// score for that receipt and route. Here Protect is a stand-in on loopback that answers with a recorded evaluation
// (scripts/pingone-protect-standin.ts); nothing calls Ping. The verdict is Ping's claim: the door and a reader check
// the adapter's signature on it, not whether Ping is right.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadDoorConfig } from "../src/config.ts";
import { generateKeyPair, loadPublicKey, writeKeyPair } from "../src/crypto.ts";
import { ARRIVAL_FACT, RECEIPT_HEADER, createDoorHost, serveDoor, type Arrival } from "../src/door.ts";
import { PARTNER_FACT } from "../src/door-partner.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { formatReport, verifyBundle } from "../src/verify.ts";
import { buildDoorFixture, startOrigin } from "../scripts/door-fixture.ts";
import { startProtectAdapter } from "../scripts/pingone-protect.ts";
import { HIGH_RESULT, RECORDED_EVALUATION, startProtectStandIn } from "../scripts/pingone-protect-standin.ts";
import { out, step } from "./_out.ts";

step(1, "a stand-in for Protect with a recorded evaluation, the adapter with the engine key, and a door behind a proxy that asks it about every arrival; the catalogue is public, the API is for arrivals Protect judged LOW");
const protect = await startProtectStandIn();
const engineKey = generateKeyPair();
const adapter = await startProtectAdapter(engineKey, { environmentId: protect.environmentId, clientId: protect.clientId, clientSecret: protect.clientSecret, hosts: { api: protect.url, auth: protect.url } });
const origin = await startOrigin();
const fx = buildDoorFixture(out("66-door-pingone-protect"), origin.url, {
  trustProxy: true,
  partner: { engine: "pingone-protect", url: adapter.url, keyFile: "keys/engine.pub", routes: ["*"] },
});
const enginePub = writeKeyPair(engineKey, join(fx.dir, "keys"), "engine").pubFile;
writeFileSync(join(fx.dir, "policy.cedar"), `permit(principal, action == Action::"catalogue", resource);
permit(principal, action == Action::"api", resource) when { context.facts has partner && context.facts.partner.verdict == "LOW" };
`);
console.log("   partner:", JSON.stringify(JSON.parse(readFileSync(fx.configFile, "utf8")).partner));
const host = await createDoorHost(loadDoorConfig(fx.configFile));
const door = await serveDoor(host, { port: 0, log: () => {} });

const decode = (b: ReceiptBundle) => JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement;
const get = async (label: string, path: string) => {
  const res = await fetch(`${door.url}${path}`, { headers: { "user-agent": RECORDED_EVALUATION.event.browser.userAgent, "x-forwarded-for": RECORDED_EVALUATION.event.ip } });
  await res.arrayBuffer();
  const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle;
  const p = decode(bundle).predicate;
  const arrival = p.facts[ARRIVAL_FACT]!.value as Arrival;
  const fact = p.facts[PARTNER_FACT];
  console.log(`   ${label}: HTTP ${res.status}, partner ${arrival.partner?.outcome}${arrival.partner?.error ? ` (${arrival.partner.error})` : ""}${fact ? `, fact ${JSON.stringify(fact.value)} ${fact.provenance}` : ", no partner fact"}`);
  return { status: res.status, bundle };
};

step(2, "a browser reads the API from 203.0.113.7: Protect is told the address, the user agent, and the route, and its LOW is signed for this receipt and route");
const low = await get("GET /api/orders, Protect LOW ", "/api/orders");
console.log("   Protect was asked:", JSON.stringify(protect.evaluations.at(-1)));

step(3, "the receipt verifies with the adapter's key as an upstream key; without it, the attested verdict cannot be confirmed");
const keys = { issuerKeys: [loadPublicKey(fx.doorPub)], principalKeys: [], logFile: fx.logFile };
const withKey = verifyBundle(low.bundle, { ...keys, upstreamKeys: [loadPublicKey(enginePub)] });
const withoutKey = verifyBundle(low.bundle, keys);
console.log(formatReport(withKey).split("\n").filter((l) => l.includes("partner") || l.startsWith("RESULT")).map((l) => "   " + l).join("\n"));
console.log(`   without the adapter's key: ${withoutKey.checks.filter((c) => !c.ok).map((c) => c.name).join(", ")}`);

step(4, "Protect judges the next arrival HIGH: the adapter signs it just the same, and the policy refuses it");
protect.result = HIGH_RESULT;
const high = await get("GET /api/orders, Protect HIGH", "/api/orders");

step(5, "Protect answers 500: no verdict, so the door refuses even a catalogue read the policy alone would allow (partner.onFailure is deny by default), and nothing reaches the origin");
protect.failWith = 500;
const before = origin.seen.length;
const failed = await get("GET /catalogue/shoes, Protect down", "/catalogue/shoes");
const reached = origin.seen.length - before;

await door.close();
await host.close();
await adapter.close();
await protect.close();
await origin.close();
if (low.status !== 200 || !withKey.ok || withoutKey.ok || high.status !== 403 || failed.status !== 503 || reached !== 0) throw new Error("the PingOne Protect verdict did not behave as expected");
console.log("\nOK");
