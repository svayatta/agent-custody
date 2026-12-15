// Issues one door receipt whose partner verdict is a recorded PingOne Protect evaluation, signed by the PingOne Protect
// adapter against the loopback stand-in for Protect, and prints where the bundle, the door's key, the adapter's key,
// and the log are, so test_pingone_protect.py can check the receipt with the Python verifier. Nothing calls Ping.
// Usage: node pingone_protect.mts <dir>
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadDoorConfig } from "../../receipts/src/config.ts";
import { generateKeyPair, writeKeyPair } from "../../receipts/src/crypto.ts";
import { RECEIPT_HEADER, createDoorHost, serveDoor } from "../../receipts/src/door.ts";
import { buildDoorFixture, startOrigin } from "../../receipts/scripts/door-fixture.ts";
import { startProtectAdapter } from "../../receipts/scripts/pingone-protect.ts";
import { RECORDED_EVALUATION, startProtectStandIn } from "../../receipts/scripts/pingone-protect-standin.ts";

const protect = await startProtectStandIn();
const engineKey = generateKeyPair();
const adapter = await startProtectAdapter(engineKey, { environmentId: protect.environmentId, clientId: protect.clientId, clientSecret: protect.clientSecret, hosts: { api: protect.url, auth: protect.url } });
const origin = await startOrigin();
const fx = buildDoorFixture(process.argv[2]!, origin.url, { trustProxy: true, partner: { engine: "pingone-protect", url: adapter.url, keyFile: "keys/engine.pub", routes: ["api"] } });
const enginePub = writeKeyPair(engineKey, join(fx.dir, "keys"), "engine").pubFile;
writeFileSync(join(fx.dir, "policy.cedar"), `permit(principal, action == Action::"api", resource) when { context.facts has partner && context.facts.partner.verdict == "LOW" };\n`);
const host = await createDoorHost(loadDoorConfig(fx.configFile));
const door = await serveDoor(host, { port: 0, log: () => {} });
const res = await fetch(`${door.url}/api/orders`, { headers: { "user-agent": RECORDED_EVALUATION.event.browser.userAgent, "x-forwarded-for": RECORDED_EVALUATION.event.ip } });
await res.arrayBuffer();
await door.close();
await host.close();
await adapter.close();
await protect.close();
await origin.close();
console.log(JSON.stringify({ status: res.status, bundle: join(fx.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), doorKey: fx.doorPub, engineKey: enginePub, log: fx.logFile }));
