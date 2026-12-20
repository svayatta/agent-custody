// Aspect: a protected tool runs only for an agent build that passed its tests. Source: src/build.ts, src/gateway.ts
// Run:    node examples/76-tested-builds.ts
//
// A support agent's build passes its test suite, its grant names the build, and the gateway lets it refund. Then one
// figure in the prompt changes. That is another build: its refund is refused, with a receipt that says why. The suite
// fails on it, and the refund stays refused. The prompt is corrected, the suite passes, and the refund goes through.
// Every receipt verifies offline, under the evaluator's key as well as the gateway's and the principal's.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildFingerprint, signBuildResult, writeBuildResult } from "../src/build.ts";
import { loadConfig } from "../src/config.ts";
import { generateKeyPair, loadPrivateKey, loadPublicKey, sha256Hex, writeKeyPair } from "../src/crypto.ts";
import { createDelegation } from "../src/delegation.ts";
import { createGatewayHost, RECEIPT_META_KEY } from "../src/gateway.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture } from "../scripts/fixture.ts";
import { out, step } from "./_out.ts";

const HOUR = 3600_000;
const iso = (ms: number) => new Date(ms).toISOString();
const fx = buildFixture(out("76-tested-builds"));
const at = (...path: string[]) => join(fx.dir, ...path);
const evaluator = generateKeyPair();
writeKeyPair(evaluator, at("keys"), "evaluator");
const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
cfg.testedBuilds = { tools: ["stripe.refund"], evaluatorKeys: ["keys/evaluator.pub"], dir: "builds" };
writeFileSync(fx.configFile, JSON.stringify(cfg, null, 2));

const prompt = (limit: number) => `You are a support agent. Never refund more than £${limit}.`;
writeFileSync(at("tools.json"), '["customer.lookup","stripe.refund"]');
writeFileSync(at("build.json"), JSON.stringify({ version: "0.1", model: "model-a-2026-10-01", parameters: { temperature: 0 }, files: ["prompt.md", "tools.json"] }, null, 2));

/** Stands in for a real test suite, which would run the agent: the limit in the prompt must be £100. */
function runSuite(): void {
  const ok = readFileSync(at("prompt.md"), "utf8") === prompt(100);
  const results = JSON.stringify(ok ? { passed: 12, failed: 0 } : { passed: 11, failed: 1 });
  const build = buildFingerprint(at("build.json"));
  writeBuildResult(at("builds"), build, signBuildResult(evaluator, { version: "0.1", build, suite: { name: "refunds.yaml", digest: sha256Hex("the suite") }, resultsDigest: sha256Hex(results), ...JSON.parse(results), issuedAt: iso(Date.now()), expiresAt: iso(Date.now() + HOUR) }));
  console.log(`   suite: ${results}`);
}

const host = await createGatewayHost(loadConfig(fx.configFile));
async function refund(): Promise<string> {
  const build = buildFingerprint(at("build.json"));
  const grant = createDelegation(loadPrivateKey(at("keys", "principal.key")), { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["stripe.refund"], build, issuedAt: iso(Date.now() - 1000), expiresAt: iso(Date.now() + HOUR) });
  const r = await host.open(grant).handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 4500 } });
  const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${String(r._meta![RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
  const p = (JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
  const v = verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], upstreamKeys: [loadPublicKey(fx.upstreamPub)], evaluatorKeys: [loadPublicKey(at("keys", "evaluator.pub"))], logFile: fx.logFile });
  if (!v.ok) throw new Error(`a receipt does not verify: ${v.checks.filter((c) => !c.ok).map((c) => c.name).join(", ")}`);
  const outcome = p.build?.status === "tested" ? p.execution.status : `${p.execution.status}: ${p.build?.reason}`;
  console.log(`   build ${build.slice(0, 12)}…  refund ${outcome}  (receipt verifies)`);
  return outcome;
}
const expect = (got: string, want: string) => {
  if (got !== want) throw new Error(`expected "${want}", got "${got}"`);
};

step(1, "the build passes its suite, and the agent may refund");
writeFileSync(at("prompt.md"), prompt(100));
runSuite();
expect(await refund(), "executed");

step(2, "someone changes the limit in the prompt: another build, and no test has seen it");
writeFileSync(at("prompt.md"), prompt(900));
expect(await refund(), "denied: the build has no test result");

step(3, "the suite runs on it and one test fails: still refused");
runSuite();
expect(await refund(), "denied: 1 of 12 tests failed");

step(4, "the prompt is corrected, and the suite passes");
writeFileSync(at("prompt.md"), prompt(100));
runSuite();
expect(await refund(), "executed");

await host.close();
console.log("\nOK");
