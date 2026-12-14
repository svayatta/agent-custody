// Aspect: an outside decision service, asked over the OpenID AuthZEN Authorization API, decides each call, and its answer is in the receipt. Source: src/authzen.ts, src/gateway.ts
// Run:    node examples/66-authzen-policy.ts
//
// A firm whose rules live in a decision service (PingOne Authorize, or any service behind the AuthZEN API) keeps them
// there. The gateway asks the service about each call: the agent and its principal, the tool, and the arguments and
// facts it fetched. It allows the call only on an answer whose decision is true, and the receipt records the service,
// its answer, and the digest of the request. Here the service (a stub, scripts/fake-authzen.ts) signs its answers, so
// the decisions are attested, and a reader holding the service's key checks each one again. A service that fails, is
// too slow, or answers outside the API denies the call.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { AuthzenEvidence } from "../src/authzen.ts";
import { loadConfig } from "../src/config.ts";
import { generateKeyPair, loadPublicKey, writeKeyPair } from "../src/crypto.ts";
import { createGateway, RECEIPT_META_KEY } from "../src/gateway.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { formatReport, verifyBundle } from "../src/verify.ts";
import { startAuthzen } from "../scripts/fake-authzen.ts";
import { buildFixture } from "../scripts/fixture.ts";
import { out, step } from "./_out.ts";

step(1, "the service's signing key, a stub AuthZEN service, and a gateway that asks it instead of reading a policy file");
const serviceKey = generateKeyPair();
const service = await startAuthzen({ key: serviceKey, slowMs: 2_000 });
const fx = buildFixture(out("66-authzen-policy"));
const servicePub = writeKeyPair(serviceKey, join(fx.dir, "keys"), "authzen").pubFile;
const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
delete cfg.policyFile;
cfg.authzen = { url: service.url, keyFile: "keys/authzen.pub", timeoutMs: 300 };
writeFileSync(fx.configFile, JSON.stringify(cfg, null, 2));
console.log("   authzen:", JSON.stringify(cfg.authzen));
const gw = await createGateway(loadConfig(fx.configFile));

const quietly = async <T>(fn: () => Promise<T>): Promise<T> => {
  const error = console.error;
  console.error = () => {};
  try {
    return await fn();
  } finally {
    console.error = error;
  }
};
const refund = async (label: string, amount: number) => {
  const r = await quietly(() => gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount } }));
  const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${String(r._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
  const p = (JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
  const evidence = p.policy!.authzen as AuthzenEvidence;
  console.log(`   ${label}: ${p.execution.status}, policy ${p.policy!.decision} ${p.policy!.provenance}, answer ${JSON.stringify(evidence.answer ?? null)}${(p.policy!.errors as string[]).length ? `, ${(p.policy!.errors as string[]).join("; ")}` : ""}`);
  return { status: p.execution.status, provenance: p.policy!.provenance, bundle };
};

step(2, "a refund the service allows, and one over its limit that it refuses; it was asked about the agent, the tool, and the context");
const allowed = await refund("refund of 5000  ", 5000);
const refused = await refund("refund of 500000", 500000);
const asked = service.seen[0]!.body;
console.log(`   the first request: subject ${JSON.stringify(asked.subject)}, action ${JSON.stringify(asked.action)}, resource ${JSON.stringify(asked.resource)}, context with ${Object.keys(asked.context).join(", ")}`);

step(3, "the receipts verify with the service's key as an upstream key; without it, the attested decision cannot be confirmed");
const keys = { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], logFile: fx.logFile };
// the fixture's upstream signs its results too, so its key goes beside the service's
const upstreamKeys = [loadPublicKey(servicePub), loadPublicKey(fx.upstreamPub)];
const withKey = [allowed, refused].map((r) => verifyBundle(r.bundle, { ...keys, upstreamKeys }));
const withoutKey = verifyBundle(allowed.bundle, keys);
console.log(formatReport(withKey[0]!).split("\n").filter((l) => l.startsWith("policy") || l.startsWith("RESULT")).map((l) => "   " + l).join("\n"));
console.log(`   without the service's key: ${withoutKey.checks.filter((c) => !c.ok).map((c) => c.name).join(", ")}`);

step(4, "the service is too slow (300 ms budget): the call is denied, never allowed");
service.mode = "slow";
const slow = await refund("refund of 5000  ", 5000);

await gw.close();
await service.close();
if (allowed.status !== "executed" || refused.status !== "denied" || allowed.provenance !== "attested" || !withKey.every((v) => v.ok) || withoutKey.ok || slow.status !== "denied") throw new Error("the AuthZEN service did not decide as expected");
console.log("\nOK");
