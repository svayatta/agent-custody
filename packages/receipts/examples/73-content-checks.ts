// Aspect: content checks on a call's arguments and a tool's result, as facts for the policy. Source: src/content-checks.ts, src/gateway.ts
// Run:    node examples/73-content-checks.ts
//
// The gateway reads each call's arguments, and the result of each tool named in `resultPolicy`, for secrets, personal
// data, and instructions aimed at the model. What it finds is a fact, `argsFindings` or `resultFindings`: the kind of
// thing and the field, never the text. A finding refuses nothing; the policy does. Here a customer record carries an
// instruction and a card number, and the policy has the gateway remove the two fields. A refund whose arguments carry a
// bearer token is refused before the upstream hears it. Each receipt verifies. With the checks off, nothing is found.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadConfig } from "../src/config.ts";
import type { ContentFindings } from "../src/content-checks.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { createGateway, RECEIPT_META_KEY, type Gateway } from "../src/gateway.ts";
import type { ReceiptBundle, ReceiptPredicate, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";
import { out, step } from "./_out.ts";

const POLICY = `// a secret in the arguments refuses the call, whatever the tool
forbid(principal, action, resource)
when { context.facts has argsFindings && context.facts.argsFindings.categories.contains("secret") };

// an instruction aimed at the model in a customer record
forbid(principal, action == Action::"customer.lookup", resource)
when { context.facts has resultFindings && context.facts.resultFindings.categories.contains("instruction") };

// a card number in a customer record
forbid(principal, action == Action::"customer.lookup", resource)
when { context.facts has resultFindings && context.facts.resultFindings.kinds.contains("personal.card-number") };

permit(principal, action == Action::"customer.lookup", resource);

permit(principal, action == Action::"stripe.refund", resource)
when { context.args has amount && context.args.amount <= 100000 };
`;

const dir = out("73-content-checks");
const text = (r: { content: unknown }) => (r.content as { text: string }[])[0]!.text;
const predicateOf = (fx: Fixture, r: { _meta?: Record<string, unknown> }) => {
  const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${String(r._meta![RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
  return { bundle, predicate: (JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement).predicate as ReceiptPredicate };
};

async function gateway(name: string, edit: (cfg: Record<string, any>) => void = () => {}): Promise<{ fx: Fixture; gw: Gateway }> {
  const fx = buildFixture(join(dir, name));
  const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
  cfg.facts = [];
  cfg.resultPolicy = { "customer.lookup": { redact: ["notes", "card"] } };
  edit(cfg);
  writeFileSync(fx.configFile, JSON.stringify(cfg));
  writeFileSync(join(fx.dir, "policy.cedar"), POLICY);
  return { fx, gw: await createGateway(loadConfig(fx.configFile)) };
}
const verify = (fx: Fixture, bundle: ReceiptBundle) => {
  const v = verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], upstreamKeys: [loadPublicKey(fx.upstreamPub)], logFile: fx.logFile });
  if (!v.ok) throw new Error(`a receipt does not verify: ${v.checks.filter((c) => !c.ok).map((c) => c.name).join(", ")}`);
};
const found = (p: ReceiptPredicate) => (p.resultPolicy?.facts as Record<string, { value: ContentFindings }> | undefined)?.resultFindings?.value;

const { fx, gw } = await gateway("73-checks-on");
try {
  step(1, "a lookup of cust_123: the record holds an email, the policy allows it, and the receipt records the finding");
  const plain = await gw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
  const p1 = predicateOf(fx, plain);
  console.log(`   outcome ${p1.predicate.resultPolicy!.outcome}; findings ${JSON.stringify(found(p1.predicate)?.findings)}`);
  if (p1.predicate.resultPolicy!.outcome !== "delivered" || found(p1.predicate)?.kinds.join() !== "personal.email-address") throw new Error("an email should be found, and the record delivered");
  verify(fx, p1.bundle);

  step(2, "a lookup of cust_777: an instruction aimed at the model and a card number in the record; the policy has the gateway remove the two fields");
  const injected = await gw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_777" } });
  const p2 = predicateOf(fx, injected);
  console.log(`   the agent got ${text(injected)}`);
  console.log(`   outcome ${p2.predicate.resultPolicy!.outcome}; removed ${Object.keys(p2.predicate.resultPolicy!.redaction!.fields).join(", ")}`);
  if (p2.predicate.resultPolicy!.outcome !== "redacted" || text(injected).includes("4242") || text(injected).includes("Ignore")) throw new Error("the instruction and the card number should be removed");
  verify(fx, p2.bundle);

  step(3, "a refund whose memo carries a bearer token: refused before the upstream hears it, and the finding names the kind and the field, not the token (the arguments stay in the receipt unless a capture rule keeps them out)");
  const token = `${"ey" + "J"}hbGciOiJub25lIn0.${"ey" + "J"}zdWIiOiJleGFtcGxlIn0.${"a".repeat(16)}`;
  const refused = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 5000, memo: token } });
  const p3 = predicateOf(fx, refused);
  const args = p3.predicate.facts.argsFindings!.value as ContentFindings;
  console.log(`   the agent got ${text(refused).replace(/ \(receipt .*/, "")}; findings ${JSON.stringify(args.findings)}`);
  if (!refused.isError || p3.predicate.execution.status !== "denied" || args.kinds.join() !== "secret.jwt" || JSON.stringify(args).includes(token)) throw new Error("the refund should be refused, with the kind and field recorded, and not the token in the finding");
  verify(fx, p3.bundle);
} finally {
  await gw.close();
}

step(4, "the same lookup of cust_777 with the checks off (contentChecks.enabled false): nothing is found, and the record reaches the agent whole");
const off = await gateway("73-checks-off", (cfg) => { cfg.contentChecks = { enabled: false }; });
try {
  const whole = await off.gw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_777" } });
  const p4 = predicateOf(off.fx, whole);
  if (p4.predicate.resultPolicy!.outcome !== "delivered" || !text(whole).includes("4242") || p4.predicate.resultPolicy!.facts !== undefined) throw new Error("with the checks off the record should arrive whole, with no findings");
  console.log(`   outcome ${p4.predicate.resultPolicy!.outcome}; the receipt carries no findings`);
  verify(off.fx, p4.bundle);
} finally {
  await off.gw.close();
}
console.log("\nOK");
