// The decision on the result. A tool's answer can carry what the policy forbids the agent to see, such as a customer's
// email, and no decision before the call can know it. For a tool that the config names in resultPolicy, the policy
// decides again with the answer in the context, and the agent gets an error, or the answer without the named fields.
// The receipt records both decisions. What the agent did not get stays in the receipt as commitments only: a reviewer
// shown a value can check it, and nobody can read it off the receipt, the log, or the salts.
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { isCommitment, pathKey } from "../src/capture.ts";
import { GatewayConfigSchema, loadConfig } from "../src/config.ts";
import { dsseSign, loadPrivateKey, loadPublicKey } from "../src/crypto.ts";
import { createGateway, RECEIPT_META_KEY, type Gateway } from "../src/gateway.ts";
import { evaluate, redactFields, resultInput } from "../src/policy.ts";
import type { ReceiptBundle, ReceiptPredicate, ReceiptStatement } from "../src/receipt.ts";
import { simulatePolicy } from "../src/simulate.ts";
import { formatReport, verifyBundle } from "../src/verify.ts";
import { buildFixture, POLICY, type Fixture } from "../scripts/fixture.ts";

/** what the stand-in upstream answers for cust_123, beside its id and verified flag; never in the call's arguments */
const EMAIL = "alex@example.com";
const FORBID_EMAIL = `${POLICY}
forbid(principal, action == Action::"customer.lookup", resource)
when { context has result && context.result.value has email };
`;
const lookup = { name: "customer.lookup", arguments: { customer_id: "cust_123" } };

async function gatewayWith(rule: Record<string, unknown>, policy = FORBID_EMAIL, edit: (cfg: Record<string, any>) => void = () => {}): Promise<{ fx: Fixture; gw: Gateway }> {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "result-policy-")));
  const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
  cfg.resultPolicy = { "customer.lookup": rule };
  edit(cfg);
  writeFileSync(fx.configFile, JSON.stringify(cfg));
  writeFileSync(join(fx.dir, cfg.policyFile), policy);
  return { fx, gw: await createGateway(loadConfig(fx.configFile)) };
}
const keysOf = (fx: Fixture) => ({ issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], upstreamKeys: [loadPublicKey(fx.upstreamPub)], logFile: fx.logFile });
const bundleOf = (fx: Fixture, result: { _meta?: Record<string, unknown> }) => JSON.parse(readFileSync(join(fx.receiptsDir, `${String(result._meta![RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
const predicateOf = (bundle: ReceiptBundle) => (JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
/** every file the gateway wrote, the receipts, the salts, and the log, with every base64 payload decoded */
const onDisk = (fx: Fixture) => {
  const files = readdirSync(fx.receiptsDir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => readFileSync(join(e.parentPath, e.name), "utf8"));
  return [...files, readFileSync(fx.logFile, "utf8")].join("\n").replace(/"payload":\s*"([A-Za-z0-9+/=]+)"/g, (_m, b64: string) => Buffer.from(b64, "base64").toString());
};
const check = (v: ReturnType<typeof verifyBundle>, name: string) => v.checks.find((c) => c.name === name);
const text = (r: { content: unknown }) => (r.content as { type: string; text: string }[])[0]!.text;

describe("the decision on the result", () => {
  it("withholds a result the policy forbids: the agent is told the call ran, the receipt shows the allow on the call and the deny on the result, and the value is nowhere in clear", async () => {
    const { fx, gw } = await gatewayWith({});
    const r = await gw.handleCall(lookup);
    await gw.close();
    expect(r.isError).toBe(true);
    // the agent must not send a call again that has run; the refusal names the rule, never the value
    expect(text(r)).toMatch(/^Denied by policy: the call ran, and its result is withheld: policy2 \(receipt [0-9a-f-]+\)$/);
    expect(JSON.stringify(r)).not.toContain(EMAIL);
    const bundle = bundleOf(fx, r);
    const p = predicateOf(bundle);
    expect(p.policy).toMatchObject({ decision: "allow", reasons: ["policy0"] });
    expect(p.execution.status).toBe("executed");
    expect(p.resultPolicy).toMatchObject({ decision: "deny", reasons: ["policy2"], errors: [], outcome: "withheld", provenance: "observed", policyDigest: p.policy!.policyDigest });
    expect(p.resultPolicy).not.toHaveProperty("redaction");
    // no capture rule is configured, and still the result the agent did not get is a commitment, and so is the upstream's
    // signed envelope, whose payload carries an unsalted digest of the result
    expect(p.capture?.withheld).toEqual([["execution", "result", "$rest"], ["execution", "upstream", "envelope"]]);
    expect(onDisk(fx)).not.toContain(EMAIL);
    const v = verifyBundle(bundle, keysOf(fx));
    expect(v.ok, formatReport(v)).toBe(true);
    expect(check(v, "result decision consistent with outcome")).toMatchObject({ ok: true, detail: "deny -> withheld, executed" });
    expect(formatReport(v)).toContain("result policy   observed    deny [policy2] -> withheld");
  });

  it("with redact, delivers the result without the field once the policy allows the rest; the receipt commits to the removed value, and only the true value checks against it", async () => {
    const { fx, gw } = await gatewayWith({ redact: ["email"] });
    const r = await gw.handleCall(lookup);
    await gw.close();
    expect(r.isError).toBeFalsy();
    expect(JSON.parse(text(r))).toEqual({ id: "cust_123", verified: true });
    // the agent gets what the policy read and nothing else: the upstream's _meta is not passed on
    expect(Object.keys(r._meta!)).toEqual([RECEIPT_META_KEY]);
    const bundle = bundleOf(fx, r);
    const p = predicateOf(bundle);
    expect(p.policy!.decision).toBe("allow");
    expect(p.resultPolicy).toMatchObject({ decision: "deny", reasons: ["policy2"], outcome: "redacted", redaction: { decision: "allow", reasons: ["policy0"], policyDigest: p.policy!.policyDigest } });
    expect(isCommitment(p.resultPolicy!.redaction!.fields.email)).toBe(true);
    expect(p.capture?.withheld).toContainEqual(["resultPolicy", "redaction", "fields", "email"]);
    expect(onDisk(fx)).not.toContain(EMAIL);
    const keys = keysOf(fx);
    const v = verifyBundle(bundle, keys);
    expect(v.ok, formatReport(v)).toBe(true);
    expect(check(v, "result decision consistent with outcome")?.detail).toBe("deny -> redacted without 1 field(s), executed");
    // the salt stays with the gateway; with it, whoever holds the value can show that it is the one the agent did not get
    const { salts } = JSON.parse(readFileSync(join(fx.receiptsDir, "salts", `${p.receiptId}.json`), "utf8")) as { salts: Record<string, string> };
    const salt = salts[pathKey(["resultPolicy", "redaction", "fields", "email"])];
    const disclose = (value: string) => verifyBundle(bundle, { ...keys, disclosed: { receiptId: p.receiptId, resultPolicy: { redaction: { fields: { email: { $custody: "disclosed", salt, value } } } } } });
    expect(check(disclose(EMAIL), "withheld resultPolicy.redaction.fields.email")).toMatchObject({ ok: true, detail: "holds against the disclosed value" });
    expect(disclose(EMAIL).ok).toBe(true);
    expect(check(disclose("sam@example.com"), "withheld resultPolicy.redaction.fields.email")?.ok).toBe(false);
  });

  it("an allowed result reaches the agent as the policy read it, and stays in clear in the receipt, where the upstream's signature over it is checked", async () => {
    const { fx, gw } = await gatewayWith({ redact: ["email"] }, POLICY);
    const r = await gw.handleCall(lookup);
    await gw.close();
    expect(r.isError).toBeFalsy();
    expect(JSON.parse(text(r))).toEqual({ id: "cust_123", email: EMAIL, verified: true });
    expect(Object.keys(r._meta!)).toEqual([RECEIPT_META_KEY]);
    const bundle = bundleOf(fx, r);
    const p = predicateOf(bundle);
    expect(p.resultPolicy).toEqual({ decision: "allow", reasons: ["policy0"], errors: [], policyDigest: p.policy!.policyDigest, provenance: "observed", outcome: "delivered" });
    expect(p.capture).toBeUndefined();
    const v = verifyBundle(bundle, keysOf(fx));
    expect(v.ok, formatReport(v)).toBe(true);
    expect(check(v, "upstream signature (upstream key)")?.ok).toBe(true);
  });

  it("observe mode records the deny on the result and changes nothing for the agent", async () => {
    const { fx, gw } = await gatewayWith({ redact: ["email"] }, FORBID_EMAIL, (cfg) => { cfg.mode = "observe"; });
    const r = await gw.handleCall(lookup);
    await gw.close();
    expect(JSON.parse(text(r))).toEqual({ id: "cust_123", email: EMAIL, verified: true });
    expect(r._meta).toHaveProperty(["agent-custody/upstream-signature"]);
    const bundle = bundleOf(fx, r);
    const p = predicateOf(bundle);
    expect(p.resultPolicy).toMatchObject({ decision: "deny", enforced: false, outcome: "delivered" });
    expect(p.resultPolicy).not.toHaveProperty("redaction");
    const v = verifyBundle(bundle, keysOf(fx));
    expect(v.ok, formatReport(v)).toBe(true);
    expect(check(v, "result decision consistent with outcome")?.detail).toBe("deny (observe mode, not enforced) -> delivered, executed");
  });

  it("withholds the result when the policy still denies what a redaction leaves", async () => {
    const { fx, gw } = await gatewayWith({ redact: ["email"] }, `${FORBID_EMAIL}
forbid(principal, action == Action::"customer.lookup", resource)
when { context has result && context.result.value has verified };
`);
    const r = await gw.handleCall(lookup);
    await gw.close();
    expect(text(r)).toMatch(/^Denied by policy: the call ran, and its result is withheld: /);
    const p = predicateOf(bundleOf(fx, r));
    expect(p.resultPolicy).toMatchObject({ decision: "deny", outcome: "withheld" });
    expect(p.resultPolicy).not.toHaveProperty("redaction");
    expect(onDisk(fx)).not.toContain(EMAIL);
  });

  it("a Rego deny decides on the result too, and its message, which quotes the value, reaches neither the agent nor the receipt in clear", async () => {
    const rego = `package agentcustody

allow if input.action == "customer.lookup"

deny contains msg if {
  input.action == "customer.lookup"
  msg := sprintf("the result carries %s", [input.context.result.value.email])
}
`;
    const { fx, gw } = await gatewayWith({}, rego, (cfg) => { cfg.policyFile = "policy.rego"; });
    const r = await gw.handleCall(lookup);
    await gw.close();
    expect(text(r)).toMatch(/^Denied by policy: the call ran, and its result is withheld: data\.agentcustody\.deny \(receipt /);
    expect(JSON.stringify(r)).not.toContain(EMAIL);
    const bundle = bundleOf(fx, r);
    const p = predicateOf(bundle);
    expect(p.policy!.decision).toBe("allow");
    expect(p.resultPolicy).toMatchObject({ decision: "deny", outcome: "withheld" });
    expect(isCommitment(p.resultPolicy!.errors)).toBe(true);
    expect(onDisk(fx)).not.toContain(EMAIL);
    const v = verifyBundle(bundle, keysOf(fx));
    expect(v.ok, formatReport(v)).toBe(true);
  });

  it("a verifier refuses a receipt whose outcome the decision does not bear out", async () => {
    const { fx, gw } = await gatewayWith({ redact: ["email"] });
    const r = await gw.handleCall(lookup);
    await gw.close();
    const bundle = bundleOf(fx, r);
    const key = loadPrivateKey(join(fx.dir, "keys", "gateway.key"));
    const forged = (edit: (p: ReceiptPredicate) => void) => {
      const st = JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement;
      edit(st.predicate);
      return verifyBundle({ ...bundle, envelope: dsseSign(bundle.envelope.payloadType, st, key) }, keysOf(fx));
    };
    // a deny that says the result was delivered claims the agent got what the policy refused
    expect(check(forged((p) => { delete p.resultPolicy!.redaction; p.resultPolicy!.outcome = "delivered"; }), "result decision consistent with outcome")?.ok).toBe(false);
    // a redaction that removed nothing
    expect(check(forged((p) => { p.resultPolicy!.redaction!.fields = {}; p.capture!.withheld = p.capture!.withheld.filter((w) => w[0] !== "resultPolicy"); }), "result decision consistent with outcome")?.ok).toBe(false);
    // the decision itself may not hide behind a commitment
    expect(check(forged((p) => { (p.resultPolicy as { decision: unknown }).decision = { $custody: "withheld", sha256: "00".repeat(32) }; p.capture!.withheld.push(["resultPolicy", "decision"]); }), "structural parts in clear")?.ok).toBe(false);
    expect(check(forged((p) => { p.capture!.withheld.push(["resultPolicy", "redaction", "decision"]); }), "structural parts in clear")?.ok).toBe(false);
  });

  it("replays both decisions in policy simulate: the result from the receipt, and what a redaction left of it", async () => {
    const delivered = await gatewayWith({}, POLICY);
    const plain = predicateOf(bundleOf(delivered.fx, await delivered.gw.handleCall(lookup)));
    await delivered.gw.close();
    // a proposed rule on the result: the call is unchanged, and the result decision changes
    const report = simulatePolicy(FORBID_EMAIL, [plain]);
    expect(report).toMatchObject({ evaluated: 1, unchanged: 0, complete: true, changes: [{ phase: "result", previous: { decision: "allow" }, proposed: { decision: "deny", reasons: ["policy2"] } }] });
    expect(report.groups).toEqual([{ tool: "customer.lookup", phase: "result", reason: "policy2", receiptIds: [plain.receiptId] }]);
    expect(simulatePolicy(POLICY, [plain])).toMatchObject({ evaluated: 1, unchanged: 1, changes: [], complete: true });

    // a redacted result, kept under the customer's key so that the replay can read it back
    const captureKey = randomBytes(32);
    process.env.RESULT_POLICY_TEST_KEY = captureKey.toString("hex");
    const redacted = await gatewayWith({ redact: ["email"] }, FORBID_EMAIL, (cfg) => {
      cfg.capture = { "customer.lookup": { args: { mode: "clear" }, result: { mode: "encrypted" } } };
      cfg.captureKeyEnv = "RESULT_POLICY_TEST_KEY";
    });
    const cut = predicateOf(bundleOf(redacted.fx, await redacted.gw.handleCall(lookup)));
    await redacted.gw.close();
    delete process.env.RESULT_POLICY_TEST_KEY;
    // without the key the result cannot be read back: the call replays, the result does not, and the report says so
    expect(simulatePolicy(FORBID_EMAIL, [cut])).toMatchObject({ evaluated: 1, unchanged: 0, changes: [], complete: false, skipped: [{ receiptId: cut.receiptId, reason: expect.stringContaining("the decision on the result cannot be replayed") }] });
    expect(simulatePolicy(FORBID_EMAIL, [cut], { captureKey })).toMatchObject({ evaluated: 1, unchanged: 1, changes: [], complete: true });
    // a proposed policy that also refuses what the redaction left: the agent would get an error in place of the result
    const tighter = `${FORBID_EMAIL}\nforbid(principal, action == Action::"customer.lookup", resource) when { context has result && context.result.value has id };\n`;
    expect(simulatePolicy(tighter, [cut], { captureKey })).toMatchObject({ unchanged: 0, complete: true, changes: [{ phase: "redacted result", previous: { decision: "allow" }, proposed: { decision: "deny" } }] });
  });

  it("refuses a rule that names no tool an upstream offers, a malformed redact path, a key it does not know, and a financial operation tool", async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "result-policy-config-")));
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    // a typo would leave the tool meant answering with no decision on its result
    writeFileSync(fx.configFile, JSON.stringify({ ...cfg, resultPolicy: { "customer.lookp": {} } }));
    await expect(createGateway(loadConfig(fx.configFile))).rejects.toThrow(/resultPolicy names "customer\.lookp", which no upstream offers/);
    const parses = (resultPolicy: unknown, extra: Record<string, unknown> = {}) => GatewayConfigSchema.safeParse({ ...cfg, ...extra, resultPolicy }).success;
    expect(parses({ "customer.lookup": {} })).toBe(true);
    expect(parses({ "customer.lookup": { redact: ["email", "address.line1"] } })).toBe(true);
    for (const redact of [[], [""], ["address..line1"], [".email"]]) expect(parses({ "customer.lookup": { redact } }), JSON.stringify(redact)).toBe(false);
    expect(parses({ "customer.lookup": { redcat: ["email"] } })).toBe(false);
    // a retry of a financial operation answers with the stored result, which no decision on the result would see
    const operations = { database: "ops.sqlite", budgets: [{ id: "daily", currency: "GBP", limit: 1000 }], tools: [{ tool: "stripe.refund", budget: "daily", reconcile: { tool: "customer.lookup", args: {}, statusPath: "status", confirmed: ["succeeded"], failed: ["failed"] } }] };
    expect(parses({ "customer.lookup": {} }, { operations })).toBe(true);
    expect(parses({ "stripe.refund": {} }, { operations })).toBe(false);
  });
});

describe("what the policy reads of a result", () => {
  it("one text item, JSON when it parses, or the structured content; anything it would read only in part is an error", () => {
    expect(resultInput({ content: [{ type: "text", text: '{"a":1}' }] })).toEqual({ isError: false, value: { a: 1 } });
    expect(resultInput({ content: [{ type: "text", text: "not json" }], isError: true })).toEqual({ isError: true, value: "not json" });
    expect(resultInput({ content: [] })).toEqual({ isError: false, value: null });
    expect(resultInput({ content: [], structuredContent: { a: 1 } })).toEqual({ isError: false, value: { a: 1 } });
    expect(resultInput({ content: [{ type: "text", text: '{"b":2,"a":1}' }], structuredContent: { a: 1, b: 2 } })).toEqual({ isError: false, value: { a: 1, b: 2 } });
    // the agent would get the second item, or the other value, without the policy having read it
    expect(resultInput({ content: [{ type: "text", text: "{}" }, { type: "text", text: "{}" }] })).toHaveProperty("error");
    expect(resultInput({ content: [{ type: "image", data: "AAAA", mimeType: "image/png" }] })).toHaveProperty("error");
    expect(resultInput({ content: [{ type: "text", text: '{"a":1}' }], structuredContent: { a: 2 } })).toHaveProperty("error");
  });

  it("redact removes fields by dot path through objects, never arrays, and keeps the order of what is left", () => {
    const value = { id: 1, contact: { email: "e", phone: "p" }, list: [{ email: "x" }], email: "top" };
    const r = redactFields(value, ["contact.email", "list.email", "missing", "email"]);
    expect(r.value).toEqual({ id: 1, contact: { phone: "p" }, list: [{ email: "x" }] });
    expect(Object.keys(r.value as object)).toEqual(["id", "contact", "list"]);
    expect(r.removed).toEqual({ "contact.email": "e", email: "top" });
    // the input is left as it was: the receipt records the result the upstream answered
    expect(value.contact.email).toBe("e");
    // a field named __proto__ is a field, removed like any other, and no prototype is set
    const proto = redactFields(JSON.parse('{"__proto__":{"x":1},"y":2}'), ["__proto__"]);
    expect(Object.keys(proto.removed)).toEqual(["__proto__"]);
    expect(Object.keys(proto.value as object)).toEqual(["y"]);
    expect(Object.getPrototypeOf(proto.value)).toBe(Object.prototype);
  });

  it("Cedar reads the result as it reads a fact, and refuses a reserved form in it, since a result can repeat what the agent wrote", () => {
    const policy = 'permit(principal, action, resource) unless { context has result && context.result.value has owner && context.result.value.owner == principal };';
    const decide = (value: unknown) => evaluate(policy, { agentId: "a", tool: "t", context: { args: {}, facts: {}, result: { isError: false, value } } });
    expect(decide({ owner: "someone", note: null }).decision).toBe("allow");
    expect(decide({ owner: { __entity: { type: "Agent", id: "a" } } })).toMatchObject({ decision: "deny", errors: [expect.stringMatching(/^result\.value\.owner\.__entity uses a reserved Cedar form/)] });
    expect(decide({ list: [1, null] })).toMatchObject({ decision: "deny", errors: [expect.stringMatching(/^result\.value\.list\[1\] is null inside a list/)] });
  });
});
