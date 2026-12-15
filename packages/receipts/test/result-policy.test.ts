// The decision on the result. A tool's answer can carry what the policy forbids the agent to see, such as a customer's
// email, and no decision before the call can know it. For a tool that the config names in resultPolicy, the policy
// decides again with the answer in the context, and the agent gets an error, or the answer without the named fields.
// The receipt records both decisions. What the agent did not get stays in the receipt as commitments only: a reviewer
// shown a value can check it, and nobody can read it off the receipt, the log, or the salts.
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { isCommitment, pathKey } from "../src/capture.ts";
import { GatewayConfigSchema, loadConfig } from "../src/config.ts";
import { dsseSign, loadPrivateKey, loadPublicKey } from "../src/crypto.ts";
import { createGateway, createGatewayHost, RECEIPT_META_KEY, type Gateway } from "../src/gateway.ts";
import { evaluate, redactFields, resultInput } from "../src/policy.ts";
import type { ReceiptBundle, ReceiptPredicate, ReceiptStatement } from "../src/receipt.ts";
import { simulatePolicy } from "../src/simulate.ts";
import { formatReport, verifyBundle } from "../src/verify.ts";
import { buildFixture, POLICY, type Fixture } from "../scripts/fixture.ts";
import { startIssuer } from "../scripts/oauth-issuer.ts";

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
  // a tool a fact looks up cannot have a decision on its result
  cfg.facts = [];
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
    expect(p.capture?.withheld).toEqual([["execution", "result", "$rest"], ["execution", "upstream", "envelope"], ["resultPolicy", "facts"]]);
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
    expect(p.resultPolicy).toEqual({ decision: "allow", reasons: ["policy0"], errors: [], policyDigest: p.policy!.policyDigest, provenance: "observed", outcome: "delivered", facts: { resultFindings: expect.objectContaining({ provenance: "observed", value: expect.objectContaining({ kinds: ["personal.email-address"] }) }) } });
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

  it("lists a tool by the decision on the call, where the context has no result: a rule that withholds every result hides nothing, and one that reads the result without `has` denies every call", async () => {
    const withholdAll = `${POLICY}\nforbid(principal, action == Action::"customer.lookup", resource)\nwhen { context has result };\n`;
    const listed = await gatewayWith({}, withholdAll);
    try {
      expect((await listed.gw.listTools()).map((t) => t.name).sort()).toEqual(["customer.lookup", "stripe.refund"]);
      expect(text(await listed.gw.handleCall(lookup))).toMatch(/^Denied by policy: the call ran, and its result is withheld/);
    } finally {
      await listed.gw.close();
    }
    const unguarded = `${POLICY}\nforbid(principal, action == Action::"customer.lookup", resource)\nwhen { context.result.value has email };\n`;
    const hidden = await gatewayWith({}, unguarded);
    try {
      expect((await hidden.gw.listTools()).map((t) => t.name)).toEqual(["stripe.refund"]);
      expect(predicateOf(bundleOf(hidden.fx, await hidden.gw.handleCall(lookup))).execution.status).toBe("denied");
    } finally {
      await hidden.gw.close();
    }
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
      cfg.capture = { "customer.lookup": { args: { mode: "clear" }, result: { mode: "encrypted" }, facts: { mode: "clear" } } };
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
    const parses = (resultPolicy: unknown, extra: Record<string, unknown> = {}) => GatewayConfigSchema.safeParse({ ...cfg, facts: [], ...extra, resultPolicy }).success;
    expect(parses({ "customer.lookup": {} })).toBe(true);
    expect(parses({ "customer.lookup": { redact: ["email", "address.line1"] } })).toBe(true);
    for (const redact of [[], [""], ["address..line1"], [".email"]]) expect(parses({ "customer.lookup": { redact } }), JSON.stringify(redact)).toBe(false);
    expect(parses({ "customer.lookup": { redcat: ["email"] } })).toBe(false);
    // a retry of a financial operation answers with the stored result, which no decision on the result would see
    const operations = { database: "ops.sqlite", budgets: [{ id: "daily", currency: "GBP", limit: 1000 }], tools: [{ tool: "stripe.refund", budget: "daily", reconcile: { tool: "customer.lookup", args: {}, statusPath: "status", confirmed: ["succeeded"], failed: ["failed"] } }] };
    expect(parses({ "customer.lookup": {} }, { operations })).toBe(true);
    expect(parses({ "stripe.refund": {} }, { operations })).toBe(false);
  });

  it("refuses a tool a fact looks up, naming the fact: the fact's answers reach another call's receipt, where no decision on the result sees them", async () => {
    // the fixture's fact "customer" looks up customer.lookup for each refund, and goes into the refund's receipt as a
    // fact: withholding customer.lookup's own result would leave the customer's email in clear there
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "result-policy-fact-")));
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    writeFileSync(fx.configFile, JSON.stringify({ ...cfg, resultPolicy: { "customer.lookup": { redact: ["email"] } } }));
    expect(() => loadConfig(fx.configFile)).toThrow(/resultPolicy\.customer\.lookup.*fact "customer" looks up customer\.lookup.*capture rule/s);
    // the same tool, with no fact looking it up, is accepted
    writeFileSync(fx.configFile, JSON.stringify({ ...cfg, facts: [], resultPolicy: { "customer.lookup": { redact: ["email"] } } }));
    expect(() => loadConfig(fx.configFile)).not.toThrow();
  });

  it("an upstream error in place of the result reaches the agent as fixed text, since it can quote what the policy would withhold, and the receipt commits it", async () => {
    const { fx, gw } = await gatewayWith({ redact: ["email"] });
    try {
      // the stand-in upstream throws with the customer id in the message
      const result = await gw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_throw_alex" } });
      expect(result.isError).toBe(true);
      expect(text(result)).toMatch(/^Upstream error: see the receipt \(receipt [0-9a-f-]+\)$/);
      const bundle = bundleOf(fx, result);
      const p = predicateOf(bundle);
      expect(p.execution.status).toBe("error");
      expect(p.resultPolicy).toBeUndefined();
      // the error text is a commitment, though no capture rule names the tool; the arguments stay in clear
      expect(isCommitment((p.execution as { error?: unknown }).error)).toBe(true);
      expect(p.capture?.withheld.map(pathKey)).toContain(pathKey(["execution", "error"]));
      expect(onDisk(fx)).not.toContain("no customer");
      const v = verifyBundle(bundle, keysOf(fx));
      expect(v.ok, formatReport(v)).toBe(true);
    } finally {
      await gw.close();
    }
    // observe mode keeps nothing from the agent, and so leaves the error as it was
    const watched = await gatewayWith({ redact: ["email"] }, FORBID_EMAIL, (cfg) => { cfg.mode = "observe"; });
    try {
      const result = await watched.gw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_throw_alex" } });
      expect(text(result)).toMatch(/^Upstream error: .*no customer cust_throw_alex/);
    } finally {
      await watched.gw.close();
    }
  });

  it("tells the agent the call ran when its receipt cannot be issued after the result was decided on, so that it does not send the call again", async () => {
    const { fx, gw } = await gatewayWith({ redact: ["email"] });
    try {
      // a file where the salts directory goes: the withheld values cannot be stored, so no receipt is written
      writeFileSync(join(fx.receiptsDir, "salts"), "");
      await expect(gw.handleCall(lookup)).rejects.toThrow(/^the call ran, and its receipt could not be issued: /);
    } finally {
      await gw.close();
    }
  });
});

describe("the decision on the result beside rate limits", () => {
  it("reads the call's rate counts on the result too, and a call a limit refuses never reaches the upstream, so has no decision on its result; a replay reads both receipts", async () => {
    // a rule on the pace of calls, written without `context has rate`: the result is decided on the call's context, the
    // counts included, so the rule reads the same there and does not make the decision on the result an error
    const paced = `${FORBID_EMAIL}forbid(principal, action, resource) when { context.rate.agent.minute > 5 };\n`;
    // the result under a key, so that the replay can read it back
    const captureKey = randomBytes(32);
    process.env.RESULT_RATE_TEST_KEY = captureKey.toString("hex");
    const { fx, gw } = await gatewayWith({ redact: ["email"] }, paced, (cfg) => {
      cfg.rateLimits = { agent: { minute: 2 } };
      cfg.capture = { "customer.lookup": { args: { mode: "clear" }, result: { mode: "encrypted" } } };
      cfg.captureKeyEnv = "RESULT_RATE_TEST_KEY";
    });
    const results = [];
    try {
      for (let i = 0; i < 3; i++) results.push(await gw.handleCall(lookup));
    } finally {
      await gw.close();
      delete process.env.RESULT_RATE_TEST_KEY;
    }
    const bundles = results.map((r) => bundleOf(fx, r));
    const predicates = bundles.map(predicateOf);
    expect(predicates.map((p) => `${p.execution.status}/${p.resultPolicy?.outcome}`)).toEqual(["executed/redacted", "executed/redacted", "denied/undefined"]);
    expect(JSON.parse(text(results[0]!))).toEqual({ id: "cust_123", verified: true });
    expect(text(results[2]!)).toMatch(/^Denied by policy: rate limit rateLimits\.agent\.minute is 2: /);
    for (const bundle of bundles) {
      const v = verifyBundle(bundle, keysOf(fx));
      expect(v.ok, formatReport(v)).toBe(true);
    }
    // the replay gives the decision on the result the same counts, and skips the refused call as a gate before the policy
    const report = simulatePolicy(paced, predicates, { captureKey });
    expect(report).toMatchObject({ evaluated: 2, unchanged: 2, changes: [], complete: false });
    expect(report.skipped).toEqual([{ receiptId: predicates[2]!.receiptId, tool: "customer.lookup", reason: expect.stringMatching(/^non-policy gate: rate limit rateLimits\.agent\.minute is 2/) }]);
  });
});

describe("the decision on the result for a session opened with an access token", () => {
  it("reads the access token record as context.token, as the decision on the call does, and a replay reads it from the receipt", async () => {
    const audience = "https://tools.example/mcp";
    const as = await startIssuer(audience);
    // only the result can decide this rule, and it names the token's subject: one user's lookups are withheld
    const policy = `${POLICY}
forbid(principal, action == Action::"customer.lookup", resource)
when { context has result && context has token && context.token.subject == "user_789" };
`;
    const captureKey = randomBytes(32);
    process.env.RESULT_TOKEN_TEST_KEY = captureKey.toString("hex");
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "result-policy-token-")));
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    cfg.facts = [];
    cfg.resultPolicy = { "customer.lookup": {} };
    cfg.oauth = { issuer: as.issuer, audience };
    cfg.capture = { "customer.lookup": { args: { mode: "clear" }, result: { mode: "encrypted" } } };
    cfg.captureKeyEnv = "RESULT_TOKEN_TEST_KEY";
    writeFileSync(fx.configFile, JSON.stringify(cfg));
    writeFileSync(join(fx.dir, cfg.policyFile), policy);
    const host = await createGatewayHost(loadConfig(fx.configFile));
    const results = [];
    try {
      for (const sub of ["user_456", "user_789"]) results.push(await (await host.openToken(as.mint({ scope: "customer.lookup", claims: { sub } }))).handleCall(lookup));
      results.push(await host.open(JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8"))).handleCall(lookup));
    } finally {
      await host.close();
      await as.close();
      delete process.env.RESULT_TOKEN_TEST_KEY;
    }
    const bundles = results.map((r) => bundleOf(fx, r));
    const predicates = bundles.map(predicateOf);
    expect(predicates.map((p) => `${p.principal.id} ${p.policy?.decision} ${p.execution.status}/${p.resultPolicy?.outcome}`)).toEqual([
      "oauth:user_456 allow executed/delivered",
      "oauth:user_789 allow executed/withheld",
      "user_456 allow executed/delivered",
    ]);
    expect(predicates[1]!.resultPolicy).toMatchObject({ decision: "deny", reasons: ["policy2"], errors: [] });
    expect(text(results[1]!)).toMatch(/^Denied by policy: the call ran, and its result is withheld: policy2 /);
    for (const bundle of bundles) {
      const v = verifyBundle(bundle, keysOf(fx));
      expect(v.ok, formatReport(v)).toBe(true);
    }
    // the replay gives the decision on the result the token record from each receipt
    const report = simulatePolicy(policy, predicates, { captureKey });
    expect(report).toMatchObject({ evaluated: 3, unchanged: 3, changes: [], skipped: [] });
    const lenient = simulatePolicy(POLICY, predicates, { captureKey });
    expect(lenient.changes).toEqual([expect.objectContaining({ receiptId: predicates[1]!.receiptId, phase: "result", proposed: expect.objectContaining({ decision: "allow" }) })]);
  });
});

describe("a replay of the decision on the result, with the key that opens the receipts", () => {
  it("prints, in --json and in --out, the policy ids, what the agent got, and the names of removed fields, never a value the agent did not get", async () => {
    const captureKey = randomBytes(32).toString("hex");
    const before = process.env.RESULT_SIMULATE_KEY;
    process.env.RESULT_SIMULATE_KEY = captureKey;
    try {
      const { fx, gw } = await gatewayWith({ redact: ["email"] }, FORBID_EMAIL, (cfg) => {
        cfg.capture = { "customer.lookup": { args: { mode: "clear" }, result: { mode: "encrypted" } } };
        cfg.captureKeyEnv = "RESULT_SIMULATE_KEY";
      });
      try {
        expect(predicateOf(bundleOf(fx, await gw.handleCall(lookup))).resultPolicy?.outcome).toBe("redacted");
      } finally {
        await gw.close();
      }
      const cli = join(import.meta.dirname, "..", "src", "cli.ts");
      const replay = (policy: string, file: string) => {
        writeFileSync(join(fx.dir, file), policy);
        const out = join(fx.dir, `${file}.out.json`);
        const run = spawnSync(process.execPath, [cli, "policy", "simulate", "--policy", join(fx.dir, file), "--receipts", fx.receiptsDir, "--issuer-key", fx.gatewayPub, "--principal-key", fx.principalPub, "--capture-key-env", "RESULT_SIMULATE_KEY", "--json", "--out", out], { encoding: "utf8" });
        expect(run.status, run.stderr).toBe(0);
        return { stdout: run.stdout, file: readFileSync(out, "utf8"), report: JSON.parse(run.stdout) as ReturnType<typeof simulatePolicy> };
      };
      // the policy that allows the whole result: the recorded decision carries the removed email, which the key opens
      const allows = replay(POLICY, "allows.cedar");
      expect(allows.report.changes).toMatchObject([{ phase: "result", previous: { decision: "deny" }, proposed: { decision: "allow" }, outcome: "redacted", redacted: ["email"] }]);
      // a Rego policy whose deny message quotes the result: the agent is told it could not be decided, and so is the reader
      const quotes = replay(`package agentcustody

allow if input.action == "customer.lookup"

deny contains msg if {
  input.action == "customer.lookup"
  msg := sprintf("the result says %v", [input.context.result.value])
}
`, "quotes.rego");
      expect(quotes.report.changes).toMatchObject([{ phase: "redacted result", previous: { decision: "allow" }, proposed: { decision: "deny" } }]);
      for (const { stdout, file } of [allows, quotes]) {
        for (const text of [stdout, file]) {
          expect(text).not.toContain(EMAIL);
          expect(text).not.toContain("the result says");
        }
      }
    } finally {
      if (before === undefined) delete process.env.RESULT_SIMULATE_KEY;
      else process.env.RESULT_SIMULATE_KEY = before;
    }
  });
});

describe("a result whose JSON reads one way to the policy and another to the agent", () => {
  // JSON.parse keeps the last of two equal keys, and rounds a number past what a double holds: the policy would read one
  // value while the agent, which gets the text, reads another. The gateway counts such text as unreadable, and so as a
  // deny. A number written another way with the same value is not such a difference: the aim is the same value, not
  // the same text.
  const ambiguous: [string, string][] = [
    // the policy would read the email as "redacted", and the agent would get both
    ["a key twice", '{"id":"cust_1","email":"alex@example.com","email":"redacted"}'],
    // the policy would read the id as 9007199254740992, and a redaction would hand the agent that id
    ["an integer above 2^53", '{"id":9007199254740993,"email":"alex@example.com"}'],
  ];

  it("is unreadable, in any object of the result, nested or in a list, and only when JSON.parse would change a value", () => {
    for (const [what, body] of ambiguous) expect(resultInput({ content: [{ type: "text", text: body }] }), what).toHaveProperty("error");
    // a number that is not finite once read, or above 2^53 - 1 in magnitude, integer or not, whose integer part may be rounded
    expect(resultInput({ content: [{ type: "text", text: '{"limit":1e400}' }] })).toMatchObject({ error: expect.stringMatching(/number 1e400, which is not finite/) });
    expect(resultInput({ content: [{ type: "text", text: '{"id":9007199254740993}' }] })).toMatchObject({ error: expect.stringMatching(/number 9007199254740993, which is above 2\^53 - 1/) });
    for (const n of ["9007199254740992", "-9007199254740992", "9.5e15", "9007199254740991.5", "1e21", "-1e400"]) expect(resultInput({ content: [{ type: "text", text: `[${n}]` }] }), n).toHaveProperty("error");
    // a non-zero number that reads as 0: a rule such as value > 0 would answer otherwise than the text
    expect(resultInput({ content: [{ type: "text", text: '{"balance":1e-400}' }] })).toMatchObject({ error: expect.stringMatching(/number 1e-400, which reads as 0/) });
    expect(resultInput({ content: [{ type: "text", text: "[-1e-400]" }] })).toMatchObject({ error: expect.stringMatching(/number -1e-400, which reads as 0/) });
    expect(resultInput({ content: [{ type: "text", text: "[0,0.0,-0,0e5,0.000e-400,5e-324]" }] })).toEqual({ isError: false, value: [0, 0, -0, 0, 0, 5e-324] });
    expect(resultInput({ content: [{ type: "text", text: '{"a":{"b":1,"b":2}}' }] })).toHaveProperty("error");
    expect(resultInput({ content: [{ type: "text", text: '{"a":[{"b":1},{"b":1,"b":2}]}' }] })).toHaveProperty("error");
    // the same value written another way reads the same to the policy and the agent
    expect(resultInput({ content: [{ type: "text", text: '{"price":12.50,"n":[1.0,1e2,-0,1E+2,0.5e1]}' }] })).toEqual({ isError: false, value: { price: 12.5, n: [1, 100, -0, 100, 5] } });
    expect(resultInput({ content: [{ type: "text", text: '[9007199254740991,-9007199254740991]' }] })).toEqual({ isError: false, value: [Number.MAX_SAFE_INTEGER, -Number.MAX_SAFE_INTEGER] });
    // equal keys in different objects, and a key that is also a value, are fine
    expect(resultInput({ content: [{ type: "text", text: '{"a":{"b":1},"c":{"b":"b"},"b":[-0.5,1e+15,12,"1.0"]}' }] })).toEqual({ isError: false, value: { a: { b: 1 }, c: { b: "b" }, b: [-0.5, 1e15, 12, "1.0"] } });
    expect(resultInput({ content: [{ type: "text", text: ' { "a\\"b" : "x\\\\" , "a\\u0022b2" : 2 } ' }] })).toHaveProperty("value");
    // escapes are compared as JSON.parse reads them: "\u0061" is "a"
    expect(resultInput({ content: [{ type: "text", text: '{"a":1,"\\u0061":2}' }] })).toHaveProperty("error");
    // text that is not JSON is read as text, as before
    expect(resultInput({ content: [{ type: "text", text: '{"a":1,"a":2' }] })).toEqual({ isError: false, value: '{"a":1,"a":2' });
  });

  for (const [what, body] of ambiguous) {
    it(`withholds it, with ${what}, both where the policy would allow the result and where it would redact it`, async () => {
      // a REST upstream hands on the API's text as it is
      const api = createServer((_req, res) => res.writeHead(200, { "content-type": "application/json" }).end(body));
      await new Promise<void>((done) => api.listen(0, "127.0.0.1", done));
      try {
        const outcomes: string[] = [];
        for (const [rule, policy] of [[{}, POLICY], [{ redact: ["email"] }, FORBID_EMAIL]] as const) {
          const { fx, gw } = await gatewayWith(rule, policy, (cfg) => {
            cfg.upstream = { rest: { baseUrl: `http://127.0.0.1:${(api.address() as { port: number }).port}`, tools: [{ name: "customer.lookup", method: "GET", path: "/customers/{customer_id}", inputSchema: { type: "object", properties: { customer_id: { type: "string" } }, required: ["customer_id"] } }] } };
          });
          try {
            const result = await gw.handleCall(lookup);
            expect(result.isError).toBe(true);
            expect(text(result)).toMatch(/^Denied by policy: the call ran, and its result is withheld: the policy could not decide on the result \(receipt /);
            const bundle = bundleOf(fx, result);
            const p = predicateOf(bundle);
            outcomes.push(`${p.resultPolicy?.decision}/${p.resultPolicy?.outcome}`);
            expect(isCommitment(p.resultPolicy?.errors)).toBe(true);
            expect(onDisk(fx)).not.toContain(EMAIL);
            const v = verifyBundle(bundle, keysOf(fx));
            expect(v.ok, formatReport(v)).toBe(true);
          } finally {
            await gw.close();
          }
        }
        expect(outcomes).toEqual(["deny/withheld", "deny/withheld"]);
      } finally {
        api.close();
      }
    });
  }

  it("delivers a result with a float Cedar cannot read once redact removes it: 12.50 is readable, Cedar denies the float, and the redact path runs", async () => {
    const api = createServer((_req, res) => res.writeHead(200, { "content-type": "application/json" }).end('{"id":"cust_1","price":12.50,"verified":true}'));
    await new Promise<void>((done) => api.listen(0, "127.0.0.1", done));
    try {
      const { fx, gw } = await gatewayWith({ redact: ["price"] }, POLICY, (cfg) => {
        cfg.upstream = { rest: { baseUrl: `http://127.0.0.1:${(api.address() as { port: number }).port}`, tools: [{ name: "customer.lookup", method: "GET", path: "/customers/{customer_id}", inputSchema: { type: "object", properties: { customer_id: { type: "string" } }, required: ["customer_id"] } }] } };
      });
      try {
        const result = await gw.handleCall(lookup);
        expect(result.isError).toBeFalsy();
        expect(JSON.parse(text(result))).toEqual({ id: "cust_1", verified: true });
        const bundle = bundleOf(fx, result);
        const p = predicateOf(bundle);
        // the first decision denied: the float is an error under Cedar, which is a deny, and the error is committed
        expect(p.resultPolicy).toMatchObject({ decision: "deny", outcome: "redacted", redaction: { decision: "allow" } });
        expect(isCommitment(p.resultPolicy!.errors)).toBe(true);
        expect(Object.keys(p.resultPolicy!.redaction!.fields)).toEqual(["price"]);
        const v = verifyBundle(bundle, keysOf(fx));
        expect(v.ok, formatReport(v)).toBe(true);
      } finally {
        await gw.close();
      }
    } finally {
      api.close();
    }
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
