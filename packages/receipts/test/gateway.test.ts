import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { loadConfig } from "../src/config.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { createGateway, RECEIPT_META_KEY, type Gateway } from "../src/gateway.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { formatReport, verifyBundle, type VerifyOptions } from "../src/verify.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";

// Cedar marks partial evaluation as experimental. A test that sets `partial.answer` answers for it; otherwise Cedar does.
const partial = vi.hoisted(() => ({ answer: undefined as undefined | (() => unknown) }));
vi.mock("@cedar-policy/cedar-wasm/nodejs", async (importOriginal) => {
  const cedar = await importOriginal<typeof import("@cedar-policy/cedar-wasm/nodejs")>();
  const isAuthorizedPartial = (call: Parameters<typeof cedar.isAuthorizedPartial>[0]) => (partial.answer ? partial.answer() : cedar.isAuthorizedPartial(call)) as ReturnType<typeof cedar.isAuthorizedPartial>;
  return { ...cedar, isAuthorizedPartial, default: { ...cedar, isAuthorizedPartial } };
});

let fx: Fixture;
let gw: Gateway;
let opts: VerifyOptions;

const decode = (b: ReceiptBundle) => JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement;
const bundleFor = (id: string) => JSON.parse(readFileSync(join(fx.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle;
const failing = (r: ReturnType<typeof verifyBundle>) => r.checks.filter((c) => !c.ok).map((c) => c.name);

beforeAll(async () => {
  fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-")));
  gw = await createGateway(loadConfig(fx.configFile));
  opts = { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], logFile: fx.logFile };
}, 30_000);
afterAll(async () => gw?.close());

describe("gateway", () => {
  it("an optional fact lookup whose call argument is absent is skipped, and a required one denies", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-optional-"));
    const f = buildFixture(dir);
    const cfg = JSON.parse(readFileSync(f.configFile, "utf8"));
    cfg.facts = [
      { name: "maybe", tool: "customer.lookup", args: { customer_id: "$args.related_customer" }, forTools: ["customer.lookup"], optional: true },
      { name: "must", tool: "customer.lookup", args: { customer_id: "$args.other" }, forTools: ["stripe.refund"] },
    ];
    writeFileSync(f.configFile, JSON.stringify(cfg));
    const g = await createGateway(loadConfig(f.configFile));
    try {
      const ok = await g.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
      expect(ok.isError).toBeFalsy();
      expect(decode(JSON.parse(readFileSync(join(f.receiptsDir, `${String(ok._meta?.[RECEIPT_META_KEY])}.json`), "utf8"))).predicate.facts).toEqual({ argsFindings: expect.objectContaining({ provenance: "observed", value: expect.objectContaining({ complete: true, kinds: [] }) }) });
      const denied = await g.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 1 } });
      expect(denied.isError).toBe(true);
      expect((denied.content[0] as any).text).toMatch(/needs call argument "other"/);
    } finally {
      await g.close();
    }
  });

  it("several upstreams behind one grant: tools are routed by owner, and two upstreams offering the same tool is refused at startup", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-multi-"));
    const f = buildFixture(dir);
    const cfg = JSON.parse(readFileSync(f.configFile, "utf8"));
    const stripe = cfg.upstream;
    delete cfg.upstream;
    cfg.upstreams = [{ name: "stripe", ...stripe }, { name: "stripe-again", ...stripe }];
    writeFileSync(f.configFile, JSON.stringify(cfg));
    await expect(createGateway(loadConfig(f.configFile))).rejects.toThrow(/offered by both upstream "stripe" and upstream "stripe-again"/);
    cfg.upstreams = [{ name: "stripe", ...stripe }, { name: "echo", command: process.execPath, args: ["--import", "tsx", resolve(import.meta.dirname, "..", "scripts", "fake-echo.ts")] }];
    writeFileSync(f.configFile, JSON.stringify(cfg));
    const g = await createGateway(loadConfig(f.configFile));
    try {
      expect((await g.listTools()).map((t) => t.name).sort()).toEqual(["customer.lookup", "stripe.refund"]);
      const r = await g.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
      expect(r.isError).toBeFalsy();
      expect(decode(JSON.parse(readFileSync(join(f.receiptsDir, `${String(r._meta?.[RECEIPT_META_KEY])}.json`), "utf8"))).predicate.tool).toEqual({ name: "customer.lookup", provenance: "observed", upstream: "stripe" });
    } finally {
      await g.close();
    }
  });

  it("only advertises tools inside the delegated scope", async () => {
    expect((await gw.listTools()).map((t) => t.name).sort()).toEqual(["customer.lookup", "stripe.refund"]);
  });

  it("lists only the tools that the policy could allow: a tool whose only permit names another agent is hidden, and a tool with a permit that some arguments meet stays", async () => {
    const f = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-listing-")));
    writeFileSync(join(f.dir, "policy.cedar"), `permit(principal == Agent::"billing-agent", action == Action::"customer.lookup", resource);
permit(principal, action == Action::"stripe.refund", resource) when { context.grant.principal == "user_456" && context.args.amount <= 100000 && context.facts has customer && context.facts.customer.verified == true };
`);
    const g = await createGateway(loadConfig(f.configFile));
    try {
      expect((await g.listTools()).map((t) => t.name)).toEqual(["stripe.refund"]);
      // a listing is not a decision on a call, so it gets no receipt
      expect(readdirSync(f.receiptsDir)).toEqual([]);
      expect(existsSync(f.logFile)).toBe(false);
      // the hidden tool is one that every call is denied, and the listed one has calls that are allowed
      const lookup = await g.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
      expect((lookup.content[0] as { text: string }).text).toMatch(/^Denied by policy/);
      expect((await g.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 5000 } })).isError).toBeFalsy();
    } finally {
      await g.close();
    }
  });

  it("lists a tool when Cedar's partial answer is not one it expects, and hides it only on an answer that every call is denied", async () => {
    const all = ["customer.lookup", "stripe.refund"];
    const answers: [string, () => unknown, string[]][] = [
      ["a throw", () => { throw new Error("wasm trap"); }, all],
      ["a failure that the policy's parse does not explain", () => ({ type: "failure", errors: [{ message: "unexpected" }], warnings: [] }), all],
      ["another type", () => ({ type: "partial" }), all],
      ["no response", () => ({ type: "residuals" }), all],
      ["no errored list", () => ({ type: "residuals", response: { decision: null } }), all],
      ["a deny", () => ({ type: "residuals", response: { decision: "deny", errored: [] } }), []],
      ["a deny without an errored list", () => ({ type: "residuals", response: { decision: "deny" } }), []],
      ["an allow beside a rule that always fails to evaluate", () => ({ type: "residuals", response: { decision: "allow", errored: ["policy1"] } }), []],
    ];
    try {
      for (const [what, answer, listed] of answers) {
        partial.answer = answer;
        expect((await gw.listTools()).map((t) => t.name).sort(), what).toEqual(listed);
      }
    } finally {
      partial.answer = undefined;
    }
  });

  it("executes an in-policy refund and produces a fully verifiable receipt", async () => {
    const r = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 50000 }, _meta: { "agent-custody/model": "m1" } });
    expect(r.isError).toBeFalsy();
    const bundle = bundleFor(String(r._meta?.[RECEIPT_META_KEY]));
    const st = decode(bundle);
    expect(st.predicate.execution.status).toBe("executed");
    expect(st.predicate.facts.customer?.value).toMatchObject({ id: "cust_123", verified: true });
    expect(st.predicate.facts.customer?.provenance).toBe("observed");
    expect(st.predicate.request.provenance).toBe("claimed");
    expect(st.predicate.model).toEqual({ id: "m1", provenance: "claimed" });
    expect(st.predicate.issuer.kind).toBe("gateway");
    expect(st.predicate.consumed).toEqual({ factIds: [], provenance: "observed" });
    expect((st.predicate.execution as any).upstream?.envelope?.payloadType).toBe("application/vnd.agent-custody.upstream+json");
    const attested = verifyBundle(bundle, { ...opts, upstreamKeys: [loadPublicKey(fx.upstreamPub)] });
    expect(attested.checks.find((c) => c.name === "upstream signature (upstream key)")?.ok).toBe(true);
    expect(formatReport(attested)).toMatch(/execution\s+attested\s+executed \(signed by upstream/);
    const wrongKey = verifyBundle(bundle, { ...opts, upstreamKeys: [loadPublicKey(fx.principalPub)] });
    expect(wrongKey.checks.find((c) => c.name === "upstream signature (upstream key)")?.ok).toBe(false);
    expect(formatReport(verifyBundle(bundle, opts))).toMatch(/carries an upstream signature/);
    const v = verifyBundle(bundle, opts);
    expect(failing(v)).toEqual([]);
    expect(v.checks.length).toBeGreaterThanOrEqual(12);
  });

  it("denies an over-limit refund but still issues a verifiable denial receipt", async () => {
    const r = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 500000 } });
    expect(r.isError).toBe(true);
    const bundle = bundleFor(String(r._meta?.[RECEIPT_META_KEY]));
    expect(decode(bundle).predicate.execution.status).toBe("denied");
    expect(failing(verifyBundle(bundle, opts))).toEqual([]);
  });

  it("denies a refund to an unverified customer using the gateway's own lookup, not the agent's word", async () => {
    const r = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_999", amount: 100, verified: true } });
    expect(r.isError).toBe(true);
    const st = decode(bundleFor(String(r._meta?.[RECEIPT_META_KEY])));
    expect(st.predicate.facts.customer?.value).toMatchObject({ verified: false });
    expect(st.predicate.policy?.decision).toBe("deny");
  });

  it("denies a tool outside the delegated scope before consulting policy", async () => {
    const r = await gw.handleCall({ name: "stripe.payout", arguments: { amount: 100 } });
    expect(r.isError).toBe(true);
    const st = decode(bundleFor(String(r._meta?.[RECEIPT_META_KEY])));
    expect((st.predicate.policy?.errors as string[])[0]).toMatch(/not in the delegation scopes/);
    expect(st.predicate.facts).toEqual({});
  });

  it("denies when the fact lookup itself fails, and records why", async () => {
    const r = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_404", amount: 100 } });
    expect(r.isError).toBe(true);
    const st = decode(bundleFor(String(r._meta?.[RECEIPT_META_KEY])));
    expect(st.predicate.execution.status).toBe("denied");
    expect((st.predicate.policy?.errors as string[])[0]).toMatch(/no such customer/);
  });

  it("verification fails on a tampered receipt and on a substituted log", async () => {
    const r = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 1000 } });
    const bundle = bundleFor(String(r._meta?.[RECEIPT_META_KEY]));

    const st = decode(bundle);
    st.predicate.request.args.amount = 1;
    const tampered = { ...bundle, envelope: { ...bundle.envelope, payload: Buffer.from(JSON.stringify(st)).toString("base64") } };
    expect(failing(verifyBundle(tampered, opts))).toEqual(["receipt signature (issuer key)"]);

    const otherLog = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-other-"))).logFile;
    const other = await createGateway(loadConfig(join(otherLog, "..", "gateway.json")));
    await other.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
    await other.close();
    expect(failing(verifyBundle(bundle, { ...opts, logFile: otherLog }))).toEqual(["log file root matches tree head"]);
  }, 30_000);
});

describe("pre-commit authorization for consequential tools", () => {
  const withheldLog = (inner: import("../src/log-sink.ts").LogSink, refuseAuthorizations: boolean): import("../src/log-sink.ts").LogSink => ({
    kind: inner.kind,
    where: inner.where,
    async append(leaf) {
      const st = JSON.parse(Buffer.from((JSON.parse(leaf) as { payload: string }).payload, "base64").toString()) as { predicateType: string };
      if (refuseAuthorizations && st.predicateType.includes("/authorization/")) throw new Error("log is read-only for this tenant");
      return inner.append(leaf);
    },
  });

  it("commits a signed authorization to the log before forwarding, embeds it in the receipt, and the verifier proves the order", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-precommit-"));
    const f = buildFixture(dir);
    const cfg = JSON.parse(readFileSync(f.configFile, "utf8"));
    cfg.precommit = ["stripe.refund"];
    writeFileSync(f.configFile, JSON.stringify(cfg));
    const g = await createGateway(loadConfig(f.configFile));
    try {
      const res = await g.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
      expect(res.isError).toBeFalsy();
      const id = String(res._meta?.[RECEIPT_META_KEY]);
      const bundle = JSON.parse(readFileSync(join(f.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle;
      const p = decode(bundle).predicate;
      expect(p.execution.status).toBe("executed");
      expect(p.authorization).toBeDefined();
      // the authorization is its own file too, for the case where the process dies between forwarding and the receipt
      const onDisk = JSON.parse(readFileSync(join(f.receiptsDir, `${id}.authorization.json`), "utf8"));
      expect(onDisk.envelope).toEqual(p.authorization!.envelope);
      // it precedes the receipt in the log: the lookup leaf, then the authorization, then the receipt
      expect(p.authorization!.inclusion.leafIndex).toBeLessThan(bundle.inclusion.leafIndex);
      const o = { issuerKeys: [loadPublicKey(f.gatewayPub)], principalKeys: [loadPublicKey(f.principalPub)], logFile: f.logFile };
      const r = verifyBundle(bundle, o);
      expect(failing(r)).toEqual([]);
      expect(r.checks.map((c) => c.name)).toEqual(expect.arrayContaining(["authorization signature (issuer key)", "authorization names this call", "authorization tree head signature", "authorization log inclusion proof", "authorization logged before execution"]));
      expect(formatReport(r)).toMatch(/authorization\s+observed\s+committed to the log as leaf \d+, before the call was forwarded/);
      // a lookup is not consequential: its receipt carries no authorization
      const look = await g.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
      expect(decode(JSON.parse(readFileSync(join(f.receiptsDir, `${String(look._meta?.[RECEIPT_META_KEY])}.json`), "utf8"))).predicate.authorization).toBeUndefined();
      // an authorization spliced from another receipt fails the binding check
      const other = await g.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2600 } });
      const otherBundle = JSON.parse(readFileSync(join(f.receiptsDir, `${String(other._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
      const st = decode(otherBundle);
      st.predicate.authorization = p.authorization;
      const { dsseSign, loadPrivateKey } = await import("../src/crypto.ts");
      const { RECEIPT_TYPE } = await import("../src/receipt.ts");
      const spliced = { ...otherBundle, envelope: dsseSign(RECEIPT_TYPE, st, loadPrivateKey(join(dir, "keys", "gateway.key"))) };
      // re-signing also changes the leaf, so the receipt's own inclusion fails, as it does for every resigned vector
      expect(failing(verifyBundle(spliced, o))).toEqual(["authorization names this call", "log inclusion proof"]);
    } finally {
      await g.close();
    }
  });

  it("when the log will not commit the authorization, the call is withheld: nothing is forwarded and the receipt says so", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-withheld-"));
    const f = buildFixture(dir);
    const cfg = JSON.parse(readFileSync(f.configFile, "utf8"));
    cfg.precommit = ["*"];
    writeFileSync(f.configFile, JSON.stringify(cfg));
    const { fileLog } = await import("../src/log-sink.ts");
    const { loadPrivateKey } = await import("../src/crypto.ts");
    const g = await createGateway(loadConfig(f.configFile), { log: withheldLog(fileLog(f.logFile, loadPrivateKey(join(dir, "keys", "gateway.key"))), true) });
    try {
      const res = await g.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
      expect(res.isError).toBe(true);
      expect((res.content[0] as any).text).toMatch(/Not executed: the log did not commit the authorization, so the call was not forwarded: log is read-only/);
      const bundle = JSON.parse(readFileSync(join(f.receiptsDir, `${String(res._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
      const p = decode(bundle).predicate;
      expect(p.policy?.decision).toBe("allow");
      expect(p.execution.status).toBe("withheld");
      expect(p.authorization).toBeUndefined();
      const r = verifyBundle(bundle, { issuerKeys: [loadPublicKey(f.gatewayPub)], principalKeys: [loadPublicKey(f.principalPub)], logFile: f.logFile });
      expect(failing(r)).toEqual([]);
      expect(formatReport(r)).toMatch(/authorization\s+observed\s+the log would not commit it; the call was not forwarded/);
      expect(formatReport(r)).toMatch(/execution\s+observed\s+withheld/);
    } finally {
      await g.close();
    }
  });
});
