// An AuthZEN service decides each call. The gateway asks it about the agent and its principal, the tool, and the
// context a Cedar policy reads; it allows a call only on a well-formed answer whose decision is true, and the receipt
// records the service, its answer, and the digest of the request. A service that signs its answer makes the decision
// attested, and a reader holding its key checks the signature again, against the request rebuilt from the call that
// the receipt records.
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { authzenDigest, checkAuthzenAnswer, signAuthzenAnswer, type AuthzenEvidence } from "../src/authzen.ts";
import { pathKey, restorePaths } from "../src/capture.ts";
import { checkConfig } from "../src/check.ts";
import { GatewayConfigSchema, loadConfig } from "../src/config.ts";
import { digestOf, dsseSign, generateKeyPair, loadPrivateKey, loadPublicKey, publicKeyToPem, writeKeyPair, type KeyPair, type PublicKeyRef } from "../src/crypto.ts";
import { createDelegation, delegateFrom } from "../src/delegation.ts";
import { createGateway, createGatewayHost, RECEIPT_META_KEY } from "../src/gateway.ts";
import { RECEIPT_TYPE, type ReceiptBundle, type ReceiptPredicate, type ReceiptStatement } from "../src/receipt.ts";
import { UPSTREAM_TYPE } from "../src/upstream.ts";
import { formatReport, verifyBundle } from "../src/verify.ts";
import { startAuthzen, type AuthzenStub } from "../scripts/fake-authzen.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";
import { startIssuer } from "../scripts/oauth-issuer.ts";

const refund = (amount = 5000, customer_id = "cust_123") => ({ name: "stripe.refund", arguments: { customer_id, amount } });
const quietly = async <T>(fn: () => Promise<T> | T): Promise<T> => {
  const error = console.error;
  console.error = () => {};
  try {
    return await fn();
  } finally {
    console.error = error;
  }
};
const stubs: AuthzenStub[] = [];
afterAll(async () => {
  for (const s of stubs) await s.close();
});
const service = async (opts: Parameters<typeof startAuthzen>[0] = {}) => {
  const s = await startAuthzen(opts);
  stubs.push(s);
  return s;
};

/** The gateway fixture, with its Cedar file replaced by an AuthZEN service; a `keyFile` is relative to the fixture. */
function fixture(authzen: Record<string, unknown>, edit: (cfg: Record<string, unknown>) => void = () => {}): Fixture {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "authzen-")));
  const cfg = JSON.parse(readFileSync(fx.configFile, "utf8")) as Record<string, unknown>;
  delete cfg.policyFile;
  cfg.authzen = authzen;
  edit(cfg);
  writeFileSync(fx.configFile, JSON.stringify(cfg, null, 2));
  return fx;
}
/** A signing key for the service, in the fixture's key directory. */
const serviceKey = (fx: Fixture, name = "authzen"): { key: KeyPair; pub: PublicKeyRef; pubFile: string } => {
  const files = writeKeyPair(generateKeyPair(), join(fx.dir, "keys"), name);
  return { key: loadPrivateKey(files.keyFile), pub: loadPublicKey(files.pubFile), pubFile: files.pubFile };
};
const bundleOf = (fx: Fixture, result: { _meta?: Record<string, unknown> }) => JSON.parse(readFileSync(join(fx.receiptsDir, `${String(result._meta![RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
const predicateOf = (b: ReceiptBundle) => (JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
const evidenceOf = (p: ReceiptPredicate) => p.policy!.authzen as AuthzenEvidence;
const verify = (fx: Fixture, b: ReceiptBundle, policyKeys?: PublicKeyRef[]) =>
  verifyBundle(b, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], logFile: fx.logFile, ...(policyKeys ? { policyKeys } : {}) });
const failing = (v: ReturnType<typeof verifyBundle>) => v.checks.filter((c) => !c.ok).map((c) => c.name);
const policyCheck = (v: ReturnType<typeof verifyBundle>) => v.checks.find((c) => c.name === "policy signature (policy key)");
/** the receipt with its statement edited and signed again by the issuer, as a dishonest or broken issuer could */
const resigned = (fx: Fixture, b: ReceiptBundle, edit: (p: ReceiptPredicate, st: ReceiptStatement) => void): ReceiptBundle => {
  const st = JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement;
  edit(st.predicate, st);
  return { ...b, envelope: dsseSign(RECEIPT_TYPE, st, loadPrivateKey(join(fx.dir, "keys", "gateway.key"))) };
};

describe("a gateway that asks an AuthZEN service", () => {
  it("allows and denies by the service's answer; the receipt records the service, its answer, and the digest of the request as sent", async () => {
    const svc = await service();
    const fx = fixture({ url: svc.url });
    const gw = await quietly(() => createGateway(loadConfig(fx.configFile)));
    try {
      const allowed = await gw.handleCall(refund());
      expect(allowed.isError).toBeFalsy();
      const b = bundleOf(fx, allowed);
      const p = predicateOf(b);
      const sent = svc.seen.at(-1)!;
      expect(p.execution.status).toBe("executed");
      expect(p.policy).toEqual({ decision: "allow", reasons: ["authzen"], errors: [], policyDigest: authzenDigest(svc.url), provenance: "observed", authzen: { url: svc.url, requestDigest: sent.digest, answer: { decision: true } } });
      // the subject is the agent with its principal, the action and the resource the tool, the context what Cedar reads
      expect(sent.body).toEqual({
        subject: { type: "agent", id: "support-agent", properties: { principal: "user_456" } },
        action: { name: "stripe.refund" },
        resource: { type: "tool", id: "stripe.refund" },
        context: { args: { customer_id: "cust_123", amount: 5000 }, facts: { argsFindings: expect.objectContaining({ complete: true, kinds: [] }), customer: expect.objectContaining({ id: "cust_123", verified: true }) }, grant: expect.objectContaining({ principal: "user_456", scopes: ["customer.lookup", "stripe.refund"] }) },
      });
      expect(sent.headers).toMatchObject({ "content-type": "application/json", "x-request-id": p.receiptId });
      expect(sent.headers).not.toHaveProperty("authorization");
      expect(verify(fx, b).ok, formatReport(verify(fx, b))).toBe(true);

      const denied = await quietly(() => gw.handleCall(refund(500000)));
      expect(denied.isError).toBe(true);
      expect(JSON.stringify(denied.content)).toContain("Denied by policy: authzen");
      const db = bundleOf(fx, denied);
      const d = predicateOf(db);
      expect(d.execution).toMatchObject({ status: "denied", reason: "authzen" });
      expect(d.policy).toMatchObject({ decision: "deny", reasons: ["authzen"], errors: [], provenance: "observed" });
      expect(evidenceOf(d)).toEqual({ url: svc.url, requestDigest: svc.seen.at(-1)!.digest, answer: { decision: false, context: { reason_admin: { en: "stripe.refund for cust_123 is not permitted" } } } });
      expect(verify(fx, db).ok, formatReport(verify(fx, db))).toBe(true);
    } finally {
      await gw.close();
    }
  });

  it("denies when the service fails, is slow, redirects, cannot be reached, or answers outside the API: no answer is never an allow", async () => {
    const svc = await service({ slowMs: 300 });
    const fx = fixture({ url: svc.url, timeoutMs: 100 });
    const gw = await quietly(() => createGateway(loadConfig(fx.configFile)));
    try {
      for (const [mode, error] of [
        ["error", /^authzen: the service answered 500$/],
        ["slow", /^authzen: the service did not answer: .*(abort|timeout|timed out)/i],
        ["redirect", /^authzen: the service answered a redirect \(307\); the gateway does not follow it$/],
        // an allow sent with any status but 200 is not the API's answer
        ["accepted", /^authzen: the service answered 202$/],
        ["malformed", /^authzen: the answer's decision is not a boolean$/],
        ["large", /^authzen: the answer is larger than 65536 bytes$/],
        ["notjson", /^authzen: the answer is not JSON$/],
        // written into the receipt as canonical JSON, a deep enough answer would overflow the stack
        ["deep", /^authzen: the answer nests more than 32 levels deep$/],
      ] as const) {
        svc.mode = mode;
        const result = await quietly(() => gw.handleCall(refund()));
        expect(result.isError, mode).toBe(true);
        const b = bundleOf(fx, result);
        const p = predicateOf(b);
        expect(p.execution.status, mode).toBe("denied");
        expect(p.policy, mode).toMatchObject({ decision: "deny", reasons: [], policyDigest: authzenDigest(svc.url), provenance: "observed" });
        expect((p.policy!.errors as string[])[0], mode).toMatch(error);
        // the request went out and is recorded; no answer is
        expect(evidenceOf(p), mode).toEqual({ url: svc.url, requestDigest: svc.seen.at(-1)!.digest });
        expect(verify(fx, b).ok, `${mode}: ${formatReport(verify(fx, b))}`).toBe(true);
      }
      svc.mode = "answer";
      expect(predicateOf(bundleOf(fx, await gw.handleCall(refund()))).policy!.decision).toBe("allow");
    } finally {
      await gw.close();
    }
    // nothing listens at the endpoint any more: the connection is refused
    const gone = await startAuthzen();
    await gone.close();
    const fx2 = fixture({ url: gone.url });
    const gw2 = await quietly(() => createGateway(loadConfig(fx2.configFile)));
    try {
      const b = bundleOf(fx2, await quietly(() => gw2.handleCall(refund())));
      const p = predicateOf(b);
      expect(p.execution.status).toBe("denied");
      expect(p.policy).toMatchObject({ decision: "deny", reasons: [], provenance: "observed" });
      expect((p.policy!.errors as string[])[0]).toMatch(/^authzen: the service did not answer: /);
      expect(evidenceOf(p)).toEqual({ url: gone.url, requestDigest: expect.stringMatching(/^[0-9a-f]{64}$/) });
      expect(verify(fx2, b).ok, formatReport(verify(fx2, b))).toBe(true);
    } finally {
      await gw2.close();
    }
  });

  it("refuses an answer that is not a JSON object with a boolean decision and, with a key, one not signed for this request, receipt, and tool", () => {
    const expected = { receiptId: "r-1", tool: "stripe.refund", requestDigest: "a".repeat(64) };
    for (const body of [null, [], "allow", 1, {}, { decision: "true" }, { decision: 1 }, { decision: true, context: [] }, { decision: true, context: "ok" }]) {
      expect(typeof checkAuthzenAnswer(body, undefined, expected), JSON.stringify(body)).toBe("string");
    }
    // an answer is written into the receipt as canonical JSON, which a deep enough answer would overflow
    expect(checkAuthzenAnswer(JSON.parse(`{"decision":true,"context":{"x":${"[".repeat(30000)}${"]".repeat(30000)}}}`), undefined, expected)).toBe("the answer nests more than 32 levels deep");
    expect(checkAuthzenAnswer({ decision: true, context: { obligations: [{ id: "log", properties: { level: { value: 1 } } }] } }, undefined, expected)).toHaveProperty("answer");
    // unknown members are kept, as the API asks a client to ignore them rather than refuse them; a signature member is not
    expect(checkAuthzenAnswer({ decision: false, context: { id: "7" }, extra: 1, signature: "x" }, undefined, expected)).toEqual({ answer: { decision: false, context: { id: "7" }, extra: 1 } });

    const key = generateKeyPair();
    const other = generateKeyPair();
    const answer = { decision: true };
    const signed = (k: KeyPair, a = answer, e = expected) => ({ ...answer, signature: signAuthzenAnswer(a, k, e.receiptId, e.tool, e.requestDigest) });
    expect(checkAuthzenAnswer(signed(key), key, expected)).toEqual({ answer, attestation: signed(key).signature });
    expect(checkAuthzenAnswer(answer, key, expected)).toMatch(/is not signed/);
    for (const signature of [null, "x", [], {}, { payloadType: UPSTREAM_TYPE, payload: 1, signatures: "none" }]) expect(checkAuthzenAnswer({ ...answer, signature }, key, expected), JSON.stringify(signature)).toMatch(/signature does not hold/);
    expect(checkAuthzenAnswer(signed(other), key, expected)).toMatch(/signature does not hold/);
    expect(checkAuthzenAnswer(signed(key, answer, { ...expected, receiptId: "r-2" }), key, expected)).toMatch(/signed for a different receipt/);
    expect(checkAuthzenAnswer(signed(key, answer, { ...expected, tool: "stripe.payout" }), key, expected)).toMatch(/signed for tool stripe\.payout/);
    // the same answer to another request, or another answer to this one
    expect(checkAuthzenAnswer(signed(key, answer, { ...expected, requestDigest: "b".repeat(64) }), key, expected)).toMatch(/signed content differs/);
    expect(checkAuthzenAnswer({ ...signed(key), decision: false }, key, expected)).toMatch(/signed content differs/);
    // a field beside the attestation: the receipt could not carry it in clear as the service's signature
    expect(checkAuthzenAnswer({ ...answer, signature: { ...signed(key).signature, note: "x" } }, key, expected)).toMatch(/carries more than the attestation/);
  });

  it("a signed answer makes the decision attested: it verifies under the service's key, and fails without it or under another key", async () => {
    const fx = fixture({});
    const k = serviceKey(fx);
    const svc = await service({ key: k.key });
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    cfg.authzen = { url: svc.url, keyFile: "keys/authzen.pub" };
    writeFileSync(fx.configFile, JSON.stringify(cfg));
    const gw = await quietly(() => createGateway(loadConfig(fx.configFile)));
    try {
      for (const [amount, decision] of [[5000, "allow"], [500000, "deny"]] as const) {
        const b = bundleOf(fx, await quietly(() => gw.handleCall(refund(amount))));
        const p = predicateOf(b);
        expect(p.policy, decision).toMatchObject({ decision, reasons: ["authzen"], errors: [], provenance: "attested" });
        expect(evidenceOf(p).attestation!.payloadType).toBe(UPSTREAM_TYPE);
        expect(evidenceOf(p).requestDigest).toBe(svc.seen.at(-1)!.digest);
        const v = verify(fx, b, [k.pub]);
        expect(v.ok, formatReport(v)).toBe(true);
        expect(policyCheck(v)).toMatchObject({ ok: true, detail: `keyid ${k.pub.keyid.slice(0, 12)}` });
        expect(formatReport(v)).toMatch(new RegExp(`^policy\\s+attested\\s+${decision} \\[authzen\\] policy \\w+ \\(signed by keyid ${k.pub.keyid.slice(0, 12)}\\)$`, "m"));
        // without the service's key the claim cannot be checked, so it fails rather than passing unchecked
        expect(failing(verify(fx, b)), decision).toEqual(["policy signature (policy key)"]);
        expect(failing(verify(fx, b, [generateKeyPair()])), decision).toEqual(["policy signature (policy key)"]);
        expect(formatReport(verify(fx, b))).toMatch(/^policy\s+attested\s+.*\(signature FAILED\)$/m);
        // an upstream key checks a signed result, never a decision: offered that way, the service's key does not count
        const asUpstream = verifyBundle(b, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], logFile: fx.logFile, upstreamKeys: [k.pub, loadPublicKey(fx.upstreamPub)] });
        expect(failing(asUpstream), decision).toEqual(["policy signature (policy key)"]);
      }
    } finally {
      await gw.close();
    }
  });

  it("with a key, only an answer the service signed for this call counts: an unsigned one, one under another key, or one moved from another call is a deny", async () => {
    const fx = fixture({});
    const k = serviceKey(fx);
    const unsigned = await service();
    const stranger = await service({ key: serviceKey(fx, "stranger").key });
    const replaying = await service({ key: k.key });
    const run = async (url: string, call = refund()) => {
      const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
      cfg.authzen = { url, keyFile: "keys/authzen.pub" };
      writeFileSync(fx.configFile, JSON.stringify(cfg));
      const gw = await quietly(() => createGateway(loadConfig(fx.configFile)));
      try {
        return bundleOf(fx, await quietly(() => gw.handleCall(call)));
      } finally {
        await gw.close();
      }
    };
    const first = predicateOf(await run(replaying.url));
    expect(first.policy).toMatchObject({ decision: "allow", provenance: "attested" });
    replaying.mode = "replay";
    for (const [url, error] of [[unsigned.url, /is not signed, and authzen\.keyFile requires a signature$/], [stranger.url, /signature does not hold/], [replaying.url, /signed for a different receipt$/]] as const) {
      const b = await run(url);
      const p = predicateOf(b);
      expect(p.execution.status, url).toBe("denied");
      expect(p.policy, url).toMatchObject({ decision: "deny", reasons: [], provenance: "observed" });
      expect((p.policy!.errors as string[])[0], url).toMatch(error);
      expect(evidenceOf(p), url).not.toHaveProperty("answer");
      expect(verify(fx, b, [k.pub]).ok, url).toBe(true);
    }
  });

  it("under a private rule the answer is withheld whole, and a reader with the capture key checks its signature again", async () => {
    const fx = fixture({});
    const k = serviceKey(fx);
    const svc = await service({ key: k.key });
    const variable = `TEST_AUTHZEN_CAPTURE_KEY_${process.pid}`;
    const captureKey = randomBytes(32);
    process.env[variable] = captureKey.toString("hex");
    try {
      const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
      cfg.authzen = { url: svc.url, keyFile: "keys/authzen.pub" };
      cfg.capture = { "*": { args: { mode: "encrypted" } } };
      cfg.captureKeyEnv = variable;
      writeFileSync(fx.configFile, JSON.stringify(cfg));
      const gw = await quietly(() => createGateway(loadConfig(fx.configFile)));
      try {
        const b = bundleOf(fx, await quietly(() => gw.handleCall(refund(500000))));
        const p = predicateOf(b);
        expect(p.policy).toMatchObject({ decision: "deny", reasons: ["authzen"], provenance: "attested", authzen: { $custody: "encrypted" } });
        // the service's own words, which name the customer, are not in clear
        expect(JSON.stringify(p)).not.toContain("is not permitted");
        const sealed = verify(fx, b, [k.pub]);
        expect(sealed.ok, formatReport(sealed)).toBe(true);
        expect(sealed.checks.find((c) => c.name === "policy signature not checked")?.ok).toBe(true);
        expect(policyCheck(sealed)).toBeUndefined();
        expect(formatReport(sealed)).toMatch(/^policy\s+attested\s+deny \[authzen\] policy \w+ \(signature not checked\)$/m);
        const keys = { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], logFile: fx.logFile, policyKeys: [k.pub] };
        const opened = verifyBundle(b, { ...keys, captureKey });
        expect(opened.ok, formatReport(opened)).toBe(true);
        expect(policyCheck(opened)).toMatchObject({ ok: true, detail: `keyid ${k.pub.keyid.slice(0, 12)}` });
        // shown the answer but not the arguments it answered, a reader cannot tie the signature to this call
        const back = restorePaths(p, p.capture, undefined, captureKey);
        const at = pathKey(["policy", "authzen"]);
        const answerOnly = verifyBundle(b, { ...keys, disclosed: { receiptId: p.receiptId, policy: { authzen: { $custody: "disclosed", salt: back.salts.get(at), value: back.values.get(at) } } } });
        expect(answerOnly.ok, formatReport(answerOnly)).toBe(true);
        expect(policyCheck(answerOnly)).toBeUndefined();
        expect(answerOnly.checks.find((c) => c.name === "policy signature not checked")).toMatchObject({ ok: true, detail: expect.stringMatching(/arguments, facts, or grant are withheld/) });
      } finally {
        await gw.close();
      }
    } finally {
      delete process.env[variable];
    }
  });

  it("a receipt re-signed by its issuer over a decision the signed answer does not support fails the policy signature check", async () => {
    const fx = fixture({});
    const k = serviceKey(fx);
    const svc = await service({ key: k.key });
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    cfg.authzen = { url: svc.url, keyFile: "keys/authzen.pub" };
    writeFileSync(fx.configFile, JSON.stringify(cfg));
    const gw = await quietly(() => createGateway(loadConfig(fx.configFile)));
    try {
      const allowed = bundleOf(fx, await gw.handleCall(refund()));
      const denied = bundleOf(fx, await quietly(() => gw.handleCall(refund(500000))));
      const check = (b: ReceiptBundle) => policyCheck(verify(fx, b, [k.pub]));
      // the service said no; the receipt says yes
      expect(check(resigned(fx, denied, (p) => { p.policy!.decision = "allow"; }))).toMatchObject({ ok: false, detail: "the signed answer's decision is false, and the receipt says allow" });
      // the answer and signature of another call
      expect(check(resigned(fx, allowed, (p) => { p.policy!.authzen = predicateOf(denied).policy!.authzen; p.policy!.decision = "deny"; }))).toMatchObject({ ok: false, detail: "signed for a different receipt" });
      // marked attested with nothing to check, or with a request digest the service did not sign
      expect(check(resigned(fx, allowed, (p) => { delete p.policy!.authzen; }))).toMatchObject({ ok: false, detail: expect.stringMatching(/carries no signed answer/) });
      expect(check(resigned(fx, allowed, (p) => { (p.policy!.authzen as AuthzenEvidence).requestDigest = "0".repeat(64); }))).toMatchObject({ ok: false, detail: "signed content differs from the result in the receipt" });
      // the service allowed a refund of 5000; the receipt, under the same id and tool, records one of 500000
      const larger = resigned(fx, allowed, (p, st) => { p.request.args = { ...p.request.args, amount: 500000 }; p.request.argsDigest = digestOf(p.request.args); st.subject[0]!.digest.sha256 = p.request.argsDigest; });
      expect(check(larger)).toMatchObject({ ok: false, detail: "the signed answer is about another request: its digest is not that of this call's arguments, facts, and grant" });
      // the leaf in the log is the honest receipt's, so the log check fails too; nothing else does
      expect(failing(verify(fx, larger, [k.pub]))).toEqual(["policy signature (policy key)", "log inclusion proof"]);
      // the same for the facts the gateway fetched, and for the grant
      expect(check(resigned(fx, allowed, (p) => { (p.facts.customer!.value as { verified: boolean }).verified = false; }))?.detail).toMatch(/about another request/);
      // a Cedar-style decision the issuer calls attested
      expect(check(resigned(fx, allowed, (p) => { p.policy = { decision: "allow", reasons: ["policy0"], errors: [], policyDigest: "d".repeat(64), provenance: "attested" }; }))?.ok).toBe(false);
    } finally {
      await gw.close();
    }
  });

  it("asks about every agent of a delegation chain: one refused or unanswered denies the call, and the receipt carries that agent's exchange, or the last agent's for an allow", async () => {
    const fx = fixture({});
    const k = serviceKey(fx);
    const svc = await service({ key: k.key });
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    cfg.authzen = { url: svc.url, keyFile: "keys/authzen.pub" };
    writeFileSync(fx.configFile, JSON.stringify(cfg));
    const planner = generateKeyPair();
    const now = Date.now();
    const parent = createDelegation(loadPrivateKey(join(fx.dir, "keys", "principal.key")), { version: "0.1", principal: "user_456", agent: "planner", scopes: ["stripe.refund", "customer.lookup"], issuedAt: new Date(now - 60_000).toISOString(), expiresAt: new Date(now + 3_600_000).toISOString(), agentKey: publicKeyToPem(planner.publicKey) });
    const child = delegateFrom(parent, planner, { agent: "refunder", scopes: ["stripe.refund"] });
    const host = await quietly(() => createGatewayHost(loadConfig(fx.configFile)));
    try {
      const session = host.open(child);
      const call = async () => {
        const before = svc.seen.length;
        const b = bundleOf(fx, await quietly(() => session.handleCall(refund())));
        return { b, p: predicateOf(b), asked: svc.seen.slice(before) };
      };
      const above = `the policy does not allow agent "planner", which is above "refunder" in the delegation chain`;

      const allowed = await call();
      // each agent of the chain, the principal's first, under the one receipt id
      expect(allowed.asked.map((a) => a.body.subject.id)).toEqual(["planner", "refunder"]);
      expect(allowed.asked.map((a) => a.headers["x-request-id"])).toEqual([allowed.p.receiptId, allowed.p.receiptId]);
      expect(allowed.asked[1]!.body.context.grant).toEqual({ principal: "user_456", scopes: ["stripe.refund"], chain: ["planner", "refunder"] });
      expect(allowed.p.policy).toMatchObject({ decision: "allow", errors: [], provenance: "attested" });
      expect(evidenceOf(allowed.p).requestDigest).toBe(allowed.asked[1]!.digest);
      expect(policyCheck(verify(fx, allowed.b, [k.pub]))).toMatchObject({ ok: true });

      // the agent above refused: the call is denied, with the planner's signed refusal as the evidence
      svc.refuse = { planner: "deny" };
      const refused = await call();
      expect(refused.p.execution.status).toBe("denied");
      expect(refused.p.policy).toMatchObject({ decision: "deny", reasons: ["authzen"], errors: [above], provenance: "attested" });
      expect(evidenceOf(refused.p)).toMatchObject({ requestDigest: refused.asked[0]!.digest, answer: { decision: false } });
      expect(verify(fx, refused.b, [k.pub]).ok, formatReport(verify(fx, refused.b, [k.pub]))).toBe(true);

      // the agent above unanswered: denied, with the planner's request and no answer
      svc.refuse = { planner: "error" };
      const unanswered = await call();
      expect(unanswered.p.execution.status).toBe("denied");
      expect(unanswered.p.policy).toMatchObject({ decision: "deny", reasons: [], errors: ["authzen: the service answered 500", above], provenance: "observed" });
      expect(evidenceOf(unanswered.p)).toEqual({ url: svc.url, requestDigest: unanswered.asked[0]!.digest });
      expect(verify(fx, unanswered.b, [k.pub]).ok, formatReport(verify(fx, unanswered.b, [k.pub]))).toBe(true);

      // the acting agent refused: its own exchange
      svc.refuse = { refunder: "deny" };
      const own = await call();
      expect(own.p.policy).toMatchObject({ decision: "deny", reasons: ["authzen"], errors: [], provenance: "attested" });
      expect(evidenceOf(own.p).requestDigest).toBe(own.asked[1]!.digest);
      expect(verify(fx, own.b, [k.pub]).ok, formatReport(verify(fx, own.b, [k.pub]))).toBe(true);
    } finally {
      svc.refuse = {};
      await host.close();
    }
  });

  it("with rate limits, the service reads the call counts as context.rate, and the verifier rebuilds them from the receipt", async () => {
    const fx = fixture({});
    const k = serviceKey(fx);
    const svc = await service({ key: k.key });
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    cfg.authzen = { url: svc.url, keyFile: "keys/authzen.pub" };
    cfg.rateLimits = { agent: { minute: 10 } };
    writeFileSync(fx.configFile, JSON.stringify(cfg));
    const gw = await quietly(() => createGateway(loadConfig(fx.configFile)));
    try {
      await gw.handleCall(refund());
      const b = bundleOf(fx, await gw.handleCall(refund()));
      const p = predicateOf(b);
      const asked = svc.seen.at(-1)!;
      // the second call: the counts include it, as a Cedar policy reads them
      const counts = { agent: { burst: 2, minute: 2, day: 2 }, tool: { burst: 2, minute: 2, day: 2 } };
      expect(asked.body.context.rate).toEqual(counts);
      expect(p.rate).toEqual({ ...counts, provenance: "observed" });
      expect(p.policy).toMatchObject({ decision: "allow", provenance: "attested" });
      expect(policyCheck(verify(fx, b, [k.pub]))).toMatchObject({ ok: true });
      // the counts are part of the request the service signed for: other counts are another request
      const other = resigned(fx, b, (q) => { q.rate = { ...q.rate!, agent: { burst: 1, minute: 1, day: 1 } }; });
      expect(policyCheck(verify(fx, other, [k.pub]))).toMatchObject({ ok: false, detail: expect.stringMatching(/about another request/) });
    } finally {
      await gw.close();
    }
  });

  it("asks about a session opened with an access token as its oauth: agent and principal, with the token in the context, and the verifier rebuilds that request", async () => {
    const audience = "https://tools.example/mcp";
    const as = await startIssuer(audience);
    const fx = fixture({});
    const k = serviceKey(fx);
    const svc = await service({ key: k.key });
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    cfg.authzen = { url: svc.url, keyFile: "keys/authzen.pub" };
    cfg.oauth = { issuer: as.issuer, audience };
    writeFileSync(fx.configFile, JSON.stringify(cfg));
    const host = await quietly(() => createGatewayHost(loadConfig(fx.configFile)));
    try {
      const gw = await host.openToken(as.mint({ scope: "customer.lookup" }));
      const b = bundleOf(fx, await gw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } }));
      const asked = svc.seen.at(-1)!.body;
      expect(asked.subject).toEqual({ type: "agent", id: "oauth:support-agent", properties: { principal: "oauth:user_456" } });
      expect(asked.context.token).toEqual({ issuer: as.issuer, subject: "user_456", clientId: "support-agent", scopes: ["customer.lookup"] });
      expect(asked.context).not.toHaveProperty("grant");
      expect(predicateOf(b).policy).toMatchObject({ decision: "allow", provenance: "attested" });
      const v = verify(fx, b, [k.pub]);
      expect(failing(v)).toEqual([]);
      expect(policyCheck(v)).toMatchObject({ ok: true });
      // the token is part of the request the service signed for: other scopes are another request
      const other = resigned(fx, b, (q) => { q.token = { ...q.token!, scopes: ["customer.lookup", "stripe.refund"] }; });
      expect(policyCheck(verify(fx, other, [k.pub]))).toMatchObject({ ok: false, detail: expect.stringMatching(/about another request/) });
    } finally {
      await host.close();
      await as.close();
    }
  });

  it("sends the bearer token from the environment; does not start without the variable, with an endpoint that is not https or loopback, or with a key that does not load", async () => {
    const svc = await service();
    const variable = `TEST_AUTHZEN_TOKEN_${process.pid}`;
    const fx = fixture({ url: svc.url, tokenEnv: variable });
    await expect(createGateway(loadConfig(fx.configFile))).rejects.toThrow(`authzen: environment variable ${variable} is not set`);
    const token = `t-${generateKeyPair().keyid}`;
    process.env[variable] = token;
    try {
      const gw = await quietly(() => createGateway(loadConfig(fx.configFile)));
      await gw.handleCall(refund());
      await gw.close();
      expect(svc.seen.at(-1)!.headers.authorization).toBe(`Bearer ${token}`);
    } finally {
      delete process.env[variable];
    }
    await expect(createGateway(loadConfig(fixture({ url: "http://pdp.example.com/access/v1/evaluation" }).configFile))).rejects.toThrow(/authzen: http:\/\/pdp\.example\.com is not https or a loopback address/);
    await expect(createGateway(loadConfig(fixture({ url: svc.url, keyFile: "keys/missing.pub" }).configFile))).rejects.toThrow(/missing\.pub/);
    // the URL is written into every receipt, so it may carry no credential, and the refusal does not repeat one
    for (const [url, problem] of [["https://svc:hunter2@pdp.example.com/access/v1/evaluation", /^authzen: pdp\.example\.com: the URL carries a user name or password; give a token with tokenEnv instead$/], ["https://pdp.example.com/access/v1/evaluation?api_key=hunter2", /^authzen: https:\/\/pdp\.example\.com\/access\/v1\/evaluation: the URL carries a query string/]] as const) {
      const refused = await createGateway(loadConfig(fixture({ url }).configFile)).then(async (g) => { await g.close(); return "started"; }, (e: Error) => e.message);
      expect(refused).toMatch(problem);
      expect(refused).not.toContain("hunter2");
    }
    expect(svc.seen.length).toBe(1);
  });

  it("takes exactly one of policyFile, opa, and authzen, and refuses a member the config does not know", () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "authzen-config-")));
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8")) as Record<string, unknown>;
    const authzen = { url: "https://pdp.example.com/access/v1/evaluation" };
    const { policyFile: _, ...bare } = cfg;
    expect(GatewayConfigSchema.safeParse({ ...bare, authzen }).success).toBe(true);
    expect(GatewayConfigSchema.safeParse({ ...cfg, authzen }).success).toBe(false);
    expect(GatewayConfigSchema.safeParse({ ...bare, authzen, opa: { url: "https://opa.example.com" } }).success).toBe(false);
    expect(GatewayConfigSchema.safeParse({ ...bare, authzen: { ...authzen, token: "s3cret" } }).success).toBe(false);
    expect(GatewayConfigSchema.safeParse({ ...bare, authzen: { ...authzen, timeoutMs: 0 } }).success).toBe(false);
  });

  it("refuses a decision on the result: the service is asked about the call, and no policy file is there to decide on the result", async () => {
    const svc = await service();
    const fx = fixture({ url: svc.url }, (cfg) => { cfg.resultPolicy = { "customer.lookup": {} }; });
    const refusal = "resultPolicy needs policyFile or opa: an AuthZEN service decides the call, and the gateway does not ask it about the result";
    expect(() => loadConfig(fx.configFile)).toThrow(refusal);
    expect((await checkConfig(fx.configFile)).filter((f) => f.level === "error").map((f) => f.message).join("\n")).toContain(refusal);
    // an empty map names no tool, so nothing is left without a decision
    expect(() => loadConfig(fixture({ url: svc.url }, (cfg) => { cfg.resultPolicy = {}; }).configFile)).not.toThrow();
    expect(svc.seen).toEqual([]);
  });

  it("is checked by agent-custody check without being asked: a question to the service is a decision", async () => {
    const svc = await service();
    const fx = fixture({ url: svc.url, keyFile: "keys/principal.pub" });
    const findings = await checkConfig(fx.configFile);
    expect(findings.filter((f) => f.check === "policy")).toEqual([
      { level: "ok", check: "policy", message: `the AuthZEN service at ${svc.url} decides each call; check does not ask it` },
      { level: "ok", check: "policy", message: `the AuthZEN service's key at ${join(fx.dir, "keys", "principal.pub")} loads; only an answer it signed counts` },
    ]);
    const bad = await checkConfig(fixture({ url: "http://pdp.example.com/x", keyFile: "keys/missing.pub", tokenEnv: "TEST_AUTHZEN_UNSET" }).configFile);
    expect(bad.filter((f) => f.level === "error").map((f) => f.message)).toEqual(expect.arrayContaining([
      expect.stringMatching(/^authzen: http:\/\/pdp\.example\.com is not https or a loopback address/),
      expect.stringMatching(/missing\.pub/),
      "authzen: the variable TEST_AUTHZEN_UNSET is not set here, and a gateway does not start without it",
    ]));
    const withCredential = await checkConfig(fixture({ url: "https://svc:hunter2@pdp.example.com/access/v1/evaluation" }).configFile);
    expect(withCredential.filter((f) => f.level === "error").map((f) => f.message)).toEqual(["authzen: pdp.example.com: the URL carries a user name or password; give a token with tokenEnv instead"]);
    expect(svc.seen).toEqual([]);
  });

  it("lists every tool in the session's scopes and asks the service nothing for a listing, since it decides only with the call's arguments", async () => {
    const svc = await service();
    const fx = fixture({ url: svc.url });
    const gw = await quietly(() => createGateway(loadConfig(fx.configFile)));
    try {
      svc.refuse["support-agent"] = "deny";
      expect((await gw.listTools()).map((t) => t.name).sort()).toEqual(["customer.lookup", "stripe.refund"]);
      expect(svc.seen).toEqual([]);
      // the service still decides each call
      expect((await quietly(() => gw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } }))).isError).toBe(true);
      expect(svc.seen.map((s) => s.body.action.name)).toEqual(["customer.lookup"]);
    } finally {
      await gw.close();
    }
  });
});
