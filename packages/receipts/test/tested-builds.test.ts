// With `testedBuilds`, a protected tool runs only for an agent build that passed its tests. The grant, which the
// principal signs, names the build's fingerprint, and an evaluator signs the test result for that fingerprint. An agent
// whose prompt, model, or tool list changed has another fingerprint, so a pass earned by an earlier build does not
// carry over to it.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { APPROVAL_META_KEY, createApproval } from "../src/approval.ts";
import { buildFingerprint, readTestCounts, signBuildResult, writeBuildResult, type BuildResult } from "../src/build.ts";
import { loadConfig } from "../src/config.ts";
import { generateKeyPair, loadPrivateKey, loadPublicKey, publicKeyToPem, writeKeyPair, type Envelope } from "../src/crypto.ts";
import { createDelegation, delegateFrom } from "../src/delegation.ts";
import { createGatewayHost, RECEIPT_META_KEY, type GatewayHost } from "../src/gateway.ts";
import type { ReceiptBundle } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";
import { decode } from "./helpers.ts";

const HOUR = 3600_000;
const iso = (ms: number) => new Date(ms).toISOString();

interface Setup { fx: Fixture; manifest: string; dir: string; host: GatewayHost; }
async function setup(edit: (cfg: Record<string, any>) => void = () => {}): Promise<Setup> {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "tested-builds-")));
  writeKeyPair(generateKeyPair(), join(fx.dir, "keys"), "evaluator");
  writeFileSync(join(fx.dir, "prompt.md"), "You are a support agent. Refund at most £100.");
  writeFileSync(join(fx.dir, "tools.json"), '["customer.lookup","stripe.refund"]');
  const manifest = join(fx.dir, "build.json");
  writeFileSync(manifest, JSON.stringify({ version: "0.1", model: "model-a-2026-10-01", parameters: { temperature: 0 }, files: ["prompt.md", "tools.json"] }));
  const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
  cfg.testedBuilds = { tools: ["stripe.refund"], evaluatorKeys: ["keys/evaluator.pub"], dir: "builds" };
  edit(cfg);
  writeFileSync(fx.configFile, JSON.stringify(cfg));
  return { fx, manifest, dir: join(fx.dir, "builds"), host: await createGatewayHost(loadConfig(fx.configFile)) };
}
const key = (s: Setup, name: string) => loadPrivateKey(join(s.fx.dir, "keys", `${name}.key`));
const grantFor = (s: Setup, build?: string, more: Record<string, unknown> = {}): Envelope =>
  createDelegation(key(s, "principal"), { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["customer.lookup", "stripe.refund"], issuedAt: iso(Date.now() - 1000), expiresAt: iso(Date.now() + HOUR), ...(build ? { build } : {}), ...more });
const resultFor = (build: string, more: Partial<BuildResult> = {}): BuildResult => ({ version: "0.1", build, suite: { name: "refunds.yaml", digest: "a".repeat(64) }, resultsDigest: "b".repeat(64), passed: 12, failed: 0, issuedAt: iso(Date.now() - 1000), expiresAt: iso(Date.now() + HOUR), ...more });
const attest = (s: Setup, r: BuildResult, signer = "evaluator", file = r.build) => writeBuildResult(s.dir, file, signBuildResult(key(s, signer), r));
const options = (s: Setup, evaluator = true) => ({ issuerKeys: [loadPublicKey(s.fx.gatewayPub)], principalKeys: [loadPublicKey(s.fx.principalPub)], upstreamKeys: [loadPublicKey(s.fx.upstreamPub)], logFile: s.fx.logFile, ...(evaluator ? { evaluatorKeys: [loadPublicKey(join(s.fx.dir, "keys", "evaluator.pub"))] } : {}) });
async function refund(s: Setup, grant: Envelope, tool = "stripe.refund") {
  const r = await s.host.open(grant).handleCall({ name: tool, arguments: { customer_id: "cust_123", ...(tool === "stripe.refund" ? { amount: 4500 } : {}) } });
  const bundle = JSON.parse(readFileSync(join(s.fx.receiptsDir, `${String(r._meta![RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
  return { ok: !r.isError, text: (r.content as { text: string }[])[0]!.text, bundle, p: decode(bundle).predicate };
}
const failed = (s: Setup, b: ReceiptBundle, evaluator = true) => verifyBundle(b, options(s, evaluator)).checks.filter((c) => !c.ok).map((c) => c.name);

describe("the fingerprint of a build", () => {
  it("changes with one character of the prompt, the model, or a parameter, and not with the manifest's layout", async () => {
    const s = await setup();
    const first = buildFingerprint(s.manifest);
    const m = JSON.parse(readFileSync(s.manifest, "utf8"));
    writeFileSync(s.manifest, JSON.stringify({ files: [...m.files].reverse(), parameters: m.parameters, model: m.model, version: "0.1" }, null, 4));
    expect(buildFingerprint(s.manifest)).toBe(first);
    const seen = new Set([first]);
    for (const change of [{ model: "model-b" }, { parameters: { temperature: 1 } }]) {
      writeFileSync(s.manifest, JSON.stringify({ ...m, ...change }));
      seen.add(buildFingerprint(s.manifest));
    }
    writeFileSync(s.manifest, JSON.stringify(m));
    writeFileSync(join(s.fx.dir, "prompt.md"), "You are a support agent. Refund at most £900.");
    seen.add(buildFingerprint(s.manifest));
    expect(seen.size).toBe(4);
    await s.host.close();
  });

  it("refuses a manifest with an unknown key, a file outside its directory, or a file that is missing", async () => {
    const s = await setup();
    const m = JSON.parse(readFileSync(s.manifest, "utf8"));
    for (const [change, says] of [[{ modle: "x" }, /not a build manifest/], [{ files: ["../prompt.md"] }, /inside the manifest's directory/], [{ files: ["/etc/hosts"] }, /inside the manifest's directory/], [{ files: ["gone.md"] }, /ENOENT/]] as const) {
      writeFileSync(s.manifest, JSON.stringify({ ...m, ...change }));
      expect(() => buildFingerprint(s.manifest)).toThrow(says);
    }
    await s.host.close();
  });
});

describe("a tool that needs a tested build", () => {
  it("refuses a changed prompt until the new build passes its tests, and both receipts verify", async () => {
    const s = await setup();
    const before = buildFingerprint(s.manifest);
    attest(s, resultFor(before));
    expect((await refund(s, grantFor(s, before))).ok).toBe(true);

    writeFileSync(join(s.fx.dir, "prompt.md"), "You are a support agent. Refund at most £900.");
    const after = buildFingerprint(s.manifest);
    const refused = await refund(s, grantFor(s, after));
    expect(refused.ok).toBe(false);
    expect(refused.text).toContain("tested build required: the build has no test result");
    expect(refused.p.build).toMatchObject({ digest: after, status: "refused" });
    expect(failed(s, refused.bundle)).toEqual([]);

    attest(s, resultFor(after));
    const allowed = await refund(s, grantFor(s, after));
    expect(allowed.ok).toBe(true);
    expect(allowed.p.build).toMatchObject({ digest: after, status: "tested" });
    expect(failed(s, allowed.bundle)).toEqual([]);
    await s.host.close();
  });

  it.each([
    ["a failed test", { passed: 11, failed: 1 }, "1 of 12 tests failed"],
    ["no test at all", { passed: 0 }, "no test ran"],
    ["an expired result", { issuedAt: iso(Date.now() - 2 * HOUR), expiresAt: iso(Date.now() - HOUR) }, "expired at"],
    ["a result from the future", { issuedAt: iso(Date.now() + HOUR), expiresAt: iso(Date.now() + 2 * HOUR) }, "not yet valid"],
    ["another build's result", { build: "c".repeat(64) }, "for another build"],
  ])("refuses %s", async (_name, change, says) => {
    const s = await setup();
    const build = buildFingerprint(s.manifest);
    attest(s, resultFor(build, change), "evaluator", build);
    const r = await refund(s, grantFor(s, build));
    expect(r.ok).toBe(false);
    expect(r.text).toContain(says);
    expect(r.p.execution.status).toBe("denied");
    expect(failed(s, r.bundle)).toEqual([]);
    await s.host.close();
  });

  it("refuses a result that an untrusted key signed, the principal's included, and one that cannot be read", async () => {
    const s = await setup();
    const build = buildFingerprint(s.manifest);
    attest(s, resultFor(build), "principal");
    expect((await refund(s, grantFor(s, build))).text).toContain("no trusted evaluator key signed it");
    for (const text of ["{", "null", "{}"]) {
      writeFileSync(join(s.dir, `${build}.json`), text);
      expect((await refund(s, grantFor(s, build))).ok).toBe(false);
    }
    await s.host.close();
  });

  it("refuses a grant without a build, and a delegated grant that names a tested one: its principal did not", async () => {
    const s = await setup();
    const build = buildFingerprint(s.manifest);
    attest(s, resultFor(build));
    expect((await refund(s, grantFor(s))).text).toContain("the grant names no build");
    const agent = generateKeyPair();
    const parent = grantFor(s, build, { agentKey: publicKeyToPem(agent.publicKey) });
    const child = createDelegation(agent, { version: "0.1", principal: "user_456", agent: "helper", scopes: ["stripe.refund"], issuedAt: iso(Date.now()), expiresAt: iso(Date.now() + HOUR / 2), build, parent });
    const r = await refund(s, child);
    expect(r.text).toContain("the grant is delegated");
    expect(failed(s, r.bundle)).toEqual([]);
    expect((await refund(s, delegateFrom(parent, agent, { agent: "helper", scopes: ["stripe.refund"] }))).ok).toBe(false);
    await s.host.close();
  });

  it("is enforced in observe mode, and leaves other tools as they were", async () => {
    const s = await setup((cfg) => { cfg.mode = "observe"; });
    expect((await refund(s, grantFor(s))).p.execution.status).toBe("denied");
    const lookup = await refund(s, grantFor(s), "customer.lookup");
    expect(lookup.ok).toBe(true);
    expect(lookup.p.build).toBeUndefined();
    await s.host.close();
  });

  it("does not forward a held call when a later test run fails while the policy decides", async () => {
    const s = await setup();
    const build = buildFingerprint(s.manifest);
    attest(s, resultFor(build));
    const session = s.host.open(grantFor(s, build));
    const call = session.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 4500 } });
    attest(s, resultFor(build, { failed: 1 }));
    const r = await call;
    expect(r.isError).toBe(true);
    expect((r.content as { text: string }[])[0]!.text).toContain("tested build required before the call was forwarded: 1 of 13 tests failed");
    await s.host.close();
  });

  it("does not use up the approval of a call that it holds back, so the approver is not asked again", async () => {
    const s = await setup();
    const approver = generateKeyPair();
    writeKeyPair(approver, join(s.fx.dir, "keys"), "approver");
    const cfg = JSON.parse(readFileSync(s.fx.configFile, "utf8"));
    writeFileSync(s.fx.configFile, JSON.stringify({ ...cfg, approvals: { trustedKeys: ["keys/approver.pub"], usedDir: "used", tools: [{ tool: "stripe.refund" }] } }));
    const host = await createGatewayHost(loadConfig(s.fx.configFile));
    const build = buildFingerprint(s.manifest);
    const args = { customer_id: "cust_123", amount: 4500 };
    const approval = createApproval(approver, { principal: "user_456", agent: "support-agent", tool: "stripe.refund", args, expiresAt: iso(Date.now() + 60_000) });
    const session = host.open(grantFor(s, build));
    const refundApproved = () => session.handleCall({ name: "stripe.refund", arguments: args, _meta: { [APPROVAL_META_KEY]: approval } });
    attest(s, resultFor(build));
    const held = refundApproved();
    attest(s, resultFor(build, { failed: 1 }));
    expect(((await held).content as { text: string }[])[0]!.text).toContain("before the call was forwarded");
    attest(s, resultFor(build));
    expect((await refundApproved()).isError).toBeFalsy();
    expect((await refundApproved()).isError).toBe(true);
    await host.close();
    await s.host.close();
  });

  it("puts the build in the authorization that is committed first, and it verifies under a private capture rule", async () => {
    const s = await setup((cfg) => { cfg.precommit = ["*"]; cfg.capture = { "*": { args: { mode: "digest" }, result: { mode: "digest" } } }; });
    const build = buildFingerprint(s.manifest);
    attest(s, resultFor(build));
    const r = await refund(s, grantFor(s, build));
    expect(r.ok).toBe(true);
    expect(verifyBundle(r.bundle, options(s)).checks).toContainEqual(expect.objectContaining({ name: "authorization names this build", ok: true }));
    expect(failed(s, r.bundle)).toEqual([]);
    await s.host.close();
  });

  it("does not start when it protects a tool that no upstream offers", async () => {
    await expect(setup((cfg) => { cfg.testedBuilds.tools = ["stripe.refnud"]; })).rejects.toThrow(/testedBuilds.tools names "stripe.refnud"/);
  });
});

describe("a verifier", () => {
  it("needs the evaluator's key to confirm a tested build", async () => {
    const s = await setup();
    const build = buildFingerprint(s.manifest);
    attest(s, resultFor(build));
    const r = await refund(s, grantFor(s, build));
    expect(failed(s, r.bundle, false)).toEqual(["build result signature (evaluator key)"]);
    await s.host.close();
  });
});

describe("the commands", () => {
  const main = (args: string[]) => spawnSync(process.execPath, [resolve(import.meta.dirname, "../src/cli.ts"), ...args], { encoding: "utf8" }).status;

  it("fingerprint, attest, and grant take a build from its tests to an allowed call, and a failing run takes it back", async () => {
    const s = await setup();
    try {
      const at = (name: string) => join(s.fx.dir, name);
      writeFileSync(at("suite.yaml"), "tests: []");
      writeFileSync(at("results.json"), JSON.stringify({ results: { stats: { successes: 3, failures: 0, errors: 0 } } }));
      const attestArgs = ["build", "attest", "--manifest", s.manifest, "--suite", at("suite.yaml"), "--results", at("results.json"), "--key", at("keys/evaluator.key"), "--dir", s.dir];
      expect(main(attestArgs)).toBe(0);
      expect(main(["grant", "--key", at("keys/principal.key"), "--principal", "user_456", "--agent", "support-agent", "--scopes", "customer.lookup,stripe.refund", "--build", s.manifest, "--out", at("g.json")])).toBe(0);
      const grant = JSON.parse(readFileSync(at("g.json"), "utf8")) as Envelope;
      expect((await refund(s, grant)).ok).toBe(true);
      writeFileSync(at("results.json"), JSON.stringify({ results: { stats: { successes: 2, failures: 0, errors: 1 } } }));
      expect(main(attestArgs)).toBe(1);
      expect((await refund(s, grant)).text).toContain("1 of 3 tests failed");
    } finally {
      await s.host.close();
      rmSync(s.fx.dir, { recursive: true, force: true });
    }
  });

  it("read only a results file that has counts", () => {
    expect(readTestCounts('{"passed":4,"failed":0}')).toEqual({ passed: 4, failed: 0 });
    for (const bad of ["{}", "null", "[]", '{"passed":4}', '{"passed":-1,"failed":0}', '{"results":{"stats":{"successes":3}}}']) expect(() => readTestCounts(bad)).toThrow(/no counts/);
  });
});
