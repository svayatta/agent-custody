// A sub-agent acts under a grant its parent agent signed, and the chain leads back to the principal. The verifier
// accepts only a chain where every link is signed by the key its parent names, every scope is one the parent holds,
// every window sits inside the parent's, and the principal never changes; a gateway opens a session for a chained
// grant exactly as for a direct one, and the receipt names the sub-agent, the principal, and carries the chain.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.ts";
import { generateKeyPair, loadPrivateKey, loadPublicKey, publicKeyToPem } from "../src/crypto.ts";
import { createDelegation, delegateFrom, describeChain, verifyDelegation } from "../src/delegation.ts";
import { didKeyOf } from "../src/did-key.ts";
import { AGENT_META_KEY, CHAIN_META_KEY, createGatewayHost, RECEIPT_META_KEY } from "../src/gateway.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { simulatePolicy } from "../src/simulate.ts";
import { formatReport, verifyBundle } from "../src/verify.ts";
import { buildFixture } from "../scripts/fixture.ts";

const hour = 3600_000;
const iso = (t: number) => new Date(t).toISOString();

describe("delegation chains", () => {
  const principal = generateKeyPair();
  const agentA = generateKeyPair();
  const agentB = generateKeyPair();
  const now = Date.now();
  const root = createDelegation(principal, { version: "0.1", principal: "user_456", agent: "planner", scopes: ["stripe.refund", "customer.lookup", "stripe.payout"], issuedAt: iso(now - hour), expiresAt: iso(now + 4 * hour), agentKey: publicKeyToPem(agentA.publicKey) });

  it("a two-link chain verifies to the principal's key, reports the chain, and a three-link one still does", () => {
    const sub = delegateFrom(root, agentA, { agent: "refunder", scopes: ["stripe.refund", "customer.lookup"], expiresAt: iso(now + 2 * hour), agentKey: publicKeyToPem(agentB.publicKey) });
    const v = verifyDelegation(sub, [{ publicKey: principal.publicKey, keyid: principal.keyid }]);
    expect(v.ok).toBe(true);
    if (!v.ok) return;
    expect(v.keyid).toBe(principal.keyid);
    expect(v.delegation.agent).toBe("refunder");
    expect(v.chain.map((d) => d.agent)).toEqual(["planner", "refunder"]);
    expect(describeChain(v.chain)).toBe("user_456 → planner → refunder");
    const subsub = delegateFrom(sub, agentB, { agent: "lookup-only", scopes: ["customer.lookup"] });
    const v3 = verifyDelegation(subsub, [{ publicKey: principal.publicKey, keyid: principal.keyid }]);
    expect(v3.ok && v3.chain.map((d) => d.agent)).toEqual(["planner", "refunder", "lookup-only"]);
    expect(v3.ok && v3.delegation.expiresAt).toBe(iso(now + 2 * hour)); // inherits the parent's end when none is given
  });

  it("refuses at signing time, and at verification, a link that escalates scope, widens the window, or is signed by the wrong key; refuses a delegator without an agent key; and stops at the depth limit", () => {
    expect(() => delegateFrom(root, agentA, { agent: "x", scopes: ["stripe.refund", "admin.reset"] })).toThrow(/scopes its delegator lacks: admin.reset/);
    expect(() => delegateFrom(root, agentA, { agent: "x", scopes: ["stripe.refund"], expiresAt: iso(now + 9 * hour) })).toThrow(/window must lie inside/);
    expect(() => delegateFrom(root, agentB, { agent: "x", scopes: ["stripe.refund"] })).toThrow(/not the one the parent grant names/);
    const trusted = [{ publicKey: principal.publicKey, keyid: principal.keyid }];
    // signed by the right key but with escalated scope, built by hand to bypass the early check
    const escalated = createDelegation(agentA, { version: "0.1", principal: "user_456", agent: "x", scopes: ["admin.reset"], issuedAt: iso(now), expiresAt: iso(now + hour), parent: root });
    expect(verifyDelegation(escalated, trusted)).toMatchObject({ ok: false, error: expect.stringMatching(/link 1: x was given scopes planner does not hold: admin.reset/) });
    const widened = createDelegation(agentA, { version: "0.1", principal: "user_456", agent: "x", scopes: ["stripe.refund"], issuedAt: iso(now), expiresAt: iso(now + 9 * hour), parent: root });
    expect(verifyDelegation(widened, trusted)).toMatchObject({ ok: false, error: expect.stringMatching(/window is not inside/) });
    const wrongSigner = createDelegation(agentB, { version: "0.1", principal: "user_456", agent: "x", scopes: ["stripe.refund"], issuedAt: iso(now), expiresAt: iso(now + hour), parent: root });
    expect(verifyDelegation(wrongSigner, trusted)).toMatchObject({ ok: false, error: expect.stringMatching(/not signed by planner's key/) });
    const otherPrincipal = createDelegation(agentA, { version: "0.1", principal: "someone_else", agent: "x", scopes: ["stripe.refund"], issuedAt: iso(now), expiresAt: iso(now + hour), parent: root });
    expect(verifyDelegation(otherPrincipal, trusted)).toMatchObject({ ok: false, error: expect.stringMatching(/principal changed/) });
    const keyless = createDelegation(principal, { version: "0.1", principal: "user_456", agent: "planner", scopes: ["stripe.refund"], issuedAt: iso(now - hour), expiresAt: iso(now + hour) });
    expect(() => delegateFrom(keyless, agentA, { agent: "x", scopes: ["stripe.refund"] })).toThrow(/names no agent key/);
    // depth: root + three delegations is the most; a fourth is refused
    let env = root;
    let key = agentA;
    for (let i = 0; i < 3; i++) {
      const next = generateKeyPair();
      env = delegateFrom(env, key, { agent: `level-${i + 1}`, scopes: ["stripe.refund"], agentKey: publicKeyToPem(next.publicKey) });
      key = next;
    }
    expect(verifyDelegation(env, trusted).ok).toBe(true);
    const tooDeep = delegateFrom(env, key, { agent: "level-4", scopes: ["stripe.refund"] });
    expect(verifyDelegation(tooDeep, trusted)).toMatchObject({ ok: false, error: expect.stringMatching(/deeper than 4/) });
  });

  it("a gateway opens a session for a chained grant, the receipt names the sub-agent and the principal, and it verifies with the chain line in the report", async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "chain-")));
    const principalKey = loadPrivateKey(join(fx.dir, "keys", "principal.key"));
    const planner = generateKeyPair();
    const parent = createDelegation(principalKey, { version: "0.1", principal: "user_456", agent: "planner", scopes: ["stripe.refund", "customer.lookup"], issuedAt: iso(now - hour), expiresAt: iso(now + 2 * hour), agentKey: publicKeyToPem(planner.publicKey) });
    const child = delegateFrom(parent, planner, { agent: "refunder", scopes: ["stripe.refund"] });
    const host = await createGatewayHost(loadConfig(fx.configFile));
    try {
      const session = host.open(child);
      expect(session.agentId).toBe("refunder");
      expect((await session.listTools()).map((t) => t.name)).toEqual(["stripe.refund"]);
      const ok = await session.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
      expect(ok.isError).toBeFalsy();
      const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${String(ok._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
      const p = (JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
      expect(p.agent).toEqual({ id: "refunder", provenance: "attested" });
      expect(p.principal).toMatchObject({ id: "user_456", provenance: "attested" });
      const report = verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)] });
      expect(report.ok).toBe(true);
      const chainCheck = report.checks.find((c) => c.name === "delegation chain to the principal");
      expect(chainCheck).toMatchObject({ ok: true, detail: "user_456 → planner → refunder (1 delegation(s))" });
      expect(formatReport(report)).toContain("delegation chain to the principal");
      // a stranger's chain gets no session
      expect(() => host.open(createDelegation(generateKeyPair(), { version: "0.1", principal: "user_456", agent: "z", scopes: ["stripe.refund"], issuedAt: iso(now), expiresAt: iso(now + hour), parent }))).toThrow(/not signed by planner's key/);
    } finally {
      await host.close();
    }
  });

  it("a gateway lists a tool for a chained grant only when the policy could allow every agent of the chain", async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "chain-list-")));
    writeFileSync(join(fx.dir, "policy.cedar"), `permit(principal, action == Action::"customer.lookup", resource);
permit(principal == Agent::"refunder", action == Action::"stripe.refund", resource) when { context.args.amount <= 100000 };
`);
    const planner = generateKeyPair();
    const parent = createDelegation(loadPrivateKey(join(fx.dir, "keys", "principal.key")), { version: "0.1", principal: "user_456", agent: "planner", scopes: ["stripe.refund", "customer.lookup"], issuedAt: iso(now - hour), expiresAt: iso(now + 2 * hour), agentKey: publicKeyToPem(planner.publicKey) });
    const host = await createGatewayHost(loadConfig(fx.configFile));
    try {
      const session = host.open(delegateFrom(parent, planner, { agent: "refunder", scopes: ["stripe.refund", "customer.lookup"] }));
      // the policy could allow the refunder's refunds, but never the planner's, and a call needs both
      expect((await session.listTools()).map((t) => t.name)).toEqual(["customer.lookup"]);
      const refund = await session.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
      expect((refund.content[0] as { text: string }).text).toMatch(/does not allow agent "planner"/);
    } finally {
      await host.close();
    }
  });

  it("a gateway sends the upstream the agent ids of the verified chain, root first, and sends no chain that the caller supplied", async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "chain-meta-")));
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    cfg.upstream = { command: process.execPath, args: ["--import", "tsx", resolve(import.meta.dirname, "..", "scripts", "fake-echo.ts")] };
    delete cfg.facts;
    writeFileSync(fx.configFile, JSON.stringify(cfg));
    writeFileSync(join(fx.dir, "policy.cedar"), `permit(principal, action == Action::"echo.say", resource);\n`);
    const principalKey = loadPrivateKey(join(fx.dir, "keys", "principal.key"));
    const planner = generateKeyPair();
    const parent = createDelegation(principalKey, { version: "0.1", principal: "user_456", agent: "planner", scopes: ["echo.say"], issuedAt: iso(now - hour), expiresAt: iso(now + hour), agentKey: publicKeyToPem(planner.publicKey) });
    const child = delegateFrom(parent, planner, { agent: "refunder", scopes: ["echo.say"] });
    const host = await createGatewayHost(loadConfig(fx.configFile));
    try {
      const forged = { [AGENT_META_KEY]: "admin", [CHAIN_META_KEY]: ["admin"] };
      const sent = async (session: ReturnType<typeof host.open>) => {
        const r = await session.handleCall({ name: "echo.say", arguments: { text: "hi" }, _meta: forged });
        expect(r.isError).toBeFalsy();
        return JSON.parse((r.content[0] as { text: string }).text).meta;
      };
      expect(await sent(host.open(child))).toMatchObject({ [AGENT_META_KEY]: "refunder", [CHAIN_META_KEY]: ["planner", "refunder"] });
      // a grant that the principal signed has a chain of one id
      expect(await sent(host.open(parent))).toMatchObject({ [AGENT_META_KEY]: "planner", [CHAIN_META_KEY]: ["planner"] });
    } finally {
      await host.close();
    }
  });

  it("a gateway decides the policy for every agent in the chain, so a sub-agent gets no more than each agent above it, whatever id its grant names", async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "chain-policy-")));
    writeFileSync(join(fx.dir, "policy.cedar"), `permit(principal == Agent::"finance-agent", action == Action::"stripe.refund", resource);
permit(principal == Agent::"intern-agent", action == Action::"stripe.refund", resource);
forbid(principal == Agent::"intern-agent", action == Action::"stripe.refund", resource) when { context.args.amount > 1000 };
`);
    const principalKey = loadPrivateKey(join(fx.dir, "keys", "principal.key"));
    const intern = generateKeyPair();
    const grant = (agent: string, agentKey?: string) => createDelegation(principalKey, { version: "0.1", principal: "user_456", agent, scopes: ["stripe.refund"], issuedAt: iso(now - hour), expiresAt: iso(now + hour), ...(agentKey ? { agentKey } : {}) });
    const child = delegateFrom(grant("intern-agent", publicKeyToPem(intern.publicKey)), intern, { agent: "finance-agent", scopes: ["stripe.refund"] });
    const host = await createGatewayHost(loadConfig(fx.configFile));
    const predicateOf = (r: { _meta?: Record<string, unknown> }) => {
      const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${String(r._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
      expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)] }).ok).toBe(true);
      return (JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
    };
    try {
      const refund = (session: ReturnType<typeof host.open>, amount: number) => session.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount } });
      // the principal's own grant for finance-agent has no agent above it
      expect((await refund(host.open(grant("finance-agent")), 2500)).isError).toBeFalsy();
      const session = host.open(child);
      expect(session.agentId).toBe("finance-agent");
      const denied = await refund(session, 2500);
      expect(denied.isError).toBe(true);
      const p = predicateOf(denied);
      expect(p.policy).toMatchObject({ decision: "deny", reasons: ["policy2"], errors: ['the policy does not allow agent "intern-agent", which is above "finance-agent" in the delegation chain'] });
      expect(p.execution.status).toBe("denied");
      // what every agent in the chain may do, the sub-agent may do
      const allowed = await refund(session, 500);
      expect(allowed.isError).toBeFalsy();
      expect(predicateOf(allowed).policy).toMatchObject({ decision: "allow", reasons: ["policy1", "policy0"], errors: [] });
      // a replay of the same policy decides for every agent in the chain, as the gateway did
      expect(simulatePolicy(readFileSync(join(fx.dir, "policy.cedar"), "utf8"), [p, predicateOf(allowed)])).toMatchObject({ evaluated: 2, unchanged: 2, changes: [] });
    } finally {
      await host.close();
    }
  });

  it("a policy reads the agents of the chain, root first, in context.grant.chain; a direct grant has one", async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "chain-context-")));
    writeFileSync(join(fx.dir, "policy.cedar"), `permit(principal, action == Action::"customer.lookup", resource) when { context.grant.chain == ["support-agent"] || context.grant.chain == ["planner", "refunder"] };\n`);
    const principalKey = loadPrivateKey(join(fx.dir, "keys", "principal.key"));
    const planner = generateKeyPair();
    const grant = (agent: string) => createDelegation(principalKey, { version: "0.1", principal: "user_456", agent, scopes: ["customer.lookup"], issuedAt: iso(now - hour), expiresAt: iso(now + hour), agentKey: publicKeyToPem(planner.publicKey) });
    const host = await createGatewayHost(loadConfig(fx.configFile));
    try {
      const lookup = (g: Parameters<typeof host.open>[0]) => host.open(g).handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
      expect((await lookup(grant("support-agent"))).isError).toBeFalsy();
      expect((await lookup(delegateFrom(grant("planner"), planner, { agent: "refunder", scopes: ["customer.lookup"] }))).isError).toBeFalsy();
      expect((await lookup(delegateFrom(grant("planner"), planner, { agent: "support-agent", scopes: ["customer.lookup"] }))).isError).toBe(true);
    } finally {
      await host.close();
    }
  });

  it("a gateway opens no session for a grant whose did:key agent does not decode, or is not the key in agentKey, on any link", async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "chain-did-")));
    const principalKey = loadPrivateKey(join(fx.dir, "keys", "principal.key"));
    const agent = generateKeyPair();
    const other = generateKeyPair();
    const did = didKeyOf(agent.publicKey);
    const grant = (agentId: string, agentKey?: string) => createDelegation(principalKey, { version: "0.1", principal: "user_456", agent: agentId, scopes: ["stripe.refund"], issuedAt: iso(now - hour), expiresAt: iso(now + hour), ...(agentKey ? { agentKey } : {}) });
    const host = await createGatewayHost(loadConfig(fx.configFile));
    try {
      expect(host.open(grant(did)).agentId).toBe(did);
      expect(host.open(grant(did, publicKeyToPem(agent.publicKey))).agentId).toBe(did);
      expect(() => host.open(grant("did:key:z6Mk0bad"))).toThrow(/^delegation grant rejected: the grant's did:key agent does not decode: /);
      expect(() => host.open(grant(did, publicKeyToPem(other.publicKey)))).toThrow("delegation grant rejected: the grant's agentKey is not the key its did:key agent names");
      // the parent's agentKey signs the sub-grant, so the chain verifies; the parent's did:key names another key
      const sub = delegateFrom(grant(did, publicKeyToPem(other.publicKey)), other, { agent: "refunder", scopes: ["stripe.refund"] });
      expect(() => host.open(sub)).toThrow(`delegation grant rejected: link 0 (${did}): the grant's agentKey is not the key its did:key agent names`);
      // a did:key names a key, and a delegated grant gets its agent id from the agent above it: no caller shows the gateway that key
      const lead = grant(did, publicKeyToPem(agent.publicKey));
      expect(() => host.open(delegateFrom(lead, agent, { agent: didKeyOf(other.publicKey), scopes: ["stripe.refund"] }))).toThrow("delegation grant rejected: the grant is delegated and names its agent by a did:key, and the gateway cannot check that the caller holds that key");
      expect(host.open(delegateFrom(lead, agent, { agent: "refunder", scopes: ["stripe.refund"] })).agentId).toBe("refunder");
    } finally {
      await host.close();
    }
  });
});
