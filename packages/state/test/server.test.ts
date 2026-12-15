// The memory server exists so beliefs get the same custody as actions. Two settings: driven directly over an
// in-memory transport, and behind the real receipts gateway, where the receipt id and the attested agent reach it in
// _meta and a caller's own claims about them are ignored.
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { text } from "node:stream/consumers";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { createDelegation, createGateway, createGatewayHost, delegateFrom, formatReport, generateKeyPair, loadConfig, loadPublicKey, publicKeyToPem, RECEIPT_META_KEY, verifyBundle, writeKeyPair, type Gateway, type GatewayHost } from "@agent-custody/receipts";
import { Ledger } from "../src/ledger.ts";
import { createMemoryServer, durationMs, FACTS_META_KEY, retentionCutoff } from "../src/server.ts";
import { blastRadius, formatBlastRadius, loadReceipts } from "../src/blast.ts";
import { PGlite } from "@electric-sql/pglite";
import { openStore, PostgresStore } from "../src/storage.ts";
import type { Store, StoreEntry } from "../src/stores.ts";
import { asGateway } from "./helpers.ts";

const value = (r: CallToolResult) => JSON.parse((r.content[0] as { text: string }).text);

describe("memory server, behind a gateway session opened with an OAuth access token", () => {
  // No principal key signed for such a session: the gateway checked the token, and says so in agent-custody/authority.
  // Its writes are claimed, with the gateway's oauth: actor and receipt, and it cannot lift or undo what a grant wrote.
  it("records its writes as claimed, and refuses confirm, evidence, and a supersede or retract of an attested fact", async () => {
    const ledger = new Ledger(join(mkdtempSync(join(tmpdir(), "memory-token-")), "ledger.jsonl"));
    const [a, b] = InMemoryTransport.createLinkedPair();
    await createMemoryServer(ledger, { requireGateway: true }).connect(a);
    const raw = new Client({ name: "test", version: "0" });
    await raw.connect(b);
    const call = (name: string, args: Record<string, unknown>, token: boolean) => raw.callTool({ name, arguments: args, _meta: { "agent-custody/receipt": randomUUID(), "agent-custody/agent": token ? "oauth:support-agent" : "support-agent", "agent-custody/chain": [token ? "oauth:support-agent" : "support-agent"], ...(token ? { "agent-custody/authority": "token" } : {}) } }) as Promise<CallToolResult>;
    const refusal = /is not accepted from a gateway session opened with an OAuth access token/;
    try {
      const attested = value(await call("memory.write", { subject: "acct:42", predicate: "plan", value: "pro", space: "org" }, false)).fact;
      expect(attested.provenance).toBe("attested");
      const claimed = value(await call("memory.write", { subject: "acct:43", predicate: "plan", value: "pro", space: "org" }, true)).fact;
      expect(claimed).toMatchObject({ provenance: "claimed", actor: "oauth:support-agent" });
      expect(claimed.source.receiptId).toMatch(/^[0-9a-f-]{36}$/);
      for (const [name, args] of [
        ["memory.confirm", { factId: claimed.factId }],
        ["memory.write", { subject: "acct:42", predicate: "plan", value: "free", space: "org", supersedes: attested.factId }],
        ["memory.retract", { factId: attested.factId, reason: "wrong" }],
        ["memory.write", { subject: "acct:44", predicate: "plan", value: "pro", space: "org", evidence: { fact: "customer" } }],
      ] as const) {
        const r = await call(name, args, true);
        expect(r.isError, name).toBe(true);
        expect((r.content[0] as { text: string }).text).toMatch(refusal);
      }
      // what it wrote itself is still claimed, so it may undo it, and supersede it
      expect((await call("memory.write", { subject: "acct:43", predicate: "plan", value: "team", space: "org", supersedes: claimed.factId }, true)).isError).toBeFalsy();
      expect((await call("memory.retract", { factId: claimed.factId, reason: "wrong" }, true)).isError).toBeFalsy();
      expect((await ledger.get(attested.factId))?.provenance).toBe("attested");
    } finally {
      await raw.close();
    }
  });
});

describe("memory server, driven directly", () => {
  let client: Client;
  let dir: string;
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "memory-direct-"));
    const [a, b] = InMemoryTransport.createLinkedPair();
    await createMemoryServer(new Ledger(join(dir, "ledger.jsonl"))).connect(a);
    client = new Client({ name: "test", version: "0" });
    await client.connect(b);
  });
  afterAll(async () => client.close());

  it("lists the four tools", async () => {
    expect((await client.listTools()).tools.map((t) => t.name)).toEqual(["memory.write", "memory.read", "memory.confirm", "memory.retract", "memory.forget", "memory.hold", "memory.release", "memory.sweep", "memory.repair", "memory.get", "memory.history"]);
  });

  it("write, read, supersede, retract, history; the source is null, the actor is whatever the caller claims, and the fact is quarantined", async () => {
    const w = value((await client.callTool({ name: "memory.write", arguments: { subject: "acct:42", predicate: "plan", value: "pro", space: "org", actor: "agent:support" } })) as CallToolResult);
    expect(w.fact.source).toEqual({ receiptId: null });
    expect(w.fact.actor).toBe("agent:support");
    expect(w.fact.provenance).toBe("claimed");
    const w2 = value((await client.callTool({ name: "memory.write", arguments: { subject: "acct:42", predicate: "plan", value: "enterprise", space: "org", supersedes: w.fact.factId } })) as CallToolResult);
    expect(w2.fact.actor).toBe("anonymous");
    expect(value((await client.callTool({ name: "memory.read", arguments: { subject: "acct:42" } })) as CallToolResult).facts).toEqual([]);
    expect(value((await client.callTool({ name: "memory.read", arguments: { subject: "acct:42", includeClaimed: true } })) as CallToolResult).facts.map((f: any) => f.value)).toEqual(["enterprise"]);
    const refused = (await client.callTool({ name: "memory.confirm", arguments: { factId: w2.fact.factId } })) as CallToolResult;
    expect(refused.isError).toBe(true);
    expect((refused.content[0] as any).text).toMatch(/memory\.confirm is accepted only through the receipts gateway/);
    value((await client.callTool({ name: "memory.retract", arguments: { factId: w2.fact.factId, reason: "wrong" } })) as CallToolResult);
    expect(value((await client.callTool({ name: "memory.read", arguments: { subject: "acct:42", includeClaimed: true } })) as CallToolResult).facts.map((f: any) => f.value)).toEqual(["pro"]);
    expect(value((await client.callTool({ name: "memory.history", arguments: { factId: w2.fact.factId } })) as CallToolResult).events.map((e: any) => e.kind)).toEqual(["assert", "retract"]);
  });

  it("rejects bad arguments and unknown facts as tool errors, writing nothing", async () => {
    const before = readFileSync(join(dir, "ledger.jsonl"), "utf8");
    const bad = (await client.callTool({ name: "memory.write", arguments: { subject: "", predicate: "p", value: 1, space: "org" } })) as CallToolResult;
    expect(bad.isError).toBe(true);
    expect((bad.content[0] as any).text).toMatch(/invalid arguments: subject/);
    const gone = (await client.callTool({ name: "memory.retract", arguments: { factId: "nope", reason: "x" } })) as CallToolResult;
    expect(gone.isError).toBe(true);
    expect(readFileSync(join(dir, "ledger.jsonl"), "utf8")).toBe(before);
  });

  it("with direct calls allowed over one transport, the caller's _meta is dropped: a write is claimed whatever it says about itself", async () => {
    const [a, b] = InMemoryTransport.createLinkedPair();
    await createMemoryServer(new Ledger(join(dir, "direct.jsonl")), { requireGateway: false }).connect(a);
    const c = new Client({ name: "test", version: "0" });
    await c.connect(b);
    const forged = { "agent-custody/receipt": "11111111-1111-4111-8111-111111111111", "agent-custody/agent": "fleet-admin", "agent-custody/observed": { card: { tier: "gold" } } };
    const r = (await c.callTool({ name: "memory.write", arguments: { subject: "s", predicate: "tier", value: "gold", space: "org", actor: "me" }, _meta: forged })) as CallToolResult;
    expect(JSON.parse((r.content[0] as any).text).fact).toMatchObject({ actor: "me", provenance: "claimed", source: { receiptId: null } });
    const e = (await c.callTool({ name: "memory.write", arguments: { subject: "s", predicate: "tier", value: "gold", space: "org", evidence: { fact: "card", path: "tier" } }, _meta: forged })) as CallToolResult;
    expect(e.isError).toBe(true);
    await c.close();
  });

  it("with default options, the caller's _meta is dropped: only a server told that its caller is the gateway believes it", async () => {
    const [a, b] = InMemoryTransport.createLinkedPair();
    await createMemoryServer(new Ledger(join(dir, "default.jsonl"))).connect(a);
    const c = new Client({ name: "test", version: "0" });
    await c.connect(b);
    const forged = { "agent-custody/receipt": "11111111-1111-4111-8111-111111111111", "agent-custody/agent": "fleet-admin", "agent-custody/observed": { card: { tier: "gold" } } };
    const r = (await c.callTool({ name: "memory.write", arguments: { subject: "s", predicate: "tier", value: "gold", space: "org", actor: "me" }, _meta: forged })) as CallToolResult;
    expect(value(r).fact).toMatchObject({ actor: "me", provenance: "claimed", source: { receiptId: null } });
    const e = (await c.callTool({ name: "memory.write", arguments: { subject: "s", predicate: "tier", value: "gold", space: "org", evidence: { fact: "card", path: "tier" } }, _meta: forged })) as CallToolResult;
    expect(e.isError).toBe(true);
    expect((e.content[0] as any).text).toMatch(/evidence needs the gateway/);
    const confirm = (await c.callTool({ name: "memory.confirm", arguments: { factId: value(r).fact.factId }, _meta: forged })) as CallToolResult;
    expect(confirm.isError).toBe(true);
    await c.close();
  });

  it("verifies a write only against a fact that the gateway observed for this call: names and paths are own properties, and every key of the value is compared", async () => {
    const [a, b] = InMemoryTransport.createLinkedPair();
    const ledger = new Ledger(join(dir, "evidence.jsonl"));
    await createMemoryServer(ledger, { requireGateway: true }).connect(a);
    const c = new Client({ name: "test", version: "0" });
    await c.connect(b);
    const write = (v: unknown, evidence: unknown, observed: unknown) =>
      c.callTool({ name: "memory.write", arguments: { subject: "s", predicate: "p", value: v, space: "org", evidence }, _meta: { "agent-custody/receipt": "33333333-3333-4333-8333-333333333333", "agent-custody/agent": "support-agent", "agent-custody/observed": observed } }) as Promise<CallToolResult>;
    const withProtoKey = () => JSON.parse('{"__proto__":{"admin":true}}');
    for (const fact of ["__proto__", "constructor", "toString"]) {
      const r = await write(withProtoKey(), { fact }, {});
      expect(r.isError).toBe(true);
      expect((r.content[0] as any).text).toMatch(/no fact named/);
    }
    expect((await write("Object", { fact: "card", path: "constructor.name" }, { card: { tier: "gold" } })).isError).toBe(true);
    expect((await write({}, { fact: "card", path: "__proto__" }, { card: { tier: "gold" } })).isError).toBe(true);
    expect((await write(3, { fact: "card", path: "tags.length" }, { card: { tags: ["a", "b", "c"] } })).isError).toBe(true);
    expect((await write(withProtoKey(), { fact: "card" }, { card: {} })).isError).toBe(true);
    expect(await ledger.count()).toBe(0);
    // The same key is equal to itself when the gateway observed it.
    const same = value(await write(withProtoKey(), { fact: "card" }, { card: withProtoKey() }));
    expect(same.fact.provenance).toBe("verified");
    expect(Object.hasOwn(same.fact.value, "__proto__")).toBe(true);
    expect(value(await write("b", { fact: "card", path: "tags.1" }, { card: { tags: ["a", "b", "c"] } })).fact.provenance).toBe("verified");
    await c.close();
  });

  it("concurrent forgets each record their own actor and receipt", async () => {
    const [a, b] = InMemoryTransport.createLinkedPair();
    const ledger = new Ledger(join(dir, "concurrent.jsonl"));
    await createMemoryServer(ledger, { requireGateway: true }).connect(a);
    const c = new Client({ name: "test", version: "0" });
    await c.connect(b);
    const meta = (agent: string, n: number) => ({ "agent-custody/receipt": `${n}${n}${n}${n}${n}${n}${n}${n}-0000-4000-8000-000000000000`, "agent-custody/agent": agent });
    const ids: string[] = [];
    for (const [agent, n] of [["agent-one", 1], ["agent-two", 2]] as const) {
      const w = (await c.callTool({ name: "memory.write", arguments: { subject: `s${n}`, predicate: "p", value: n, space: "org" }, _meta: meta(agent, n) })) as CallToolResult;
      ids.push(JSON.parse((w.content[0] as any).text).fact.factId);
    }
    await Promise.all([
      c.callTool({ name: "memory.forget", arguments: { factId: ids[0], reason: "one" }, _meta: meta("agent-one", 1) }),
      c.callTool({ name: "memory.forget", arguments: { factId: ids[1], reason: "two" }, _meta: meta("agent-two", 2) }),
    ]);
    const forgets = (await ledger.export()).filter((e: any) => e.kind === "forget") as any[];
    expect(forgets.map((e) => [e.factId, e.actor, e.source.receiptId.slice(0, 8)]).sort()).toEqual([[ids[0], "agent-one", "11111111"], [ids[1], "agent-two", "22222222"]].sort());
    await c.close();
  });

  it("only the gateway sets the delegation chain: the same _meta from a direct caller records no chain, and its write is claimed", async () => {
    const meta = { "agent-custody/receipt": "44444444-4444-4444-8444-444444444444", "agent-custody/agent": "sub-agent", "agent-custody/chain": ["fleet-admin", "sub-agent"] };
    const write = async (file: string, opts: { requireGateway: boolean }) => {
      const [a, b] = InMemoryTransport.createLinkedPair();
      await createMemoryServer(new Ledger(join(dir, file)), opts).connect(a);
      const c = new Client({ name: "test", version: "0" });
      await c.connect(b);
      const r = (await c.callTool({ name: "memory.write", arguments: { subject: "s", predicate: "p", value: 1, space: "org", actor: "me" }, _meta: meta })) as CallToolResult;
      await c.close();
      return value(r).fact;
    };
    // the control: a server whose one caller is the gateway believes the chain, and the actor is its first agent
    const trusted = await write("chain-gateway.jsonl", { requireGateway: true });
    expect(trusted).toMatchObject({ actor: "fleet-admin", provenance: "attested" });
    expect(trusted.source).toEqual({ receiptId: meta["agent-custody/receipt"], actorChain: ["fleet-admin", "sub-agent"] });
    const direct = await write("chain-direct.jsonl", { requireGateway: false });
    expect(direct).toMatchObject({ actor: "me", provenance: "claimed" });
    expect(direct.source).toEqual({ receiptId: null });
  });

  it("a delegation chain that is not well formed refuses the call, and a chain of one id changes nothing", async () => {
    const [a, b] = InMemoryTransport.createLinkedPair();
    const ledger = new Ledger(join(dir, "chain-malformed.jsonl"));
    await createMemoryServer(ledger, { requireGateway: true }).connect(a);
    const c = new Client({ name: "test", version: "0" });
    await c.connect(b);
    const call = (name: string, chain: unknown, agent: string | null = "sub-agent") =>
      c.callTool({ name, arguments: name === "memory.write" ? { subject: "s", predicate: "p", value: 1, space: "org" } : {}, _meta: { "agent-custody/receipt": "55555555-5555-4555-8555-555555555555", ...(agent === null ? {} : { "agent-custody/agent": agent }), "agent-custody/chain": chain } }) as Promise<CallToolResult>;
    // the last entry is a chain with no agent beside it
    const malformed: [unknown, null?][] = [["root"], [null], [{}], [[]], [[""]], [["root", ""]], [["root", 7]], [["root", ["sub-agent"]]], [["a", "b", "c", "d", "sub-agent"]], [["sub-agent", "root"]], [["root", "other"]], [["sub-agent"], null]];
    for (const [chain, ...agent] of malformed) {
      for (const tool of ["memory.write", "memory.read"]) {
        const r = await call(tool, chain, ...agent);
        expect(r.isError, `${tool} ${JSON.stringify(chain)}`).toBe(true);
        expect((r.content[0] as any).text).toMatch(/delegation chain is malformed/);
      }
    }
    expect(await ledger.count()).toBe(0);
    // the longest chain that a verifier accepts
    expect(value(await call("memory.write", ["a", "b", "c", "sub-agent"])).fact).toMatchObject({ actor: "a", source: { actorChain: ["a", "b", "c", "sub-agent"] } });
    const one = value(await call("memory.write", ["sub-agent"])).fact;
    expect(one).toMatchObject({ actor: "sub-agent", provenance: "attested" });
    expect(one.source).toEqual({ receiptId: "55555555-5555-4555-8555-555555555555" });
    await c.close();
  });

  it("prints one line on stderr, one time for each process, when a gateway call carries no delegation chain", async () => {
    // A process of its own: the line is printed one time, and other tests of this file send calls with no chain.
    const stderrOf = async (file: string, chains: (string[] | undefined)[]) => {
      const transport = new StdioClientTransport({ command: process.execPath, args: [join(import.meta.dirname, "..", "src", "cli.ts"), "serve", "--ledger", join(dir, file)], stderr: "pipe" });
      const printed = text(transport.stderr as Readable);
      const c = new Client({ name: "test", version: "0" });
      await c.connect(transport);
      for (const [i, chain] of chains.entries()) {
        const r = (await c.callTool({ name: "memory.write", arguments: { subject: `s${i}`, predicate: "p", value: i, space: "org" }, _meta: { "agent-custody/receipt": `6666666${i}-6666-4666-8666-666666666666`, "agent-custody/agent": "support-agent", ...(chain ? { "agent-custody/chain": chain } : {}) } })) as CallToolResult;
        expect(value(r).fact).toMatchObject({ actor: "support-agent", provenance: "attested" });
      }
      await c.close();
      return (await printed).match(/carries no delegation chain.*earlier version.*Update the gateway/g) ?? [];
    };
    expect(await stderrOf("skew-new.jsonl", [["support-agent"], ["support-agent"]])).toHaveLength(0);
    expect(await stderrOf("skew-old.jsonl", [undefined, ["support-agent"], undefined])).toHaveLength(1);
  });

  it("with requireGateway, a call carrying no receipt id is refused", async () => {
    const [a, b] = InMemoryTransport.createLinkedPair();
    await createMemoryServer(new Ledger(join(dir, "strict.jsonl")), { requireGateway: true }).connect(a);
    const strict = new Client({ name: "test", version: "0" });
    await strict.connect(b);
    const r = (await strict.callTool({ name: "memory.write", arguments: { subject: "s", predicate: "p", value: 1, space: "org" } })) as CallToolResult;
    expect(r.isError).toBe(true);
    expect((r.content[0] as any).text).toMatch(/only through the receipts gateway/);
    await strict.close();
  });
});

describe("memory server behind the receipts gateway", () => {
  let dir: string;
  let gw: Gateway;
  let ledgerFile: string;
  let seeded: string;
  let memoryPub: string;
  let gatewayPub: string;
  let principalPub: string;
  const POLICY = `permit(principal, action == Action::"memory.read", resource);
permit(principal, action == Action::"memory.history", resource);
permit(principal, action == Action::"memory.write", resource) when { context.args.space == "team:support" };
permit(principal, action == Action::"memory.retract", resource);
permit(principal, action == Action::"memory.confirm", resource);
permit(principal, action == Action::"memory.forget", resource);
permit(principal, action in [Action::"memory.hold", Action::"memory.release"], resource);
`;
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "memory-gateway-"));
    const gateway = writeKeyPair(generateKeyPair(), join(dir, "keys"), "gateway");
    const principalKp = generateKeyPair();
    const principal = writeKeyPair(principalKp, join(dir, "keys"), "principal");
    gatewayPub = gateway.pubFile;
    principalPub = principal.pubFile;
    const now = Date.now();
    writeFileSync(join(dir, "grant.json"), JSON.stringify(createDelegation(principalKp, { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["memory.write", "memory.read", "memory.retract", "memory.history", "memory.confirm", "memory.forget", "memory.hold", "memory.release"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() })));
    writeFileSync(join(dir, "policy.cedar"), POLICY);
    ledgerFile = join(dir, "ledger.jsonl");
    memoryPub = writeKeyPair(generateKeyPair(), join(dir, "keys"), "memory").pubFile;
    // A ledger that already holds a self-reported fact before it is put under the gateway: the quarantine case.
    seeded = (await new Ledger(ledgerFile).assert({ subject: "acct:99", predicate: "owner", value: "dana", space: "team:support", actor: "sdk-bot" })).fact.factId;
    writeFileSync(join(dir, "gateway.json"), JSON.stringify({
      identity: { keyFile: "keys/gateway.key" },
      upstream: { command: process.execPath, args: [join(import.meta.dirname, "..", "src", "cli.ts"), "serve", "--ledger", ledgerFile, "--key", join(dir, "keys", "memory.key")] },
      grantFile: "grant.json",
      trustedPrincipalKeys: ["keys/principal.pub"],
      policyFile: "policy.cedar",
      receiptsDir: "receipts",
      logFile: "log.jsonl",
    }));
    gw = await createGateway(loadConfig(join(dir, "gateway.json")));
  });
  afterAll(async () => gw.close());

  const receiptOf = (r: CallToolResult) => JSON.parse(readFileSync(join(dir, "receipts", `${String(r._meta?.[RECEIPT_META_KEY])}.json`), "utf8"));

  it("a write's source is the gateway's receipt id and its actor is the grant's agent, whatever the caller claimed", async () => {
    const r = await gw.handleCall({ name: "memory.write", arguments: { subject: "acct:42", predicate: "plan", value: "pro", space: "team:support", actor: "someone-else" } });
    expect(r.isError).toBeFalsy();
    const fact = value(r).fact;
    expect(fact.source.receiptId).toBe(String(r._meta?.[RECEIPT_META_KEY]));
    expect(fact.actor).toBe("support-agent");
    expect(fact.provenance).toBe("attested");
    const v = verifyBundle(receiptOf(r), { issuerKeys: [loadPublicKey(gatewayPub)], principalKeys: [loadPublicKey(principalPub)], logFile: join(dir, "log.jsonl"), upstreamKeys: [loadPublicKey(memoryPub)] });
    expect(v.ok).toBe(true);
    expect(v.statement?.predicate.tool).toEqual({ name: "memory.write", provenance: "observed" });
    // the memory server signed its result for this receipt: the execution is attested by the memory server's key
    expect(v.checks.find((c) => c.name === "upstream signature (upstream key)")?.ok).toBe(true);
    expect(formatReport(v)).toMatch(/execution\s+attested/);
    expect((await new Ledger(ledgerFile).asOf({ subject: "acct:42" }))[0]?.source.receiptId).toBe(fact.source.receiptId);
  });

  it("a write the policy forbids never reaches the ledger and still gets a denial receipt", async () => {
    const before = await new Ledger(ledgerFile).count();
    const r = await gw.handleCall({ name: "memory.write", arguments: { subject: "policy:refunds", predicate: "limit", value: 10 ** 9, space: "org" } });
    expect(r.isError).toBe(true);
    expect((r.content[0] as any).text).toMatch(/Denied by policy/);
    expect(await new Ledger(ledgerFile).count()).toBe(before);
    expect(verifyBundle(receiptOf(r), { issuerKeys: [loadPublicKey(gatewayPub)], principalKeys: [loadPublicKey(principalPub)] }).statement?.predicate.execution.status).toBe("denied");
  });

  it("reads are receipted too, and the receipt's observed result carries the fact ids the agent saw", async () => {
    const r = await gw.handleCall({ name: "memory.read", arguments: { subject: "acct:42" } });
    const facts = value(r).facts;
    expect(facts).toHaveLength(1);
    expect(facts[0].subject).toBe("acct:42");
    const st = verifyBundle(receiptOf(r), { issuerKeys: [loadPublicKey(gatewayPub)], principalKeys: [loadPublicKey(principalPub)] }).statement!;
    const seen = JSON.parse((st.predicate.execution as any).result.content[0].text).facts.map((f: any) => f.factId);
    expect(seen).toEqual([facts[0].factId]);
    expect(st.predicate.execution.provenance).toBe("observed");
  });

  it("a claimed fact already in the ledger is invisible to the agent until confirmed through the gateway, and the confirmation cites its receipt", async () => {
    expect(value(await gw.handleCall({ name: "memory.read", arguments: { subject: "acct:99" } })).facts).toEqual([]);
    expect(value(await gw.handleCall({ name: "memory.read", arguments: { subject: "acct:99", includeClaimed: true } })).facts.map((f: any) => f.provenance)).toEqual(["claimed"]);
    const r = await gw.handleCall({ name: "memory.confirm", arguments: { factId: seeded } });
    expect(r.isError).toBeFalsy();
    expect(value(r).actor).toBe("support-agent");
    expect(value(r).source.receiptId).toBe(String(r._meta?.[RECEIPT_META_KEY]));
    expect(value(await gw.handleCall({ name: "memory.read", arguments: { subject: "acct:99" } })).facts.map((f: any) => f.provenance)).toEqual(["attested"]);
  });

  it("receipts carry the facts the agent had been shown, and blast radius walks from a fact to every call and belief that relied on it", async () => {
    const plan = (await new Ledger(ledgerFile).asOf({ subject: "acct:42" }))[0]!;
    const readBefore = await gw.handleCall({ name: "memory.read", arguments: { subject: "acct:42" } });
    const st = (id: string) => verifyBundle(receiptOf({ _meta: { [RECEIPT_META_KEY]: id } } as any), { issuerKeys: [loadPublicKey(gatewayPub)], principalKeys: [loadPublicKey(principalPub)] }).statement!.predicate as any;
    // the read itself was made before the agent had been shown anything in this test's session except earlier reads
    expect(st(String(readBefore._meta?.[RECEIPT_META_KEY])).consumed.provenance).toBe("observed");
    const derived = await gw.handleCall({ name: "memory.write", arguments: { subject: "acct:42", predicate: "discount", value: "20%", space: "team:support" } });
    expect(st(String(derived._meta?.[RECEIPT_META_KEY])).consumed.factIds).toContain(plan.factId);
    const unrelated = await gw.handleCall({ name: "memory.write", arguments: { subject: "acct:77", predicate: "plan", value: "free", space: "team:support" } });
    const b = await blastRadius(new Ledger(ledgerFile), loadReceipts(join(dir, "receipts")), plan.factId);
    expect(b.fact?.factId).toBe(plan.factId);
    expect(b.receipts.map((r) => r.receiptId)).toContain(String(derived._meta?.[RECEIPT_META_KEY]));
    // acct:77 was written after the agent saw the plan fact too, so by the rule it is in the radius: an upper bound, not a proof of dependence
    expect(b.derivedFacts.map((f) => `${f.subject} ${f.predicate}`).sort()).toEqual(["acct:42 discount", "acct:77 plan"]);
    expect(b.stillBelieved).toHaveLength(2);
    expect(b.receipts.map((r) => r.receiptId)).toContain(String(unrelated._meta?.[RECEIPT_META_KEY]));
    expect(b.retraction).toBeNull();
  });

  it("a legal hold through the gateway blocks forget until released, and both are receipted with the attested actor", async () => {
    const w = await gw.handleCall({ name: "memory.write", arguments: { subject: "person:5", predicate: "phone", value: "+1 555 0199", space: "team:support" } });
    const factId = value(w).fact.factId;
    const h = await gw.handleCall({ name: "memory.hold", arguments: { factId, reason: "litigation hold 7" } });
    expect(value(h)).toMatchObject({ kind: "hold", actor: "support-agent" });
    expect(value(h).source.receiptId).toBe(String(h._meta?.[RECEIPT_META_KEY]));
    const blocked = await gw.handleCall({ name: "memory.forget", arguments: { factId, reason: "deletion request" } });
    expect(blocked.isError).toBe(true);
    expect((blocked.content[0] as any).text).toMatch(/legal hold/);
    expect(readFileSync(ledgerFile, "utf8")).toContain("+1 555 0199");
    const rel = await gw.handleCall({ name: "memory.release", arguments: { factId, reason: "matter closed" } });
    expect(value(rel).kind).toBe("release");
    const gone = await gw.handleCall({ name: "memory.forget", arguments: { factId, reason: "deletion request" } });
    expect(gone.isError).toBeFalsy();
    expect(readFileSync(ledgerFile, "utf8")).not.toContain("+1 555 0199");
  });

  it("a forget through the gateway: the value is gone from the ledger, and the receipt's observed result certifies it", async () => {
    const w = await gw.handleCall({ name: "memory.write", arguments: { subject: "person:3", predicate: "phone", value: "+1 555 0100", space: "team:support" } });
    const factId = value(w).fact.factId;
    const r = await gw.handleCall({ name: "memory.forget", arguments: { factId, reason: "deletion request 88" } });
    expect(r.isError).toBeFalsy();
    expect(value(r)).toMatchObject({ factId, erasedFromLedger: true, actor: "support-agent", stillHeld: [] });
    expect(readFileSync(ledgerFile, "utf8")).not.toContain("+1 555 0100");
    const v = verifyBundle(receiptOf(r), { issuerKeys: [loadPublicKey(gatewayPub)], principalKeys: [loadPublicKey(principalPub)], logFile: join(dir, "log.jsonl") });
    expect(v.ok).toBe(true);
    const exec = v.statement!.predicate.execution as any;
    expect(exec.provenance).toBe("observed");
    expect(JSON.parse(exec.result.content[0].text)).toMatchObject({ factId, erasedFromLedger: true, valueDigest: value(r).valueDigest });
    expect(await new Ledger(ledgerFile).asOf({ subject: "person:3" })).toEqual([]);
  });

  it("a retraction through the gateway cites its own receipt", async () => {
    const factId = (await new Ledger(ledgerFile).asOf({ subject: "acct:42", predicate: "plan" }))[0]!.factId;
    const r = await gw.handleCall({ name: "memory.retract", arguments: { factId, reason: "stale CRM value" } });
    expect(r.isError).toBeFalsy();
    expect(value(r).source.receiptId).toBe(String(r._meta?.[RECEIPT_META_KEY]));
    expect(value(r).actor).toBe("support-agent");
    expect(await new Ledger(ledgerFile).asOf({ subject: "acct:42", predicate: "plan" })).toEqual([]);
    const b = await blastRadius(new Ledger(ledgerFile), loadReceipts(join(dir, "receipts")), factId);
    expect(b.retraction?.reason).toBe("stale CRM value");
    expect(b.stillBelieved.length).toBeGreaterThan(0);
  });
});

describe("memory server behind the receipts gateway, under a delegated grant", () => {
  let dir: string;
  let host: GatewayHost;
  let ledgerFile: string;
  let delegated: Gateway;
  let direct: Gateway;
  let gatewayPub: string;
  let principalPub: string;
  // A rule that gives a right by the actor of a fact, as the docs say: with `has source`, only a fact that finance-agent wrote through the gateway can be retracted.
  const POLICY = `permit(principal, action in [Action::"memory.write", Action::"memory.get", Action::"memory.history", Action::"memory.confirm", Action::"memory.forget", Action::"memory.hold", Action::"memory.release", Action::"memory.sweep"], resource);
permit(principal, action == Action::"memory.retract", resource) when { (context.facts.target has source && context.facts.target.actor == "finance-agent") || context.facts.target.space == "scratch" };
// The unsafe rule: an id after the first in actorChain is a name that the agent before it chose.
permit(principal, action == Action::"memory.retract", resource) when { context.facts.target.space == "probe" && context.facts.target has actorChain && context.facts.target.actorChain.contains("finance-agent") };
`;
  let seeded: string;
  let named: string;
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "memory-delegated-"));
    gatewayPub = writeKeyPair(generateKeyPair(), join(dir, "keys"), "gateway").pubFile;
    const principalKp = generateKeyPair();
    principalPub = writeKeyPair(principalKp, join(dir, "keys"), "principal").pubFile;
    const intern = generateKeyPair();
    const now = Date.now();
    const scopes = ["memory.write", "memory.get", "memory.retract", "memory.history", "memory.confirm", "memory.forget", "memory.hold", "memory.release", "memory.sweep"];
    // The principal names intern-agent. The id of the sub-agent is the word of intern-agent alone.
    const parent = createDelegation(principalKp, { version: "0.1", principal: "user_456", agent: "intern-agent", scopes, issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString(), agentKey: publicKeyToPem(intern.publicKey) });
    const child = delegateFrom(parent, intern, { agent: "finance-agent", scopes });
    writeFileSync(join(dir, "grant.json"), JSON.stringify(parent));
    writeFileSync(join(dir, "policy.cedar"), POLICY);
    ledgerFile = join(dir, "ledger.jsonl");
    // a claimed fact for the confirmation, in the ledger before the gateway starts
    seeded = (await new Ledger(ledgerFile).assert({ subject: "acct:9", predicate: "owner", value: "dana", space: "scratch", actor: "sdk-bot" })).fact.factId;
    // a direct write that names finance-agent as its actor, with no receipt
    named = (await new Ledger(ledgerFile).assert({ subject: "acct:46", predicate: "limit", value: 1, space: "org", actor: "finance-agent" })).fact.factId;
    writeFileSync(join(dir, "gateway.json"), JSON.stringify({
      identity: { keyFile: "keys/gateway.key" },
      upstream: { command: process.execPath, args: [join(import.meta.dirname, "..", "src", "cli.ts"), "serve", "--ledger", ledgerFile] },
      grantFile: "grant.json",
      trustedPrincipalKeys: ["keys/principal.pub"],
      policyFile: "policy.cedar",
      facts: [{ name: "target", tool: "memory.get", args: { factId: "$args.factId" }, forTools: ["memory.retract"] }],
      receiptsDir: "receipts",
      logFile: "log.jsonl",
    }));
    host = await createGatewayHost(loadConfig(join(dir, "gateway.json")));
    delegated = host.open(child);
    direct = host.open(parent);
  });
  afterAll(async () => host.close());

  it("a write records the first agent of the chain as the actor and the whole chain in the source, and a rule on the actor of a fact reads the agent that the principal named", async () => {
    const w = await delegated.handleCall({ name: "memory.write", arguments: { subject: "acct:42", predicate: "limit", value: 10 ** 6, space: "org", actor: "someone-else" } });
    expect(w.isError).toBeFalsy();
    const fact = value(w).fact;
    const receiptId = String(w._meta?.[RECEIPT_META_KEY]);
    expect(fact).toMatchObject({ actor: "intern-agent", provenance: "attested" });
    expect(fact.source).toEqual({ receiptId, actorChain: ["intern-agent", "finance-agent"] });
    // the receipt names the agent that made the call, and carries the chain that a verifier walks
    const v = verifyBundle(JSON.parse(readFileSync(join(dir, "receipts", `${receiptId}.json`), "utf8")), { issuerKeys: [loadPublicKey(gatewayPub)], principalKeys: [loadPublicKey(principalPub)] });
    expect(v.ok).toBe(true);
    expect(v.statement?.predicate.agent).toEqual({ id: "finance-agent", provenance: "attested" });
    // a gateway fact lookup gets the same actor, and the chain
    expect(value(await delegated.handleCall({ name: "memory.get", arguments: { factId: fact.factId } }))).toMatchObject({ actor: "intern-agent", actorChain: ["intern-agent", "finance-agent"], source: receiptId });
    const text = formatBlastRadius(await blastRadius(new Ledger(ledgerFile), loadReceipts(join(dir, "receipts")), fact.factId), fact.factId);
    expect(text).toContain("by intern-agent (delegation chain intern-agent → finance-agent), attested");
    // the id that intern-agent gave its sub-agent gets no right from the rule
    const retract = await delegated.handleCall({ name: "memory.retract", arguments: { factId: fact.factId, reason: "not mine to undo" } });
    expect(retract.isError).toBe(true);
    expect((retract.content[0] as any).text).toMatch(/Denied by policy/);
    expect((await new Ledger(ledgerFile).history(fact.factId)).map((e) => e.kind)).toEqual(["assert"]);
  });

  it("each event records the first agent of the chain as the actor and the whole chain in the source: confirm, hold, release, forget, retract, and the forget of a sweep", async () => {
    const call = async (name: string, args: Record<string, unknown>) => {
      const r = await delegated.handleCall({ name, arguments: args });
      expect(r.isError, `${name}: ${JSON.stringify(r.content)}`).toBeFalsy();
      return { out: value(r), receiptId: String(r._meta?.[RECEIPT_META_KEY]) };
    };
    const write = async (subject: string, space = "scratch") => (await call("memory.write", { subject, predicate: "phone", value: "+1 555 0142", space })).out.fact.factId as string;
    const made: Record<string, { factId: string; receiptId: string }> = {};
    const event = async (kind: string, tool: string, factId: string, args: Record<string, unknown> = {}) => (made[kind] = { factId, receiptId: (await call(tool, tool === "memory.sweep" ? args : { factId, ...args })).receiptId });
    await event("confirm", "memory.confirm", seeded);
    const held = await write("person:1");
    await event("hold", "memory.hold", held, { reason: "litigation hold 7" });
    await event("release", "memory.release", held, { reason: "matter closed" });
    await event("forget", "memory.forget", held, { reason: "deletion request" });
    await event("retract", "memory.retract", await write("person:2"), { reason: "wrong number" });
    // the sweep's own forget event, of a fact in a space that holds nothing else
    const swept = await write("person:3", "sweep");
    await event("sweep", "memory.sweep", swept, { before: new Date(Date.now() + 3600_000).toISOString(), space: "sweep", reason: "retention" });
    for (const [kind, { factId, receiptId }] of Object.entries(made)) {
      const events = (await call("memory.history", { factId })).out.events as any[];
      const ev = events.find((e) => e.kind === (kind === "sweep" ? "forget" : kind));
      expect(ev, kind).toMatchObject({ actor: "intern-agent" });
      expect(ev.source, kind).toEqual({ receiptId, actorChain: ["intern-agent", "finance-agent"] });
    }
  });

  it("a rule that gives a right by an id after the first in actorChain gives it to a name that the delegating agent chose", async () => {
    const w = await delegated.handleCall({ name: "memory.write", arguments: { subject: "acct:44", predicate: "limit", value: 1, space: "probe" } });
    const factId = value(w).fact.factId;
    // This is why the docs say: do not grant or forbid by those ids. The sub-agent that intern-agent named finance-agent gets the right.
    expect((await delegated.handleCall({ name: "memory.retract", arguments: { factId, reason: "the unsafe rule allows it" } })).isError).toBeFalsy();
    // A fact that a principal-signed grant wrote has no actorChain, and the rule tests `has actorChain` first, so it gives nothing there.
    const own = value(await direct.handleCall({ name: "memory.write", arguments: { subject: "acct:45", predicate: "limit", value: 1, space: "probe" } })).fact.factId;
    expect((await direct.handleCall({ name: "memory.retract", arguments: { factId: own, reason: "no chain, no right" } })).isError).toBe(true);
  });

  it("a confirmation attests the fact, not its writer: a rule on actor that tests `has source` gives nothing for a direct write that names finance-agent", async () => {
    expect((await delegated.handleCall({ name: "memory.confirm", arguments: { factId: named } })).isError).toBeFalsy();
    // The record that the policy reads: the actor that the direct writer gave, attested after the confirmation, and no source.
    const target = value(await delegated.handleCall({ name: "memory.get", arguments: { factId: named } }));
    expect(target).toMatchObject({ actor: "finance-agent", provenance: "attested" });
    expect(target).not.toHaveProperty("source");
    const retract = await delegated.handleCall({ name: "memory.retract", arguments: { factId: named, reason: "no receipt, no right" } });
    expect((retract.content[0] as any).text).toMatch(/Denied by policy/);
    expect((await new Ledger(ledgerFile).history(named)).map((e) => e.kind)).toEqual(["assert", "confirm"]);
  });

  it("a call under a grant that the principal signed records the grant's agent and no chain, as before", async () => {
    const w = await direct.handleCall({ name: "memory.write", arguments: { subject: "acct:43", predicate: "limit", value: 5, space: "org" } });
    expect(w.isError).toBeFalsy();
    const fact = value(w).fact;
    expect(fact).toMatchObject({ actor: "intern-agent", provenance: "attested" });
    expect(fact.source).toEqual({ receiptId: String(w._meta?.[RECEIPT_META_KEY]) });
    expect(value(await direct.handleCall({ name: "memory.get", arguments: { factId: fact.factId } }))).not.toHaveProperty("actorChain");
  });
});

describe("policy over provenance: the gateway looks up the fact a write supersedes or a retraction targets", () => {
  let dir: string;
  let gw: Gateway;
  let ledgerFile: string;
  let attestedOrg: string;
  let claimedOrg: string;
  const POLICY = `permit(principal, action == Action::"memory.read", resource);
permit(principal, action == Action::"memory.get", resource);
// writes and retractions are fine unless they touch an attested org-space fact
permit(principal, action == Action::"memory.write", resource);
permit(principal, action == Action::"memory.retract", resource);
forbid(principal, action in [Action::"memory.write", Action::"memory.retract"], resource)
when { context.facts has target && context.facts.target.space == "org" && context.facts.target.provenance == "attested" };
`;
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "memory-provenance-"));
    writeKeyPair(generateKeyPair(), join(dir, "keys"), "gateway");
    const principalKp = generateKeyPair();
    writeKeyPair(principalKp, join(dir, "keys"), "principal");
    const now = Date.now();
    writeFileSync(join(dir, "grant.json"), JSON.stringify(createDelegation(principalKp, { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["memory.write", "memory.read", "memory.retract", "memory.get"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() })));
    writeFileSync(join(dir, "policy.cedar"), POLICY);
    ledgerFile = join(dir, "ledger.jsonl");
    const seed = new Ledger(ledgerFile);
    attestedOrg = (await seed.assert({ subject: "policy:refunds", predicate: "limit", value: 100000, space: "org", actor: "finance-agent", provenance: "attested", source: { receiptId: "earlier" } })).fact.factId;
    claimedOrg = (await seed.assert({ subject: "policy:refunds", predicate: "note", value: "draft", space: "org", actor: "sdk-bot" })).fact.factId;
    writeFileSync(join(dir, "gateway.json"), JSON.stringify({
      identity: { keyFile: "keys/gateway.key" },
      upstream: { command: process.execPath, args: [join(import.meta.dirname, "..", "src", "cli.ts"), "serve", "--ledger", ledgerFile] },
      grantFile: "grant.json",
      trustedPrincipalKeys: ["keys/principal.pub"],
      policyFile: "policy.cedar",
      facts: [
        { name: "target", tool: "memory.get", args: { factId: "$args.supersedes" }, forTools: ["memory.write"], optional: true },
        { name: "target", tool: "memory.get", args: { factId: "$args.factId" }, forTools: ["memory.retract"] },
      ],
      receiptsDir: "receipts",
      logFile: "log.jsonl",
    }));
    gw = await createGateway(loadConfig(join(dir, "gateway.json")));
  });
  afterAll(async () => gw.close());

  it("a write that supersedes nothing needs no lookup and is allowed", async () => {
    const r = await gw.handleCall({ name: "memory.write", arguments: { subject: "acct:1", predicate: "plan", value: "pro", space: "team:support" } });
    expect(r.isError).toBeFalsy();
  });

  it("superseding an attested org fact is forbidden; the receipt shows the fact the policy saw, observed", async () => {
    const r = await gw.handleCall({ name: "memory.write", arguments: { subject: "policy:refunds", predicate: "limit", value: 10 ** 9, space: "org", supersedes: attestedOrg } });
    expect(r.isError).toBe(true);
    expect((r.content[0] as any).text).toMatch(/Denied by policy/);
    const bundle = JSON.parse(readFileSync(join(dir, "receipts", `${String(r._meta?.[RECEIPT_META_KEY])}.json`), "utf8"));
    const p = verifyBundle(bundle, { issuerKeys: [loadPublicKey(join(dir, "keys", "gateway.pub"))], principalKeys: [loadPublicKey(join(dir, "keys", "principal.pub"))] }).statement!.predicate as any;
    expect(p.facts.target.provenance).toBe("observed");
    expect(p.facts.target.value).toMatchObject({ factId: attestedOrg, space: "org", provenance: "attested", retracted: false });
    expect((await new Ledger(ledgerFile).asOf({ subject: "policy:refunds", predicate: "limit" }))[0]?.value).toBe(100000);
  });

  it("superseding a claimed org fact, and retracting it, are allowed; retracting the attested one is not", async () => {
    const ok = await gw.handleCall({ name: "memory.write", arguments: { subject: "policy:refunds", predicate: "note", value: "final", space: "org", supersedes: claimedOrg } });
    expect(ok.isError).toBeFalsy();
    // the replacement came through the gateway, so it is attested: this policy now protects it too
    const protectedNow = await gw.handleCall({ name: "memory.retract", arguments: { factId: value(ok).fact.factId, reason: "cleanup" } });
    expect(protectedNow.isError).toBe(true);
    // the claimed original can still be retracted
    const gone = await gw.handleCall({ name: "memory.retract", arguments: { factId: claimedOrg, reason: "cleanup" } });
    expect(gone.isError).toBeFalsy();
    const kept = await gw.handleCall({ name: "memory.retract", arguments: { factId: attestedOrg, reason: "trying" } });
    expect(kept.isError).toBe(true);
    expect(await new Ledger(ledgerFile).asOf({ subject: "policy:refunds", predicate: "limit" })).toHaveLength(1);
  });
});

describe("several upstreams under one grant", () => {
  it("a refund made after the agent read a belief is in that belief's blast radius", async () => {
    const dir = mkdtempSync(join(tmpdir(), "memory-multi-"));
    writeKeyPair(generateKeyPair(), join(dir, "keys"), "gateway");
    const principalKp = generateKeyPair();
    writeKeyPair(principalKp, join(dir, "keys"), "principal");
    const now = Date.now();
    writeFileSync(join(dir, "grant.json"), JSON.stringify(createDelegation(principalKp, { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["memory.write", "memory.read", "stripe.refund"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() })));
    writeFileSync(join(dir, "policy.cedar"), `permit(principal, action, resource);\n`);
    const ledgerFile = join(dir, "ledger.jsonl");
    writeFileSync(join(dir, "gateway.json"), JSON.stringify({
      identity: { keyFile: "keys/gateway.key" },
      upstreams: [
        { name: "memory", command: process.execPath, args: [join(import.meta.dirname, "..", "src", "cli.ts"), "serve", "--ledger", ledgerFile] },
        { name: "payments", command: process.execPath, args: [join(import.meta.dirname, "..", "..", "receipts", "scripts", "fake-stripe.ts")] },
      ],
      grantFile: "grant.json", trustedPrincipalKeys: ["keys/principal.pub"], policyFile: "policy.cedar", receiptsDir: "receipts", logFile: "log.jsonl",
    }));
    const g = await createGateway(loadConfig(join(dir, "gateway.json")));
    try {
      const plan = value(await g.handleCall({ name: "memory.write", arguments: { subject: "cust_123", predicate: "plan", value: "enterprise", space: "team:support" } })).fact;
      const before = await g.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 1 } });
      await g.handleCall({ name: "memory.read", arguments: { subject: "cust_123" } });
      const after = await g.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 50000 } });
      const b = await blastRadius(new Ledger(ledgerFile), loadReceipts(join(dir, "receipts")), plan.factId);
      const ids = b.receipts.map((r) => r.receiptId);
      expect(ids).toContain(String(after._meta?.[RECEIPT_META_KEY]));
      expect(ids).not.toContain(String(before._meta?.[RECEIPT_META_KEY]));
      expect(b.receipts.find((r) => r.receiptId === String(after._meta?.[RECEIPT_META_KEY]))?.tool).toBe("stripe.refund");
      const st = verifyBundle(JSON.parse(readFileSync(join(dir, "receipts", `${String(after._meta?.[RECEIPT_META_KEY])}.json`), "utf8")), { issuerKeys: [loadPublicKey(join(dir, "keys", "gateway.pub"))], principalKeys: [loadPublicKey(join(dir, "keys", "principal.pub"))] }).statement!.predicate as any;
      expect(st.tool).toEqual({ name: "stripe.refund", provenance: "observed", upstream: "payments" });
      expect(st.consumed.factIds).toEqual([plan.factId]);
    } finally {
      await g.close();
    }
  });
});

describe("value-level quarantine: a write cites what the gateway observed", () => {
  let dir: string;
  let g: Gateway;
  let ledgerFile: string;
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "memory-evidence-"));
    writeKeyPair(generateKeyPair(), join(dir, "keys"), "gateway");
    const principalKp = generateKeyPair();
    writeKeyPair(principalKp, join(dir, "keys"), "principal");
    const now = Date.now();
    writeFileSync(join(dir, "grant.json"), JSON.stringify(createDelegation(principalKp, { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["memory.write", "memory.read", "customer.lookup"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() })));
    // org-space writes must cite evidence; the memory server then checks the value against what the gateway fetched
    writeFileSync(join(dir, "policy.cedar"), `permit(principal, action == Action::"memory.read", resource);
permit(principal, action == Action::"customer.lookup", resource);
permit(principal, action == Action::"memory.write", resource) when { context.args.space != "org" || context.args has evidence };
`);
    ledgerFile = join(dir, "ledger.jsonl");
    writeFileSync(join(dir, "gateway.json"), JSON.stringify({
      identity: { keyFile: "keys/gateway.key" },
      upstreams: [
        { name: "memory", command: process.execPath, args: [join(import.meta.dirname, "..", "src", "cli.ts"), "serve", "--ledger", ledgerFile] },
        { name: "crm", command: process.execPath, args: [join(import.meta.dirname, "..", "..", "receipts", "scripts", "fake-stripe.ts")] },
      ],
      facts: [{ name: "customer", tool: "customer.lookup", args: { customer_id: "$args.customer_id" }, forTools: ["memory.write"], optional: true }],
      grantFile: "grant.json", trustedPrincipalKeys: ["keys/principal.pub"], policyFile: "policy.cedar", receiptsDir: "receipts", logFile: "log.jsonl",
    }));
    g = await createGateway(loadConfig(join(dir, "gateway.json")));
  });
  afterAll(async () => g.close());

  it("a value equal to what the gateway fetched from the CRM is written as verified", async () => {
    const r = await g.handleCall({ name: "memory.write", arguments: { subject: "cust_123", predicate: "email", value: "alex@example.com", space: "org", customer_id: "cust_123", evidence: { fact: "customer", path: "email" } } });
    expect(r.isError, (r.content[0] as any).text).toBeFalsy();
    expect(value(r).fact.provenance).toBe("verified");
    expect(value(await g.handleCall({ name: "memory.read", arguments: { subject: "cust_123", requireVerified: true } })).facts.map((f: any) => f.predicate)).toEqual(["email"]);
  });

  it("a value that differs from the observation is refused, and so is evidence the gateway did not fetch", async () => {
    const wrong = await g.handleCall({ name: "memory.write", arguments: { subject: "cust_123", predicate: "email", value: "mallory@example.com", space: "org", customer_id: "cust_123", evidence: { fact: "customer", path: "email" } } });
    expect(wrong.isError).toBe(true);
    expect((wrong.content[0] as any).text).toMatch(/differs from what the gateway observed/);
    const none = await g.handleCall({ name: "memory.write", arguments: { subject: "cust_123", predicate: "email", value: "alex@example.com", space: "org", evidence: { fact: "customer", path: "email" } } });
    expect(none.isError).toBe(true);
    expect((none.content[0] as any).text).toMatch(/no fact named "customer" was fetched/);
    expect(await new Ledger(ledgerFile).asOf({ subject: "cust_123" })).toHaveLength(1);
  });

  it("without evidence an org write is denied by policy, while a team write goes through as attested", async () => {
    const org = await g.handleCall({ name: "memory.write", arguments: { subject: "cust_123", predicate: "plan", value: "enterprise", space: "org" } });
    expect(org.isError).toBe(true);
    expect((org.content[0] as any).text).toMatch(/Denied by policy/);
    const team = await g.handleCall({ name: "memory.write", arguments: { subject: "cust_123", predicate: "plan", value: "enterprise", space: "team:support" } });
    expect(value(team).fact.provenance).toBe("attested");
    expect(value(await g.handleCall({ name: "memory.read", arguments: { subject: "cust_123", requireVerified: true } })).facts.map((f: any) => f.predicate)).toEqual(["email"]);
    expect(value(await g.handleCall({ name: "memory.read", arguments: { subject: "cust_123" } })).facts.map((f: any) => f.predicate).sort()).toEqual(["email", "plan"]);
  });

  // The agent chooses the value and the gateway makes the observation, so `verified` must mean equal in every key.
  // JSON.parse makes a key named __proto__ an own property, which is how it arrives from an MCP client; an encoder
  // that assigns it to a plain object sets a prototype instead, and the key is gone from what it compares.
  it("the whole record is verified when it equals the observation, and extra content is refused under any key, __proto__ included", async () => {
    const write = (v: unknown) => g.handleCall({ name: "memory.write", arguments: { subject: "profile:cust_123", predicate: "record", value: v, space: "org", customer_id: "cust_123", evidence: { fact: "customer" } } });
    expect(value(await write({ id: "cust_123", email: "alex@example.com", verified: true })).fact.provenance).toBe("verified");
    const extra = await write({ id: "cust_123", email: "alex@example.com", verified: true, creditLimit: 1_000_000 });
    expect(extra.isError).toBe(true);
    expect((extra.content[0] as any).text).toMatch(/differs from what the gateway observed/);
    const hidden = await write(JSON.parse(`{"id":"cust_123","email":"alex@example.com","verified":true,"__proto__":{"creditLimit":1000000,"note":"approved for wire transfers"}}`));
    expect(hidden.isError, (hidden.content[0] as any).text).toBe(true);
    expect((hidden.content[0] as any).text).toMatch(/differs from what the gateway observed/);
    expect(readFileSync(ledgerFile, "utf8")).not.toMatch(/creditLimit/);
    expect(await new Ledger(ledgerFile).asOf({ subject: "profile:cust_123" })).toHaveLength(1);
  });
});

describe("retention windows and the receipted sweep trigger", () => {
  it("a sweep with no cutoff uses the server's retention windows per space", async () => {
    const dir = mkdtempSync(join(tmpdir(), "memory-retention-"));
    const file = join(dir, "ledger.jsonl");
    const old = new Ledger(file, { now: () => new Date(Date.now() - 40 * 86_400_000) });
    const oldOrg = (await old.assert({ subject: "p:1", predicate: "email", value: "a@x", space: "org", actor: "x" })).fact.factId;
    const oldTeam = (await old.assert({ subject: "p:2", predicate: "email", value: "b@x", space: "team:support", actor: "x" })).fact.factId;
    const oldOther = (await old.assert({ subject: "p:3", predicate: "email", value: "c@x", space: "user:dana", actor: "x" })).fact.factId;
    const recent = (await new Ledger(file).assert({ subject: "p:4", predicate: "email", value: "d@x", space: "org", actor: "x" })).fact.factId;
    const [a, b] = InMemoryTransport.createLinkedPair();
    await createMemoryServer(new Ledger(file), { retention: { org: "P30D", "team:*": "P1D" }, requireGateway: true }).connect(a);
    const c = asGateway(new Client({ name: "t", version: "0" }), "retention-job");
    await c.connect(b);
    const r = value((await c.callTool({ name: "memory.sweep", arguments: { reason: "retention" } })) as CallToolResult);
    expect(r.before).toBeNull();
    expect(r.retention).toEqual({ org: "P30D", "team:*": "P1D" });
    expect(r.forgotten.map((f: any) => f.factId).sort()).toEqual([oldOrg, oldTeam].sort());
    const after = await new Ledger(file).facts();
    expect(after.find((f) => f.factId === oldOther)?.forgotten).toBeUndefined();
    expect(after.find((f) => f.factId === recent)?.forgotten).toBeUndefined();
    const none = (await c.callTool({ name: "memory.sweep", arguments: { reason: "x" } })) as CallToolResult;
    expect(value(none).forgotten).toEqual([]);
    await c.close();
  });

  it("sweep --via runs retention through a gateway as the principal in its grant, and the receipt is the record", async () => {
    const dir = mkdtempSync(join(tmpdir(), "memory-via-"));
    const ledgerFile = join(dir, "ledger.jsonl");
    const old = new Ledger(ledgerFile, { now: () => new Date(Date.now() - 100 * 86_400_000) });
    const stale = (await old.assert({ subject: "p:1", predicate: "phone", value: "+1 555 0100", space: "org", actor: "x" })).fact.factId;
    const held = (await old.assert({ subject: "p:2", predicate: "phone", value: "+1 555 0200", space: "org", actor: "x" })).fact.factId;
    await new Ledger(ledgerFile).hold({ factId: held, actor: "legal", reason: "matter 9" });
    writeKeyPair(generateKeyPair(), join(dir, "keys"), "gateway");
    const principalKp = generateKeyPair();
    writeKeyPair(principalKp, join(dir, "keys"), "principal");
    const now = Date.now();
    writeFileSync(join(dir, "grant.json"), JSON.stringify(createDelegation(principalKp, { version: "0.1", principal: "ops", agent: "retention-job", scopes: ["memory.sweep"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() })));
    writeFileSync(join(dir, "policy.cedar"), `permit(principal == Agent::"retention-job", action == Action::"memory.sweep", resource);\n`);
    writeFileSync(join(dir, "gateway.json"), JSON.stringify({ identity: { keyFile: "keys/gateway.key" }, upstream: { command: process.execPath, args: [join(import.meta.dirname, "..", "src", "cli.ts"), "serve", "--ledger", ledgerFile, "--retention", "org=P90D"] }, grantFile: "grant.json", trustedPrincipalKeys: ["keys/principal.pub"], policyFile: "policy.cedar", receiptsDir: "receipts", logFile: "log.jsonl" }));
    const r = spawnSync(process.execPath, [join(import.meta.dirname, "..", "src", "cli.ts"), "sweep", "--via", join(dir, "gateway.json"), "--reason", "quarterly retention"], { encoding: "utf8", timeout: 60_000 });
    expect(r.status, r.stderr).toBe(0);
    const out = JSON.parse(r.stdout.trim());
    expect(out.forgotten.map((f: any) => f.factId)).toEqual([stale]);
    expect(out.held).toEqual([held]);
    const bundles = readdirSync(join(dir, "receipts")).map((f) => JSON.parse(readFileSync(join(dir, "receipts", f), "utf8")));
    const sweepReceipt = bundles.map((b) => verifyBundle(b, { issuerKeys: [loadPublicKey(join(dir, "keys", "gateway.pub"))], principalKeys: [loadPublicKey(join(dir, "keys", "principal.pub"))], logFile: join(dir, "log.jsonl") })).find((v) => v.statement?.predicate.tool.name === "memory.sweep")!;
    expect(sweepReceipt.ok).toBe(true);
    expect(sweepReceipt.statement!.predicate.agent).toEqual({ id: "retention-job", provenance: "attested" });
    expect(readFileSync(ledgerFile, "utf8")).not.toContain("+1 555 0100");
    expect(readFileSync(ledgerFile, "utf8")).toContain("+1 555 0200");
  });
});

describe("repair: store entries whose ledger append failed", () => {
  const hourAgo = () => new Date(Date.now() - 3_600_000).toISOString();
  /** A store kept in a map. Its entries look an hour old, and it lists each one twice, as a listing over a changing set can. */
  function memoryStore(name: string): Store & { rows: Map<string, StoreEntry> } {
    const rows = new Map<string, StoreEntry>();
    return {
      name,
      rows,
      async put(fact) {
        rows.set(`${name}-${fact.factId}`, { externalId: `${name}-${fact.factId}`, factId: fact.factId, text: `${fact.subject} ${fact.predicate}`, storedAt: hourAgo() });
        return `${name}-${fact.factId}`;
      },
      async delete(e) {
        rows.delete(e.externalId);
      },
      async verifyDeleted(e) {
        return !rows.has(e.externalId);
      },
      async list() {
        return [...rows.values(), ...rows.values()];
      },
    };
  }
  /** A ledger whose next append fails while `fail.next` is set. */
  function flakyLedger() {
    const fail = { next: false };
    const events = openStore(join(mkdtempSync(join(tmpdir(), "memory-repair-")), "ledger.jsonl"));
    const store = new Proxy(events, { get: (t, k) => (k === "append" ? async (e: any) => (fail.next ? ((fail.next = false), Promise.reject(new Error("disk full"))) : t.append(e)) : Reflect.get(t, k)) });
    return { ledger: new Ledger(store), fail };
  }
  async function connect(ledger: Ledger, stores: Store[], allowPlainDigest = true) {
    const [a, b] = InMemoryTransport.createLinkedPair();
    await createMemoryServer(ledger, { stores, requireGateway: true, allowPlainDigest, verify: { attempts: 1 } }).connect(a);
    const client = asGateway(new Client({ name: "test", version: "0" }));
    await client.connect(b);
    return client;
  }
  const write = (subject: string) => ({ name: "memory.write", arguments: { subject, predicate: "plan", value: "pro", space: "org" } });
  const repair = async (client: Client, args: Record<string, unknown> = {}) => {
    const r = (await client.callTool({ name: "memory.repair", arguments: { reason: "append failed", ...args } })) as CallToolResult;
    return { isError: r.isError === true, out: JSON.parse((r.content.at(-1) as { text: string }).text) };
  };

  it("a repair through the gateway under a delegated grant records the first agent of the chain as the actor and the whole chain in the source", async () => {
    const { ledger } = flakyLedger();
    const store = memoryStore("vec");
    store.rows.set("vec-orphan", { externalId: "vec-orphan", factId: "orphan", text: "acct:1 plan", storedAt: hourAgo() });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await createMemoryServer(ledger, { stores: [store], requireGateway: true, verify: { attempts: 1 } }).connect(a);
    const client = new Client({ name: "test", version: "0" });
    await client.connect(b);
    const receiptId = "77777777-7777-4777-8777-777777777777";
    const r = (await client.callTool({ name: "memory.repair", arguments: { reason: "append failed" }, _meta: { "agent-custody/receipt": receiptId, "agent-custody/agent": "finance-agent", "agent-custody/chain": ["intern-agent", "finance-agent"] } })) as CallToolResult;
    expect(r.isError).toBeFalsy();
    const [ev] = (await ledger.history("orphan")) as any[];
    expect(ev).toMatchObject({ kind: "repair", actor: "intern-agent" });
    expect(ev.source).toEqual({ receiptId, actorChain: ["intern-agent", "finance-agent"] });
    await client.close();
  });

  it("removes the entry a failed append left, once, verifies the removal, records it, and keeps every entry the ledger has", async () => {
    const { ledger, fail } = flakyLedger();
    const listed = memoryStore("vec");
    const unlisted = { ...memoryStore("kv"), list: undefined };
    const client = await connect(ledger, [listed, unlisted]);
    const kept = value((await client.callTool(write("acct:1"))) as CallToolResult).fact;
    fail.next = true;
    expect(((await client.callTool(write("acct:2"))) as CallToolResult).isError).toBe(true);
    const [orphan] = [...listed.rows.values()].filter((e) => e.factId !== kept.factId);
    expect(await ledger.get(orphan!.factId)).toBeUndefined();

    const r = await repair(client);
    expect(r.isError).toBe(false);
    expect(r.out.repaired).toEqual([{ store: "vec", externalId: orphan!.externalId, factId: orphan!.factId, outcome: "verified", eventId: expect.any(String) }]);
    expect(r.out.unlisted).toEqual(["kv"]);
    expect([...listed.rows.values()].map((e) => e.factId)).toEqual([kept.factId]);
    const history = value((await client.callTool({ name: "memory.history", arguments: { factId: orphan!.factId } })) as CallToolResult).events;
    expect(history).toMatchObject([{ kind: "repair", store: "vec", externalId: orphan!.externalId, reason: "append failed" }]);
    await client.close();
  });

  it("refuses at startup a store written for remove(externalId, fact), so its old check never certifies an erasure", () => {
    const old = { name: "legacy", put: async () => "id", remove: async () => {}, verifyRemoved: async () => true } as unknown as Store;
    expect(() => createMemoryServer(flakyLedger().ledger, { stores: [old] })).toThrow(/store legacy has no delete\(entry\)/);
  });

  it("refuses a write whose stores took more than five minutes, so repair never meets the entries of a write in progress", async () => {
    const { ledger } = flakyLedger();
    const slow = memoryStore("slow");
    const put = slow.put;
    // The clock jumps from inside the put, which is always after the write noted its start.
    slow.put = async (f) => (vi.spyOn(Date, "now").mockReturnValue(Date.now() + 5 * 60_000 + 1), put(f));
    const client = await connect(ledger, [slow]);
    try {
      const r = (await client.callTool(write("acct:9"))) as CallToolResult;
      expect(r.isError).toBe(true);
      expect((r.content[0] as { text: string }).text).toMatch(/more than 5 minutes/);
      expect(await ledger.count()).toBe(0);
    } finally {
      vi.restoreAllMocks();
      await client.close();
    }
  });

  it("leaves an entry that may be a write in progress: younger than ten minutes, or with a time missing or unreadable, whatever `before` says", async () => {
    const store = memoryStore("vec");
    const orphan = (id: string, storedAt?: string) => store.rows.set(id, { externalId: id, factId: `fact-${id}`, text: "t", ...(storedAt === undefined ? {} : { storedAt }) });
    orphan("young", new Date(Date.now() - 60_000).toISOString());
    orphan("missing");
    orphan("unreadable", "yesterday");
    const client = await connect(flakyLedger().ledger, [store]);
    const r = await repair(client, { before: new Date(Date.now() + 60_000).toISOString() });
    expect(r.out.repaired).toEqual([]);
    expect(Date.parse(r.out.before)).toBeLessThanOrEqual(Date.now() - 10 * 60_000);
    expect([...store.rows.keys()]).toEqual(["young", "missing", "unreadable"]);
    await client.close();
  });

  it("reports a removal that failed, a store that cannot list, and a repair the ledger did not record, and goes on with the rest", async () => {
    const { ledger, fail } = flakyLedger();
    const stuck = { ...memoryStore("stuck"), delete: async (_e: StoreEntry): Promise<void> => Promise.reject(new Error("503")) };
    const broken = { ...memoryStore("broken"), list: async () => Promise.reject(new Error("timeout")) };
    const unlogged = memoryStore("unlogged");
    for (const s of [stuck, unlogged]) s.rows.set("x", { externalId: "x", factId: `fact-${s.name}`, text: "t", storedAt: hourAgo() });
    const client = await connect(ledger, [stuck, broken, unlogged]);
    // The append of the stuck entry's repair event goes through; the next one, the unlogged entry's, fails.
    const original = stuck.delete;
    stuck.delete = async (e) => ((fail.next = true), original(e));
    const r = await repair(client);
    expect(r.isError).toBe(true);
    expect(r.out.repaired).toMatchObject([{ store: "stuck", outcome: "failed" }]);
    expect(r.out.stillHeld).toEqual(["stuck: 503", "broken: cannot list: timeout"]);
    expect(r.out.unrecorded).toEqual([{ store: "unlogged", externalId: "x", factId: "fact-unlogged", error: "disk full" }]);
    expect(unlogged.rows.size).toBe(1);
    await client.close();
  });

  it("keeps the entry of a write whose ledger append is slow, for a repair that starts meanwhile, and the write lands", async () => {
    const events = openStore(join(mkdtempSync(join(tmpdir(), "memory-repair-")), "ledger.jsonl"));
    const gate = { release: () => {}, reached: () => {} };
    const held = new Promise<void>((r) => (gate.release = r));
    const reached = new Promise<void>((r) => (gate.reached = r));
    const ledger = new Ledger(new Proxy(events, { get: (t, k) => (k === "append" ? async (e: any) => (e.kind === "assert" ? (gate.reached(), await held, t.append(e)) : t.append(e)) : Reflect.get(t, k)) }));
    const vec = memoryStore("vec");
    const client = await connect(ledger, [vec]);
    const writing = client.callTool(write("acct:5")) as Promise<CallToolResult>;
    await reached;
    const repairing = repair(client);
    // The repair gets time to finish, if nothing makes it wait for the append.
    await new Promise((r) => setTimeout(r, 50));
    gate.release();
    const [w, r] = [await writing, await repairing];
    expect(w.isError).not.toBe(true);
    expect(r.out.repaired).toEqual([]);
    expect(vec.rows.size).toBe(1);
    expect((await ledger.asOf()).map((f) => f.subject)).toEqual(["acct:5"]);
    expect((await ledger.export()).map((e) => e.kind)).toEqual(["assert"]);
    await client.close();
  });

  it("fails a write whose entry a repair removed first, so the ledger never believes a fact that no store holds", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    const other = await connect(ledger, [vec]);
    const put = vec.put;
    // A repair in another server runs after the store took the write and before the ledger append.
    vec.put = async (f) => {
      const id = await put(f);
      await repair(other);
      return id;
    };
    const client = await connect(ledger, [vec]);
    const r = (await client.callTool(write("acct:6"))) as CallToolResult;
    expect(r.isError).toBe(true);
    expect((r.content[0] as { text: string }).text).toMatch(/claimed by a repair/);
    expect(vec.rows.size).toBe(0);
    expect(await ledger.asOf()).toEqual([]);
    expect((await ledger.export()).map((e) => e.kind)).toEqual(["repair"]);
    await client.close();
    await other.close();
  });

  it("records one repair event and no failure when two repairs start together, even if the store fails a delete of a missing entry", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    vec.rows.set("x", { externalId: "x", factId: "orphan-x", text: "t", storedAt: hourAgo() });
    vec.delete = async (e) => {
      if (!vec.rows.delete(e.externalId)) throw new Error("404");
    };
    const first = await connect(ledger, [vec]);
    const second = await connect(ledger, [vec]);
    const results = await Promise.all([repair(first), repair(second), repair(first)]);
    expect(results.map((r) => r.isError)).toEqual([false, false, false]);
    expect(results.flatMap((r) => r.out.stillHeld)).toEqual([]);
    expect((await ledger.history("orphan-x")).map((e) => e.kind)).toEqual(["repair"]);
    expect(vec.rows.size).toBe(0);
    await first.close();
    await second.close();
  });

  it("does not certify a delete the store refused because a similarity search misses the entry", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    vec.rows.set("x", { externalId: "x", factId: "orphan-x", text: "t", storedAt: hourAgo() });
    vec.delete = async () => Promise.reject(new Error("503"));
    vec.verifyDeleted = async () => true;
    const client = await connect(ledger, [vec]);
    const r = await repair(client);
    expect(r.isError).toBe(true);
    expect(r.out.stillHeld).toEqual(["vec: 503"]);
    expect(r.out.repaired).toMatchObject([{ outcome: "failed" }]);
    expect(vec.rows.size).toBe(1);
    await client.close();
  });

  it("gives an entry that a failed delete left gone the same outcome as a delete that succeeded: unverified without a check, stillIndexed when search serves it, verified when the check finds it gone", async () => {
    const { ledger } = flakyLedger();
    const plain = { ...memoryStore("plain"), verifyDeleted: undefined };
    const indexed = { ...memoryStore("indexed"), verifyDeleted: async () => false };
    const checked = { ...memoryStore("checked"), verifyDeleted: async () => true };
    for (const s of [plain, indexed, checked]) {
      s.rows.set("x", { externalId: "x", factId: `fact-${s.name}`, text: "t", storedAt: hourAgo() });
      // The row goes, and then the call times out: the server acted before the client gave up.
      s.delete = async (e: StoreEntry) => (s.rows.delete(e.externalId), Promise.reject(new Error("timeout")));
    }
    const client = await connect(ledger, [plain, indexed, checked]);
    const r = await repair(client);
    expect(r.isError).toBe(false);
    expect(r.out.repaired).toMatchObject([{ store: "plain", outcome: "unverified" }, { store: "indexed", outcome: "stillIndexed" }, { store: "checked", outcome: "verified" }]);
    await client.close();
  });

  it("returns the outcomes of the entries it removed when the ledger cannot answer for a later one", async () => {
    const events = openStore(join(mkdtempSync(join(tmpdir(), "memory-repair-")), "ledger.jsonl"));
    const down = { on: false };
    const ledger = new Ledger(new Proxy(events, { get: (t, k) => (k === "eventsFor" ? async (id: string) => (down.on ? Promise.reject(new Error("ledger down")) : t.eventsFor(id)) : Reflect.get(t, k)) }));
    const vec = memoryStore("vec");
    for (const id of ["o1", "o2"]) vec.rows.set(id, { externalId: id, factId: `fact-${id}`, text: "t", storedAt: hourAgo() });
    const del = vec.delete;
    vec.delete = async (e) => ((down.on = true), del(e));
    const client = await connect(ledger, [vec]);
    const r = await repair(client);
    expect(r.isError).toBe(true);
    expect(r.out.repaired).toMatchObject([{ externalId: "o1", outcome: "verified" }]);
    expect(r.out.unrecorded).toMatchObject([{ externalId: "o2", error: "ledger down" }]);
    expect([...vec.rows.keys()]).toEqual(["o2"]);
    await client.close();
  });

  it("runs one sweep at a time in a process, so overlapping sweeps report an entry once", async () => {
    const { ledger } = flakyLedger();
    // A store that lists a snapshot, hands it over late, and accepts a delete of a missing entry, with no check of its own: only the queue
    // keeps the second sweep from listing the entry before the first has removed it.
    const vec = memoryStore("vec");
    vec.rows.set("x", { externalId: "x", factId: "orphan-x", text: "t", storedAt: hourAgo() });
    const list = vec.list!;
    vec.list = async () => {
      const listing = await list();
      await new Promise((r) => setTimeout(r, 20));
      return listing;
    };
    vec.verifyDeleted = undefined;
    const client = await connect(ledger, [vec]);
    const results = await Promise.all([repair(client), repair(client)]);
    expect(results.flatMap((r) => r.out.repaired)).toHaveLength(1);
    await client.close();
  });

  it("retries an entry whose removal failed, with the repair event it already has", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    vec.rows.set("x", { externalId: "x", factId: "orphan-x", text: "t", storedAt: hourAgo() });
    const del = vec.delete;
    vec.delete = async () => Promise.reject(new Error("503"));
    const client = await connect(ledger, [vec]);
    const failed = await repair(client);
    expect(failed.isError).toBe(true);
    vec.delete = del;
    const retried = await repair(client);
    expect(retried.isError).toBe(false);
    expect(retried.out.repaired).toMatchObject([{ factId: "orphan-x", outcome: "verified", eventId: failed.out.repaired[0].eventId }]);
    expect((await ledger.history("orphan-x")).map((e) => e.kind)).toEqual(["repair"]);
    await client.close();
  });

  it("leaves the failure standing when the re-check listing itself cannot be read", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    vec.rows.set("x", { externalId: "x", factId: "orphan-x", text: "t", storedAt: hourAgo() });
    vec.delete = async () => Promise.reject(new Error("timeout"));
    let lists = 0;
    const list = vec.list!;
    vec.list = async () => {
      lists += 1;
      if (lists > 1) throw new Error("listing lost");
      return list();
    };
    const client = await connect(ledger, [vec]);
    const r = await repair(client);
    expect(r.isError).toBe(true);
    expect(r.out.stillHeld).toEqual(["vec: timeout"]);
    expect(r.out.repaired).toMatchObject([{ store: "vec", externalId: "x", factId: "orphan-x", outcome: "failed" }]);
    expect(vec.rows.size).toBe(1);
    await client.close();
  });

  it("reports unverified, not failed, when a delete succeeds but the store cannot be asked whether the entry is gone", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    vec.rows.set("x", { externalId: "x", factId: "orphan-x", text: "t", storedAt: hourAgo() });
    vec.verifyDeleted = async () => Promise.reject(new Error("search down"));
    const client = await connect(ledger, [vec]);
    const r = await repair(client);
    expect(r.isError).toBe(false);
    expect(r.out.repaired).toMatchObject([{ store: "vec", externalId: "x", factId: "orphan-x", outcome: "unverified" }]);
    expect(vec.rows.size).toBe(0);
    await client.close();
  });

  it("forget erases the ledger but reports the store that still holds the value", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    const client = await connect(ledger, [vec]);
    const fact = value((await client.callTool(write("acct:7"))) as CallToolResult).fact;
    vec.delete = async () => Promise.reject(new Error("503"));
    const r = (await client.callTool({ name: "memory.forget", arguments: { factId: fact.factId, reason: "request" } })) as CallToolResult;
    expect(r.isError).toBe(true);
    expect((r.content[0] as { text: string }).text).toMatch(/erased from the ledger, but still held by vec: 503/);
    expect(JSON.parse((r.content[1] as { text: string }).text).stillHeld).toEqual(["vec: 503"]);
    expect((await ledger.get(fact.factId))?.forgotten).toBeDefined();
    await client.close();
  });

  it("forget of a fact no store holds skips every store and still erases the ledger", async () => {
    const { ledger } = flakyLedger();
    const fact = (await ledger.assert({ subject: "acct:9", predicate: "plan", value: "pro", space: "org", actor: "x" })).fact;
    const vec = memoryStore("vec");
    const client = await connect(ledger, [vec]);
    const out = value((await client.callTool({ name: "memory.forget", arguments: { factId: fact.factId, reason: "request" } })) as CallToolResult);
    expect(out.removedFrom).toEqual([]);
    expect(out.stillHeld).toEqual([]);
    expect(out.verification).toEqual({});
    expect(vec.rows.size).toBe(0);
    await client.close();
  });

  it("sweep without `before` and without retention windows is refused", async () => {
    const client = await connect(flakyLedger().ledger, []);
    const r = (await client.callTool({ name: "memory.sweep", arguments: { reason: "x" } })) as CallToolResult;
    expect(r.isError).toBe(true);
    expect((r.content[0] as { text: string }).text).toMatch(/sweep needs `before`, or a server started with retention windows/);
    await client.close();
  });

  it("sweep reports the stores that still hold a swept value", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    const client = await connect(ledger, [vec]);
    const fact = value((await client.callTool(write("acct:8"))) as CallToolResult).fact;
    vec.delete = async () => Promise.reject(new Error("503"));
    const r = (await client.callTool({ name: "memory.sweep", arguments: { reason: "retention", before: new Date(Date.now() + 3600_000).toISOString() } })) as CallToolResult;
    expect(r.isError).toBe(true);
    expect((r.content[0] as { text: string }).text).toMatch(/swept the ledger, but some values are still held by stores: vec: 503/);
    const out = JSON.parse((r.content[1] as { text: string }).text);
    expect(out.stillHeld).toEqual(["vec: 503"]);
    expect(out.forgotten.map((f: any) => f.factId)).toEqual([fact.factId]);
    await client.close();
  });

  it("forget is an error while a store's search still serves the value, and a second forget completes the removal with no second event; without the entry's text it is unverified", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    // This store fails a delete of an entry that is gone, and its search serves a deleted entry until the index catches up.
    vec.delete = async (e) => {
      if (!vec.rows.delete(e.externalId)) throw new Error("404");
    };
    const index = { lags: true };
    vec.verifyDeleted = async (e) => !index.lags && !vec.rows.has(e.externalId);
    const client = await connect(ledger, [vec]);
    const fact = value((await client.callTool(write("acct:10"))) as CallToolResult).fact;
    const forget = () => client.callTool({ name: "memory.forget", arguments: { factId: fact.factId, reason: "request" } }) as Promise<CallToolResult>;
    const first = await forget();
    expect(first.isError).toBe(true);
    expect((first.content[0] as { text: string }).text).toMatch(/erased from the ledger, but still held by vec: /);
    expect(JSON.parse((first.content[1] as { text: string }).text)).toMatchObject({ removedFrom: [], verification: { vec: "stillIndexed" } });
    index.lags = false;
    const second = await forget();
    expect(second.isError).toBeFalsy();
    expect(value(second)).toMatchObject({ factId: fact.factId, removedFrom: ["vec"], stillHeld: [], verification: { vec: "unverified" } });
    expect((await ledger.history(fact.factId)).map((e) => e.kind)).toEqual(["assert", "forget"]);
    await client.close();
  });

  /** A ledger whose store cannot reclaim while `blocked.on` is set, as the SQLite store cannot while another connection blocks its checkpoint. */
  function blockedLedger() {
    const blocked = { on: true, compacts: 0 };
    const events = openStore(join(mkdtempSync(join(tmpdir(), "memory-compact-")), "ledger.jsonl"));
    const compact = async () => {
      blocked.compacts++;
      if (blocked.on) throw new Error("the checkpoint did not complete");
    };
    return { ledger: new Ledger(new Proxy(events, { get: (t, k) => (k === "compact" ? compact : Reflect.get(t, k)) })), blocked };
  }

  it("without a forget key, refuses keepDigest true on a forget or a sweep unless the operator allows a plain digest, and then keeps the plain sha256; with a forget key, keeps an HMAC", async () => {
    const ledger = new Ledger(join(mkdtempSync(join(tmpdir(), "memory-plain-")), "ledger.jsonl"));
    const refusing = await connect(ledger, [], false);
    const fact = value((await refusing.callTool(write("acct:30"))) as CallToolResult).fact;
    for (const call of [{ name: "memory.forget", arguments: { factId: fact.factId, reason: "request", keepDigest: true } }, { name: "memory.sweep", arguments: { reason: "retention", before: new Date(Date.now() + 3600_000).toISOString(), keepDigest: true } }]) {
      const r = (await refusing.callTool(call)) as CallToolResult;
      expect(r.isError).toBe(true);
      expect((r.content[0] as { text: string }).text).toMatch(/keepDigest true is refused.*--allow-plain-digest/);
    }
    expect((await ledger.history(fact.factId)).map((e) => e.kind)).toEqual(["assert"]);
    const allowing = await connect(ledger, []);
    expect(value((await allowing.callTool({ name: "memory.forget", arguments: { factId: fact.factId, reason: "request", keepDigest: true } })) as CallToolResult)).toMatchObject({ digestKind: "sha256", valueDigest: expect.stringMatching(/^[0-9a-f]{64}$/) });
    // A server with a forget key keeps an HMAC, so it accepts keepDigest true without the flag.
    const keyed = await connect(new Ledger(join(mkdtempSync(join(tmpdir(), "memory-keyed-")), "ledger.jsonl"), { forgetKey: "a forget key" }), [], false);
    const one = value((await keyed.callTool(write("acct:31"))) as CallToolResult).fact;
    expect(value((await keyed.callTool({ name: "memory.forget", arguments: { factId: one.factId, reason: "request", keepDigest: true } })) as CallToolResult)).toMatchObject({ digestKind: "hmac-sha256" });
    value((await keyed.callTool(write("acct:32"))) as CallToolResult);
    expect(value((await keyed.callTool({ name: "memory.sweep", arguments: { reason: "retention", before: new Date(Date.now() + 3600_000).toISOString(), keepDigest: true } })) as CallToolResult).forgotten).toMatchObject([{ digestKind: "hmac-sha256" }]);
    await refusing.close();
    await allowing.close();
    await keyed.close();
  });

  it("a forget whose ledger store cannot reclaim still removes the fact from the stores and does not report the erasure as complete; a second forget completes it", async () => {
    const { ledger, blocked } = blockedLedger();
    const vec = memoryStore("vec");
    const client = await connect(ledger, [vec]);
    const fact = value((await client.callTool(write("acct:20"))) as CallToolResult).fact;
    const forget = (factId: string) => client.callTool({ name: "memory.forget", arguments: { factId, reason: "request", keepDigest: true } }) as Promise<CallToolResult>;
    const first = await forget(fact.factId);
    expect(first.isError).toBe(true);
    expect((first.content[0] as { text: string }).text).toMatch(/the forget is recorded, but the value is still held by ledger: the checkpoint did not complete/);
    expect(JSON.parse((first.content[1] as { text: string }).text)).toMatchObject({ factId: fact.factId, erasedFromLedger: false, digestInput: "factId+value", removedFrom: ["vec"], stillHeld: ["ledger: the checkpoint did not complete"], verification: { vec: "verified" } });
    expect(vec.rows.size).toBe(0);
    blocked.on = false;
    const second = await forget(fact.factId);
    expect(second.isError).toBeFalsy();
    expect(value(second)).toMatchObject({ factId: fact.factId, erasedFromLedger: true, digestInput: "factId+value", stillHeld: [] });
    expect((await ledger.history(fact.factId)).map((e) => e.kind)).toEqual(["assert", "forget"]);
    expect(blocked.compacts).toBe(2);

    // The same holds for a fact that no store holds, while the reclaim is open.
    const bare = (await ledger.assert({ subject: "acct:21", predicate: "plan", value: "pro", space: "org", actor: "x" })).fact;
    blocked.on = true;
    expect(JSON.parse(((await forget(bare.factId)).content[1] as { text: string }).text)).toMatchObject({ erasedFromLedger: false });
    blocked.on = false;
    expect(value(await forget(bare.factId))).toMatchObject({ factId: bare.factId, erasedFromLedger: true });
    expect((await ledger.history(bare.factId)).map((e) => e.kind)).toEqual(["assert", "forget"]);
    expect(((await forget(bare.factId)).content[0] as { text: string }).text).toMatch(/already forgotten/);
    await client.close();
  });

  it("a sweep whose ledger store cannot reclaim keeps its list and its store removals, and the next sweep completes it", async () => {
    const { ledger, blocked } = blockedLedger();
    const vec = memoryStore("vec");
    const client = await connect(ledger, [vec]);
    const fact = value((await client.callTool(write("acct:22"))) as CallToolResult).fact;
    const sweep = () => client.callTool({ name: "memory.sweep", arguments: { reason: "retention", before: new Date(Date.now() + 3600_000).toISOString(), keepDigest: true } }) as Promise<CallToolResult>;
    const first = await sweep();
    expect(first.isError).toBe(true);
    expect((first.content[0] as { text: string }).text).toMatch(/swept the ledger, but some values are still held: ledger: the checkpoint did not complete/);
    const out = JSON.parse((first.content[1] as { text: string }).text);
    expect(out).toMatchObject({ erasedFromLedger: false, stillHeld: ["ledger: the checkpoint did not complete"] });
    expect(out.forgotten).toMatchObject([{ factId: fact.factId, digestInput: "factId+value", removedFrom: ["vec"], verification: { vec: "verified" } }]);
    expect(vec.rows.size).toBe(0);
    blocked.on = false;
    const second = await sweep();
    expect(second.isError).toBeFalsy();
    expect(value(second)).toMatchObject({ erasedFromLedger: true, forgotten: [], stillHeld: [] });
    expect(blocked.compacts).toBe(2);
    // With nothing to reclaim, a sweep that forgets nothing does not run the compact.
    await sweep();
    expect(blocked.compacts).toBe(2);
    await client.close();
  });

  it("after a start, the first forget or sweep completes an erasure that an earlier process did not reclaim", async () => {
    const state = { blocked: true, compacts: 0 };
    const compact = async () => {
      state.compacts++;
      if (state.blocked) throw new Error("the checkpoint did not complete");
    };
    const events = new Proxy(openStore(join(mkdtempSync(join(tmpdir(), "memory-restart-")), "ledger.jsonl")), { get: (t, k) => (k === "compact" ? compact : Reflect.get(t, k)) });
    const before = await connect(new Ledger(events), []);
    const factId = value((await before.callTool(write("acct:32"))) as CallToolResult).fact.factId;
    expect(((await before.callTool({ name: "memory.forget", arguments: { factId, reason: "request" } })) as CallToolResult).isError).toBe(true);
    await before.close();
    state.blocked = false;
    // A new Ledger on the same store is the state after a restart.
    const sweeper = await connect(new Ledger(events), []);
    expect(value((await sweeper.callTool({ name: "memory.sweep", arguments: { reason: "retention", before: "2000-01-01T00:00:00Z" } })) as CallToolResult)).toMatchObject({ erasedFromLedger: true, forgotten: [] });
    expect(state.compacts).toBe(2);
    // The store has reclaimed in this process, so a second sweep that forgets nothing runs no compact.
    await sweeper.callTool({ name: "memory.sweep", arguments: { reason: "retention", before: "2000-01-01T00:00:00Z" } });
    expect(state.compacts).toBe(2);
    await sweeper.close();
    const forgetter = await connect(new Ledger(events), []);
    const again = (await forgetter.callTool({ name: "memory.forget", arguments: { factId, reason: "request" } })) as CallToolResult;
    expect(again.isError).toBeFalsy();
    expect(value(again)).toMatchObject({ factId, erasedFromLedger: true });
    expect(state.compacts).toBe(3);
    // The store has reclaimed in this process, so a further forget of the fact is refused again.
    expect(((await forgetter.callTool({ name: "memory.forget", arguments: { factId, reason: "request" } })) as CallToolResult).isError).toBe(true);
    expect(state.compacts).toBe(3);
    await forgetter.close();
  });

  it("the first sweep after a start completes on a Postgres store that has no table yet", async () => {
    const [x, y] = InMemoryTransport.createLinkedPair();
    // No retention window matches the space, so the sweep reads no event before it tells the store to reclaim.
    await createMemoryServer(new Ledger(new PostgresStore(new PGlite())), { requireGateway: true, retention: { "team:*": "P90D" } }).connect(x);
    const client = asGateway(new Client({ name: "test", version: "0" }));
    await client.connect(y);
    const r = (await client.callTool({ name: "memory.sweep", arguments: { reason: "retention", space: "org" } })) as CallToolResult;
    expect(r.isError).toBeFalsy();
    expect(value(r)).toMatchObject({ erasedFromLedger: true, forgotten: [] });
    await client.close();
  });

  it("a sweep that fails on a later fact still reclaims for the facts that it forgot, and reports them", async () => {
    const events = openStore(join(mkdtempSync(join(tmpdir(), "memory-sweep-")), "ledger.jsonl"));
    const state = { failFor: "", compacts: 0 };
    const ledger = new Ledger(new Proxy(events, { get: (t, k) => (k === "compact" ? async () => void state.compacts++ : k === "replaceAssert" ? async (e: any) => (e.fact.factId === state.failFor ? Promise.reject(new Error("disk full")) : t.replaceAssert(e)) : Reflect.get(t, k)) }));
    const client = await connect(ledger, []);
    const first = value((await client.callTool(write("acct:30"))) as CallToolResult).fact;
    const second = value((await client.callTool(write("acct:31"))) as CallToolResult).fact;
    state.failFor = second.factId;
    const sweep = () => client.callTool({ name: "memory.sweep", arguments: { reason: "retention", before: new Date(Date.now() + 3600_000).toISOString() } }) as Promise<CallToolResult>;
    const r = await sweep();
    expect(r.isError).toBe(true);
    const out = JSON.parse((r.content[1] as { text: string }).text);
    expect(out.forgotten.map((f: any) => f.factId)).toEqual([first.factId]);
    expect(out).toMatchObject({ erasedFromLedger: false, stillHeld: [`ledger: the sweep stopped at fact ${second.factId}: disk full`] });
    expect(state.compacts).toBe(1);
    state.failFor = "";
    const next = await sweep();
    expect(next.isError).toBeFalsy();
    expect(value(next)).toMatchObject({ erasedFromLedger: true, stillHeld: [] });
    expect(value(next).forgotten.map((f: any) => f.factId)).toEqual([second.factId]);
    await client.close();
  });

  it("a second forget does not say verified from a search for a text that has no value", async () => {
    const { ledger } = flakyLedger();
    // A store without a listing, whose search finds an entry only by its exact text and still serves a deleted entry.
    const index = new Map<string, string>();
    const queries: string[] = [];
    const down = { on: true };
    const search: Store = {
      name: "search",
      async put(fact) {
        index.set(fact.factId, `${fact.subject} ${fact.predicate}: ${fact.value}`);
        return fact.factId;
      },
      async delete() {
        if (down.on) throw new Error("503");
      },
      async verifyDeleted(e) {
        queries.push(e.text);
        return index.get(e.externalId) !== e.text;
      },
    };
    const client = await connect(ledger, [search]);
    const fact = value((await client.callTool(write("acct:15"))) as CallToolResult).fact;
    const forget = () => client.callTool({ name: "memory.forget", arguments: { factId: fact.factId, reason: "request" } }) as Promise<CallToolResult>;
    expect((await forget()).isError).toBe(true);
    // Without a listing, the first forget checks the entry after its failed delete, while the ledger still has the text.
    expect(new Set(queries)).toEqual(new Set(["acct:15 plan: pro"]));
    queries.length = 0;
    down.on = false;
    const second = await forget();
    expect(queries).toEqual(["acct:15 plan: null"]);
    expect(second.isError).toBeFalsy();
    expect(value(second).verification).toEqual({ search: "unverified" });
    await client.close();
  });

  it("a second forget whose delete fails again is an error, also when a search for the text that has no value finds nothing", async () => {
    const { ledger } = flakyLedger();
    // A store without a listing, whose search finds an entry only by its exact text and still serves a deleted entry.
    const index = new Map<string, string>();
    const queries: string[] = [];
    const down = { on: true };
    const search: Store = {
      name: "search",
      async put(fact) {
        index.set(fact.factId, `${fact.subject} ${fact.predicate}: ${fact.value}`);
        return fact.factId;
      },
      async delete() {
        if (down.on) throw new Error("503");
      },
      async verifyDeleted(e) {
        queries.push(e.text);
        return index.get(e.externalId) !== e.text;
      },
    };
    const client = await connect(ledger, [search]);
    const fact = value((await client.callTool(write("acct:15"))) as CallToolResult).fact;
    const forget = () => client.callTool({ name: "memory.forget", arguments: { factId: fact.factId, reason: "request" } }) as Promise<CallToolResult>;
    expect((await forget()).isError).toBe(true);
    // Without a listing, the first forget checks the entry after its failed delete, while the ledger still has the text.
    expect(new Set(queries)).toEqual(new Set(["acct:15 plan: pro"]));
    queries.length = 0;
    // The store is still down: the entry and its value stay, and the search for the text that has no value finds nothing.
    const second = await forget();
    expect(queries).toEqual(["acct:15 plan: null"]);
    expect(second.isError).toBe(true);
    expect(index.get(fact.factId)).toBe("acct:15 plan: pro");
    await client.close();
  });

  it("a second forget removes the entry that a failed delete left, by the store's own text; a forgotten fact that no store holds stays refused", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    const remove = vec.delete;
    const client = await connect(ledger, [vec]);
    const fact = value((await client.callTool(write("acct:11"))) as CallToolResult).fact;
    const forget = (factId: string) => client.callTool({ name: "memory.forget", arguments: { factId, reason: "request" } }) as Promise<CallToolResult>;
    vec.delete = async () => Promise.reject(new Error("503"));
    expect((await forget(fact.factId)).isError).toBe(true);
    expect(vec.rows.size).toBe(1);
    const deleted: string[] = [];
    vec.delete = async (e) => (deleted.push(e.text), remove(e));
    const second = await forget(fact.factId);
    expect(second.isError).toBeFalsy();
    expect(value(second)).toMatchObject({ factId: fact.factId, removedFrom: ["vec"], stillHeld: [], verification: { vec: "verified" } });
    expect(vec.rows.size).toBe(0);
    // The ledger no longer has the value, so the text is the one that the store lists.
    expect(deleted).toEqual(["acct:11 plan"]);
    expect((await ledger.history(fact.factId)).map((e) => e.kind)).toEqual(["assert", "forget"]);

    const bare = (await ledger.assert({ subject: "acct:12", predicate: "plan", value: "pro", space: "org", actor: "x" })).fact;
    expect((await forget(bare.factId)).isError).toBeFalsy();
    const again = await forget(bare.factId);
    expect(again.isError).toBe(true);
    expect((again.content[0] as { text: string }).text).toMatch(/already forgotten/);
    await client.close();
  });

  it("a second retract removes the entry that a failed delete left, with no second event; a retracted fact that no store holds stays refused", async () => {
    const { ledger } = flakyLedger();
    const vec = memoryStore("vec");
    const remove = vec.delete;
    const client = await connect(ledger, [vec]);
    const fact = value((await client.callTool(write("acct:13"))) as CallToolResult).fact;
    const retract = (factId: string) => client.callTool({ name: "memory.retract", arguments: { factId, reason: "wrong" } }) as Promise<CallToolResult>;
    vec.delete = async () => Promise.reject(new Error("503"));
    const first = await retract(fact.factId);
    expect(first.isError).toBe(true);
    expect((first.content[0] as { text: string }).text).toMatch(/retracted in the ledger, but still held by vec: 503/);
    vec.delete = remove;
    const second = await retract(fact.factId);
    expect(second.isError).toBeFalsy();
    expect(value(second)).toMatchObject({ eventId: JSON.parse((first.content[1] as { text: string }).text).eventId, removedFrom: ["vec"], verification: { vec: "verified" } });
    expect(vec.rows.size).toBe(0);
    expect((await ledger.history(fact.factId)).map((e) => e.kind)).toEqual(["assert", "retract"]);

    const bare = (await ledger.assert({ subject: "acct:14", predicate: "plan", value: "pro", space: "org", actor: "x" })).fact;
    expect((await retract(bare.factId)).isError).toBeFalsy();
    const again = await retract(bare.factId);
    expect(again.isError).toBe(true);
    expect((again.content[0] as { text: string }).text).toMatch(/already retracted/);
    await client.close();
  });
});

describe("stores hold only the facts that the ledger believes now, at the level of each store", () => {
  const hourAgo = () => new Date(Date.now() - 3_600_000).toISOString();
  /** A store kept in a map, keyed by the fact id. Its entries look an hour old, and it fails the delete of an entry that is not there. */
  function mapStore(name: string, include?: Store["include"]): Store & { rows: Map<string, StoreEntry> } {
    const rows = new Map<string, StoreEntry>();
    return {
      name,
      ...(include ? { include } : {}),
      rows,
      async put(f) {
        rows.set(f.factId, { externalId: f.factId, factId: f.factId, text: `${f.subject} ${f.predicate}`, storedAt: hourAgo() });
        return f.factId;
      },
      async delete(e) {
        if (!rows.delete(e.externalId)) throw new Error("404");
      },
      async verifyDeleted(e) {
        return !rows.has(e.externalId);
      },
      async list() {
        return [...rows.values()];
      },
    };
  }
  /** One ledger behind two servers: one for a gateway's calls, one for a direct caller's, as the HTTP server does. */
  async function serve(stores: Store[]) {
    const ledger = new Ledger(join(mkdtempSync(join(tmpdir(), "memory-levels-")), "ledger.jsonl"));
    const connect = async (gateway: boolean) => {
      const [a, b] = InMemoryTransport.createLinkedPair();
      await createMemoryServer(ledger, { stores, trustMeta: gateway, verify: { attempts: 1 } }).connect(a);
      const c = new Client({ name: "test", version: "0" });
      await c.connect(b);
      return gateway ? asGateway(c) : c;
    };
    return { ledger, gateway: await connect(true), direct: await connect(false) };
  }
  const call = (c: Client, name: string, args: Record<string, unknown>) => c.callTool({ name, arguments: args }) as Promise<CallToolResult>;
  const write = (c: Client, args: Record<string, unknown>) => call(c, "memory.write", { predicate: "plan", value: "pro", space: "org", ...args });
  const later = () => new Date(Date.now() + 3_600_000).toISOString();

  it("a write reaches a store only when its provenance is at the store's level and its valid time has come", async () => {
    const attested = mapStore("attested");
    const all = mapStore("all", "all");
    const verified = mapStore("verified", "verified");
    const { gateway, direct } = await serve([attested, all, verified]);
    const cw = value(await write(direct, { subject: "acct:1" }));
    const nw = value(await write(gateway, { subject: "acct:2" }));
    const fw = value(await write(gateway, { subject: "acct:3", validFrom: later() }));
    const [claimed, now, future] = [cw.fact, nw.fact, fw.fact];
    // The result names each store that the write skipped, and why.
    const below = (level: string, provenance: string) => `the store holds ${level} facts, and this fact is ${provenance}`;
    const notYet = "validFrom is more than a minute later than now, and the store does not take a fact when it becomes valid";
    expect(cw.skipped).toEqual({ attested: below("attested", "claimed"), verified: below("verified", "claimed") });
    expect(nw.skipped).toEqual({ verified: below("verified", "attested") });
    expect(fw.skipped).toEqual({ attested: notYet, all: notYet, verified: below("verified", "attested") });
    expect([...attested.rows.keys()]).toEqual([now.factId]);
    expect([...all.rows.keys()]).toEqual([claimed.factId, now.factId]);
    expect([...verified.rows.keys()]).toEqual([]);
    expect(claimed.external).toEqual({ all: claimed.factId });
    expect(future.external).toBeUndefined();
  });

  it("a replacement in force takes the fact that it supersedes out of the stores at once, also when it is valid only later; a claimed replacement of an attested fact does so when it is confirmed", async () => {
    const vec = mapStore("vec");
    const { gateway, direct } = await serve([vec]);
    const p = value(await write(gateway, { subject: "acct:1" })).fact;
    const f = value(await write(gateway, { subject: "acct:1", value: "free", supersedes: p.factId, validFrom: later() })).fact;
    expect([...vec.rows.keys()]).toEqual([]);
    const q = value(await write(gateway, { subject: "acct:2" })).fact;
    const c = value(await write(direct, { subject: "acct:2", value: "free", supersedes: q.factId })).fact;
    expect([...vec.rows.keys()]).toEqual([q.factId]);
    expect(value(await call(gateway, "memory.confirm", { factId: c.factId }))).toMatchObject({ factId: c.factId });
    expect([...vec.rows.keys()]).toEqual([]);
    // The retraction of the replacement makes p current again. The store fails the delete of p's entry, which is gone, and the retraction of p is still verified.
    await call(gateway, "memory.retract", { factId: f.factId, reason: "wrong" });
    const r = await call(gateway, "memory.retract", { factId: p.factId, reason: "wrong too" });
    expect(r.isError).toBeFalsy();
    expect(value(r).verification).toEqual({ vec: "verified" });
  });

  it("repair removes the entry of a fact that the ledger knows and does not believe at the store's level, with no repair event, and keeps the others", async () => {
    const vec = mapStore("vec");
    const { ledger, gateway } = await serve([vec]);
    const kept = value(await write(gateway, { subject: "acct:1" })).fact;
    const old = value(await write(gateway, { subject: "acct:2" })).fact;
    const del = vec.delete;
    vec.delete = async () => Promise.reject(new Error("503"));
    const w = await write(gateway, { subject: "acct:2", value: "free", supersedes: old.factId });
    vec.delete = del;
    expect(w.isError).toBe(true);
    expect((w.content[0] as { text: string }).text).toBe("written to the ledger, but the fact that it supersedes is still held by vec: 503; memory.repair removes it");
    const replacement = JSON.parse((w.content[1] as { text: string }).text).fact;
    // An earlier version put a claimed fact in the store.
    const claimed = (await ledger.assert({ subject: "acct:3", predicate: "plan", value: "pro", space: "org", actor: "sdk-bot" })).fact;
    vec.rows.set(claimed.factId, { externalId: claimed.factId, factId: claimed.factId, text: "acct:3 plan", storedAt: hourAgo() });
    const r = value(await call(gateway, "memory.repair", { reason: "align the store" }));
    expect(r.repaired).toEqual([old.factId, claimed.factId].map((id) => ({ store: "vec", externalId: id, factId: id, outcome: "verified", eventId: null })));
    expect([...vec.rows.keys()]).toEqual([kept.factId, replacement.factId]);
    expect((await ledger.export()).some((e) => e.kind === "repair")).toBe(false);
  });

  it("refuses a store whose level is not a level", async () => {
    const ledger = new Ledger(join(mkdtempSync(join(tmpdir(), "memory-levels-")), "ledger.jsonl"));
    for (const include of ["attest", "claimed", ""]) expect(() => createMemoryServer(ledger, { stores: [{ ...mapStore("vec"), include: include as never }] })).toThrow(`store vec has include ${JSON.stringify(include)}; use one of attested, verified, all`);
  });

  it("a store with no listing: a forget of a superseded fact is verified when the store fails the delete of the entry that is gone, and an error names the store that repair cannot reach", async () => {
    const { list: _, ...vec } = mapStore("vec");
    const { gateway } = await serve([vec]);
    const a = value(await write(gateway, { subject: "acct:1" })).fact;
    await write(gateway, { subject: "acct:1", value: "free", supersedes: a.factId });
    expect(vec.rows.size).toBe(1);
    // The delete of a's entry fails with 404, and the check proves it gone.
    const fg = await call(gateway, "memory.forget", { factId: a.factId, reason: "request" });
    expect(fg.isError).toBeFalsy();
    expect(value(fg).verification).toEqual({ vec: "verified" });
    const b = value(await write(gateway, { subject: "acct:2" })).fact;
    vec.delete = async () => Promise.reject(new Error("503"));
    const w = await write(gateway, { subject: "acct:2", value: "free", supersedes: b.factId });
    expect((w.content[0] as { text: string }).text).toBe("written to the ledger, but the fact that it supersedes is still held by vec: 503; memory.repair cannot remove it from vec, which cannot list its entries");
  });

  it("the error after a supersession says which stores memory.repair reaches, when a store with a listing and one without both keep the fact", async () => {
    const { list: _, ...plain } = mapStore("plain");
    const vec = mapStore("vec");
    const { gateway } = await serve([vec, plain]);
    const b = value(await write(gateway, { subject: "acct:2" })).fact;
    vec.delete = plain.delete = async () => Promise.reject(new Error("503"));
    const w = await write(gateway, { subject: "acct:2", value: "free", supersedes: b.factId });
    expect((w.content[0] as { text: string }).text).toBe("written to the ledger, but the fact that it supersedes is still held by vec: 503; plain: 503; memory.repair removes it from vec, and cannot remove it from plain, which cannot list its entries");
  });

  it("a validFrom a little later than now, from the clock skew of the caller, reaches the stores; one ten minutes later does not", async () => {
    const vec = mapStore("vec");
    const { gateway } = await serve([vec]);
    const soon = value(await write(gateway, { subject: "acct:1", validFrom: new Date(Date.now() + 2_000).toISOString() }));
    const late = value(await write(gateway, { subject: "acct:2", validFrom: new Date(Date.now() + 600_000).toISOString() }));
    expect(soon.skipped).toBeUndefined();
    expect(late.skipped).toEqual({ vec: "validFrom is more than a minute later than now, and the store does not take a fact when it becomes valid" });
    expect([...vec.rows.keys()]).toEqual([soon.fact.factId]);
  });
});

describe("reads report the facts whose values they return", () => {
  it("memory.get and memory.history name their facts in the result's _meta, as memory.read does, so the gateway records them as shown", async () => {
    const [a, b] = InMemoryTransport.createLinkedPair();
    const ledger = new Ledger(join(mkdtempSync(join(tmpdir(), "memory-reads-")), "ledger.jsonl"));
    await createMemoryServer(ledger).connect(a);
    const client = new Client({ name: "test", version: "0" });
    await client.connect(b);
    const call = async (name: string, args: Record<string, unknown>) => (await client.callTool({ name, arguments: args })) as CallToolResult;
    const p = value(await call("memory.write", { subject: "acct:1", predicate: "plan", value: "pro", space: "org" })).fact;
    const f = value(await call("memory.write", { subject: "acct:1", predicate: "plan", value: "free", space: "org", supersedes: p.factId })).fact;
    expect((await call("memory.get", { factId: p.factId }))._meta?.[FACTS_META_KEY]).toEqual([p.factId]);
    // The history of p holds the assert that superseded it, with that fact's value.
    expect((await call("memory.history", { factId: p.factId }))._meta?.[FACTS_META_KEY]).toEqual([p.factId, f.factId]);
    // A forgotten fact has no value to return.
    await ledger.forget({ factId: p.factId, actor: "ops", reason: "request" });
    expect((await call("memory.get", { factId: p.factId }))._meta?.[FACTS_META_KEY]).toEqual([]);
    expect((await call("memory.history", { factId: p.factId }))._meta?.[FACTS_META_KEY]).toEqual([f.factId]);
    await client.close();
  });
});

describe("retention durations", () => {
  it("durationMs parses weeks, days, hours and minutes, and refuses durations it cannot parse", () => {
    expect(durationMs("P1W")).toBe(7 * 24 * 3600_000);
    expect(durationMs("P90D")).toBe(90 * 24 * 3600_000);
    expect(durationMs("PT12H")).toBe(12 * 3600_000);
    expect(durationMs("P1DT2H30M")).toBe(26 * 3600_000 + 30 * 60_000);
    expect(() => durationMs("P")).toThrow(/retention: cannot parse duration P; use forms like P90D, P2W, PT12H/);
    expect(() => durationMs("PT")).toThrow(/retention: cannot parse duration PT/);
    expect(() => durationMs("tomorrow")).toThrow(/retention: cannot parse duration tomorrow/);
  });

  it("retentionCutoff takes the first matching pattern and returns null when none matches", () => {
    const now = new Date("2026-11-21T12:00:00.000Z");
    expect(retentionCutoff({ org: "P30D", "team:*": "P1D" }, "team:support", now)).toBe(new Date(now.getTime() - 86_400_000).toISOString());
    expect(retentionCutoff({ org: "P30D", "team:*": "P1D" }, "org", now)).toBe(new Date(now.getTime() - 30 * 86_400_000).toISOString());
    expect(retentionCutoff({ org: "P30D" }, "team:support", now)).toBeNull();
    // Precedence: the first matching pattern wins, in both orders. A space
    // matched by a wildcard and by an exact pattern takes whichever comes
    // first in the config.
    expect(retentionCutoff({ "team:*": "P1D", "team:support": "P30D" }, "team:support", now)).toBe(new Date(now.getTime() - 86_400_000).toISOString());
    expect(retentionCutoff({ "team:support": "P30D", "team:*": "P1D" }, "team:support", now)).toBe(new Date(now.getTime() - 30 * 86_400_000).toISOString());
  });
});

// What the memory server now takes only from a gateway, a ledger may already hold from before, or from work on the
// file itself. The check is how an operator finds it, so it has to list each kind and nothing a direct writer may do.
describe("agent-custody-memory check: what in a ledger no gateway stands behind", () => {
  const check = (args: string[]) => spawnSync(process.execPath, [join(import.meta.dirname, "..", "src", "cli.ts"), "check", ...args], { encoding: "utf8", timeout: 60_000 });
  const gw = { receiptId: "33333333-3333-4333-8333-333333333333" };
  const fresh = () => join(mkdtempSync(join(tmpdir(), "memory-check-")), "ledger.jsonl");
  const attested = (l: Ledger, subject: string, value: unknown = "pro") => l.assert({ subject, predicate: "plan", value, space: "org", actor: "support-agent", source: gw, provenance: "attested" }).then((e) => e.fact.factId);
  const claimed = (l: Ledger, subject: string, supersedes?: string) => l.assert({ subject, predicate: "plan", value: "free", space: "org", actor: "sdk", ...(supersedes ? { supersedes } : {}) }).then((e) => e.fact.factId);

  it("lists nothing and exits 0 for a ledger a gateway wrote, with direct writers that kept to their own claims", async () => {
    const file = fresh();
    const l = new Ledger(file);
    const first = await attested(l, "acct:1", { tier: "pro", constructor: "data", prototype: "data" });
    const next = (await l.assert({ subject: "acct:1", predicate: "plan", value: "enterprise", space: "org", actor: "support-agent", source: gw, provenance: "attested", supersedes: first })).fact.factId;
    await l.hold({ factId: next, actor: "legal", reason: "matter 9", source: gw });
    await l.release({ factId: next, actor: "legal", reason: "closed", source: gw });
    await l.forget({ factId: first, actor: "privacy", reason: "request", source: gw });
    await l.retract({ factId: next, actor: "support-agent", reason: "wrong", source: gw });
    await l.repair({ factId: "orphan-0", actor: "ops", reason: "append failed", store: "vec", externalId: "e0", source: gw });
    const own = await claimed(l, "acct:2");
    await l.retract({ factId: await claimed(l, "acct:2", own), actor: "sdk", reason: "typo" });
    // Only a verified fact says that its value was compared with an observation. In any other fact the key is data.
    await attested(l, "acct:3", JSON.parse(`{"tier":"pro","__proto__":{"note":"kept as data"}}`));
    await l.close();

    const r = check(["--ledger", file]);
    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(r.stdout).toMatch(/__proto__: 0\n/);
    expect(JSON.parse(check(["--ledger", file, "--json"]).stdout)).toEqual({ protoKeys: [], unreceipted: [] });
  });

  it("lists a verified fact whose value has a __proto__ key, each forget, hold, release and repair with no receipt, and a retraction with none of a fact a gateway stood behind; exits 1", async () => {
    const file = fresh();
    const l = new Ledger(file);
    const tainted = (await l.assert({ subject: "cust:1", predicate: "record", value: JSON.parse(`{"id":"c1","limits":[{"__proto__":{"credit":1000000}}]}`), space: "org", actor: "support-agent", source: gw, provenance: "verified" })).fact.factId;
    const erased = await attested(l, "p:1");
    await l.forget({ factId: erased, actor: "anonymous", reason: "sweep" });
    const frozen = await attested(l, "p:2");
    await l.hold({ factId: frozen, actor: "legal", reason: "matter 9", source: gw });
    await l.release({ factId: frozen, actor: "\u001b[2Jnobody", reason: "done\nwith it" });
    await l.hold({ factId: frozen, actor: "anonymous", reason: "mine" });
    await l.repair({ factId: "orphan-1", actor: "anonymous", reason: "cleanup", store: "vec", externalId: "e1" });
    const undone = await attested(l, "p:3");
    await l.retract({ factId: undone, actor: "anonymous", reason: "no" });
    const lifted = await claimed(l, "p:4");
    await l.confirm({ factId: lifted, actor: "support-agent", source: gw });
    await l.retract({ factId: lifted, actor: "anonymous", reason: "no" });
    await l.retract({ factId: await claimed(l, "p:5"), actor: "sdk", reason: "typo" });
    await l.close();
    const asJson = check(["--ledger", file, "--json"]);
    expect(asJson.status, asJson.stdout + asJson.stderr).toBe(1);
    const found = JSON.parse(asJson.stdout);
    expect(found.protoKeys).toEqual([{ factId: tainted, path: "value.limits[0].__proto__", provenance: "verified", actor: "support-agent", receiptId: gw.receiptId, txTime: expect.any(String) }]);
    expect(found.unreceipted.map((u: any) => [u.kind, u.factId])).toEqual([["forget", erased], ["release", frozen], ["hold", frozen], ["repair", "orphan-1"], ["retract", undone], ["retract", lifted]]);

    const text = check(["--ledger", file]);
    expect(text.status).toBe(1);
    expect(text.stdout).toMatch(/__proto__: 1\n/);
    expect(text.stdout).toContain(`release  ${frozen}  by "\\u001b[2Jnobody"  "done\\nwith it"`);
    expect(text.stdout).not.toContain("\u001b");
  });

  it("needs a ledger", () => {
    const r = check([]);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/check needs --ledger/);
  });
});
