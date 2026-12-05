// One ledger shared over HTTP by a gateway and a direct writer: the deployment quarantine was built for. Each holds its
// own token, and only the gateway's is believed about receipts, agents, and observed facts.
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { createDelegation, createGateway, generateKeyPair, loadConfig, writeKeyPair, type Gateway } from "@agent-custody/receipts";
import { Ledger } from "../src/ledger.ts";
import { serveMemoryHttp, type RunningMemoryServer } from "../src/http.ts";
import { openStore } from "../src/storage.ts";
import type { Store } from "../src/stores.ts";

const value = (r: CallToolResult) => JSON.parse((r.content[0] as { text: string }).text);

describe("memory server over HTTP", () => {
  let dir: string;
  let running: RunningMemoryServer;
  let gw: Gateway;
  let direct: Client;
  let ledgerFile: string;

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "memory-http-"));
    ledgerFile = join(dir, "ledger.jsonl");
    running = await serveMemoryHttp(new Ledger(ledgerFile), { port: 0, tokens: ["gateway-secret"], directTokens: ["direct-secret"], requireGateway: false });
    process.env.MEMORY_TOKEN = "gateway-secret";
    writeKeyPair(generateKeyPair(), join(dir, "keys"), "gateway");
    const principalKp = generateKeyPair();
    writeKeyPair(principalKp, join(dir, "keys"), "principal");
    const now = Date.now();
    writeFileSync(join(dir, "grant.json"), JSON.stringify(createDelegation(principalKp, { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["memory.write", "memory.read", "memory.confirm"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() })));
    writeFileSync(join(dir, "policy.cedar"), `permit(principal, action, resource);\n`);
    writeFileSync(join(dir, "gateway.json"), JSON.stringify({ identity: { keyFile: "keys/gateway.key" }, upstream: { url: running.url, tokenEnv: "MEMORY_TOKEN" }, grantFile: "grant.json", trustedPrincipalKeys: ["keys/principal.pub"], policyFile: "policy.cedar", receiptsDir: "receipts", logFile: "log.jsonl" }));
    gw = await createGateway(loadConfig(join(dir, "gateway.json")));
    direct = new Client({ name: "sdk-agent", version: "0" });
    await direct.connect(new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: "Bearer direct-secret" } } }));
  });
  afterAll(async () => {
    await direct.close();
    await gw.close();
    await running.close();
    delete process.env.MEMORY_TOKEN;
  });

  it("a gateway writer and a direct writer share one ledger; the gateway's write is attested, the direct one claimed and quarantined", async () => {
    const viaGateway = value(await gw.handleCall({ name: "memory.write", arguments: { subject: "acct:42", predicate: "plan", value: "pro", space: "team:support" } }));
    expect(viaGateway.fact).toMatchObject({ actor: "support-agent", provenance: "attested" });
    expect(viaGateway.fact.source.receiptId).toBeTruthy();
    const viaDirect = value((await direct.callTool({ name: "memory.write", arguments: { subject: "acct:42", predicate: "owner", value: "dana", space: "team:support", actor: "sdk-agent" } })) as CallToolResult);
    expect(viaDirect.fact).toMatchObject({ actor: "sdk-agent", provenance: "claimed", source: { receiptId: null } });
    const seenByAgent = value(await gw.handleCall({ name: "memory.read", arguments: { subject: "acct:42" } })).facts;
    expect(seenByAgent.map((f: any) => f.predicate)).toEqual(["plan"]);
    expect(await new Ledger(ledgerFile).count()).toBe(2);
  });

  it("the gateway can confirm the direct writer's fact, and then the agent sees it", async () => {
    const claimed = (await new Ledger(ledgerFile).asOf({ predicate: "owner" }))[0]!;
    const r = await gw.handleCall({ name: "memory.confirm", arguments: { factId: claimed.factId } });
    expect(r.isError).toBeFalsy();
    expect(value(await gw.handleCall({ name: "memory.read", arguments: { subject: "acct:42" } })).facts.map((f: any) => f.predicate).sort()).toEqual(["owner", "plan"]);
    const denied = (await direct.callTool({ name: "memory.confirm", arguments: { factId: claimed.factId } })) as CallToolResult;
    expect(denied.isError).toBe(true);
  });

  it("a direct writer cannot attest or verify its own write by sending the gateway's metadata", async () => {
    const forged = { "agent-custody/receipt": "11111111-1111-4111-8111-111111111111", "agent-custody/agent": "fleet-admin", "agent-custody/chain": ["cto-agent", "fleet-admin"], "agent-custody/principal": "cto", "agent-custody/observed": { card: { tier: "gold" } } };
    const r = value((await direct.callTool({ name: "memory.write", arguments: { subject: "acct:42", predicate: "tier", value: "gold", space: "org", actor: "sdk-agent" }, _meta: forged })) as CallToolResult);
    expect(r.fact).toMatchObject({ actor: "sdk-agent", provenance: "claimed" });
    expect(r.fact.source).toEqual({ receiptId: null });
    const withEvidence = (await direct.callTool({ name: "memory.write", arguments: { subject: "acct:42", predicate: "tier", value: "gold", space: "org", evidence: { fact: "card", path: "tier" } }, _meta: forged })) as CallToolResult;
    expect(withEvidence.isError).toBe(true);
    expect((withEvidence.content[0] as any).text).toMatch(/evidence needs the gateway/);
    const confirm = (await direct.callTool({ name: "memory.confirm", arguments: { factId: r.fact.factId }, _meta: forged })) as CallToolResult;
    expect(confirm.isError).toBe(true);
    // the same call with the gateway's token is a gateway call, which is the whole point of keeping the two tokens apart
    const asGateway = new Client({ name: "gw", version: "0" });
    await asGateway.connect(new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: "Bearer gateway-secret" } } }));
    const g = value((await asGateway.callTool({ name: "memory.write", arguments: { subject: "acct:42", predicate: "tier", value: "silver", space: "org" }, _meta: forged })) as CallToolResult);
    expect(g.fact).toMatchObject({ actor: "cto-agent", provenance: "attested", source: { actorChain: ["cto-agent", "fleet-admin"] } });
    await asGateway.close();
  });

  it("refuses to start without a gateway token, with direct writers allowed but no direct token, or with one token for both roles", async () => {
    await expect(serveMemoryHttp(new Ledger(join(dir, "w.jsonl")), { port: 0, tokens: [], requireGateway: true })).rejects.toThrow(/a gateway token is required/);
    await expect(serveMemoryHttp(new Ledger(join(dir, "x.jsonl")), { port: 0, tokens: ["t"], requireGateway: false })).rejects.toThrow(/direct writers need their own tokens/);
    await expect(serveMemoryHttp(new Ledger(join(dir, "y.jsonl")), { port: 0, tokens: ["t"], directTokens: ["t"], requireGateway: false })).rejects.toThrow(/both a gateway token and a direct token/);
  });

  it("a wrong token is refused before any tool runs", async () => {
    const intruder = new Client({ name: "x", version: "0" });
    await expect(intruder.connect(new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: "Bearer nope" } } }))).rejects.toThrow(/401|Unauthorized/i);
  });

  it("opens no GET stream: a stateless server answers 405, and a wrong token still answers 401", async () => {
    const get = (token: string) => fetch(running.url, { headers: { authorization: `Bearer ${token}`, accept: "text/event-stream" }, signal: AbortSignal.timeout(5000) });
    const refused = await get("gateway-secret");
    expect(refused.status).toBe(405);
    expect(refused.headers.get("allow")).toBe("POST");
    expect((await get("nope")).status).toBe(401);
  });

  it("with gateway calls required, a direct writer is refused even with the token", async () => {
    const strict = await serveMemoryHttp(new Ledger(join(dir, "strict.jsonl")), { port: 0, tokens: ["gateway-secret"], directTokens: ["direct-secret"], requireGateway: true });
    const c = new Client({ name: "x", version: "0" });
    await c.connect(new StreamableHTTPClientTransport(new URL(strict.url), { requestInit: { headers: { authorization: "Bearer direct-secret" } } }));
    const forged = { "agent-custody/receipt": "11111111-1111-4111-8111-111111111111", "agent-custody/agent": "fleet-admin" };
    const r = (await c.callTool({ name: "memory.write", arguments: { subject: "s", predicate: "p", value: 1, space: "org" }, _meta: forged })) as CallToolResult;
    expect(r.isError).toBe(true);
    expect((r.content[0] as any).text).toMatch(/only through the receipts gateway/);
    await c.close();
    await strict.close();
  });

  it("refuses to start with an empty token", async () => {
    await expect(serveMemoryHttp(new Ledger(join(dir, "e1.jsonl")), { port: 0, tokens: [""] })).rejects.toThrow(/token cannot be empty/);
    await expect(serveMemoryHttp(new Ledger(join(dir, "e2.jsonl")), { port: 0, tokens: ["t"], directTokens: [""], requireGateway: false })).rejects.toThrow(/token cannot be empty/);
  });

  it("refuses at start a store that the memory server refuses, and answers 500 to a request that throws, without ending the process", async () => {
    const legacy = { name: "legacy", put: async () => "id" } as unknown as Store;
    await expect(serveMemoryHttp(new Ledger(join(dir, "s1.jsonl")), { port: 0, tokens: ["t"], stores: [legacy] })).rejects.toThrow(/store legacy has no delete\(entry\)/);
    const store: Store = { name: "vec", put: async () => "id", delete: async () => {} };
    const server = await serveMemoryHttp(new Ledger(join(dir, "s2.jsonl")), { port: 0, tokens: ["t"], stores: [store] });
    const post = () => fetch(server.url, { method: "POST", headers: { authorization: "Bearer t", "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }), signal: AbortSignal.timeout(5000) });
    const remove = store.delete;
    (store as { delete?: unknown }).delete = undefined;
    const failed = await post();
    expect(failed.status).toBe(500);
    // The body is fixed, so no text of the error reaches the caller.
    expect(await failed.text()).toBe(JSON.stringify({ error: "internal error" }));
    store.delete = remove;
    expect((await post()).status).toBe(200);
    await server.close();
  });

  it("runs one repair sweep at a time over one ledger, although each request has its own server instance", async () => {
    let active = 0;
    let most = 0;
    const store: Store = {
      name: "vec",
      put: async () => "id",
      delete: async () => {},
      list: async () => {
        most = Math.max(most, ++active);
        await new Promise((r) => setTimeout(r, 50));
        active--;
        return [];
      },
    };
    const server = await serveMemoryHttp(new Ledger(join(dir, "r.jsonl")), { port: 0, tokens: ["t"], stores: [store] });
    const c = new Client({ name: "x", version: "0" });
    await c.connect(new StreamableHTTPClientTransport(new URL(server.url), { requestInit: { headers: { authorization: "Bearer t" } } }));
    const results = (await Promise.all([1, 2, 3].map(() => c.callTool({ name: "memory.repair", arguments: { reason: "outage" } })))) as CallToolResult[];
    expect(results.map((r) => r.isError === true)).toEqual([false, false, false]);
    expect(most).toBe(1);
    await c.close();
    await server.close();
  });
});

describe("memory server over HTTP: an erasure that the ledger's store did not reclaim", () => {
  /** A server on a ledger whose store cannot reclaim while `blocked.on` is set. The HTTP server makes one memory server for each request. */
  async function blockedServer() {
    const blocked = { on: true, compacts: 0 };
    const events = openStore(join(mkdtempSync(join(tmpdir(), "memory-http-compact-")), "ledger.jsonl"));
    const compact = async () => {
      blocked.compacts++;
      if (blocked.on) throw new Error("the checkpoint did not complete");
    };
    const running = await serveMemoryHttp(new Ledger(new Proxy(events, { get: (t, k) => (k === "compact" ? compact : Reflect.get(t, k)) })), { port: 0, tokens: ["gateway-secret"], directTokens: ["direct-secret"], requireGateway: false });
    const client = new Client({ name: "sdk-agent", version: "0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: "Bearer direct-secret" } } }));
    const call = (name: string, args: Record<string, unknown>) => client.callTool({ name, arguments: args }) as Promise<CallToolResult>;
    const write = async (subject: string) => value(await call("memory.write", { subject, predicate: "plan", value: "pro", space: "org" })).fact.factId as string;
    return { blocked, call, write, close: async () => (await client.close(), running.close()) };
  }

  it("a second memory.forget, in another request, completes an erasure that the store did not reclaim", async () => {
    const { blocked, call, write, close } = await blockedServer();
    const factId = await write("acct:40");
    const first = await call("memory.forget", { factId, reason: "request" });
    expect(first.isError).toBe(true);
    expect(JSON.parse((first.content[1] as { text: string }).text)).toMatchObject({ factId, erasedFromLedger: false });
    blocked.on = false;
    const second = await call("memory.forget", { factId, reason: "request" });
    expect(second.isError).toBeFalsy();
    expect(value(second)).toMatchObject({ factId, erasedFromLedger: true });
    expect(blocked.compacts).toBe(2);
    await close();
  });

  it("a compact that started before a later forget does not close the reclaim of that forget", async () => {
    const gate = () => {
      let open = () => {};
      const wait = new Promise<void>((resolve) => (open = resolve));
      return { wait, open };
    };
    const [firstCompact, firstCompactStarted, secondDelete, secondDeleteStarted] = [gate(), gate(), gate(), gate()];
    const state = { compacts: 0, slowDelete: "" };
    // The first compact waits, the second completes, and each later one fails.
    const compact = async () => {
      const n = ++state.compacts;
      if (n === 1) {
        firstCompactStarted.open();
        await firstCompact.wait;
      }
      if (n > 2) throw new Error("the checkpoint did not complete");
    };
    const vec: Store = {
      name: "vec",
      put: async (fact) => fact.factId,
      delete: async (entry) => {
        if (entry.factId !== state.slowDelete) return;
        secondDeleteStarted.open();
        await secondDelete.wait;
      },
      verifyDeleted: async () => true,
    };
    const events = openStore(join(mkdtempSync(join(tmpdir(), "memory-http-order-")), "ledger.jsonl"));
    const running = await serveMemoryHttp(new Ledger(new Proxy(events, { get: (t, k) => (k === "compact" ? compact : Reflect.get(t, k)) })), { port: 0, tokens: ["gateway-secret"], directTokens: ["direct-secret"], requireGateway: false, stores: [vec], verify: { attempts: 1 } });
    const client = new Client({ name: "sdk-agent", version: "0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: "Bearer direct-secret" } } }));
    const call = (name: string, args: Record<string, unknown>) => client.callTool({ name, arguments: args }) as Promise<CallToolResult>;
    const write = async (subject: string) => value(await call("memory.write", { subject, predicate: "plan", value: "pro", space: "org" })).fact.factId as string;
    const sweepNothing = () => call("memory.sweep", { reason: "retention", before: "2000-01-01T00:00:00Z" });
    const [first, second] = [await write("acct:42"), await write("acct:43")];
    state.slowDelete = second;

    const firstForget = call("memory.forget", { factId: first, reason: "request" });
    await firstCompactStarted.wait;
    expect(value(await sweepNothing())).toMatchObject({ erasedFromLedger: true });
    const secondForget = call("memory.forget", { factId: second, reason: "request" });
    await secondDeleteStarted.wait;
    firstCompact.open();
    await firstForget;
    // The ledger's store has not reclaimed the value of the second fact, so a sweep runs the compact and reports its answer.
    const swept = await sweepNothing();
    expect(state.compacts).toBe(3);
    expect(JSON.parse((swept.content[1] as { text: string }).text)).toMatchObject({ erasedFromLedger: false });
    secondDelete.open();
    await secondForget;
    await client.close();
    await running.close();
  });

  it("the next memory.sweep, in another request, completes an erasure that the store did not reclaim", async () => {
    const { blocked, call, write, close } = await blockedServer();
    const factId = await write("acct:41");
    const sweep = () => call("memory.sweep", { reason: "retention", before: new Date(Date.now() + 3600_000).toISOString() });
    const first = await sweep();
    expect(first.isError).toBe(true);
    expect(JSON.parse((first.content[1] as { text: string }).text)).toMatchObject({ erasedFromLedger: false, forgotten: [{ factId }] });
    // while the store has not reclaimed, a sweep does not report a complete erasure
    expect(JSON.parse(((await sweep()).content[1] as { text: string }).text)).toMatchObject({ erasedFromLedger: false, forgotten: [] });
    blocked.on = false;
    expect(value(await sweep())).toMatchObject({ erasedFromLedger: true, forgotten: [] });
    expect(blocked.compacts).toBe(3);
    await close();
  });
});
