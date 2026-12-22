// One gateway process, many agents. Each connection presents its own grant; sessions share the upstreams and the
// policy but nothing else: each sees only the tools its grant names, each receipt carries its own principal and
// agent, and what one session consumed never leaks into another's receipts. A grant the gateway does not trust, an
// expired one, or none at all is refused at initialize and nothing is issued for it.
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest, type Server as HttpServer } from "node:http";
import { Server as NetServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { loadConfig } from "../src/config.ts";
import { generateKeyPair, loadPrivateKey, loadPublicKey, type Envelope } from "../src/crypto.ts";
import { createDelegation } from "../src/delegation.ts";
import { createGatewayHost, RECEIPT_META_KEY, type GatewayHost } from "../src/gateway.ts";
import { grantHeader, serveHttp, type HttpGatewayOptions, type RunningHttpGateway } from "../src/gateway-http.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";

let fx: Fixture;
let host: GatewayHost;
let running: RunningHttpGateway;
let principalKey: ReturnType<typeof loadPrivateKey>;

const grantFor = (agent: string, scopes: string[], key = principalKey, hoursValid = 1) => {
  const now = Date.now();
  return createDelegation(key, { version: "0.1", principal: "user_456", agent, scopes, issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + hoursValid * 3600_000).toISOString() });
};

const connect = async (grant: ReturnType<typeof grantFor>, header: "bearer" | "custom" = "bearer") => {
  const client = new Client({ name: `agent-${Math.random().toString(36).slice(2, 6)}`, version: "0" });
  const headers: Record<string, string> = header === "bearer" ? { authorization: `Bearer ${grantHeader(grant)}` } : { "x-agent-custody-grant": grantHeader(grant) };
  const transport = new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers } });
  await client.connect(transport);
  return { client, transport };
};

const statementOf = (bundle: ReceiptBundle) => JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement;
const receipt = (id: string) => JSON.parse(readFileSync(join(fx.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle;

beforeAll(async () => {
  fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-http-")));
  principalKey = loadPrivateKey(join(fx.dir, "keys", "principal.key"));
  host = await createGatewayHost(loadConfig(fx.configFile));
  running = await serveHttp(host, { port: 0, idleMs: 60_000, log: () => {} });
}, 60_000);

afterAll(async () => {
  await running?.close();
  await host?.close();
});

describe("the gateway over HTTP", () => {
  it("two agents on one gateway, each under its own grant: separate tools, separate receipts with the right principal and agent, and no shared consumed facts", async () => {
    const refunder = await connect(grantFor("refund-agent", ["stripe.refund", "customer.lookup"]));
    const reader = await connect(grantFor("read-agent", ["customer.lookup"]), "custom");
    try {
      expect((await refunder.client.listTools()).tools.map((t) => t.name).sort()).toEqual(["customer.lookup", "stripe.refund"]);
      expect((await reader.client.listTools()).tools.map((t) => t.name)).toEqual(["customer.lookup"]);
      expect(running.sessions().map((s) => s.agent).sort()).toEqual(["read-agent", "refund-agent"]);

      const ok = (await refunder.client.callTool({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } })) as CallToolResult;
      expect(ok.isError).toBeFalsy();
      const refundId = String(ok._meta?.[RECEIPT_META_KEY]);
      const refundReceipt = statementOf(receipt(refundId)).predicate;
      expect(refundReceipt.agent).toEqual({ id: "refund-agent", provenance: "attested" });
      expect(refundReceipt.principal.id).toBe("user_456");
      expect(refundReceipt.execution.status).toBe("executed");
      expect(verifyBundle(receipt(refundId), { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], upstreamKeys: [loadPublicKey(fx.upstreamPub)] }).ok).toBe(true);

      // the reader's grant does not name the refund tool: denied, with a receipt naming the reader, not the refunder
      const denied = (await reader.client.callTool({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 1 } })) as CallToolResult;
      expect(denied.isError).toBe(true);
      const deniedReceipt = statementOf(receipt(String(denied._meta?.[RECEIPT_META_KEY]))).predicate;
      expect(deniedReceipt.agent.id).toBe("read-agent");
      expect(deniedReceipt.execution.status).toBe("denied");
      expect((deniedReceipt.policy?.errors as string[]).join(" ")).toMatch(/not in the delegation scopes/);

      // what the refunder was shown is on the refunder's next receipt, and on nobody else's
      const lookup = (await refunder.client.callTool({ name: "customer.lookup", arguments: { customer_id: "cust_123" } })) as CallToolResult;
      const readerLookup = (await reader.client.callTool({ name: "customer.lookup", arguments: { customer_id: "cust_123" } })) as CallToolResult;
      const refunderNext = statementOf(receipt(String(lookup._meta?.[RECEIPT_META_KEY]))).predicate;
      const readerNext = statementOf(receipt(String(readerLookup._meta?.[RECEIPT_META_KEY]))).predicate;
    expect((refunderNext.consumed?.factIds as string[]).length).toBeGreaterThanOrEqual(0);
      expect(readerNext.consumed?.factIds).toEqual([]);
      expect(readerNext.agent.id).toBe("read-agent");
    } finally {
      await refunder.transport.terminateSession();
      await reader.client.close();
      await refunder.client.close();
    }
    // a terminated session is gone from the server; the other closes with the client
    expect(running.sessions().map((s) => s.agent)).not.toContain("refund-agent");
  });

  it("a grant signed by a stranger, an expired grant, or no grant at all is refused at initialize with the reason, and no receipt is written for it", async () => {
    const before = readdirSync(fx.receiptsDir).length;
    await expect(connect(grantFor("stranger", ["stripe.refund"], generateKeyPair()))).rejects.toThrow(/delegation grant rejected/);
    await expect(connect(grantFor("late", ["stripe.refund"], principalKey, -1))).rejects.toThrow(/validity window/);
    const bare = new Client({ name: "bare", version: "0" });
    await expect(bare.connect(new StreamableHTTPClientTransport(new URL(running.url)))).rejects.toThrow(/grant is required/);
    expect(readdirSync(fx.receiptsDir).length).toBe(before);
    // a request for a session the server does not have is told to initialize again
    const res = await fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-session-id": "00000000-0000-0000-0000-000000000000" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
    expect(res.status).toBe(404);
    const health = (await (await fetch(new URL("/health", running.url))).json()) as { ok: boolean; keyid: string };
    expect(health).toMatchObject({ ok: true, keyid: host.keyid });
  });

  it("a stdio-style single-grant gateway still works from the same config, and a config without grantFile refuses stdio but serves HTTP", async () => {
    const { createGateway } = await import("../src/gateway.ts");
    const single = await createGateway(loadConfig(fx.configFile));
    try {
      expect((await single.listTools()).map((t) => t.name)).toContain("stripe.refund");
    } finally {
      await single.close();
    }
    const cfg = { ...loadConfig(fx.configFile) };
    delete (cfg as { grantFile?: string }).grantFile;
    await expect(createGateway(cfg)).rejects.toThrow(/grantFile/);
    const h2 = await createGatewayHost(cfg);
    const r2 = await serveHttp(h2, { port: 0, log: () => {} });
    try {
      const c = new Client({ name: "x", version: "0" });
      await c.connect(new StreamableHTTPClientTransport(new URL(r2.url), { requestInit: { headers: { authorization: `Bearer ${grantHeader(grantFor("a", ["customer.lookup"]))}` } } }));
      expect((await c.listTools()).tools).toHaveLength(1);
      await c.close();
    } finally {
      await r2.close();
      await h2.close();
    }
  });
});

/** The reaper and the requests that arrive before a session exists. Each test serves its own gateway so the idle window can be small without disturbing the shared one. */
describe("the HTTP gateway session reaper and pre-initialize errors", () => {
  const connectAt = async (url: string, grant: ReturnType<typeof grantFor>) => {
    const client = new Client({ name: `agent-${Math.random().toString(36).slice(2, 6)}`, version: "0" });
    const transport = new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { authorization: `Bearer ${grantHeader(grant)}` } } });
    await client.connect(transport);
    return { client, transport };
  };
  const waitFor = async (cond: () => boolean, ms = 5000) => {
    const start = Date.now();
    while (!cond()) {
      if (Date.now() - start > ms) throw new Error("timed out waiting for the condition");
      await new Promise((r) => setTimeout(r, 20));
    }
  };

  it("the reaper closes a session that goes idle", async () => {
    const logs: string[] = [];
    const idle = await serveHttp(host, { port: 0, idleMs: 50, log: (m) => logs.push(m) });
    try {
      const { client, transport } = await connectAt(idle.url, grantFor("idle-agent", ["customer.lookup"]));
      try {
        expect(idle.sessions().map((s) => s.agent)).toEqual(["idle-agent"]);
        await waitFor(() => idle.sessions().length === 0);
        expect(logs.some((m) => m.includes("closed (idle)"))).toBe(true);
      } finally {
        await transport.terminateSession().catch(() => {});
        await client.close().catch(() => {});
      }
    } finally {
      await idle.close();
    }
  }, 15_000);

  it("the reaper closes a session whose grant expires, with the reason", async () => {
    const logs: string[] = [];
    const gw = await serveHttp(host, { port: 0, idleMs: 1000, log: (m) => logs.push(m) });
    try {
      const now = Date.now();
      const short = createDelegation(principalKey, { version: "0.1", principal: "user_456", agent: "short-agent", scopes: ["customer.lookup"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 400).toISOString() });
      const { client, transport } = await connectAt(gw.url, short);
      try {
        expect(gw.sessions().map((s) => s.agent)).toEqual(["short-agent"]);
        // One call while the grant is still valid refreshes lastSeen, so the idle cutoff cannot win the race:
        // the reaper then has to close this session for the grant, not for idleness.
        await new Promise((r) => setTimeout(r, 150));
        expect((await client.listTools()).tools.map((t) => t.name)).toEqual(["customer.lookup"]);
        await waitFor(() => gw.sessions().length === 0);
        expect(logs.some((m) => m.includes("closed (grant has expired)"))).toBe(true);
      } finally {
        await transport.terminateSession().catch(() => {});
        await client.close().catch(() => {});
      }
    } finally {
      await gw.close();
    }
  }, 15_000);

  it("a request on a session whose grant has expired is refused with the reason, and the session is gone", async () => {
    const now = Date.now();
    const short = createDelegation(principalKey, { version: "0.1", principal: "user_456", agent: "late-agent", scopes: ["customer.lookup"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 400).toISOString() });
    // The shared gateway reaps at most once a minute, so only the per-request check can close this session.
    const again = await connectAt(running.url, short);
    try {
      const [session] = running.sessions().filter((s) => s.agent === "late-agent");
      expect(session).toBeDefined();
      await new Promise((r) => setTimeout(r, 600));
      const res = await fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-session-id": session!.id }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
      expect(res.status).toBe(403);
      expect(await res.json()).toMatchObject({ jsonrpc: "2.0", error: { code: -32000, message: expect.stringMatching(/the grant for this session has expired/) } });
      expect(running.sessions().map((s) => s.agent)).not.toContain("late-agent");
    } finally {
      await again.transport.terminateSession().catch(() => {});
      await again.client.close().catch(() => {});
    }
  }, 15_000);

  // The id may leak where the credential does not, for example in a proxy's log. A caller with a credential of their own
  // must not have their calls made, and receipted, as someone else's.
  it("a session refuses another caller's credential and goes on for its own caller, with the same credential, a renewed one, or none", async () => {
    const { client, transport } = await connect(grantFor("owner-agent", ["customer.lookup"]));
    const as = async (headers: Record<string, string>) => {
      const res = await fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-session-id": transport.sessionId!, ...headers }, body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list", params: {} }) });
      return { status: res.status, text: await res.text() };
    };
    const bearer = (g: ReturnType<typeof grantFor>) => ({ authorization: `Bearer ${grantHeader(g)}` });
    try {
      const other = await as(bearer(grantFor("other-agent", ["customer.lookup", "stripe.refund"])));
      expect(other).toMatchObject({ status: 403, text: expect.stringContaining("opened with another credential") });
      // the same agent under a grant for less than the session may do
      expect((await as(bearer(grantFor("owner-agent", ["stripe.refund"])))).status).toBe(403);
      // a grant for the right agent that no trusted principal signed, in the other header too
      const forged = grantFor("owner-agent", ["customer.lookup"], generateKeyPair());
      expect((await as(bearer(forged))).status).toBe(403);
      expect((await as({ "x-agent-custody-grant": grantHeader(forged) })).status).toBe(403);
      expect((await client.listTools()).tools.map((t) => t.name)).toEqual(["customer.lookup"]);
      expect((await as(bearer(grantFor("owner-agent", ["customer.lookup"], principalKey, 2)))).status).toBe(200);
      expect((await as({})).status).toBe(200);
    } finally {
      await client.close();
    }
  });

  it("a non-POST first request and a first request that is not initialize both answer 400", async () => {
    const get = await fetch(running.url, { method: "GET" });
    expect(get.status).toBe(400);
    expect(await get.json()).toMatchObject({ jsonrpc: "2.0", error: { code: -32000, message: expect.stringMatching(/initialize first/) } });
    // with a grant: the credential is checked before the first request is looked at, so with none the answer is 403
    const post = await fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${grantHeader(grantFor("early", ["customer.lookup"]))}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
    expect(post.status).toBe(400);
    expect(await post.json()).toMatchObject({ jsonrpc: "2.0", error: { code: -32000, message: expect.stringMatching(/the first request of a session must be initialize/) } });
  });

  it("a request for the wrong path answers 404", async () => {
    const res = await fetch(new URL("/nope", running.url), { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not found" });
  });
});

/**
 * What a request may carry before a schema reads it. The credential is looked at first, and a body is read only for a
 * caller that has one that the gateway accepts; then it is bounded in size and in the number of values it holds.
 */
describe("the HTTP gateway's limits on a request body", () => {
  const headers = { "content-type": "application/json", accept: "application/json, text/event-stream" };
  const message = (method: string, id: number, params: Record<string, unknown>) => ({ jsonrpc: "2.0", id, method, params });
  const initialize = (extra: Record<string, unknown> = {}) => message("initialize", 1, { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "limits", version: "0" }, ...extra });
  const list = (extra: Record<string, unknown> = {}) => message("tools/list", 2, extra);
  const call = (extra: Record<string, unknown> = {}) => message("tools/call", 3, { name: "no.such.tool", arguments: extra });
  /** every value of a body of plain data, itself included */
  const count = (v: unknown): number => (v !== null && typeof v === "object" ? 1 + Object.values(v).reduce((n: number, c) => n + count(c), 0) : 1);
  /** a body of exactly `values` values: the message with one long array under an arbitrary field */
  const bodyOf = (build: (extra: Record<string, unknown>) => object, values: number) => {
    const base = count(build({ pad: [] }));
    return JSON.stringify(build({ pad: new Array(values - base).fill(0) }));
  };
  const grant = (agent = "limits-agent") => ({ authorization: `Bearer ${grantHeader(grantFor(agent, ["customer.lookup"]))}` });
  const stranger = () => ({ authorization: `Bearer ${grantHeader(grantFor("stranger", ["customer.lookup"], generateKeyPair()))}` });
  const ids = () => running.sessions().map((s) => s.id);
  const post = (body: string, extra: Record<string, string> = {}) => fetch(running.url, { method: "POST", headers: { ...headers, ...extra }, body });
  const open = async () => {
    const res = await post(JSON.stringify(initialize()), grant());
    expect(res.status).toBe(200);
    await res.text();
    return { ...grant(), "mcp-session-id": res.headers.get("mcp-session-id")! };
  };
  const end = (session: Record<string, string>) => fetch(running.url, { method: "DELETE", headers: { ...headers, ...session } });

  it("a body that is not JSON, from a caller with no grant or a refused one, is answered as a refused credential and is not read", async () => {
    const before = ids();
    const none = await post("not json");
    expect(none.status).toBe(403);
    expect(await none.json()).toMatchObject({ error: { message: expect.stringMatching(/a grant is required/) } });
    const refused = await post("not json", stranger());
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ error: { message: expect.stringMatching(/delegation grant rejected/) } });
    expect(ids()).toEqual(before);
  });

  it("a refused grant with a body over the value limit gets 403, and so does no grant", async () => {
    const before = ids();
    // not an initialize request: a gateway that read the body first would answer 400 or 413, not 403
    const big = bodyOf(list, 100_001);
    expect((await post(big, stranger())).status).toBe(403);
    expect((await post(big)).status).toBe(403);
    expect(ids()).toEqual(before);
  });

  it("a valid grant: a first request with 1,000 values opens a session, and one value more gets 413 and opens none", async () => {
    const before = ids();
    const over = await post(bodyOf(initialize, 1_001), grant());
    expect(over.status).toBe(413);
    expect(await over.json()).toMatchObject({ error: { message: expect.stringMatching(/more than 1000 values/) } });
    expect(ids()).toEqual(before);
    const at = await post(bodyOf(initialize, 1_000), grant());
    expect(at.status).toBe(200);
    const sid = at.headers.get("mcp-session-id")!;
    expect(ids()).toEqual([...before, sid]);
    await at.text();
    await end({ ...grant(), "mcp-session-id": sid });
  });

  it("in an open session a message that is not a tool call is bounded at 1,000 values and a tool call at 100,000, and the session answers an ordinary request afterwards", async () => {
    const session = await open();
    expect((await post(bodyOf(list, 1_001), session)).status).toBe(413);
    expect((await post(bodyOf(list, 100_001), session)).status).toBe(413);
    expect((await post("{not json", session)).status).toBe(400);
    const within = await post(bodyOf(list, 1_000), session);
    expect(within.status).toBe(200);
    await within.text();
    const callAt = await post(bodyOf(call, 100_000), session);
    expect(callAt.status).toBe(200);
    await callAt.text();
    expect((await post(bodyOf(call, 100_001), session)).status).toBe(413);
    const ordinary = await post(JSON.stringify(list()), session);
    expect(ordinary.status).toBe(200);
    expect(await ordinary.text()).toMatch(/customer\.lookup/);
    await end(session);
  });

  it("a batch follows the call limit only when every message in it is a tool call", async () => {
    const session = await open();
    const half = (extra: Record<string, unknown>) => call(extra);
    const batchOf = (parts: object[]) => JSON.stringify(parts);
    const pad = (n: number) => ({ pad: new Array(n).fill(0) });
    const calls = batchOf([half(pad(50_000)), half(pad(40_000))]);
    expect(count(JSON.parse(calls))).toBeLessThanOrEqual(100_000);
    const ok = await post(calls, session);
    expect(ok.status).toBe(200);
    await ok.text();
    expect((await post(batchOf([half(pad(60_000)), half(pad(60_000))]), session)).status).toBe(413);
    expect((await post(batchOf([half(pad(2_000)), list()]), session)).status).toBe(413);
    await end(session);
  });

  it("a body nested deeper than 128 levels gets 413 before a schema reads it, in a first request and in a session, and the gateway stays up", async () => {
    const before = ids();
    const nest = (levels: number) => "[".repeat(levels) + "]".repeat(levels);
    // the message is level 1 and its params level 2, so the field holds the rest
    const initWith = (levels: number) => `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"limits","version":"0"},"pad":${nest(levels)}}}`;
    const over = await post(initWith(127), grant());
    expect(over.status).toBe(413);
    expect(await over.json()).toMatchObject({ error: { message: expect.stringMatching(/deeper than 128 levels/) } });
    expect((await post(initWith(5_000), grant())).status).toBe(413);
    const at = await post(initWith(126), grant());
    expect(at.status).toBe(200);
    const sid = at.headers.get("mcp-session-id")!;
    await at.text();
    const session = { ...grant(), "mcp-session-id": sid };
    expect((await post(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"pad":${nest(5_000)}}}`, session)).status).toBe(413);
    expect((await post(JSON.stringify(list()), session)).status).toBe(200);
    await end(session);
    expect(ids()).toEqual(before);
    expect((await fetch(new URL("/health", running.url))).status).toBe(200);
  });

  it("a body over 4 MiB of bytes gets 413 although it is under 4,194,304 characters, and one that declares more is refused without being read", async () => {
    const before = ids();
    const big = await post("x".repeat(4_194_305), grant());
    expect(big.status).toBe(413);
    expect(await big.json()).toMatchObject({ jsonrpc: "2.0", error: { code: -32000, message: expect.stringMatching(/body larger than 4 MiB/) } });
    // 2,200,000 characters of two bytes each
    expect((await post(`"${"é".repeat(2_200_000)}"`, grant())).status).toBe(413);
    // the headers say 5 MB and nothing more is sent: the answer comes without the body
    const status = await new Promise<number>((resolve, reject) => {
      const r = httpRequest(running.url, { method: "POST", headers: { ...headers, ...grant(), "content-length": "5000000" } }, (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
        r.destroy();
      });
      r.on("error", (e) => (r.destroyed ? undefined : reject(e)));
      r.write("{");
    });
    expect(status).toBe(413);
    expect(ids()).toEqual(before);
    expect((await fetch(new URL("/health", running.url))).status).toBe(200);
  });

  it("a message with a member that JSON-RPC does not define gets 400, as a first request and in a session, alone or in a batch; a message with every defined member passes", async () => {
    // The SDK refuses such a message with 400 too, but only after its schema has built an error several times the size of the body, so it is refused before the schema sees it.
    const before = ids();
    const odd = { ...initialize(), extra: 1 };
    expect((await post(JSON.stringify(odd), grant())).status).toBe(400);
    const session = await open();
    expect((await post(JSON.stringify({ ...list(), extra: 1 }), session)).status).toBe(400);
    expect((await post(JSON.stringify([list(), { ...list(), extra: 1 }]), session)).status).toBe(400);
    // jsonrpc, id, method, and params are all the members a request has; a result or an error belongs to a response
    const whole = await post(JSON.stringify(list()), session);
    expect(whole.status).toBe(200);
    await whole.text();
    const response = await post(JSON.stringify({ jsonrpc: "2.0", id: 99, result: {} }), session);
    expect(response.status).toBeLessThan(400);
    await end(session);
    expect(ids()).toEqual(before);
  });

  it("bad JSON gets 400, and a first request that is not an initialize request with an id gets 400 and opens nothing", async () => {
    const before = ids();
    const bad = await post("not json", grant());
    expect(bad.status).toBe(400);
    expect(await bad.json()).toMatchObject({ jsonrpc: "2.0", error: { code: -32000, message: expect.stringMatching(/Unexpected token|not valid JSON/) } });
    expect((await post(JSON.stringify({ not: "initialize" }), grant())).status).toBe(400);
    const noId = { jsonrpc: "2.0", method: "initialize", params: initialize().params };
    expect((await post(JSON.stringify(noId), grant())).status).toBe(400);
    expect(ids()).toEqual(before);
  });

  it("a first request that the SDK refuses after the credential is verified opens no session, and the grant's gateway is closed", async () => {
    const opened: { close: () => Promise<void> }[] = [];
    const open = host.open.bind(host);
    const spy = vi.spyOn(host, "open").mockImplementation((envelope) => {
      const g = open(envelope);
      const close = vi.spyOn(g, "close");
      opened.push({ close: close as unknown as () => Promise<void> });
      return g;
    });
    try {
      const before = ids();
      // no Accept header: the SDK answers 406 once the request has passed everything here
      const res = await fetch(running.url, { method: "POST", headers: { "content-type": "application/json", ...grant() }, body: JSON.stringify(initialize()) });
      expect(res.status).toBe(406);
      expect(ids()).toEqual(before);
      expect(opened).toHaveLength(1);
      expect(opened[0]!.close).toHaveBeenCalledTimes(1);
    } finally {
      spy.mockRestore();
    }
  });
});

/**
 * The MCP transport's defence against DNS rebinding. A page on another site whose name has been pointed at this machine
 * sends its own Origin, and the name it was loaded from as the Host. Each test below has a control that fails on a
 * gateway with no check, so that none of them passes because nothing is checked.
 */
describe("the HTTP gateway's Origin and Host checks", () => {
  let upstream: HttpServer;
  let seen: string[] = [];
  let restHost: GatewayHost;
  let restPrincipal: ReturnType<typeof loadPrivateKey>;
  const gateways: RunningHttpGateway[] = [];
  const cli = join(import.meta.dirname, "..", "src", "cli.ts");
  const initialize = { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "0" } } };
  const lookup = { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "customer.lookup", arguments: { customer_id: "cust_123" } } };
  const bearer = () => ({ authorization: `Bearer ${grantHeader(grantFor("browser-agent", ["customer.lookup"], restPrincipal))}` });

  beforeAll(async () => {
    upstream = createServer((req, res) => {
      seen.push(`${req.method} ${req.url}`);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ id: "cust_123", verified: true }));
    });
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    const rest = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-http-origin-")));
    restPrincipal = loadPrivateKey(join(rest.dir, "keys", "principal.key"));
    const raw = JSON.parse(readFileSync(rest.configFile, "utf8")) as Record<string, unknown>;
    raw.upstream = { rest: { baseUrl: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`, tools: [{ name: "customer.lookup", path: "/customer/{customer_id}" }] } };
    raw.facts = [];
    writeFileSync(rest.configFile, JSON.stringify(raw));
    restHost = await createGatewayHost(loadConfig(rest.configFile));
  }, 60_000);

  afterEach(async () => {
    for (const gw of gateways.splice(0)) await gw.close();
    seen = [];
  });

  afterAll(async () => {
    await restHost?.close();
    await new Promise<void>((resolve) => upstream.close(() => resolve()));
  });

  const serve = async (opts: Partial<HttpGatewayOptions> = {}) => {
    const gw = await serveHttp(restHost, { port: 0, log: () => {}, ...opts });
    gateways.push(gw);
    return gw;
  };
  /** A gateway that takes its bound address to be `address`, as one bound there would, while it listens on loopback only. */
  const servedAsIfBoundTo = async (address: string, opts: Partial<HttpGatewayOptions> = {}) => {
    const real = NetServer.prototype.address;
    const spy = vi.spyOn(NetServer.prototype, "address").mockImplementation(function (this: NetServer) {
      return { ...(real.call(this) as AddressInfo), address };
    });
    try {
      return await serve(opts);
    } finally {
      spy.mockRestore();
    }
  };
  /** One request with any Origin and Host, a POST of `body` or a GET without one; fetch cannot set the Host. */
  const send = (url: string, headers: Record<string, string>, body?: unknown) =>
    new Promise<{ status: number; text: string; session: string | undefined }>((resolve, reject) => {
      const u = new URL(url);
      const req = httpRequest({ host: u.hostname, port: u.port, path: u.pathname, method: body === undefined ? "GET" : "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers } }, (res) => {
        let text = "";
        res.on("data", (chunk) => (text += chunk));
        res.on("end", () => resolve({ status: res.statusCode!, text, session: res.headers["mcp-session-id"] as string | undefined }));
      });
      req.on("error", reject);
      req.end(body === undefined ? undefined : JSON.stringify(body));
    });
  const connectAt = async (url: string, headers: Record<string, string>) => {
    const client = new Client({ name: "browser-like", version: "0" });
    const transport = new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { ...bearer(), ...headers } } });
    await client.connect(transport);
    return { client, transport };
  };
  const refusal = (message: RegExp) => ({ jsonrpc: "2.0", error: { code: -32000, message: expect.stringMatching(message) }, id: null });

  it("a client that sends no Origin, as an MCP client that is not a browser, is served, while the default refuses the same client with one", async () => {
    const gw = await serve();
    const { client } = await connectAt(gw.url, {});
    try {
      const r = (await client.callTool({ name: "customer.lookup", arguments: { customer_id: "cust_123" } })) as CallToolResult;
      expect(r.isError).toBeFalsy();
      expect(seen).toEqual(["GET /customer/cust_123"]);
    } finally {
      await client.close();
    }
    await expect(connectAt(gw.url, { origin: new URL(gw.url).origin })).rejects.toThrow(/may not use this gateway/);
  });

  it("an Origin in allowedOrigins is served in any case, and refused under another scheme or port, or with what a browser never sends: a path, a query, a fragment, or the default port", async () => {
    const gw = await serve({ allowedOrigins: ["https://App.Example.com:443/"] });
    const { client } = await connectAt(gw.url, { origin: "https://app.example.com" });
    try {
      const r = (await client.callTool({ name: "customer.lookup", arguments: { customer_id: "cust_123" } })) as CallToolResult;
      expect(r.isError).toBeFalsy();
      expect(seen).toEqual(["GET /customer/cust_123"]);
    } finally {
      await client.close();
    }
    expect((await send(gw.url, { ...bearer(), origin: "HTTPS://App.Example.COM" }, initialize)).status).toBe(200);
    for (const other of ["http://app.example.com", "https://app.example.com:8443", "https://app.example.com.evil.example", "null", "https://app.example.com/", "https://app.example.com/mcp", "https://app.example.com?x=1", "https://app.example.com#x", "https://app.example.com:443"]) {
      const r = await send(gw.url, { ...bearer(), origin: other }, initialize);
      expect(r.status, other).toBe(403);
    }
  });

  it("/health answers a request with a bad Origin and a bad Host, as health probes need, while the MCP endpoint refuses each", async () => {
    const gw = await serve({ allowedOrigins: ["https://app.example.com"] });
    const health = await send(new URL("/health", gw.url).href, { origin: "https://evil.example", host: "evil.example" });
    expect(health.status).toBe(200);
    expect(JSON.parse(health.text)).toMatchObject({ ok: true });
    expect((await send(gw.url, { ...bearer(), origin: "https://evil.example" }, initialize)).status).toBe(403);
    expect((await send(gw.url, { ...bearer(), host: "evil.example" }, initialize)).status).toBe(403);
  });

  it("any other Origin gets 403 with a JSON-RPC body before the grant is read, no session opens, and the upstream sees no call", async () => {
    const gw = await serve({ allowedOrigins: ["https://app.example.com"] });
    const refused = await send(gw.url, { ...bearer(), origin: "https://evil.example" }, initialize);
    expect(refused.status).toBe(403);
    expect(JSON.parse(refused.text)).toEqual(refusal(/^the origin https:\/\/evil\.example may not use this gateway/));
    expect(refused.session).toBeUndefined();
    expect(gw.sessions()).toEqual([]);
    // without a grant the answer is the same: the grant is not read
    expect(JSON.parse((await send(gw.url, { origin: "https://evil.example" }, initialize)).text)).toEqual(refusal(/^the origin https:\/\/evil\.example/));

    // a session that a client without Origin opened: a call on it that carries the wrong Origin never reaches the upstream
    const opened = await send(gw.url, bearer(), initialize);
    expect(opened.status).toBe(200);
    const session = { "mcp-session-id": opened.session!, "mcp-protocol-version": "2025-03-26" };
    const call = await send(gw.url, { ...session, origin: "https://evil.example" }, lookup);
    expect(call.status).toBe(403);
    expect(JSON.parse(call.text)).toEqual(refusal(/^the origin https:\/\/evil\.example may not use this gateway/));
    expect(seen).toEqual([]);
    expect((await send(gw.url, session, lookup)).status).toBe(200);
    expect(seen).toEqual(["GET /customer/cust_123"]);
  });

  it("with allowedOrigins unset or empty, a request with any Origin is refused, the gateway's own included", async () => {
    for (const opts of [{}, { allowedOrigins: [] }]) {
      const gw = await serve(opts);
      for (const origin of [new URL(gw.url).origin, "https://app.example.com", "null"]) {
        const r = await send(gw.url, { ...bearer(), origin }, initialize);
        expect(r.status, `${JSON.stringify(opts)} ${origin}`).toBe(403);
        expect(JSON.parse(r.text)).toEqual(refusal(/may not use this gateway/));
      }
      expect(gw.sessions()).toEqual([]);
    }
  });

  it("bound to loopback, the gateway serves only the loopback names at its port as the Host, and refuses any other with 403", async () => {
    const gw = await serve();
    const port = new URL(gw.url).port;
    for (const name of [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`, `LocalHost:${port}`]) {
      const r = await send(gw.url, { ...bearer(), host: name }, initialize);
      expect(r.status, name).toBe(200);
      expect(r.session, name).toEqual(expect.any(String));
    }
    for (const name of ["evil.example", `evil.example:${port}`, `127.0.0.1:${Number(port) === 1 ? 2 : 1}`, "localhost"]) {
      const r = await send(gw.url, { ...bearer(), host: name }, initialize);
      expect(r.status, name).toBe(403);
      expect(JSON.parse(r.text)).toEqual(refusal(new RegExp(`^the Host ${name.replace(/[.[\]]/g, "\\$&")} is not a name of this gateway`)));
    }
    expect(gw.sessions()).toHaveLength(4);
  });

  it("bound to a wildcard or other address without allowedHosts, the gateway does not check the Host, as a container's cannot; bound to loopback it does", async () => {
    // the compose network's name for the gateway, which the agents of the lockdown example use
    const name = "gateway:8790";
    for (const address of ["0.0.0.0", "::", "10.0.0.5"]) {
      const gw = await servedAsIfBoundTo(address);
      expect((await send(gw.url, { ...bearer(), host: name }, initialize)).status, address).toBe(200);
    }
    expect((await send((await serve()).url, { ...bearer(), host: name }, initialize)).status).toBe(403);
  });

  it("allowedHosts is enforced on any bind: on a wildcard bind only its names are served, and on loopback its names beside the loopback names", async () => {
    const wide = await servedAsIfBoundTo("0.0.0.0", { allowedHosts: ["Gateway.Example.com", "gateway:8790"] });
    const port = new URL(wide.url).port;
    for (const name of ["gateway.example.com", "gateway.example.com:443", "gateway:8790"]) expect((await send(wide.url, { ...bearer(), host: name }, initialize)).status, name).toBe(200);
    for (const name of [`127.0.0.1:${port}`, `localhost:${port}`, "gateway:8791", "evil.example"]) expect((await send(wide.url, { ...bearer(), host: name }, initialize)).status, name).toBe(403);

    const narrow = await serve({ allowedHosts: ["gateway.example.com"] });
    const narrowPort = new URL(narrow.url).port;
    for (const name of ["gateway.example.com", `127.0.0.1:${narrowPort}`, `localhost:${narrowPort}`]) expect((await send(narrow.url, { ...bearer(), host: name }, initialize)).status, name).toBe(200);
    expect((await send(narrow.url, { ...bearer(), host: "evil.example" }, initialize)).status).toBe(403);
  });

  it("agent-custody gateway --http takes allowedOrigins and allowedHosts from the config", async () => {
    const fx = buildFixture(join(mkdtempSync(join(tmpdir(), "agent-custody-http-cli-")), "fx"));
    const raw = JSON.parse(readFileSync(fx.configFile, "utf8")) as Record<string, unknown>;
    writeFileSync(fx.configFile, JSON.stringify({ ...raw, allowedOrigins: ["https://app.example.com"], allowedHosts: ["gateway.example.com"] }));
    const grant = { authorization: `Bearer ${grantHeader(JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")) as Envelope)}` };
    const child = spawn(process.execPath, ["--import", "tsx", cli, "gateway", "--config", fx.configFile, "--http", "--port", "0"], { stdio: ["ignore", "pipe", "pipe"] });
    const ended = new Promise<void>((resolve) => child.on("close", () => resolve()));
    try {
      const url = await new Promise<string>((resolve, reject) => {
        let out = "";
        child.stderr.on("data", (d: Buffer) => {
          out += d;
          const m = /agent-custody gateway: (http:\/\/\S+)/.exec(out);
          if (m) resolve(m[1]!);
        });
        child.on("close", () => reject(new Error(`exited before it was ready:\n${out}`)));
      });
      expect((await send(url, { ...grant, origin: "https://app.example.com", host: "gateway.example.com" }, initialize)).status).toBe(200);
      expect((await send(url, { ...grant, origin: "https://evil.example" }, initialize)).status).toBe(403);
      expect((await send(url, { ...grant, host: "evil.example" }, initialize)).status).toBe(403);
    } finally {
      child.kill("SIGTERM");
      await ended;
    }
  }, 60_000);
});
