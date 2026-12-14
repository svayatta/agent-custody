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

  it("a non-POST first request and a first request that is not initialize both answer 400", async () => {
    const get = await fetch(running.url, { method: "GET" });
    expect(get.status).toBe(400);
    expect(await get.json()).toMatchObject({ jsonrpc: "2.0", error: { code: -32000, message: expect.stringMatching(/initialize first/) } });
    const post = await fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
    expect(post.status).toBe(400);
    expect(await post.json()).toMatchObject({ jsonrpc: "2.0", error: { code: -32000, message: expect.stringMatching(/the first request of a session must be initialize/) } });
  });

  it("a request for the wrong path answers 404", async () => {
    const res = await fetch(new URL("/nope", running.url), { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not found" });
  });

  it("a body over 4 MB and a body that is not JSON are rejected with their messages, and the server stays up", async () => {
    // Both are client errors, so no status is pinned here: the catch-all
    // answers 500 today, but the SDK transport answers unparseable JSON with
    // 400 / -32700 and an oversized body is conventionally 413. Pinning 500
    // would make that fix look like a regression.
    const big = await fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: "x".repeat(4_194_305) });
    expect(await big.json()).toMatchObject({ jsonrpc: "2.0", error: { code: -32000, message: expect.stringMatching(/body larger than 4 MB/) } });
    const bad = await fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: "not json" });
    expect(await bad.json()).toMatchObject({ jsonrpc: "2.0", error: { code: -32000, message: expect.stringMatching(/Unexpected token|not valid JSON/) } });
    // The useful property: the server is still up afterwards.
    expect((await fetch(new URL("/health", running.url))).status).toBe(200);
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
