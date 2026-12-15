// A credential per user for an MCP server over HTTP and for an A2A agent, by token exchange. Two users' agents call the same
// tool on one server through one gateway, and the server sees two subjects: each session opens its own MCP session with the
// caller's own token on every request, never the caller's token itself and never the gateway's. A call with no credential
// sends nothing and is withheld with a receipt. The authorisation server and the upstreams are stand-ins on loopback ports.
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { a2aUpstream, serveA2a } from "../src/a2a.ts";
import { checkPolicy } from "../src/policy-check.ts";
import { loadPrivateKey } from "../src/crypto.ts";
import { createDelegation } from "../src/delegation.ts";
import type { A2aUpstreamConfig } from "../src/config.ts";
import { createGatewayHost, type GatewayHost } from "../src/gateway.ts";
import { serveHttp } from "../src/gateway-http.ts";
import { startIssuer, type FixtureIssuer } from "../scripts/oauth-issuer.ts";
import { jwtSubjects, startUserA2aAgent, startUserMcpServer, type UserApi, type UserMcpServer } from "../scripts/user-upstreams.ts";
import { expectVerifies, gatewayConfig, predicateOf, receiptOf, textOf } from "./helpers-credentials.ts";
import type { Fixture } from "../scripts/fixture.ts";

const TICKETS = "https://tickets.example/mcp";
const WIKI = "https://wiki.example/mcp";
const HELPDESK = "https://helpdesk.example/a2a";
const CLIENT = "agent-gateway";
const SECRET_ENV = "USER_CREDENTIALS_TEST_SECRET";
const SECRET = `secret_${randomBytes(12).toString("hex")}`;

const exchange = (audience: string) => ({ exchange: { audience, clientId: CLIENT, clientSecretEnv: SECRET_ENV, timeoutMs: 1000 } });
const mcpUpstream = (name: string, url: string, audience: string, tools = [`${name}.whoami`]) => ({ name, url, credential: exchange(audience), tools: tools.map((t) => ({ name: t })) });
const grantFor = (fx: Fixture, tool: string) => createDelegation(loadPrivateKey(join(fx.dir, "keys", "principal.key")), { version: "0.1", principal: "user_456", agent: "support-agent", scopes: [tool], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString() });
const textJson = (r: CallToolResult) => JSON.parse(textOf(r)) as Record<string, string>;

beforeAll(() => {
  process.env[SECRET_ENV] = SECRET;
});
afterAll(() => {
  delete process.env[SECRET_ENV];
});

describe("an MCP server over HTTP that takes the caller's exchanged credential", () => {
  let as: FixtureIssuer;
  let tickets: UserMcpServer;
  let wiki: UserMcpServer;
  let fx: Fixture;
  let host: GatewayHost;

  beforeAll(async () => {
    as = await startIssuer("https://tools.example/mcp", { client: { id: CLIENT, secret: SECRET } });
    tickets = await startUserMcpServer({ resolve: jwtSubjects(as.issuer, TICKETS), tools: ["tickets.whoami", "tickets.note"] });
    // a server that takes tokens for another audience than the one the gateway asks for
    wiki = await startUserMcpServer({ resolve: jwtSubjects(as.issuer, "https://elsewhere.example"), tools: ["wiki.whoami"] });
    const made = gatewayConfig(as, [mcpUpstream("tickets", tickets.url, TICKETS, ["tickets.whoami", "tickets.note"]), mcpUpstream("wiki", wiki.url, WIKI)]);
    fx = made.fx;
    host = await createGatewayHost(made.cfg);
  }, 60_000);
  afterAll(async () => {
    await host?.close();
    await tickets?.close();
    await wiki?.close();
    await as?.close();
  });
  afterEach(() => {
    as.answer = undefined;
  });

  const connect = async (url: string, token: string) => {
    const client = new Client({ name: "token-agent", version: "0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
    return client;
  };

  it("two users' agents call the same tool through one gateway, and the server sees two subjects, each in a session of its own", async () => {
    const running = await serveHttp(host, { port: 0, idleMs: 60_000, log: () => {} });
    const callers = [as.mint({ scope: "tickets.whoami", claims: { sub: "alice" } }), as.mint({ scope: "tickets.whoami", claims: { sub: "bob" } })];
    const before = { requests: tickets.requests.length, calls: tickets.calls.length, exchanges: as.exchanges.length };
    try {
      const results: CallToolResult[] = [];
      for (const token of callers) {
        const client = await connect(running.url, token);
        try {
          for (let i = 0; i < 2; i++) results.push((await client.callTool({ name: "tickets.whoami", arguments: {} })) as CallToolResult);
        } finally {
          await client.close();
        }
      }
      expect(results.map((r) => textJson(r).subject)).toEqual(["alice", "alice", "bob", "bob"]);
      const calls = tickets.calls.slice(before.calls);
      expect(calls.map((c) => c.subject)).toEqual(["alice", "alice", "bob", "bob"]);
      expect(new Set(calls.map((c) => c.session)).size).toBe(2);
      // the server was never sent a caller's own token, nor opened a stream, and one exchange served each user's two calls
      const sent = tickets.requests.slice(before.requests);
      for (const r of sent) for (const t of callers) expect(r.authorization).not.toContain(t.split(".")[2]);
      expect(sent.some((r) => r.method === "GET")).toBe(false);
      expect(as.exchanges.length - before.exchanges).toBe(2);
      for (const [i, r] of results.entries()) {
        const bundle = receiptOf(fx, r);
        await expectVerifies(fx, bundle);
        const p = predicateOf(fx, r);
        expect(p.credentials).toEqual([{ upstream: "tickets", kind: "exchange", issuer: as.issuer, audience: TICKETS, subject: ["alice", "alice", "bob", "bob"][i], provenance: "observed" }]);
        expect(p.execution.status).toBe("executed");
      }
    } finally {
      await running.close();
    }
  }, 60_000);

  it("a call with no credential for the server sends it nothing and is withheld with a receipt: under a grant, after a failed exchange, and when the server refuses the token", async () => {
    const before = tickets.requests.length;
    const granted = await host.open(grantFor(fx, "tickets.whoami")).handleCall({ name: "tickets.whoami", arguments: {} });
    expect(granted.isError).toBe(true);
    const g = predicateOf(fx, granted);
    expect(g.execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("this call has no access token to exchange") });
    expect(g.credentials).toBeUndefined();
    expect(tickets.requests.length).toBe(before);
    await expectVerifies(fx, receiptOf(fx, granted));

    const caller = await host.openToken(as.mint({ scope: "tickets.whoami wiki.whoami", claims: { sub: "carol" } }));
    as.answer = () => ({ status: 400, body: JSON.stringify({ error: "invalid_grant" }) });
    const failed = await caller.handleCall({ name: "tickets.whoami", arguments: {} });
    expect(failed.isError).toBe(true);
    const f = predicateOf(fx, failed);
    expect(f.execution).toMatchObject({ status: "withheld", reason: expect.stringMatching(/the token endpoint answered 400 \(invalid_grant\)$/) });
    expect(f.credentials).toEqual([{ upstream: "tickets", kind: "exchange", issuer: as.issuer, audience: TICKETS, subject: "carol", provenance: "observed" }]);
    expect(tickets.requests.length).toBe(before);
    await expectVerifies(fx, receiptOf(fx, failed));
    as.answer = undefined;

    const wikiBefore = wiki.requests.length;
    const refused = await caller.handleCall({ name: "wiki.whoami", arguments: {} });
    expect(refused.isError).toBe(true);
    const w = predicateOf(fx, refused);
    expect(w.execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("upstream wiki did not open an MCP session for the caller: the server answered 401") });
    // the server got the initialize request and nothing after it
    expect(wiki.requests.slice(wikiBefore).map((r) => r.method)).toEqual(["POST"]);
    expect(wiki.calls).toEqual([]);
    await expectVerifies(fx, receiptOf(fx, refused));
    await caller.close();
  });

  it("a fact lookup on a server that takes the caller's credential denies the call of a caller that has none", async () => {
    const made = gatewayConfig(as, [mcpUpstream("tickets", tickets.url, TICKETS, ["tickets.whoami", "tickets.note"])], (c) => {
      c.facts = [{ name: "who", tool: "tickets.whoami", args: {}, forTools: ["tickets.note"] }];
    });
    const other = await createGatewayHost(made.cfg);
    const before = tickets.requests.length;
    try {
      const r = await other.open(grantFor(made.fx, "tickets.note")).handleCall({ name: "tickets.note", arguments: {} });
      expect(r.isError).toBe(true);
      const p = predicateOf(made.fx, r);
      expect(p.execution.status).toBe("denied");
      expect(p.policy?.errors).toEqual(['fact "who" lookup via tickets.whoami failed: upstream tickets takes a credential exchanged for the caller\'s access token, and this call has no access token to exchange']);
      expect(tickets.requests.length).toBe(before);
      await expectVerifies(made.fx, receiptOf(made.fx, r));
    } finally {
      await other.close();
    }
  });
});

describe("an MCP answer that repeats the exchanged token", () => {
  it("reaches neither the agent nor the receipt", async () => {
    const as = await startIssuer("https://tools.example/mcp", { client: { id: CLIENT, secret: SECRET } });
    const echo = await startUserMcpServer({ resolve: jwtSubjects(as.issuer, TICKETS), echo: true });
    const made = gatewayConfig(as, [mcpUpstream("tickets", echo.url, TICKETS)]);
    const host = await createGatewayHost(made.cfg);
    try {
      const r = await (await host.openToken(as.mint({ scope: "tickets.whoami", claims: { sub: "alice" } }))).handleCall({ name: "tickets.whoami", arguments: {} });
      expect(textOf(r)).toContain("Bearer [credential withheld]");
      const issued = as.exchanges.map((e) => e.issued!).filter(Boolean);
      expect(issued.length).toBe(1);
      const files = readdirSync(made.fx.receiptsDir).map((f) => readFileSync(join(made.fx.receiptsDir, f), "utf8")).join("\n");
      for (const t of issued) {
        expect(JSON.stringify(r)).not.toContain(t.split(".")[2]);
        expect(files).not.toContain(t.split(".")[2]);
      }
      await expectVerifies(made.fx, receiptOf(made.fx, r));
    } finally {
      await host.close();
      await echo.close();
      await as.close();
    }
  });
});

describe("calls of one session at the same time on one MCP connection", () => {
  const idOf = (r: CallToolResult) => String(r._meta?.["agent-custody/receipt"]);
  const secrets = (as: FixtureIssuer) => as.exchanges.map((e) => e.issued!).filter(Boolean).map((t) => t.split(".")[2]);

  it("no exchanged token reaches an answer or a receipt, whichever call it was sent with", async () => {
    const as = await startIssuer("https://tools.example/mcp", { client: { id: CLIENT, secret: SECRET } });
    const echo = await startUserMcpServer({ resolve: jwtSubjects(as.issuer, TICKETS), echo: true });
    const made = gatewayConfig(as, [mcpUpstream("tickets", echo.url, TICKETS)]);
    const host = await createGatewayHost(made.cfg);
    try {
      for (let round = 0; round < 3; round++) {
        const caller = await host.openToken(as.mint({ scope: "tickets.whoami", claims: { sub: "alice" } }));
        const results = await Promise.all([0, 1, 2].map(() => caller.handleCall({ name: "tickets.whoami", arguments: {} })));
        await caller.close();
        const files = results.map((r) => readFileSync(join(made.fx.receiptsDir, `${idOf(r)}.json`), "utf8") + Buffer.from(receiptOf(made.fx, r).envelope.payload, "base64").toString());
        for (const [i, r] of results.entries()) {
          expect(textOf(r)).toContain("Bearer [credential withheld]");
          for (const t of secrets(as)) {
            expect(JSON.stringify(r)).not.toContain(t);
            expect(files[i]).not.toContain(t);
          }
        }
      }
      // the calls were sent with more than one token, or the test shows nothing
      expect(new Set(secrets(as)).size).toBeGreaterThan(1);
    } finally {
      await host.close();
      await echo.close();
      await as.close();
    }
  });

  it("a call the server refuses does not cut off a call it is running: that one is recorded as executed", async () => {
    const as = await startIssuer("https://tools.example/mcp", { client: { id: CLIENT, secret: SECRET } });
    const server = await startUserMcpServer({ resolve: jwtSubjects(as.issuer, TICKETS), tools: ["tickets.fast", "tickets.slow"], refuse: "tickets.fast", slow: { tool: "tickets.slow", ms: 300 } });
    const made = gatewayConfig(as, [mcpUpstream("tickets", server.url, TICKETS, ["tickets.fast", "tickets.slow"])]);
    const host = await createGatewayHost(made.cfg);
    try {
      const caller = await host.openToken(as.mint({ scope: "tickets.fast tickets.slow", claims: { sub: "alice" } }));
      await caller.handleCall({ name: "tickets.slow", arguments: {} });
      const slow = caller.handleCall({ name: "tickets.slow", arguments: {} });
      await new Promise((done) => setTimeout(done, 50));
      const fast = await caller.handleCall({ name: "tickets.fast", arguments: {} });
      const ran = await slow;
      expect(predicateOf(made.fx, fast).execution).toMatchObject({ status: "error", error: expect.stringContaining("title is required") });
      expect(ran.isError).toBeFalsy();
      expect(predicateOf(made.fx, ran).execution.status).toBe("executed");
      // the refusal ended nothing: one MCP session served all three calls
      expect(new Set(server.calls.map((c) => c.session)).size).toBe(1);
      await expectVerifies(made.fx, receiptOf(made.fx, ran));
      await caller.close();
    } finally {
      await host.close();
      await server.close();
      await as.close();
    }
  }, 30_000);

  it("a call that finds the MCP session gone is an error without the token, and the next call opens a new session", async () => {
    const as = await startIssuer("https://tools.example/mcp", { client: { id: CLIENT, secret: SECRET } });
    const server = await startUserMcpServer({ resolve: jwtSubjects(as.issuer, TICKETS), tools: ["tickets.whoami", "tickets.gone"], forget: "tickets.gone" });
    const made = gatewayConfig(as, [mcpUpstream("tickets", server.url, TICKETS, ["tickets.whoami", "tickets.gone"])]);
    const host = await createGatewayHost(made.cfg);
    try {
      const caller = await host.openToken(as.mint({ scope: "tickets.whoami tickets.gone", claims: { sub: "alice" } }));
      const first = await caller.handleCall({ name: "tickets.whoami", arguments: {} });
      const gone = await caller.handleCall({ name: "tickets.gone", arguments: {} });
      const e = predicateOf(made.fx, gone).execution;
      expect(e.status).toBe("error");
      expect((e as { error: string }).error).toContain("[credential withheld]");
      for (const t of secrets(as)) {
        expect(JSON.stringify(gone)).not.toContain(t);
        expect(JSON.stringify(readFileSync(join(made.fx.receiptsDir, `${idOf(gone)}.json`), "utf8"))).not.toContain(t);
      }
      const next = await caller.handleCall({ name: "tickets.whoami", arguments: {} });
      expect(next.isError).toBeFalsy();
      expect(textJson(next).session).not.toBe(textJson(first).session);
      expect(server.requests.filter((r) => r.method === "POST" && !r.session && r.subject === "alice").length).toBeGreaterThanOrEqual(2);
      await expectVerifies(made.fx, receiptOf(made.fx, next));
      await caller.close();
    } finally {
      await host.close();
      await server.close();
      await as.close();
    }
  }, 30_000);

  it("a server that answers 400 for a session it does not know does not leave the session broken", async () => {
    const as = await startIssuer("https://tools.example/mcp", { client: { id: CLIENT, secret: SECRET } });
    const server = await startUserMcpServer({ resolve: jwtSubjects(as.issuer, TICKETS), tools: ["tickets.whoami", "tickets.gone"], forget: "tickets.gone", forgetStatus: 400 });
    const made = gatewayConfig(as, [mcpUpstream("tickets", server.url, TICKETS, ["tickets.whoami", "tickets.gone"])]);
    const host = await createGatewayHost(made.cfg);
    try {
      const caller = await host.openToken(as.mint({ scope: "tickets.whoami tickets.gone", claims: { sub: "alice" } }));
      const first = await caller.handleCall({ name: "tickets.whoami", arguments: {} });
      expect((await caller.handleCall({ name: "tickets.gone", arguments: {} })).isError).toBe(true);
      for (let i = 0; i < 3; i++) {
        const next = await caller.handleCall({ name: "tickets.whoami", arguments: {} });
        expect(next.isError).toBeFalsy();
        expect(textJson(next).session).not.toBe(textJson(first).session);
      }
      await caller.close();
    } finally {
      await host.close();
      await server.close();
      await as.close();
    }
  }, 30_000);

  it("a connection that drops ends the session, and the call still running on it is not cut off", async () => {
    const as = await startIssuer("https://tools.example/mcp", { client: { id: CLIENT, secret: SECRET } });
    const server = await startUserMcpServer({ resolve: jwtSubjects(as.issuer, TICKETS), tools: ["tickets.whoami", "tickets.slow", "tickets.hangup"], slow: { tool: "tickets.slow", ms: 400 }, hangup: "tickets.hangup" });
    const made = gatewayConfig(as, [mcpUpstream("tickets", server.url, TICKETS, ["tickets.whoami", "tickets.slow", "tickets.hangup"])]);
    const host = await createGatewayHost(made.cfg);
    try {
      const caller = await host.openToken(as.mint({ scope: "tickets.whoami tickets.slow tickets.hangup", claims: { sub: "alice" } }));
      const first = await caller.handleCall({ name: "tickets.whoami", arguments: {} });
      const slow = caller.handleCall({ name: "tickets.slow", arguments: {} });
      await new Promise((done) => setTimeout(done, 100));
      const dropped = await caller.handleCall({ name: "tickets.hangup", arguments: {} });
      expect(dropped.isError).toBe(true);
      const ran = await slow;
      expect(ran.isError).toBeFalsy();
      expect(predicateOf(made.fx, ran).execution.status).toBe("executed");
      const next = await caller.handleCall({ name: "tickets.whoami", arguments: {} });
      expect(next.isError).toBeFalsy();
      expect(textJson(next).session).not.toBe(textJson(first).session);
      await caller.close();
    } finally {
      await host.close();
      await server.close();
      await as.close();
    }
  }, 30_000);
});

describe("an A2A upstream that takes the caller's exchanged credential", () => {
  it("sends each user's own token with each task and the card it re-reads, reads the startup card without one, and sends nothing under a grant", async () => {
    const as = await startIssuer("https://tools.example/mcp", { client: { id: CLIENT, secret: SECRET } });
    const agent: UserApi = await startUserA2aAgent({ resolve: jwtSubjects(as.issuer, HELPDESK) });
    const upstream = { name: "helpdesk", a2a: { url: agent.url, prefix: "helpdesk", credential: exchange(HELPDESK) } };
    const made = gatewayConfig(as, [upstream]);
    const host = await createGatewayHost(made.cfg);
    try {
      expect(agent.requests.map((r) => [r.method, r.path, r.authorization])).toEqual([["GET", "/.well-known/agent-card.json", undefined]]);
      const answers: string[] = [];
      for (const sub of ["alice", "bob"]) {
        const gw = await host.openToken(as.mint({ scope: "helpdesk.send helpdesk.card", claims: { sub } }));
        const r = await gw.handleCall({ name: "helpdesk.send", arguments: { text: "hello" } });
        answers.push(textOf(r));
        const card = await gw.handleCall({ name: "helpdesk.card", arguments: {} });
        expect(card.isError).toBeFalsy();
        await expectVerifies(made.fx, receiptOf(made.fx, card));
        expect(predicateOf(made.fx, r).credentials).toEqual([{ upstream: "helpdesk", kind: "exchange", issuer: as.issuer, audience: HELPDESK, subject: sub, provenance: "observed" }]);
        await expectVerifies(made.fx, receiptOf(made.fx, r));
        await gw.close();
      }
      expect(answers[0]).toContain("you are alice");
      expect(answers[1]).toContain("you are bob");
      // the card read again carried the caller's token
      const rereads = agent.requests.slice(1).filter((r) => r.method === "GET");
      expect(rereads.map((r) => r.subject)).toEqual(["alice", "bob"]);
      const before = agent.requests.length;
      const granted = await host.open(grantFor(made.fx, "helpdesk.send")).handleCall({ name: "helpdesk.send", arguments: { text: "hello" } });
      expect(granted.isError).toBe(true);
      expect(predicateOf(made.fx, granted).execution).toMatchObject({ status: "withheld" });
      expect(agent.requests.length).toBe(before);
      await expectVerifies(made.fx, receiptOf(made.fx, granted));
      await expect(serveA2a(host, (made.cfg.upstreams![0] as { a2a: A2aUpstreamConfig }).a2a, { port: 0 })).rejects.toThrow("gateway --a2a opens sessions under grants only");
    } finally {
      await host.close();
      await agent.close();
      await as.close();
    }
  });
});

describe("the config of a credential per user", () => {
  let as: FixtureIssuer;
  beforeAll(async () => {
    as = await startIssuer("https://tools.example/mcp", { client: { id: CLIENT, secret: SECRET } });
  });
  afterAll(async () => {
    await as?.close();
  });
  const refused = (upstreams: Record<string, unknown>[], change: (c: Record<string, any>) => void = () => {}) => {
    try {
      gatewayConfig(as, upstreams, change);
    } catch (e) {
      return (e as Error).message;
    }
    return "";
  };
  const url = "http://127.0.0.1:1/mcp";
  const tools = [{ name: "t.one" }];

  it.each([
    ["a url with credential and no tools", [{ name: "t", url, credential: exchange(TICKETS) }], "an MCP server that takes the caller's credential is not asked for its tools at startup, when there is no caller: declare them in tools"],
    ["a url with credential and tokenEnv", [{ name: "t", url, tokenEnv: "X", tools, credential: exchange(TICKETS) }], "with credential, the caller's token goes in Authorization: tokenEnv cannot set it"],
    ["tools without credential", [{ name: "t", url, tools }], "tools are declared only beside credential: the gateway asks any other MCP server for its own"],
    ["a credential with both exchange and vault", [{ name: "t", url, tools, credential: { ...exchange(TICKETS), vault: {} } }], "credential takes exactly one of exchange or vault"],
    ["an A2A credential with an Authorization header", [{ name: "t", a2a: { url, credential: exchange(TICKETS), headerEnv: { Authorization: "X" } } }], "with credential, the exchanged token goes in Authorization: headers and headerEnv cannot set it"],
    ["a stdio upstream with credential", [{ name: "t", command: "x", credential: exchange(TICKETS) }], 'unknown key "credential"'],
  ])("refuses %s, and says why", (_what, upstreams, message) => {
    expect(refused(upstreams as Record<string, unknown>[])).toContain(message);
  });

  const oauth = { authorizationEndpoint: "https://wiki.example/authorize", tokenEndpoint: "https://wiki.example/token", clientId: CLIENT, clientSecretEnv: SECRET_ENV, redirectUri: "https://gateway.example/vault/wiki" };
  const vaulted = (over: Record<string, unknown> = {}) => ({ name: "t", url, tools, credential: { vault: { oauth: { ...oauth, ...over } } } });
  const withVault = (c: Record<string, any>) => { c.vault = { dir: "vault", keyEnv: SECRET_ENV }; };

  it("accepts the vault credential these refusals are measured against", () => {
    expect(refused([vaulted()], withVault)).toBe("");
  });

  it.each([
    ["no vault block", [vaulted()], () => {}, "an upstream's credential.vault needs vault"],
    ["no oauth", [vaulted()], (c: Record<string, any>) => { withVault(c); delete c.oauth; }, "an upstream's credential.vault needs oauth"],
    ["a redirect URI with a query", [vaulted({ redirectUri: "https://gateway.example/vault/wiki?x=1" })], withVault, "the redirect URI has no query or fragment"],
    ["a token endpoint over http to another host", [vaulted({ tokenEndpoint: "http://wiki.example/token" })], withVault, "an https URL, or http to a loopback address, with no user name or password"],
    ["a redirect URI over http to another host", [vaulted({ redirectUri: "http://gateway.example/vault/wiki" })], withVault, "an https URL, or http to a loopback address, with no user name or password"],
    ["a REST upstream with an Authorization header", [{ name: "t", rest: { baseUrl: "https://api.example", headers: { Authorization: "x" }, tools: [{ name: "t.one", path: "/x" }], credential: { vault: {} } } }], withVault, "with credential, the caller's token from the vault goes in Authorization: headers and headerEnv cannot set it"],
    ["an A2A upstream with an Authorization header", [{ name: "t", a2a: { url, headerEnv: { Authorization: "X" }, credential: { vault: {} } } }], withVault, "with credential, the caller's token from the vault goes in Authorization: headers and headerEnv cannot set it"],
  ])("refuses a vault credential with %s, and says why", (_what, upstreams, change, message) => {
    expect(refused(upstreams as Record<string, unknown>[], change as (c: Record<string, any>) => void)).toContain(message);
  });

  it("refuses an exchange on an MCP server without oauth", () => {
    expect(refused([{ name: "t", url, tools, credential: exchange(TICKETS) }], (c) => delete c.oauth)).toContain("an upstream's credential.exchange needs oauth");
  });

  it("checks a declared MCP tool's inputSchema in a policy", () => {
    const { cfg } = gatewayConfig(as, [{ name: "t", url, credential: exchange(TICKETS), tools: [{ name: "tickets.create", inputSchema: { type: "object", properties: { title: { type: "string" } } } }] }]);
    const found = checkPolicy('permit(principal, action == Action::"tickets.create", resource) when { context.args.titel == "x" };', cfg);
    expect(JSON.stringify(found)).toContain("titel");
  });
});

describe("an A2A refusal that repeats the token across the cut of a long error body", () => {
  it("leaves no part of the token in the answer", async () => {
    const token = `ua_${"Q".repeat(60)}TAIL`;
    let base = "";
    const server = createServer((req, res) => {
      if (req.method === "GET") {
        res.writeHead(200, { "content-type": "application/json" });
        return void res.end(JSON.stringify({ name: "helpdesk", supportedInterfaces: [{ url: base, protocolBinding: "JSONRPC", protocolVersion: "1.0" }] }));
      }
      // the header's value starts 73 characters before the 2000th, so the cut falls inside the token
      res.writeHead(401, { "content-type": "text/html" });
      res.end(`${"x".repeat(1927)}${req.headers.authorization}${"y".repeat(50)}`);
    });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    try {
      const up = a2aUpstream("helpdesk", { url: base, prefix: "helpdesk", timeoutMs: 3000, credential: { exchange: {} } } as unknown as A2aUpstreamConfig);
      const r = await up.callTool({ name: "helpdesk.send", arguments: { text: "hi" } }, async () => token);
      expect(r.isError).toBe(true);
      expect(textOf(r)).toContain("[credential withheld]");
      expect(textOf(r)).not.toContain("QQQQ");
      expect(textOf(r)).not.toContain(token.slice(0, 12));
    } finally {
      server.closeAllConnections();
      await new Promise((done) => server.close(done));
    }
  });
});
