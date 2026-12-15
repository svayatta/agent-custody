// A credential per user for an upstream, by token exchange (RFC 8693). With `credential.exchange` on a REST upstream,
// the gateway trades each caller's access token at the authorisation server's token endpoint for one whose audience
// is that upstream, so the upstream sees the user an agent acts for, and not the gateway. A failed exchange sends
// nothing, not even with the gateway's own credential, and the call is refused with a receipt. The receipt names the
// upstream, the issuer, the audience, and the subject, as observed, and never holds a token.
// The authorisation server and the APIs are stand-ins on loopback ports with keys of their own.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ClientCredentialsProvider } from "@modelcontextprotocol/sdk/client/auth-extensions.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { checkConfig } from "../src/check.ts";
import { loadConfig } from "../src/config.ts";
import { loadPrivateKey, loadPublicKey, type Envelope } from "../src/crypto.ts";
import { createDelegation } from "../src/delegation.ts";
import { createGatewayHost, RECEIPT_META_KEY, type CallParams, type GatewayHost } from "../src/gateway.ts";
import { serveHttp } from "../src/gateway-http.ts";
import type { ReceiptBundle, ReceiptPredicate, ReceiptStatement } from "../src/receipt.ts";
import { ACCESS_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT, tokenEndpointOf } from "../src/token-exchange.ts";
import { verifyBundle } from "../src/verify.ts";
import { startAuthzen } from "../scripts/fake-authzen.ts";
import { financialFixture } from "../scripts/financial-fixture.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";
import { startIssuer, type FixtureIssuer } from "../scripts/oauth-issuer.ts";
import { startTokenApi, type TokenApi } from "../scripts/token-api.ts";

const AUDIENCE = "https://tools.example/mcp";
const CRM = "https://crm.example/api";
const HR = "https://hr.example/api";
const CLIENT = "agent-gateway";
const SECRET_ENV = "TOKEN_EXCHANGE_TEST_SECRET";
const SHARED_ENV = "TOKEN_EXCHANGE_TEST_SHARED_KEY";
const SECRET = `secret_${randomBytes(12).toString("hex")}`;
const SHARED = `shared_${randomBytes(12).toString("hex")}`;

const statementOf = (bundle: ReceiptBundle) => JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement;
const readBundle = (dir: string, id: string) => JSON.parse(readFileSync(join(dir, `${id}.json`), "utf8")) as ReceiptBundle;
const textOf = (r: CallToolResult) => (r.content[0] as { text: string }).text;
const edit = (file: string, change: (c: Record<string, any>) => void) => {
  const c = JSON.parse(readFileSync(file, "utf8")) as Record<string, any>;
  change(c);
  writeFileSync(file, JSON.stringify(c, null, 2));
};
/** a REST upstream with the caller's credential by exchange, and the gateway's own key in a header beside it */
const restUpstream = (name: string, url: string, audience: string, exchange: Record<string, unknown> = {}) => ({
  name,
  rest: {
    baseUrl: url,
    headerEnv: { "x-gateway-key": SHARED_ENV },
    credential: { exchange: { audience, clientId: CLIENT, clientSecretEnv: SECRET_ENV, timeoutMs: 1000, ...exchange } },
    tools: [{ name: `${name}.me`, method: "GET", path: "/v1/me" }],
  },
});
/** writes a gateway config from the fixture's, with these upstreams, `oauth`, and a policy that permits every call */
const writeGateway = (fx: Fixture, as: FixtureIssuer, upstreams: Record<string, unknown>[], change: (c: Record<string, any>) => void = () => {}) => {
  edit(fx.configFile, (c) => {
    delete c.upstream;
    c.upstreams = upstreams;
    c.facts = [];
    c.oauth = { issuer: as.issuer, audience: AUDIENCE, clockSkewSeconds: 0 };
    change(c);
  });
  writeFileSync(join(fx.dir, "policy.cedar"), "permit(principal, action, resource);\n");
};
const freePort = () => new Promise<number>((resolve) => {
  const s = createServer().listen(0, "127.0.0.1", () => {
    const p = (s.address() as AddressInfo).port;
    s.close(() => resolve(p));
  });
});
const tokenGateway = (...a: Parameters<typeof writeGateway>) => {
  writeGateway(...a);
  return loadConfig(a[0].configFile);
};

beforeAll(() => {
  process.env[SECRET_ENV] = SECRET;
  process.env[SHARED_ENV] = SHARED;
});
afterAll(() => {
  delete process.env[SECRET_ENV];
  delete process.env[SHARED_ENV];
});

describe("an upstream credential by token exchange", () => {
  let as: FixtureIssuer;
  let crm: TokenApi;
  let hr: TokenApi;
  let fx: Fixture;
  let host: GatewayHost;
  const keys = () => ({ issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)] });
  const receiptOf = (r: CallToolResult) => readBundle(fx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
  const predicateOf = (r: CallToolResult): ReceiptPredicate => statementOf(receiptOf(r)).predicate;
  const userB = () => as.mint({ scope: "crm.me hr.me", claims: { sub: "user_789", client_id: "billing-agent" } });

  beforeAll(async () => {
    as = await startIssuer(AUDIENCE, { client: { id: CLIENT, secret: SECRET } });
    crm = await startTokenApi(as.issuer, CRM);
    hr = await startTokenApi(as.issuer, HR);
    fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-exchange-")));
    host = await createGatewayHost(tokenGateway(fx, as, [restUpstream("crm", crm.url, CRM, { scope: "crm.read" }), restUpstream("hr", hr.url, HR)]));
  }, 60_000);
  afterAll(async () => {
    await host?.close();
    await crm?.close();
    await hr?.close();
    await as?.close();
  });
  afterEach(() => {
    as.answer = undefined;
    as.exchangeSeconds = 300;
    vi.useRealTimers();
  });

  it("two users' agents call the same REST tool through one gateway: the API sees each user, and each receipt names its subject, holds no token, and verifies", async () => {
    const logs: string[] = [];
    const running = await serveHttp(host, { port: 0, idleMs: 60_000, log: (m) => logs.push(m) });
    const tokens = [as.mint({ scope: "crm.me" }), userB()];
    const before = { seen: crm.seen.length, exchanges: as.exchanges.length };
    try {
      const results: CallToolResult[] = [];
      for (const token of tokens) {
        const client = new Client({ name: "token-agent", version: "0" });
        await client.connect(new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
        try {
          results.push((await client.callTool({ name: "crm.me", arguments: {} })) as CallToolResult);
        } finally {
          await client.close();
        }
      }
      // the API saw two users, each through the agent that holds the user's token, and the gateway as the client that asked
      expect(crm.seen.slice(before.seen).map((s) => [s.subject, s.actor, s.client])).toEqual([["user_456", "support-agent", CLIENT], ["user_789", "billing-agent", CLIENT]]);
      expect(results.map((r) => JSON.parse(textOf(r)).subject)).toEqual(["user_456", "user_789"]);
      // what the gateway asked: the caller's token for one whose audience is the API, as its own client, with no actor token
      const asked = as.exchanges.slice(before.exchanges);
      expect(asked.map((e) => e.clientId)).toEqual([CLIENT, CLIENT]);
      for (const [i, e] of asked.entries()) {
        expect(e.form).toEqual({ grant_type: TOKEN_EXCHANGE_GRANT, subject_token: tokens[i], subject_token_type: ACCESS_TOKEN_TYPE, requested_token_type: ACCESS_TOKEN_TYPE, audience: CRM, scope: "crm.read" });
      }
      const exchanged = crm.seen.slice(before.seen).map((s) => s.authorization!.slice("Bearer ".length));
      expect(new Set(exchanged).size).toBe(2);
      for (const [i, r] of results.entries()) {
        expect(r.isError).toBeFalsy();
        const bundle = receiptOf(r);
        const v = verifyBundle(bundle, keys());
        expect(v.checks.filter((c) => !c.ok)).toEqual([]);
        const p = statementOf(bundle).predicate;
        expect(p.credentials).toEqual([{ upstream: "crm", kind: "exchange", issuer: as.issuer, audience: CRM, subject: ["user_456", "user_789"][i], provenance: "observed" }]);
        expect(p.token?.subject).toBe(["user_456", "user_789"][i]);
        const text = JSON.stringify(bundle) + Buffer.from(bundle.envelope.payload, "base64").toString();
        for (const t of [...exchanged, ...tokens]) expect(text).not.toContain(t.split(".")[2]);
      }
      for (const t of exchanged) expect([readFileSync(fx.logFile, "utf8"), logs.join("\n"), JSON.stringify(results)].join("\n")).not.toContain(t.split(".")[2]);
    } finally {
      await running.close();
    }
  });

  it.each([
    ["an error status", () => ({ status: 400, body: JSON.stringify({ error: "invalid_target", error_description: `not for you, ${SECRET}` }) }), /the token endpoint answered 400 \(invalid_target\)$/],
    ["no answer in time", () => ({ delayMs: 3000, body: "{}" }), /the token endpoint did not answer within 1000 ms$/],
    ["a redirect", () => ({ status: 302, headers: { location: "/token-elsewhere" } }), /the token endpoint answered 302, a redirect, which is not followed$/],
    ["an answer that is not JSON", () => ({ body: "<html>sign in</html>" }), /the answer is not a JSON object$/],
    ["an answer with no access token", () => ({ body: JSON.stringify({ issued_token_type: ACCESS_TOKEN_TYPE, token_type: "Bearer" }) }), /the answer holds no access token that can be sent as a bearer token$/],
    ["a token that cannot be a header value", () => ({ body: JSON.stringify({ access_token: "abc\r\nx-injected: 1", issued_token_type: ACCESS_TOKEN_TYPE, token_type: "Bearer" }) }), /the answer holds no access token that can be sent as a bearer token$/],
    ["a token of another type than the one asked for", () => ({ body: JSON.stringify({ access_token: "abc", issued_token_type: "urn:ietf:params:oauth:token-type:id_token", token_type: "Bearer" }) }), /the issued token is not of the type asked for, urn:ietf:params:oauth:token-type:access_token$/],
    ["a token that is not a bearer token", () => ({ body: JSON.stringify({ access_token: "abc", issued_token_type: ACCESS_TOKEN_TYPE, token_type: "N_A" }) }), /the issued token is not a bearer token$/],
    ["an answer larger than 64 KiB", () => ({ body: JSON.stringify({ access_token: "a".repeat(70_000), issued_token_type: ACCESS_TOKEN_TYPE, token_type: "Bearer" }) }), /the answer is larger than 65536 bytes$/],
  ])("a failed exchange, %s, sends nothing upstream, not even with the gateway's own key, and refuses the call with a receipt that verifies", async (_what, answer, reason) => {
    const gw = await host.openToken(as.mint({ scope: "crm.me" }));
    const before = { seen: crm.seen.length, exchanges: as.exchanges.length, requests: as.requests.length };
    as.answer = answer;
    const r = await gw.handleCall({ name: "crm.me", arguments: {} });
    expect(as.exchanges.length).toBe(before.exchanges + 1);
    expect(crm.seen.length).toBe(before.seen);
    // a redirect is not followed
    expect(as.requests.slice(before.requests)).toEqual(["/token"]);
    expect(r.isError).toBe(true);
    expect(textOf(r)).toMatch(/^Not executed: the call was not forwarded: the token exchange for upstream crm failed: /);
    const p = predicateOf(r);
    expect(p.execution).toMatchObject({ status: "withheld", reason: expect.stringMatching(reason) });
    expect(p.policy?.decision).toBe("allow");
    // the attempt is on record: the receipt names whose credential was asked for, and for which upstream
    expect(p.credentials).toEqual([{ upstream: "crm", kind: "exchange", issuer: as.issuer, audience: CRM, subject: "user_456", provenance: "observed" }]);
    expect(JSON.stringify(p) + textOf(r)).not.toContain(SECRET);
    expect(verifyBundle(receiptOf(r), keys()).checks.filter((c) => !c.ok)).toEqual([]);
  });

  it("an upstream that redirects gets the user's token, and the place it redirects to gets nothing: the call fails with a receipt", async () => {
    const reached: (string | undefined)[] = [];
    const elsewhere = createServer((req, res) => {
      reached.push(req.headers.authorization);
      res.end("{}");
    });
    await new Promise<void>((resolve) => elsewhere.listen(0, "127.0.0.1", resolve));
    const moved = createServer((req, res) => {
      res.writeHead(307, { location: `http://127.0.0.1:${(elsewhere.address() as AddressInfo).port}/v1/me` });
      res.end();
    });
    await new Promise<void>((resolve) => moved.listen(0, "127.0.0.1", resolve));
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-exchange-redirect-"));
    const rfx = buildFixture(dir);
    const other = await createGatewayHost(tokenGateway(rfx, as, [restUpstream("crm", `http://127.0.0.1:${(moved.address() as AddressInfo).port}`, CRM)]));
    try {
      const r = await (await other.openToken(as.mint({ scope: "crm.me" }))).handleCall({ name: "crm.me", arguments: {} });
      expect(r.isError).toBe(true);
      expect(reached).toEqual([]);
      const bundle = readBundle(rfx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
      expect(statementOf(bundle).predicate.execution.status).toBe("failed");
      expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(rfx.gatewayPub)], principalKeys: [] }).checks.filter((c) => !c.ok)).toEqual([]);
    } finally {
      await other.close();
      for (const server of [moved, elsewhere]) {
        server.closeAllConnections();
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    }
  });

  it("an answer that repeats the user's token has every copy withheld from the agent and the receipt: as it is, with `+`, `/` and `=` escaped in JSON, percent-encoded in either case, or as HTML entities", async () => {
    // RFC 6750 allows + / and = in a bearer token; a JWT has none of them
    const core = randomBytes(6).toString("hex");
    const token = `tok+${core}/x+y/z==`;
    const each = (f: (code: number) => string) => [...token].map((c) => ("+/=".includes(c) ? f(c.charCodeAt(0)) : c)).join("");
    const forms = [
      token,
      token.replaceAll("/", "\\/"),
      each((n) => `\\u00${n.toString(16).toUpperCase()}`),
      encodeURIComponent(token),
      each((n) => `%${n.toString(16)}`),
      each((n) => `&#${n};`),
      each((n) => `&#x${n.toString(16).toUpperCase()};`),
      each((n) => `&#x${n.toString(16)};`),
      token.replaceAll("+", "&plus;").replaceAll("/", "&sol;").replaceAll("=", "&equals;"),
    ];
    let seen: string | undefined;
    let sent = "";
    const echo = createServer((req, res) => {
      seen = req.headers.authorization;
      sent = `{"echo":[${forms.map((f) => `"${f}"`).join(",")}]}`;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(sent);
    });
    await new Promise<void>((resolve) => echo.listen(0, "127.0.0.1", resolve));
    const efx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-exchange-echo-")));
    const other = await createGatewayHost(tokenGateway(efx, as, [restUpstream("crm", `http://127.0.0.1:${(echo.address() as AddressInfo).port}`, CRM)]));
    as.answer = () => ({ body: JSON.stringify({ access_token: token, issued_token_type: ACCESS_TOKEN_TYPE, token_type: "Bearer", expires_in: 60 }) });
    try {
      const r = await (await other.openToken(as.mint({ scope: "crm.me" }))).handleCall({ name: "crm.me", arguments: {} });
      // the control: the API was sent this token, and its answer held every form
      expect(seen).toBe(`Bearer ${token}`);
      for (const f of forms) expect(sent).toContain(f);
      expect(r.isError).toBeFalsy();
      expect(textOf(r)).toBe(`{"echo":[${forms.map(() => '"[credential withheld]"').join(",")}]}`);
      const bundle = readBundle(efx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
      const statement = Buffer.from(bundle.envelope.payload, "base64").toString();
      for (const text of [JSON.stringify(r), statement, JSON.stringify(bundle)]) expect(text).not.toContain(core);
      expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(efx.gatewayPub)], principalKeys: [] }).checks.filter((c) => !c.ok)).toEqual([]);
    } finally {
      await other.close();
      echo.closeAllConnections();
      await new Promise<void>((resolve) => echo.close(() => resolve()));
    }
  });

  it("under a grant there is no access token to exchange: the call is refused with a receipt, and nothing is sent with the gateway's own key", async () => {
    const before = { seen: crm.seen.length, exchanges: as.exchanges.length };
    const grant: Envelope = createDelegation(loadPrivateKey(join(fx.dir, "keys", "principal.key")), { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["crm.me"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString() });
    const granted = await host.open(grant).handleCall({ name: "crm.me", arguments: {} });
    expect(granted.isError).toBe(true);
    expect(textOf(granted)).toMatch(/upstream crm takes a credential exchanged for the caller's access token, and this call has no access token to exchange/);
    const p = predicateOf(granted);
    expect(p.execution.status).toBe("withheld");
    expect(p.credentials).toBeUndefined();
    expect(crm.seen.length).toBe(before.seen);
    expect(as.exchanges.length).toBe(before.exchanges);
    expect(verifyBundle(receiptOf(granted), keys()).checks.filter((c) => !c.ok)).toEqual([]);
  });

  it("keeps an exchanged token per user and per upstream, never past its own expiry or the user's token, and drops it when the session closes", async () => {
    const t0 = Date.now();
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(t0);
    const call = (gw: { handleCall(p: CallParams): Promise<CallToolResult> }, tool: string) => gw.handleCall({ name: tool, arguments: {} });
    const asked = () => as.exchanges.length;
    const bearerOf = (api: TokenApi) => api.seen.at(-1)!.authorization;

    // one exchange per upstream, kept for the next calls of the session
    as.exchangeSeconds = 120;
    const alice = await host.openToken(as.mint({ scope: "crm.me hr.me" }));
    let n = asked();
    await call(alice, "crm.me");
    const aliceCrm = bearerOf(crm);
    await call(alice, "hr.me");
    const aliceHr = bearerOf(hr);
    await call(alice, "crm.me");
    await call(alice, "hr.me");
    expect(asked() - n).toBe(2);
    expect([bearerOf(crm), bearerOf(hr)]).toEqual([aliceCrm, aliceHr]);
    expect(aliceCrm).not.toBe(aliceHr);

    // another user's session never gets alice's token
    n = asked();
    const bob = await host.openToken(userB());
    await call(bob, "crm.me");
    expect(asked() - n).toBe(1);
    expect(bearerOf(crm)).not.toBe(aliceCrm);
    expect(crm.seen.at(-1)!.subject).toBe("user_789");

    // its own expiry: kept until 30 seconds before it, then exchanged again
    n = asked();
    vi.setSystemTime(t0 + 89_000);
    await call(alice, "crm.me");
    expect(asked() - n).toBe(0);
    vi.setSystemTime(t0 + 91_000);
    await call(alice, "crm.me");
    expect(asked() - n).toBe(1);
    expect(bearerOf(crm)).not.toBe(aliceCrm);

    // the user's token: an exchanged token that would outlive it is kept only until 30 seconds before the user's expires
    vi.setSystemTime(t0);
    as.exchangeSeconds = 3600;
    const carol = await host.openToken(as.mint({ scope: "crm.me", claims: { exp: Math.floor(t0 / 1000) + 100 } }));
    n = asked();
    await call(carol, "crm.me");
    vi.setSystemTime(t0 + 69_000);
    await call(carol, "crm.me");
    expect(asked() - n).toBe(1);
    vi.setSystemTime(t0 + 71_000);
    await call(carol, "crm.me");
    expect(asked() - n).toBe(2);

    // an answer with no expires_in serves its own call only
    vi.setSystemTime(t0);
    as.exchangeSeconds = null;
    const dave = await host.openToken(as.mint({ scope: "crm.me" }));
    n = asked();
    await call(dave, "crm.me");
    await call(dave, "crm.me");
    expect(asked() - n).toBe(2);

    // closed: the kept token is gone, and nothing is exchanged or sent for the session again
    as.exchangeSeconds = 300;
    const erin = await host.openToken(as.mint({ scope: "crm.me" }));
    await call(erin, "crm.me");
    await erin.close();
    n = asked();
    const seen = crm.seen.length;
    const after = await call(erin, "crm.me");
    expect(after.isError).toBe(true);
    expect(predicateOf(after).execution).toMatchObject({ status: "withheld", reason: expect.stringMatching(/the session has closed/) });
    expect(asked() - n).toBe(0);
    expect(crm.seen.length).toBe(seen);
  });

  it("a fact lookup on such an upstream carries the user's credential too, and a failed exchange in the lookup denies the call with a receipt", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-exchange-facts-"));
    const ffx = buildFixture(dir);
    const other = await createGatewayHost(tokenGateway(ffx, as, [restUpstream("crm", crm.url, CRM), restUpstream("hr", hr.url, HR)], (c) => {
      c.facts = [{ name: "me", tool: "crm.me", args: {}, forTools: ["hr.me"] }];
    }));
    try {
      const gw = await other.openToken(as.mint({ scope: "hr.me" }));
      const r = await gw.handleCall({ name: "hr.me", arguments: {} });
      expect(r.isError).toBeFalsy();
      const bundle = readBundle(ffx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
      const p = statementOf(bundle).predicate;
      expect(p.facts.me?.value).toEqual({ subject: "user_456", client: CLIENT, actor: "support-agent" });
      expect(p.credentials?.map((c) => [c.upstream, c.audience, c.subject])).toEqual([["crm", CRM, "user_456"], ["hr", HR, "user_456"]]);
      expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(ffx.gatewayPub)], principalKeys: [] }).checks.filter((c) => !c.ok)).toEqual([]);

      as.answer = (form) => (form.get("audience") === CRM ? { status: 400, body: JSON.stringify({ error: "invalid_grant" }) } : undefined);
      const seen = hr.seen.length;
      const denied = await (await other.openToken(as.mint({ scope: "hr.me" }))).handleCall({ name: "hr.me", arguments: {} });
      expect(denied.isError).toBe(true);
      const dbundle = readBundle(ffx.receiptsDir, String(denied._meta?.[RECEIPT_META_KEY]));
      const d = statementOf(dbundle).predicate;
      expect(d.execution.status).toBe("denied");
      expect(d.policy?.errors).toEqual(['fact "me" lookup via crm.me failed: the token exchange for upstream crm failed: the token endpoint answered 400 (invalid_grant)']);
      // the lookup asked for the caller's credential for crm, and the call never reached hr
      expect(d.credentials?.map((c) => [c.upstream, c.subject])).toEqual([["crm", "user_456"]]);
      expect(hr.seen.length).toBe(seen);
      expect(verifyBundle(dbundle, { issuerKeys: [loadPublicKey(ffx.gatewayPub)], principalKeys: [] }).checks.filter((c) => !c.ok)).toEqual([]);
    } finally {
      await other.close();
    }
  });
});

describe("the token endpoint", () => {
  const named = (doc: Record<string, unknown>) => ({ metadata: async () => ({ ok: true as const, doc }) });
  it("is the one the issuer's own metadata names, over https unless the issuer is on loopback", async () => {
    await expect(tokenEndpointOf(named({ token_endpoint: "https://auth.example.com/oauth2/token" }), "https://auth.example.com")).resolves.toBe("https://auth.example.com/oauth2/token");
    await expect(tokenEndpointOf(named({ token_endpoint: "http://127.0.0.1:8080/token" }), "http://127.0.0.1:8080")).resolves.toBe("http://127.0.0.1:8080/token");
    await expect(tokenEndpointOf(named({ token_endpoint: "http://127.0.0.1:8080/token" }), "https://auth.example.com")).rejects.toThrow("the token_endpoint of https://auth.example.com is not https");
    await expect(tokenEndpointOf(named({ token_endpoint: "http://auth.example.com/token" }), "https://auth.example.com")).rejects.toThrow(/the token_endpoint of https:\/\/auth\.example\.com: /);
    await expect(tokenEndpointOf(named({ token_endpoint: "https://user:pass@auth.example.com/token" }), "https://auth.example.com")).rejects.toThrow(/carries credentials/);
    await expect(tokenEndpointOf(named({}), "https://auth.example.com")).rejects.toThrow("the metadata of https://auth.example.com names no token_endpoint");
    const down = await tokenEndpointOf({ metadata: async () => ({ ok: false as const, error: "the metadata answered 503" }) }, "https://auth.example.com").catch((e: Error) => e);
    expect([down instanceof Error && down.message, down instanceof Error && down.cause]).toEqual(["the authorisation server https://auth.example.com cannot be used", "the metadata answered 503"]);
  });
});

describe("the credential config", () => {
  let as: FixtureIssuer;
  beforeAll(async () => { as = await startIssuer(AUDIENCE, { client: { id: CLIENT, secret: SECRET } }); });
  afterAll(() => as.close());
  const fixture = (name: string) => buildFixture(mkdtempSync(join(tmpdir(), `agent-custody-exchange-${name}-`)));

  it("needs oauth, keeps Authorization for the exchanged token, and refuses a key it does not know", () => {
    const fx = fixture("config");
    tokenGateway(fx, as, [restUpstream("crm", "https://crm.example", CRM)]);
    const defaults = loadConfig(fx.configFile).upstreams![0]!;
    expect("rest" in defaults && defaults.rest.credential?.exchange).toEqual({ audience: CRM, clientId: CLIENT, clientSecretEnv: SECRET_ENV, timeoutMs: 1000 });
    edit(fx.configFile, (c) => { delete c.oauth; });
    expect(() => loadConfig(fx.configFile)).toThrow(/credential\.exchange needs oauth/);
    writeGateway(fx, as, [restUpstream("crm", "https://crm.example", CRM)], (c) => { c.upstreams[0].rest.headerEnv = { Authorization: SHARED_ENV }; });
    expect(() => loadConfig(fx.configFile)).toThrow(/with credential, the exchanged token goes in Authorization: headers and headerEnv cannot set it/);
    writeGateway(fx, as, [restUpstream("crm", "https://crm.example", CRM, { clientSecretEnvv: SECRET_ENV })]);
    expect(() => loadConfig(fx.configFile)).toThrow('unknown key "clientSecretEnvv" (did you mean "clientSecretEnv"?)');
    // the secret itself never goes in the file: there is no key for it
    writeGateway(fx, as, [restUpstream("crm", "https://crm.example", CRM, { clientSecret: SECRET })]);
    expect(() => loadConfig(fx.configFile)).toThrow(/unknown key "clientSecret"/);
  });

  it("reads the client secret from the environment at startup, and check names a variable that is not set", async () => {
    const fx = fixture("secret");
    const cfg = tokenGateway(fx, as, [restUpstream("crm", "https://crm.example", CRM, { clientSecretEnv: "TOKEN_EXCHANGE_TEST_UNSET" })]);
    await expect(createGatewayHost(cfg)).rejects.toThrow("upstream crm: environment variable TOKEN_EXCHANGE_TEST_UNSET is not set");
    const findings = await checkConfig(fx.configFile);
    expect(findings).toContainEqual(expect.objectContaining({ level: "error", check: "environment", message: expect.stringContaining("upstream crm: the variable TOKEN_EXCHANGE_TEST_UNSET is not set here") }));
  });

  it("refuses a reconciliation read on an upstream that takes the caller's credential, since a reconciliation has no caller", async () => {
    const fx = await financialFixture(mkdtempSync(join(tmpdir(), "agent-custody-exchange-reconcile-")));
    try {
      fx.config.upstream.rest.credential = { exchange: { audience: CRM, clientId: CLIENT, clientSecretEnv: SECRET_ENV } };
      fx.config.oauth = { issuer: as.issuer, audience: AUDIENCE };
      writeFileSync(fx.configFile, JSON.stringify(fx.config));
      await expect(createGatewayHost(loadConfig(fx.configFile))).rejects.toThrow("operation stripe.refund: reconciliation tool refund.lookup is on upstream upstream, which takes the caller's exchanged credential, and a reconciliation runs with no caller");
    } finally {
      await fx.close();
    }
  });
});

describe("beside the gateway's other features", () => {
  let as: FixtureIssuer;
  let crm: TokenApi;
  const hosts: GatewayHost[] = [];
  beforeAll(async () => {
    as = await startIssuer(AUDIENCE, { client: { id: CLIENT, secret: SECRET } });
    // an API that repeats the Authorization header it was sent in its answer
    crm = await startTokenApi(as.issuer, CRM, { echo: true });
  }, 60_000);
  afterEach(async () => {
    for (const h of hosts.splice(0)) await h.close();
    as.answer = undefined;
    as.exchangeSeconds = 300;
  });
  afterAll(async () => {
    await crm?.close();
    await as?.close();
  });
  const crmRecord = (issuer: string) => [{ upstream: "crm", kind: "exchange", issuer, audience: CRM, subject: "user_456", provenance: "observed" }];
  /** a gateway whose one upstream, crm, takes the caller's credential by exchange */
  const gateway = async (change: (c: Record<string, any>) => void, policy?: string) => {
    const gfx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-exchange-with-")));
    writeGateway(gfx, as, [restUpstream("crm", crm.url, CRM)], change);
    if (policy) writeFileSync(join(gfx.dir, "policy.cedar"), policy);
    const host = await createGatewayHost(loadConfig(gfx.configFile));
    hosts.push(host);
    const bundleOf = (r: CallToolResult) => readBundle(gfx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
    return {
      host,
      bundleOf,
      predicateOf: (r: CallToolResult) => statementOf(bundleOf(r)).predicate,
      failedChecks: (r: CallToolResult) => verifyBundle(bundleOf(r), { issuerKeys: [loadPublicKey(gfx.gatewayPub)], principalKeys: [] }).checks.filter((c) => !c.ok),
    };
  };

  it("a call that a rate limit refuses exchanges nothing, for its lookup or for itself, and its receipt has no credentials", async () => {
    // no exchanged token is kept, so every lookup and call that reaches the upstream exchanges
    as.exchangeSeconds = null;
    const g = await gateway((c) => {
      c.rateLimits = { agent: { burst: 1 } };
      c.upstreams[0].rest.tools.push({ name: "crm.contact", method: "GET", path: "/v1/me" });
      c.facts = [{ name: "me", tool: "crm.me", args: {}, forTools: ["crm.contact"] }];
    });
    const gw = await g.host.openToken(as.mint({ scope: "crm.me crm.contact" }));
    const asked = as.exchanges.length;
    const seen = crm.seen.length;
    const first = await gw.handleCall({ name: "crm.contact", arguments: {} });
    expect(first.isError, textOf(first)).toBeFalsy();
    // the control: under the limit, the lookup and the call each exchanged
    expect(as.exchanges.length - asked).toBe(2);
    expect(g.predicateOf(first).credentials).toEqual(crmRecord(as.issuer));

    const refused = await gw.handleCall({ name: "crm.contact", arguments: {} });
    expect(refused.isError).toBe(true);
    expect(as.exchanges.length - asked).toBe(2);
    expect(crm.seen.length - seen).toBe(2);
    const p = g.predicateOf(refused);
    expect(p.policy?.errors).toEqual([expect.stringMatching(/^rate limit rateLimits\.agent\.burst is 1: /)]);
    expect(p.execution.status).toBe("denied");
    expect(p.rate).toBeDefined();
    expect(p).not.toHaveProperty("credentials");
    expect(g.failedChecks(refused)).toEqual([]);
  });

  it("a decision on the result reads the answer with the echoed token withheld, so the policy never sees the token, and the receipt has both credentials and resultPolicy", async () => {
    // the policy keeps from the agent an answer whose Authorization value is anything but the withheld mark
    const policy = `permit(principal, action, resource);
forbid(principal, action == Action::"crm.me", resource)
when { context has result && context.result.value has authorization && context.result.value.authorization != "Bearer [credential withheld]" };
`;
    const g = await gateway((c) => { c.resultPolicy = { "crm.me": {} }; }, policy);
    const r = await (await g.host.openToken(as.mint({ scope: "crm.me" }))).handleCall({ name: "crm.me", arguments: {} });
    // the control: the API was sent the exchanged token, and its answer repeated it
    const sent = crm.seen.at(-1)!.authorization!;
    expect(sent).toMatch(/^Bearer ey/);
    expect(crm.answers.at(-1)).toContain(sent);
    expect(r.isError, textOf(r)).toBeFalsy();
    expect(JSON.parse(textOf(r))).toMatchObject({ subject: "user_456", authorization: "Bearer [credential withheld]" });
    const p = g.predicateOf(r);
    expect(p.resultPolicy).toMatchObject({ decision: "allow", outcome: "delivered" });
    expect(p.credentials).toEqual(crmRecord(as.issuer));
    expect(JSON.stringify(p) + JSON.stringify(g.bundleOf(r))).not.toContain(sent.slice("Bearer ".length));
    expect(g.failedChecks(r)).toEqual([]);
  });

  it("an AuthZEN service decides with the facts of a lookup on such an upstream: it is sent the user's answer, with the echoed token withheld, and never a token", async () => {
    const authzen = await startAuthzen();
    try {
      const g = await gateway((c) => {
        delete c.policyFile;
        c.authzen = { url: authzen.url };
        // the stand-in service allows customer.lookup
        c.upstreams[0].rest.tools.push({ name: "customer.lookup", method: "GET", path: "/v1/me" });
        c.facts = [{ name: "me", tool: "crm.me", args: {}, forTools: ["customer.lookup"] }];
      });
      const caller = as.mint({ scope: "crm.me customer.lookup" });
      const asked = as.exchanges.length;
      const r = await (await g.host.openToken(caller)).handleCall({ name: "customer.lookup", arguments: {} });
      expect(r.isError, textOf(r)).toBeFalsy();
      // the lookup exchanged before the service was asked, and the call used the token the session kept
      expect(as.exchanges.length - asked).toBe(1);
      expect(authzen.seen).toHaveLength(1);
      expect(authzen.seen[0]!.body.context.facts).toEqual({ argsFindings: expect.objectContaining({ complete: true, kinds: [] }), me: { subject: "user_456", client: CLIENT, actor: "support-agent", authorization: "Bearer [credential withheld]" } });
      const told = JSON.stringify(authzen.seen);
      for (const token of [caller, as.exchanges.at(-1)!.issued!]) expect(told).not.toContain(token);
      const p = g.predicateOf(r);
      expect(p.policy?.decision).toBe("allow");
      expect(p.credentials).toEqual(crmRecord(as.issuer));
      expect(g.failedChecks(r)).toEqual([]);
    } finally {
      await authzen.close();
    }
  });

  it("leaves the OAuth challenge as it was: a client with no credential is sent to the server and its token is exchanged for the call, and a failed exchange is a tool error, never a challenge", async () => {
    const port = await freePort();
    const resource = `http://127.0.0.1:${port}/mcp`;
    const server = await startIssuer(resource, { client: { id: CLIENT, secret: SECRET } });
    // no exchanged token is kept, so each call exchanges
    server.exchangeSeconds = null;
    const api = await startTokenApi(server.issuer, CRM);
    const cfx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-exchange-challenge-")));
    writeGateway(cfx, server, [restUpstream("crm", api.url, CRM)], (c) => { c.oauth = { issuer: server.issuer, audience: resource, scopePrefix: "tools:" }; });
    const host = await createGatewayHost(loadConfig(cfx.configFile));
    hosts.push(host);
    const running = await serveHttp(host, { port, idleMs: 60_000, log: () => {} });
    const seen: { method: string; url: string; status: number; challenge: string | null }[] = [];
    const recording: typeof fetch = async (input, init) => {
      const res = await fetch(input, init);
      seen.push({ method: init?.method ?? "GET", url: input instanceof Request ? input.url : String(input), status: res.status, challenge: res.headers.get("www-authenticate") });
      return res;
    };
    const client = new Client({ name: "client-credentials-agent", version: "0" });
    try {
      await client.connect(new StreamableHTTPClientTransport(new URL(running.url), { authProvider: new ClientCredentialsProvider({ clientId: server.client.id, clientSecret: server.client.secret, scope: "tools:crm.me" }), fetch: recording }));
      // the challenge as with no exchange upstream: 401, the resource's metadata, the server's, a token, and the session
      expect(seen.slice(0, 5).map((s) => [s.method, s.url, s.status])).toEqual([
        ["POST", resource, 401],
        ["GET", `http://127.0.0.1:${port}/.well-known/oauth-protected-resource/mcp`, 200],
        ["GET", `${server.issuer}/.well-known/oauth-authorization-server`, 200],
        ["POST", `${server.issuer}/token`, 200],
        ["POST", resource, 200],
      ]);
      const ok = (await client.callTool({ name: "crm.me", arguments: {} })) as CallToolResult;
      expect(ok.isError, textOf(ok)).toBeFalsy();
      // the gateway exchanged the token the client was issued, and the API saw the user it names
      expect(server.exchanges).toHaveLength(1);
      expect(api.seen.at(-1)).toMatchObject({ subject: "user_456", client: CLIENT, actor: "support-agent" });

      // the token endpoint refuses the gateway's client: the agent gets a tool error over the same session, and no challenge
      server.answer = () => ({ status: 401, body: JSON.stringify({ error: "invalid_client" }) });
      const n = seen.length;
      const refused = (await client.callTool({ name: "crm.me", arguments: {} })) as CallToolResult;
      expect(refused.isError).toBe(true);
      expect(textOf(refused)).toContain("the token exchange for upstream crm failed: the token endpoint answered 401");
      expect(seen.slice(n).length).toBeGreaterThan(0);
      expect(seen.slice(n).filter((s) => s.status !== 200 || s.challenge !== null || s.url !== resource)).toEqual([]);
      expect(server.exchanges).toHaveLength(2);
      const p = statementOf(readBundle(cfx.receiptsDir, String(refused._meta?.[RECEIPT_META_KEY]))).predicate;
      expect(p.execution.status).toBe("withheld");
      expect(p.credentials).toEqual(crmRecord(server.issuer));
    } finally {
      await client.close();
      await running.close();
      await api.close();
      await server.close();
    }
  });
});
