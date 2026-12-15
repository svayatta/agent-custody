// An OAuth access token as the authority for a call, in place of a grant (RFC 9068 JWT access tokens). The gateway
// over HTTP and the door accept one from the authorisation server their config names: within its scopes and its
// window, never outside them, and never when the server's keys cannot be read. A token's identities live apart from
// grant identities, as `oauth:<client_id>` and `oauth:<sub>`, so a token never borrows a grant agent's permits or
// approvals. The receipt names them as observed, since a reader cannot repeat the server's signature check, and never
// holds the token. The tokens come from a stand-in authorisation server on a loopback port with keys of its own.
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { inspect } from "node:util";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { createAccessTokenVerifier, scopeOf, toolOf, type AccessTokenOptions } from "../src/access-token.ts";
import { APPROVAL_META_KEY, createApproval } from "../src/approval.ts";
import { loadConfig, loadDoorConfig } from "../src/config.ts";
import { generateKeyPair, keyidOf, loadPrivateKey, loadPublicKey, writeKeyPair } from "../src/crypto.ts";
import { createDelegation } from "../src/delegation.ts";
import { ARRIVAL_FACT, CLASS_HEADER, createDoorCore, createDoorHost, RECEIPT_HEADER, serveDoor, type Arrival, type DoorHost, type RunningDoor } from "../src/door.ts";
import { AUTHORITY_META_KEY, createGatewayHost, RECEIPT_META_KEY, type GatewayHost } from "../src/gateway.ts";
import { grantHeader, serveHttp, type RunningHttpGateway } from "../src/gateway-http.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildDoorFixture, startOrigin, type DoorFixture, type Origin } from "../scripts/door-fixture.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";
import { jwkOf, startIssuer, type FixtureIssuer } from "../scripts/oauth-issuer.ts";

const AUDIENCE = "https://tools.example/mcp";
const seconds = () => Math.floor(Date.now() / 1000);
const statementOf = (bundle: ReceiptBundle) => JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement;
const readBundle = (dir: string, id: string) => JSON.parse(readFileSync(join(dir, `${id}.json`), "utf8")) as ReceiptBundle;
const withConfig = (file: string, edit: (c: Record<string, any>) => void) => {
  const c = JSON.parse(readFileSync(file, "utf8")) as Record<string, any>;
  edit(c);
  writeFileSync(file, JSON.stringify(c, null, 2));
};
/** the part of a token that no error, receipt, or log may hold */
const secretOf = (token: string) => token.split(".")[2]!;
const rsaKey = (opts: { modulusLength?: number; publicExponent?: number } = {}) => generateKeyPairSync("rsa", { modulusLength: opts.modulusLength ?? 2048, ...(opts.publicExponent ? { publicExponent: opts.publicExponent } : {}) });

describe("the token check", () => {
  let as: FixtureIssuer;
  beforeAll(async () => { as = await startIssuer(AUDIENCE); });
  afterAll(() => as.close());
  const options = (extra: Partial<AccessTokenOptions> = {}): AccessTokenOptions => ({ issuer: as.issuer, audience: AUDIENCE, algorithms: ["RS256"], clockSkewSeconds: 60, timeoutMs: 3000, cacheSeconds: 300, scopePrefix: "", ...extra });
  const check = (token: string, extra: Partial<AccessTokenOptions> = {}) => createAccessTokenVerifier(options(extra), fetch).verify(token);
  /** serves `keys` in the key set beside the issuer's own while `run` runs */
  const withKeys = async (keys: Record<string, unknown>[], run: () => Promise<void>) => {
    as.extraKeys = keys;
    try { await run(); } finally { as.extraKeys = []; }
  };

  it("admits a token that the issuer signed for this audience, and records its subject, client, scopes, times, jti, and signing key", async () => {
    const r = await check(as.mint({ scope: "customer.lookup stripe.refund", claims: { jti: "at-1" } }));
    expect(r).toMatchObject({ ok: true, token: { issuer: as.issuer, subject: "user_456", clientId: "support-agent", scopes: ["customer.lookup", "stripe.refund"], audience: AUDIENCE, clockSkewSeconds: 60, jti: "at-1" } });
    expect(r.ok && r.token.issuedAt).toMatch(/^\d{4}-\d\d-\d\dT/);
    expect(r.ok && r.token.keyid).toMatch(/^[0-9a-f]{64}$/);
    expect(r.ok && "scopePrefix" in r.token).toBe(false);
    // an aud array that includes the audience; and within the clock skew a token is still in force
    expect((await check(as.mint({ claims: { aud: ["https://other.example", AUDIENCE] } }))).ok).toBe(true);
    expect((await check(as.mint({ claims: { exp: seconds() - 30 } }))).ok).toBe(true);
  });

  it.each([
    ["for another audience", () => ({ claims: { aud: "https://other.example/mcp" } }), /audience does not include/],
    ["whose aud array lacks the audience", () => ({ claims: { aud: ["https://a.example", "https://b.example"] } }), /audience does not include/],
    ["from another issuer", () => ({ claims: { iss: "https://as.other.example" } }), /issuer is not/],
    ["signed by a key that is not in the issuer's key set", () => ({ key: "stranger" as const }), /signature does not verify/],
    ["expired beyond the clock skew", () => ({ claims: { exp: seconds() - 61 } }), /has expired/],
    ["not valid before a time beyond the clock skew", () => ({ claims: { nbf: seconds() + 120 } }), /is not yet valid/],
    ["issued in the future", () => ({ claims: { iat: seconds() + 120 } }), /issued in the future/],
    ["unsigned, alg none", () => ({ header: { alg: "none" } }), /not a signed JWT/],
    ["signed with an algorithm that the config does not allow", () => ({ key: "ec" as const }), /algorithm is not one that this config allows \(RS256\)/],
    ["claiming HS256", () => ({ header: { alg: "HS256" } }), /algorithm is not one that this config allows/],
    ["typed JWT, as an ID token is", () => ({ header: { typ: "JWT" } }), /typ is not at\+jwt/],
    ["with no typ", () => ({ header: { typ: undefined } }), /typ is not at\+jwt/],
    ["with a crit header", () => ({ header: { crit: ["exp"] } }), /crit/],
    ["without a sub", () => ({ claims: { sub: undefined } }), /no sub/],
    ["without a client", () => ({ claims: { client_id: undefined } }), /no client_id/],
    ["with an RS256 header and the kid of the issuer's EC key", () => ({ header: { kid: "ec-1" } }), /no key of .* matches the access token/],
  ])("refuses a token %s", async (_what, opts, error) => {
    const token = as.mint(opts());
    const r = await check(token);
    expect(r).toMatchObject({ ok: false, outcome: "invalid" });
    expect(!r.ok && r.error).toMatch(error);
    expect(!r.ok && r.error).not.toContain(token.split(".")[1]);
  });

  it("refuses an encrypted token (JWE, five parts), and alg none with a signature beside it; admits ES256 when the config allows it", async () => {
    expect(await check("eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d")).toMatchObject({ ok: false, outcome: "invalid", error: expect.stringMatching(/encrypted \(JWE\)/) });
    const [, claims, signature] = as.mint().split(".");
    const none = `${Buffer.from(JSON.stringify({ alg: "none", typ: "at+jwt" })).toString("base64url")}.${claims}.${signature}`;
    expect(await check(none, { algorithms: ["RS256", "ES256"] })).toMatchObject({ ok: false, error: expect.stringMatching(/alg none/) });
    expect((await check(as.mint({ key: "ec" }), { algorithms: ["RS256", "ES256"] })).ok).toBe(true);
  });

  it("matches a key by its type, curve, algorithm, and kid: a JWK whose alg disagrees, a duplicate kid, no kid, a short modulus, and a small exponent", async () => {
    const pss = rsaKey();
    await withKeys([jwkOf(pss.publicKey, "pss-only", "PS256")], async () => {
      // the header says RS256; the key with that kid is for PS256 only
      expect(await check(as.mint({ key: pss.privateKey, header: { kid: "pss-only" } }))).toMatchObject({ ok: false, error: expect.stringMatching(/no key of .* matches/) });
    });
    const dup = rsaKey();
    const dupEc = generateKeyPairSync("ec", { namedCurve: "P-256" });
    await withKeys([jwkOf(dupEc.publicKey, "dup", "ES256"), jwkOf(dup.publicKey, "dup", "RS256")], async () => {
      // two keys share a kid: the RS256 token is checked against the RSA key only, and the record names that key
      const r = await check(as.mint({ key: dup.privateKey, header: { kid: "dup" } }));
      expect(r).toMatchObject({ ok: true, token: { keyid: keyidOf(dup.publicKey) } });
      expect(await check(as.mint({ key: "stranger", header: { kid: "dup" } }))).toMatchObject({ ok: false, error: expect.stringMatching(/signature does not verify/) });
    });
    // no kid: any key of the right type may have signed it, and one of the issuer's must have
    expect((await check(as.mint({ header: { kid: undefined } }))).ok).toBe(true);
    expect(await check(as.mint({ key: "stranger", header: { kid: undefined } }))).toMatchObject({ ok: false, error: expect.stringMatching(/signature does not verify/) });
    // an RSA key under 2048 bits, or with an exponent under 65537, is never used
    const short = rsaKey({ modulusLength: 1024 });
    const e3 = rsaKey({ publicExponent: 3 });
    await withKeys([jwkOf(short.publicKey, "short", "RS256"), jwkOf(e3.publicKey, "e3", "RS256")], async () => {
      expect(await check(as.mint({ key: short.privateKey, header: { kid: "short" } }))).toMatchObject({ ok: false, error: expect.stringMatching(/no key of .* matches/) });
      expect(await check(as.mint({ key: e3.privateKey, header: { kid: "e3" } }))).toMatchObject({ ok: false, error: expect.stringMatching(/no key of .* matches/) });
    });
  });

  it("fails closed: a server that answers 503, a closed port, metadata for another issuer, a redirect, an oversize key set, and a timeout are never an allow", async () => {
    const unavailable = async (token: string, detail: RegExp, extra: Partial<AccessTokenOptions> = {}) => {
      const r = await check(token, extra);
      expect(r).toMatchObject({ ok: false, outcome: "unavailable", error: `the authorisation server ${extra.issuer ?? as.issuer} cannot be used` });
      expect(!r.ok && r.detail).toMatch(detail);
    };
    as.down = true;
    try { await unavailable(as.mint(), /answered 503/); } finally { as.down = false; }
    const gone = await startIssuer(AUDIENCE);
    const token = gone.mint();
    await gone.close();
    await unavailable(token, /fetch failed|ECONNREFUSED/, { issuer: gone.issuer });
    // the same server under another name: its metadata names http://127.0.0.1:<port>, not the configured issuer
    const other = as.issuer.replace("127.0.0.1", "localhost");
    await unavailable(as.mint({ claims: { iss: other } }), /does not name the issuer/, { issuer: other });
    try {
      as.override = (path) => (path === "/.well-known/oauth-authorization-server" ? { status: 302, headers: { location: `${as.issuer}/elsewhere` } } : undefined);
      await unavailable(as.mint(), /answered 302/);
      as.override = (path) => (path === "/jwks" ? { status: 200, body: JSON.stringify({ keys: [], pad: "x".repeat(300 * 1024) }) } : undefined);
      await unavailable(as.mint(), /larger than/);
      as.override = (path) => (path === "/jwks" ? "hang" : undefined);
      await unavailable(as.mint(), /timeout|abort/i, { timeoutMs: 200 });
    } finally {
      as.override = undefined;
    }
  });

  it("refuses a key set at a jwks_uri that is not https when the issuer is not on loopback", async () => {
    const issuer = "https://as.example";
    const fake: typeof fetch = async (input) => String(input) === `${issuer}/.well-known/oauth-authorization-server`
      ? new Response(JSON.stringify({ issuer, jwks_uri: "http://as.example/jwks" }), { status: 200 })
      : new Response("{}", { status: 404 });
    const r = await createAccessTokenVerifier(options({ issuer }), fake).verify(as.mint({ claims: { iss: issuer } }));
    expect(r).toMatchObject({ ok: false, outcome: "unavailable", detail: expect.stringMatching(/jwks_uri that is not https/) });
  });

  it("reads the metadata and key set once, again only after cacheSeconds, and for an unknown key at most once in 30 s; a failed read keeps the keys", async () => {
    let now = Date.now();
    const at = () => Math.floor(now / 1000);
    const verifier = createAccessTokenVerifier(options({ cacheSeconds: 300 }), fetch, () => now);
    const reads = () => as.requests.filter((r) => r === "/jwks").length;
    const before = as.requests.length;
    expect((await verifier.verify(as.mint())).ok).toBe(true);
    expect((await verifier.verify(as.mint())).ok).toBe(true);
    expect(as.requests.slice(before)).toEqual(["/.well-known/oauth-authorization-server", "/jwks"]);
    // the metadata comes from the same read
    expect(await verifier.metadata()).toMatchObject({ ok: true, doc: { issuer: as.issuer, token_endpoint: `${as.issuer}/token`, scopes_supported: ["tools:customer.lookup", "tools:stripe.refund"] } });
    expect(as.requests.length - before).toBe(2);

    // a rotation: the new key is not read until 30 s after the last read
    const rotated = rsaKey();
    const mintRotated = () => as.mint({ key: rotated.privateKey, header: { kid: "rsa-2" }, claims: { iat: at(), exp: at() + 3600 } });
    as.extraKeys = [jwkOf(rotated.publicKey, "rsa-2", "RS256")];
    try {
      let jwks = reads();
      now += 10_000;
      expect(await verifier.verify(mintRotated())).toMatchObject({ ok: false, error: expect.stringMatching(/no key of .* matches/) });
      expect(reads()).toBe(jwks);
      now += 21_000;
      expect((await verifier.verify(mintRotated())).ok).toBe(true);
      expect(reads()).toBe(jwks + 1);
      // an unknown kid: one read, then none for 30 s
      jwks = reads();
      now += 31_000;
      expect((await verifier.verify(as.mint({ header: { kid: "rsa-9" }, claims: { iat: at(), exp: at() + 3600 } }))).ok).toBe(false);
      now += 1_000;
      expect((await verifier.verify(as.mint({ header: { kid: "rsa-9" }, claims: { iat: at(), exp: at() + 3600 } }))).ok).toBe(false);
      expect(reads()).toBe(jwks + 1);
      // the server goes down: a read for an unknown key fails, and the keys already read stay in force
      as.down = true;
      now += 31_000;
      expect(await verifier.verify(as.mint({ header: { kid: "rsa-9" }, claims: { iat: at(), exp: at() + 3600 } }))).toMatchObject({ ok: false, outcome: "unavailable" });
      now += 1_000;
      expect((await verifier.verify(mintRotated())).ok).toBe(true);
      // past cacheSeconds the keys are gone, and with the server down nothing is admitted
      now += 300_000;
      expect(await verifier.verify(mintRotated())).toMatchObject({ ok: false, outcome: "unavailable" });
      expect(await verifier.metadata()).toMatchObject({ ok: false });
    } finally {
      as.down = false;
      as.extraKeys = [];
    }
  });

  it("maps scopes to tools under a prefix, and to nothing else", () => {
    expect(toolOf("openid", "tools:")).toBeNull();
    expect(toolOf("tools:", "tools:")).toBeNull();
    expect(toolOf("tools:openid", "tools:")).toBe("openid");
    expect(scopeOf("openid", "tools:")).toBe("tools:openid");
    expect(toolOf("openid", "")).toBe("openid");
    expect(scopeOf("openid", "")).toBe("openid");
  });
});

describe("an access token at the HTTP gateway", () => {
  let as: FixtureIssuer;
  let fx: Fixture;
  let host: GatewayHost;
  let running: RunningHttpGateway;
  const logs: string[] = [];
  const connect = async (headers: Record<string, string>, url = running.url) => {
    const client = new Client({ name: "token-agent", version: "0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers } }));
    return client;
  };
  const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
  const keys = (f = fx) => ({ issuerKeys: [loadPublicKey(f.gatewayPub)], principalKeys: [loadPublicKey(f.principalPub)], upstreamKeys: [loadPublicKey(f.upstreamPub)] });
  const post = (url: string, headers: Record<string, string>, body: unknown) => fetch(url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers }, body: JSON.stringify(body) });
  const initialize = { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "raw", version: "0" } } };
  /** a second gateway on the fixture's keys, with its own config edits */
  const hostWith = async (name: string, edit: (c: Record<string, any>) => void, f = fx) => {
    const file = join(f.dir, `${name}.json`);
    writeFileSync(file, readFileSync(f.configFile));
    withConfig(file, edit);
    return createGatewayHost(loadConfig(file));
  };

  beforeAll(async () => {
    as = await startIssuer(AUDIENCE);
    fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-token-")));
    withConfig(fx.configFile, (c) => { c.oauth = { issuer: as.issuer, audience: AUDIENCE, clockSkewSeconds: 0 }; });
    host = await createGatewayHost(loadConfig(fx.configFile));
    running = await serveHttp(host, { port: 0, idleMs: 60_000, log: (m) => logs.push(m) });
  }, 60_000);
  afterAll(async () => {
    await running?.close();
    await host?.close();
    await as?.close();
  });

  it("admits a token within its scopes: the receipt names oauth: and the token's subject and client as observed, holds no token, and verifies", async () => {
    const token = as.mint({ scope: "customer.lookup" });
    const client = await connect(bearer(token));
    try {
      expect((await client.listTools()).tools.map((t) => t.name)).toEqual(["customer.lookup"]);
      expect(running.sessions().map((s) => [s.agent, s.principal])).toEqual([["oauth:support-agent", "oauth:user_456"]]);
      const r = (await client.callTool({ name: "customer.lookup", arguments: { customer_id: "cust_123" } })) as CallToolResult;
      expect(r.isError).toBeFalsy();
      const id = String(r._meta?.[RECEIPT_META_KEY]);
      const bundle = readBundle(fx.receiptsDir, id);
      const v = verifyBundle(bundle, { ...keys(), principalKeys: [] });
      expect(v.checks.filter((c) => !c.ok)).toEqual([]);
      expect(v.checks.map((c) => c.name)).toEqual(expect.arrayContaining(["access token binds principal and agent", "access token valid at receipt time", "executed tool within token scope"]));
      const p = statementOf(bundle).predicate;
      expect(p.principal).toEqual({ id: "oauth:user_456", provenance: "observed" });
      expect(p.agent).toEqual({ id: "oauth:support-agent", provenance: "observed" });
      expect(p.token).toMatchObject({ issuer: as.issuer, subject: "user_456", clientId: "support-agent", scopes: ["customer.lookup"], audience: AUDIENCE, provenance: "observed" });
      expect(p.delegation).toBeUndefined();
      for (const text of [readFileSync(join(fx.receiptsDir, `${id}.json`), "utf8"), readFileSync(fx.logFile, "utf8"), logs.join("\n"), inspect(running.sessions(), { depth: 10 })]) expect(text).not.toContain(secretOf(token));
    } finally {
      await client.close();
    }
  });

  it("checks the Origin and the Host before it reads the token: a refused request never reaches the issuer", async () => {
    const fresh = await startIssuer(AUDIENCE);
    const other = await hostWith("origin-host", (c) => { c.oauth = { issuer: fresh.issuer, audience: AUDIENCE }; });
    const served = await serveHttp(other, { port: 0, idleMs: 60_000, log: () => {}, allowedOrigins: ["https://app.example.com"] });
    // fetch cannot set the Host
    const send = (headers: Record<string, string>) => new Promise<{ status: number; text: string }>((done, fail) => {
      const u = new URL(served.url);
      const req = httpRequest({ host: u.hostname, port: u.port, path: u.pathname, method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers } }, (res) => {
        let text = "";
        res.on("data", (chunk) => (text += chunk));
        res.on("end", () => done({ status: res.statusCode!, text }));
      });
      req.on("error", fail);
      req.end(JSON.stringify(initialize));
    });
    try {
      const token = fresh.mint({ scope: "customer.lookup" });
      const badOrigin = await send({ ...bearer(token), origin: "https://evil.example" });
      expect(badOrigin.status).toBe(403);
      expect(badOrigin.text).toMatch(/the origin https:\/\/evil\.example may not use this gateway/);
      const badHost = await send({ ...bearer(token), host: "rebound.example" });
      expect(badHost.status).toBe(403);
      expect(badHost.text).toMatch(/the Host rebound\.example is not a name of this gateway/);
      for (const r of [badOrigin, badHost]) expect(r.text).not.toContain(secretOf(token));
      expect(fresh.requests).toEqual([]);
      // the same token from the allowed origin is checked, and admitted
      expect((await send({ ...bearer(token), origin: "https://app.example.com" })).status).toBe(200);
      expect(fresh.requests.length).toBeGreaterThan(0);
      expect(served.sessions().map((x) => x.agent)).toEqual(["oauth:support-agent"]);
    } finally {
      await served.close();
      await other.close();
      await fresh.close();
    }
  });

  it("refuses a tool outside the token's scopes, and the refusal's receipt verifies", async () => {
    const client = await connect(bearer(as.mint({ scope: "customer.lookup" })));
    try {
      const r = (await client.callTool({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } })) as CallToolResult;
      expect(r.isError).toBe(true);
      const bundle = readBundle(fx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
      const p = statementOf(bundle).predicate;
      expect(p.execution.status).toBe("denied");
      expect(p.policy?.errors).toEqual(['tool "stripe.refund" is not in the access token\'s scopes']);
      expect(verifyBundle(bundle, keys()).ok).toBe(true);
    } finally {
      await client.close();
    }
  });

  it("refuses an expired token at initialize, with the reason and without the token in the answer", async () => {
    const token = as.mint({ claims: { exp: seconds() - 5 } });
    const open = running.sessions().length;
    const error = await connect(bearer(token)).then(() => null, (e: unknown) => String(e));
    expect(error).toMatch(/access token rejected: the access token has expired/);
    expect(error).not.toContain(secretOf(token));
    expect(running.sessions()).toHaveLength(open);
  });

  it("closes a session at exp plus the clock skew, and refuses the calls after it with receipts that verify", async () => {
    // initialize by hand: the MCP client's own requests would race this one to the expired session
    const init = await post(running.url, bearer(as.mint({ scope: "customer.lookup" })), initialize);
    await init.text();
    const sid = init.headers.get("mcp-session-id")!;
    expect(running.sessions().map((s) => s.id)).toContain(sid);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(Date.now() + 3601_000);
      const res = await post(running.url, { "mcp-session-id": sid }, { jsonrpc: "2.0", id: 2, method: "tools/list" });
      // an expired token is challenged, so that the client fetches a current one (RFC 6750 invalid_token)
      expect(res.status).toBe(401);
      expect(res.headers.get("www-authenticate")).toBe('Bearer error="invalid_token", resource_metadata="https://tools.example/.well-known/oauth-protected-resource/mcp"');
      expect(await res.json()).toMatchObject({ error: { message: "the access token for this session has expired; initialize again with a current token" } });
      expect(running.sessions().map((s) => s.id)).not.toContain(sid);
    } finally {
      vi.useRealTimers();
    }
    // a session held in process, as an embedding caller holds one: the call after the expiry is denied and receipted
    const gw = await host.openToken(as.mint({ scope: "customer.lookup" }));
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(Date.now() + 3601_000);
      expect(gw.problem()).toBe("has expired");
      expect(gw.grantProblem()).toBe("has expired");
      const r = await gw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
      const bundle = readBundle(fx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
      expect(statementOf(bundle).predicate.policy?.errors).toEqual(["access token has expired"]);
      expect(statementOf(bundle).predicate.execution.status).toBe("denied");
      expect(verifyBundle(bundle, keys()).ok).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it("gives the metadata the host's own sessions read, with no read of its own", async () => {
    await (await host.openToken(as.mint({ scope: "customer.lookup" }))).close();
    const reads = as.requests.length;
    expect(await host.accessTokens!.metadata()).toMatchObject({ ok: true, doc: { issuer: as.issuer, token_endpoint: `${as.issuer}/token`, scopes_supported: ["tools:customer.lookup", "tools:stripe.refund"] } });
    expect(as.requests.length).toBe(reads);
  });

  it("holds the token for the session in a closure: no JSON or inspection of the session shows it, and close() lets it go", async () => {
    const token = as.mint({ scope: "customer.lookup" });
    const gw = await host.openToken(token);
    expect(gw.kind).toBe("token");
    expect(gw.problem()).toBeNull();
    expect(gw.accessToken()).toBe(token);
    for (const text of [JSON.stringify(gw), inspect(gw, { depth: 10, showHidden: true, getters: true })]) expect(text).not.toContain(secretOf(token));
    await gw.close();
    expect(() => gw.accessToken()).toThrow(/closed/);
  });

  it("keeps the token record and the oauth: principal in clear under a capture rule, so the receipt still verifies", async () => {
    const other = await hostWith("gateway-private", (c) => { c.capture = { "*": { args: { mode: "digest" }, result: { mode: "digest" } } }; });
    try {
      const r = await (await other.openToken(as.mint({ scope: "customer.lookup" }))).handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
      const bundle = readBundle(fx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
      const p = statementOf(bundle).predicate;
      expect(p.capture?.withheld).toContainEqual(["request", "args", "$rest"]);
      expect(p.principal.id).toBe("oauth:user_456");
      expect(p.token).toMatchObject({ subject: "user_456", clientId: "support-agent", provenance: "observed" });
      expect(verifyBundle(bundle, keys()).checks.filter((c) => !c.ok)).toEqual([]);
    } finally {
      await other.close();
    }
  });

  it("with a scope prefix, only a scope that starts with it names a tool; a token with no scope names none", async () => {
    const other = await hostWith("gateway-prefix", (c) => { c.oauth = { ...c.oauth, scopePrefix: "tools:" }; });
    try {
      const plain = await other.openToken(as.mint({ scope: "customer.lookup openid" }));
      expect(await plain.listTools()).toEqual([]);
      const prefixed = await other.openToken(as.mint({ scope: "openid tools:customer.lookup" }));
      expect((await prefixed.listTools()).map((t) => t.name)).toEqual(["customer.lookup"]);
      const r = await prefixed.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
      const bundle = readBundle(fx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
      expect(statementOf(bundle).predicate.token).toMatchObject({ scopes: ["openid", "tools:customer.lookup"], scopePrefix: "tools:" });
      expect(verifyBundle(bundle, keys()).checks.filter((c) => !c.ok)).toEqual([]);
      const none = await other.openToken(as.mint({ scope: undefined, claims: { scope: undefined } }));
      expect(await none.listTools()).toEqual([]);
      const denied = await none.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
      expect(statementOf(readBundle(fx.receiptsDir, String(denied._meta?.[RECEIPT_META_KEY]))).predicate.execution.status).toBe("denied");
    } finally {
      await other.close();
    }
  });

  it("a token whose client has a grant agent's name gets none of that agent's permits or approvals", async () => {
    const approver = generateKeyPair();
    writeKeyPair(approver, join(fx.dir, "keys"), "approver");
    writeFileSync(join(fx.dir, "policy-named.cedar"), 'permit(principal == Agent::"support-agent", action == Action::"customer.lookup", resource);\npermit(principal, action == Action::"stripe.refund", resource);\n');
    const other = await hostWith("gateway-named", (c) => {
      c.policyFile = "policy-named.cedar";
      c.approvals = { trustedKeys: ["keys/approver.pub"], usedDir: "used-approvals", tools: [{ tool: "stripe.refund" }] };
    });
    try {
      const grant = other.open(JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")));
      const token = await other.openToken(as.mint({ scope: "customer.lookup stripe.refund" }));
      expect(grant.agentId).toBe("support-agent");
      expect(token.agentId).toBe("oauth:support-agent");
      const status = async (r: CallToolResult) => statementOf(readBundle(fx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]))).predicate.execution.status;
      // the permit names the grant's agent
      expect(await status(await grant.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } }))).toBe("executed");
      expect(await status(await token.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } }))).toBe("denied");
      // an approval for the grant's agent counts for that agent, and not for the token's client
      const args = { customer_id: "cust_123", amount: 2500 };
      const approval = (principal = "user_456") => createApproval(approver, { principal, agent: "support-agent", tool: "stripe.refund", args, expiresAt: new Date(Date.now() + 60_000).toISOString() });
      for (const [envelope, field] of [[approval(), "principal"], [approval("oauth:user_456"), "agent"]] as const) {
        const refused = await token.handleCall({ name: "stripe.refund", arguments: args, _meta: { [APPROVAL_META_KEY]: envelope } });
        const p = statementOf(readBundle(fx.receiptsDir, String(refused._meta?.[RECEIPT_META_KEY]))).predicate;
        expect(p.execution.status).toBe("denied");
        expect(p.approval).toMatchObject({ status: "denied", reason: `approval ${field} does not match this call` });
      }
      expect(await status(await grant.handleCall({ name: "stripe.refund", arguments: args, _meta: { [APPROVAL_META_KEY]: approval() } }))).toBe("executed");
    } finally {
      await other.close();
    }
  }, 30_000);

  it("lists a token session's tools as its calls are decided: by the token's scopes, its oauth: agent, and context.token", async () => {
    writeFileSync(join(fx.dir, "policy-listed.cedar"), 'permit(principal == Agent::"support-agent", action == Action::"customer.lookup", resource);\npermit(principal, action == Action::"stripe.refund", resource) when { context.token.subject == "user_456" };\n');
    const other = await hostWith("gateway-listed", (c) => { c.policyFile = "policy-listed.cedar"; });
    const names = async (s: { listTools(): Promise<{ name: string }[]> }) => (await s.listTools()).map((t) => t.name);
    try {
      // the first permit names the grant's agent, and a grant session has no context.token
      expect(await names(other.open(JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8"))))).toEqual(["customer.lookup"]);
      const both = "customer.lookup stripe.refund";
      expect(await names(await other.openToken(as.mint({ scope: both })))).toEqual(["stripe.refund"]);
      expect(await names(await other.openToken(as.mint({ scope: both, claims: { sub: "user_999" } })))).toEqual([]);
      expect(await names(await other.openToken(as.mint({ scope: "customer.lookup" })))).toEqual([]);
    } finally {
      await other.close();
    }
  });

  it("refuses a grant that names an id in the oauth: namespace", async () => {
    const principalKey = loadPrivateKey(join(fx.dir, "keys", "principal.key"));
    const now = Date.now();
    for (const [principal, agent] of [["user_456", "oauth:support-agent"], ["oauth:user_456", "support-agent"]]) {
      const grant = createDelegation(principalKey, { version: "0.1", principal, agent, scopes: ["customer.lookup"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() });
      expect(() => host.open(grant)).toThrow(/kept for the clients and subjects of access tokens/);
    }
  });

  it("a grant and a token in one request: the grant is the session's authority", async () => {
    const grant = JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8"));
    const before = new Set(running.sessions().map((s) => s.id));
    const client = await connect({ ...bearer(as.mint({ scope: "customer.lookup" })), "x-agent-custody-grant": grantHeader(grant) });
    try {
      expect(running.sessions().filter((s) => !before.has(s.id)).map((s) => [s.agent, s.principal])).toEqual([["support-agent", "user_456"]]);
    } finally {
      await client.close();
    }
  });

  it("tells an upstream that the call is a token session's, with the oauth: agent and principal", async () => {
    writeFileSync(join(fx.dir, "policy-all.cedar"), "permit(principal, action, resource);\n");
    const other = await hostWith("gateway-echo", (c) => {
      c.upstreams = [{ name: "stripe", ...c.upstream }, { name: "echo", command: process.execPath, args: ["--import", "tsx", resolve(import.meta.dirname, "..", "scripts", "fake-echo.ts")] }];
      delete c.upstream;
      c.policyFile = "policy-all.cedar";
    });
    try {
      const metaOf = (r: CallToolResult) => JSON.parse((r.content as { text: string }[])[0]!.text).meta as Record<string, unknown>;
      const viaToken = metaOf(await (await other.openToken(as.mint({ scope: "echo.say" }))).handleCall({ name: "echo.say", arguments: { text: "hi" } }));
      expect(viaToken).toMatchObject({ "agent-custody/agent": "oauth:support-agent", "agent-custody/principal": "oauth:user_456", [AUTHORITY_META_KEY]: "token" });
      const principalKey = loadPrivateKey(join(fx.dir, "keys", "principal.key"));
      const now = Date.now();
      const grant = createDelegation(principalKey, { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["echo.say"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() });
      const viaGrant = metaOf(await other.open(grant).handleCall({ name: "echo.say", arguments: { text: "hi" } }));
      expect(viaGrant["agent-custody/agent"]).toBe("support-agent");
      expect(viaGrant).not.toHaveProperty(AUTHORITY_META_KEY);
    } finally {
      await other.close();
    }
  }, 30_000);

  it("fails closed when the authorisation server cannot be reached: no session opens, the answer is generic, and the log says why", async () => {
    const gone = await startIssuer(AUDIENCE);
    const token = gone.mint();
    await gone.close();
    const other = await hostWith("gateway-gone", (c) => { c.oauth = { issuer: gone.issuer, audience: AUDIENCE }; });
    const goneLogs: string[] = [];
    const served = await serveHttp(other, { port: 0, idleMs: 60_000, log: (m) => goneLogs.push(m) });
    try {
      const res = await post(served.url, bearer(token), initialize);
      expect(res.status).toBe(403);
      expect(await res.json()).toMatchObject({ error: { message: `access token rejected: the authorisation server ${gone.issuer} cannot be used` } });
      expect(served.sessions()).toEqual([]);
      expect(goneLogs.join("\n")).toMatch(/cannot be used: .*(fetch failed|ECONNREFUSED)/);
      expect(goneLogs.join("\n")).not.toContain(secretOf(token));
    } finally {
      await served.close();
      await other.close();
    }
  });
});

describe("an access token at the door", () => {
  let as: FixtureIssuer;
  let origin: Origin;
  let dfx: DoorFixture;
  let host: DoorHost;
  let door: RunningDoor;
  const refund = (headers: Record<string, string>, url = door.url) => fetch(`${url}/refunds`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify({ order: "o_1", amount: 1000 }) });
  const receiptOf = async (res: Response, dir = dfx.receiptsDir) => {
    await res.arrayBuffer();
    return readBundle(dir, res.headers.get(RECEIPT_HEADER)!);
  };
  const arrivalOf = (bundle: ReceiptBundle) => statementOf(bundle).predicate.facts[ARRIVAL_FACT]!.value as Arrival;
  const doorKeys = (f = dfx) => ({ issuerKeys: [loadPublicKey(f.doorPub)], principalKeys: [loadPublicKey(f.principalPub)] });
  const startDoor = async (extra: Record<string, unknown>) => {
    const f = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-token-")), origin.url, extra);
    const h = await createDoorHost(loadDoorConfig(f.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    return { f, h, d, close: async () => { await d.close(); await h.close(); } };
  };

  beforeAll(async () => {
    as = await startIssuer(AUDIENCE);
    origin = await startOrigin();
    dfx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-token-")), origin.url, { oauth: { issuer: as.issuer, audience: AUDIENCE } });
    host = await createDoorHost(loadDoorConfig(dfx.configFile));
    door = await serveDoor(host, { port: 0, log: () => {} });
  });
  afterAll(async () => {
    await door?.close();
    await host?.close();
    await origin?.close();
    await as?.close();
  });

  it("verifies an arrival whose token is in scope for its route, as oauth: and the token's client, relays it without the token, and the receipt verifies", async () => {
    const token = as.mint({ scope: "refund" });
    const res = await refund({ authorization: `Bearer ${token}` });
    expect(res.status).toBe(200);
    expect(res.headers.get(CLASS_HEADER)).toBe("verified");
    expect(origin.seen.at(-1)!.headers.authorization).toBeUndefined();
    const bundle = await receiptOf(res);
    const v = verifyBundle(bundle, { ...doorKeys(), principalKeys: [] });
    expect(v.checks.filter((c) => !c.ok)).toEqual([]);
    const p = statementOf(bundle).predicate;
    expect(p.principal).toEqual({ id: "oauth:user_456", provenance: "observed" });
    expect(p.agent).toEqual({ id: "oauth:support-agent", provenance: "observed" });
    expect(p.token).toMatchObject({ subject: "user_456", clientId: "support-agent", scopes: ["refund"], provenance: "observed" });
    expect(arrivalOf(bundle)).toMatchObject({ class: "verified", subject: "oauth:support-agent", grant: "absent", token: "verified" });
    expect(readFileSync(join(dfx.receiptsDir, `${p.receiptId}.json`), "utf8")).not.toContain(secretOf(token));
  });

  it("a token out of scope for the route, or expired, is a claim: the refund is refused and the receipt verifies without a token", async () => {
    // a token without the route's scope is 403 insufficient_scope; an expired one is challenged with 401 invalid_token
    for (const [token, outcome, status] of [[as.mint({ scope: "api" }), "out-of-scope", 403], [as.mint({ scope: "refund", claims: { exp: seconds() - 120 } }), "invalid", 401]] as const) {
      const res = await refund({ authorization: `Bearer ${token}` });
      expect(res.status).toBe(status);
      expect(res.headers.get(CLASS_HEADER)).toBe("claimed");
      const bundle = await receiptOf(res);
      expect(arrivalOf(bundle)).toMatchObject({ class: "claimed", token: outcome });
      expect(statementOf(bundle).predicate.token).toBeUndefined();
      expect(statementOf(bundle).predicate.principal).toEqual({ id: null, provenance: "claimed" });
      expect(verifyBundle(bundle, doorKeys()).ok).toBe(true);
    }
  });

  it("strips the token from an out-of-scope or invalid arrival that the policy still relays", async () => {
    for (const [token, outcome] of [[as.mint({ scope: "api" }), "out-of-scope"], [as.mint({ scope: "catalogue", claims: { exp: seconds() - 120 } }), "invalid"]] as const) {
      const res = await fetch(`${door.url}/catalogue/item-1`, { headers: { authorization: `Bearer ${token}` } });
      expect(res.status).toBe(200);
      expect(arrivalOf(await receiptOf(res))).toMatchObject({ class: "claimed", token: outcome });
      expect(origin.seen.at(-1)!.headers.authorization).toBeUndefined();
    }
  });

  it("relays another issuer's JWT to the origin untouched, and does not judge the arrival by it", async () => {
    const other = await startIssuer(AUDIENCE);
    try {
      const token = other.mint({ scope: "catalogue" });
      const res = await fetch(`${door.url}/catalogue/item-2`, { headers: { authorization: `Bearer ${token}` } });
      expect(res.status).toBe(200);
      const arrival = arrivalOf(await receiptOf(res));
      expect(arrival.token).toBeUndefined();
      expect(arrival.class).toBe("unknown");
      expect(origin.seen.at(-1)!.headers.authorization).toBe(`Bearer ${token}`);
    } finally {
      await other.close();
    }
  });

  it("a grant and a token in one request: the grant is checked, and neither reaches the origin", async () => {
    const now = Date.now();
    const grant = createDelegation(dfx.principalKey, { version: "0.1", principal: "user_456", agent: "door-agent", scopes: ["refund"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() });
    const res = await refund({ authorization: `Bearer ${as.mint({ scope: "refund" })}`, "x-agent-custody-grant": grantHeader(grant) });
    expect(res.status).toBe(200);
    const arrival = arrivalOf(await receiptOf(res));
    expect(arrival).toMatchObject({ class: "verified", subject: "door-agent", grant: "verified" });
    expect(arrival.token).toBeUndefined();
    expect(origin.seen.at(-1)!.headers.authorization).toBeUndefined();
    expect(origin.seen.at(-1)!.headers["x-agent-custody-grant"]).toBeUndefined();
  });

  it("refuses a grant that names an id in the oauth: namespace", async () => {
    const now = Date.now();
    const grant = createDelegation(dfx.principalKey, { version: "0.1", principal: "oauth:user_456", agent: "door-agent", scopes: ["refund"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() });
    const res = await refund({ "x-agent-custody-grant": grantHeader(grant) });
    expect(res.status).toBe(403);
    expect(arrivalOf(await receiptOf(res))).toMatchObject({ class: "claimed", grant: "invalid", grantError: expect.stringMatching(/kept for the clients and subjects of access tokens/) });
  });

  it("with a scope prefix: openid names no route called openid, a token with no scope names none, and the unmatched route needs its own prefixed scope", async () => {
    const prefixed = await startDoor({
      oauth: { issuer: as.issuer, audience: AUDIENCE, scopePrefix: "tools:" },
      routes: [{ name: "catalogue", methods: ["GET"], path: "/catalogue/*" }, { name: "refund", methods: ["POST"], path: "/refunds" }, { name: "openid", path: "/openid" }],
    });
    try {
      const arrive = async (path: string, scope: string | undefined) => {
        const res = await fetch(`${prefixed.d.url}${path}`, { headers: { authorization: `Bearer ${as.mint({ scope, claims: { scope } })}` } });
        return arrivalOf(await receiptOf(res, prefixed.f.receiptsDir));
      };
      expect(await arrive("/openid", "openid")).toMatchObject({ route: "openid", token: "out-of-scope" });
      expect(await arrive("/openid", "tools:openid")).toMatchObject({ route: "openid", class: "verified", token: "verified" });
      expect(await arrive("/openid", undefined)).toMatchObject({ token: "out-of-scope" });
      expect(await arrive("/elsewhere", "openid other")).toMatchObject({ route: "other", token: "out-of-scope" });
      expect(await arrive("/elsewhere", "tools:other")).toMatchObject({ route: "other", class: "verified", token: "verified" });
    } finally {
      await prefixed.close();
    }
  });

  it("gives the metadata its own arrivals read, with no read of its own", async () => {
    const core = createDoorCore(loadDoorConfig(dfx.configFile), {}, "node");
    try {
      expect(core.accessTokens).toBeDefined();
      const res = await core.decide({ method: "GET", url: "/catalogue/item-3", headers: { authorization: `Bearer ${as.mint({ scope: "catalogue" })}` }, socket: { remoteAddress: "127.0.0.1" } }, randomUUID(), null);
      expect(res.arrival.token).toBe("verified");
      const reads = as.requests.length;
      expect(await core.accessTokens!.metadata()).toMatchObject({ ok: true, doc: { token_endpoint: `${as.issuer}/token` } });
      expect(as.requests.length).toBe(reads);
    } finally {
      core.close();
    }
  });

  it("fails closed when the authorisation server cannot be reached: the arrival is a claim", async () => {
    const gone = await startIssuer(AUDIENCE);
    const token = gone.mint({ scope: "refund" });
    await gone.close();
    const down = await startDoor({ oauth: { issuer: gone.issuer, audience: AUDIENCE } });
    try {
      const res = await refund({ authorization: `Bearer ${token}` }, down.d.url);
      expect(res.status).toBe(403);
      expect(arrivalOf(await receiptOf(res, down.f.receiptsDir))).toMatchObject({ class: "claimed", token: "unavailable", tokenError: expect.stringMatching(/cannot be used/) });
    } finally {
      await down.close();
    }
  });
});

describe("the oauth config", () => {
  it("names an https issuer, or http to a loopback address, and keeps its keys for at most an hour", () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-token-config-")));
    withConfig(fx.configFile, (c) => { c.oauth = { issuer: "http://as.example", audience: AUDIENCE }; });
    expect(() => loadConfig(fx.configFile)).toThrow(/oauth\.issuer: the issuer is an https URL, or http to a loopback address/);
    withConfig(fx.configFile, (c) => { c.oauth = { issuer: "https://as.example", audience: AUDIENCE, cacheSeconds: 3601 }; });
    expect(() => loadConfig(fx.configFile)).toThrow(/oauth\.cacheSeconds/);
    withConfig(fx.configFile, (c) => { c.oauth = { issuer: "https://as.example", audience: AUDIENCE }; });
    expect(loadConfig(fx.configFile).oauth).toEqual({ issuer: "https://as.example", audience: AUDIENCE, algorithms: ["RS256"], clockSkewSeconds: 60, timeoutMs: 3000, cacheSeconds: 300, scopePrefix: "" });
  });
});
