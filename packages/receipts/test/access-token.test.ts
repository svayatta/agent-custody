// An OAuth access token as the authority for a call, in place of a grant (RFC 9068 JWT access tokens). The gateway
// over HTTP and the door accept one from the authorisation server their config names: within its scopes and its
// window, never outside them, and never when the server's keys cannot be read. The receipt names the token's subject,
// client, and scopes as observed, since a reader cannot repeat the server's signature check, and never holds the token.
// The tokens come from a stand-in authorisation server on a loopback port with keys of its own.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { createAccessTokenVerifier, type AccessTokenOptions } from "../src/access-token.ts";
import { loadConfig, loadDoorConfig } from "../src/config.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { ARRIVAL_FACT, CLASS_HEADER, createDoorHost, RECEIPT_HEADER, serveDoor, type Arrival, type DoorHost, type RunningDoor } from "../src/door.ts";
import { createGatewayHost, RECEIPT_META_KEY, type GatewayHost } from "../src/gateway.ts";
import { serveHttp, type RunningHttpGateway } from "../src/gateway-http.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildDoorFixture, startOrigin, type DoorFixture, type Origin } from "../scripts/door-fixture.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";
import { startIssuer, type FixtureIssuer } from "../scripts/oauth-issuer.ts";

const AUDIENCE = "https://tools.example/mcp";
const seconds = () => Math.floor(Date.now() / 1000);
const statementOf = (bundle: ReceiptBundle) => JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement;
const readBundle = (dir: string, id: string) => JSON.parse(readFileSync(join(dir, `${id}.json`), "utf8")) as ReceiptBundle;
const withConfig = (file: string, edit: (c: Record<string, any>) => void) => {
  const c = JSON.parse(readFileSync(file, "utf8")) as Record<string, any>;
  edit(c);
  writeFileSync(file, JSON.stringify(c, null, 2));
};

describe("the token check", () => {
  let as: FixtureIssuer;
  beforeAll(async () => { as = await startIssuer(AUDIENCE); });
  afterAll(() => as.close());
  const options = (extra: Partial<AccessTokenOptions> = {}): AccessTokenOptions => ({ issuer: as.issuer, audience: AUDIENCE, algorithms: ["RS256"], clockSkewSeconds: 60, timeoutMs: 3000, cacheSeconds: 300, ...extra });

  it("admits a token that the issuer signed for this audience, and records its subject, client, scopes, and the signing key", async () => {
    const r = await createAccessTokenVerifier(options(), fetch).verify(as.mint({ scope: "customer.lookup stripe.refund" }));
    expect(r).toMatchObject({ ok: true, token: { issuer: as.issuer, subject: "user_456", clientId: "support-agent", scopes: ["customer.lookup", "stripe.refund"], audience: AUDIENCE, clockSkewSeconds: 60 } });
    expect(r.ok && r.token.keyid).toMatch(/^[0-9a-f]{64}$/);
    // within the clock skew a token is still in force; beyond it, not
    expect((await createAccessTokenVerifier(options(), fetch).verify(as.mint({ claims: { exp: seconds() - 30 } }))).ok).toBe(true);
  });

  it.each([
    ["for another audience", () => ({ claims: { aud: "https://other.example/mcp" } }), /audience does not include/],
    ["from another issuer", () => ({ claims: { iss: "https://as.other.example" } }), /issuer is not/],
    ["signed by a key that is not in the issuer's key set", () => ({ key: "stranger" as const }), /signature does not verify/],
    ["expired beyond the clock skew", () => ({ claims: { exp: seconds() - 61 } }), /has expired/],
    ["not valid before a time beyond the clock skew", () => ({ claims: { nbf: seconds() + 120 } }), /is not yet valid/],
    ["issued in the future", () => ({ claims: { iat: seconds() + 120 } }), /issued in the future/],
    ["unsigned, alg none", () => ({ header: { alg: "none" } }), /not a signed JWT/],
    ["signed with an algorithm that the config does not allow", () => ({ key: "ec" as const }), /algorithm is not one that this config allows \(RS256\)/],
    ["not typed at+jwt, as an ID token is", () => ({ header: { typ: "JWT" } }), /typ is not at\+jwt/],
    ["without a client", () => ({ claims: { client_id: undefined } }), /no client_id/],
  ])("refuses a token %s", async (_what, opts, error) => {
    const token = as.mint(opts());
    const r = await createAccessTokenVerifier(options(), fetch).verify(token);
    expect(r).toMatchObject({ ok: false, outcome: "invalid" });
    expect(!r.ok && r.error).toMatch(error);
    expect(!r.ok && r.error).not.toContain(token.split(".")[1]);
  });

  it("refuses alg none with a signature beside it, and admits ES256 when the config allows it", async () => {
    const [, claims, signature] = as.mint().split(".");
    const none = `${Buffer.from(JSON.stringify({ alg: "none", typ: "at+jwt" })).toString("base64url")}.${claims}.${signature}`;
    expect(await createAccessTokenVerifier(options({ algorithms: ["RS256", "ES256"] }), fetch).verify(none)).toMatchObject({ ok: false, error: expect.stringMatching(/alg none/) });
    expect((await createAccessTokenVerifier(options({ algorithms: ["RS256", "ES256"] }), fetch).verify(as.mint({ key: "ec" }))).ok).toBe(true);
  });

  it("fails closed: an issuer that does not answer, a closed port, and metadata that names another issuer are never an allow", async () => {
    as.down = true;
    try {
      expect(await createAccessTokenVerifier(options(), fetch).verify(as.mint())).toMatchObject({ ok: false, outcome: "unavailable", error: expect.stringMatching(/answered 503/) });
    } finally {
      as.down = false;
    }
    const gone = await startIssuer(AUDIENCE);
    const token = gone.mint();
    await gone.close();
    expect(await createAccessTokenVerifier(options({ issuer: gone.issuer }), fetch).verify(token)).toMatchObject({ ok: false, outcome: "unavailable" });
    // the same server under another name: its metadata names http://127.0.0.1:<port>, not the configured issuer
    const other = as.issuer.replace("127.0.0.1", "localhost");
    expect(await createAccessTokenVerifier(options({ issuer: other }), fetch).verify(as.mint({ claims: { iss: other } }))).toMatchObject({ ok: false, outcome: "unavailable", error: expect.stringMatching(/does not name the issuer/) });
  });

  it("reads the metadata and the key set once, and again only after cacheSeconds", async () => {
    let now = Date.now();
    const verifier = createAccessTokenVerifier(options({ cacheSeconds: 300 }), fetch, () => now);
    const before = as.requests.length;
    expect((await verifier.verify(as.mint())).ok).toBe(true);
    expect((await verifier.verify(as.mint())).ok).toBe(true);
    expect(as.requests.slice(before)).toEqual(["/.well-known/oauth-authorization-server", "/jwks"]);
    now += 301_000;
    as.down = true;
    try {
      // the cached keys are past their time: the next token needs them read again, and fails closed when they cannot be
      expect(await verifier.verify(as.mint())).toMatchObject({ ok: false, outcome: "unavailable" });
    } finally {
      as.down = false;
    }
  });
});

describe("an access token at the HTTP gateway", () => {
  let as: FixtureIssuer;
  let fx: Fixture;
  let host: GatewayHost;
  let running: RunningHttpGateway;
  const logs: string[] = [];
  const connect = async (token: string) => {
    const client = new Client({ name: "token-agent", version: "0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
    return client;
  };
  const keys = () => ({ issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [], upstreamKeys: [loadPublicKey(fx.upstreamPub)] });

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

  it("admits a token within its scopes: the receipt names the token's subject, client, and scopes as observed, holds no token, and verifies", async () => {
    const token = as.mint({ scope: "customer.lookup" });
    const client = await connect(token);
    try {
      expect((await client.listTools()).tools.map((t) => t.name)).toEqual(["customer.lookup"]);
      expect(running.sessions().map((s) => [s.agent, s.principal])).toEqual([["support-agent", "user_456"]]);
      const r = (await client.callTool({ name: "customer.lookup", arguments: { customer_id: "cust_123" } })) as CallToolResult;
      expect(r.isError).toBeFalsy();
      const id = String(r._meta?.[RECEIPT_META_KEY]);
      const bundle = readBundle(fx.receiptsDir, id);
      const v = verifyBundle(bundle, keys());
      expect(v.checks.filter((c) => !c.ok)).toEqual([]);
      expect(v.checks.map((c) => c.name)).toEqual(expect.arrayContaining(["access token binds principal and agent", "access token valid at receipt time", "executed tool within token scope"]));
      const p = statementOf(bundle).predicate;
      expect(p.principal).toEqual({ id: "user_456", provenance: "observed" });
      expect(p.agent).toEqual({ id: "support-agent", provenance: "observed" });
      expect(p.token).toMatchObject({ issuer: as.issuer, subject: "user_456", clientId: "support-agent", scopes: ["customer.lookup"], audience: AUDIENCE, provenance: "observed" });
      expect(p.delegation).toBeUndefined();
      for (const text of [readFileSync(join(fx.receiptsDir, `${id}.json`), "utf8"), readFileSync(fx.logFile, "utf8"), logs.join("\n")]) expect(text).not.toContain(token.split(".")[2]);
    } finally {
      await client.close();
    }
  });

  it("refuses a tool outside the token's scopes, and the refusal's receipt verifies", async () => {
    const client = await connect(as.mint({ scope: "customer.lookup" }));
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
    const error = await connect(token).then(() => null, (e: unknown) => String(e));
    expect(error).toMatch(/access token rejected: the access token has expired/);
    expect(error).not.toContain(token.split(".")[2]);
    expect(running.sessions()).toHaveLength(open);
  });

  it("closes a session whose token expires, and refuses the calls after the expiry with receipts that verify", async () => {
    // initialize by hand: the MCP client's own requests would race this one to the expired session
    const post = (headers: Record<string, string>, body: unknown) => fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers }, body: JSON.stringify(body) });
    const init = await post({ authorization: `Bearer ${as.mint({ scope: "customer.lookup" })}` }, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "late-agent", version: "0" } } });
    await init.text();
    const sid = init.headers.get("mcp-session-id")!;
    expect(running.sessions().map((s) => s.id)).toContain(sid);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(Date.now() + 3601_000);
      const res = await post({ "mcp-session-id": sid }, { jsonrpc: "2.0", id: 2, method: "tools/list" });
      expect(res.status).toBe(403);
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

  it("keeps the token record in clear under a capture rule, so the receipt still verifies", async () => {
    const file = join(fx.dir, "gateway-private.json");
    writeFileSync(file, readFileSync(fx.configFile));
    withConfig(file, (c) => { c.capture = { "*": { args: { mode: "digest" }, result: { mode: "digest" } } }; });
    const other = await createGatewayHost(loadConfig(file));
    try {
      const r = await (await other.openToken(as.mint({ scope: "customer.lookup" }))).handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
      const bundle = readBundle(fx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
      const p = statementOf(bundle).predicate;
      expect(p.capture?.withheld).toContainEqual(["request", "args", "$rest"]);
      expect(p.token).toMatchObject({ subject: "user_456", clientId: "support-agent", provenance: "observed" });
      expect(verifyBundle(bundle, keys()).checks.filter((c) => !c.ok)).toEqual([]);
    } finally {
      await other.close();
    }
  });

  it("fails closed when the authorisation server cannot be reached: no session opens", async () => {
    const gone = await startIssuer(AUDIENCE);
    const token = gone.mint();
    await gone.close();
    const file = join(fx.dir, "gateway-gone.json");
    writeFileSync(file, readFileSync(fx.configFile));
    withConfig(file, (c) => { c.oauth = { issuer: gone.issuer, audience: AUDIENCE }; });
    const other = await createGatewayHost(loadConfig(file));
    try {
      await expect(other.openToken(token)).rejects.toThrow(/access token rejected: the authorisation server .* cannot be used/);
    } finally {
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

  it("verifies an arrival whose token is in scope for its route, relays it without the token, and the receipt verifies", async () => {
    const token = as.mint({ scope: "refund" });
    const res = await refund({ authorization: `Bearer ${token}` });
    expect(res.status).toBe(200);
    expect(res.headers.get(CLASS_HEADER)).toBe("verified");
    expect(origin.seen.at(-1)!.headers.authorization).toBeUndefined();
    const bundle = await receiptOf(res);
    const v = verifyBundle(bundle, { issuerKeys: [loadPublicKey(dfx.doorPub)], principalKeys: [] });
    expect(v.checks.filter((c) => !c.ok)).toEqual([]);
    const p = statementOf(bundle).predicate;
    expect(p.principal).toEqual({ id: "user_456", provenance: "observed" });
    expect(p.agent).toEqual({ id: "support-agent", provenance: "observed" });
    expect(p.token).toMatchObject({ subject: "user_456", clientId: "support-agent", scopes: ["refund"], provenance: "observed" });
    expect(arrivalOf(bundle)).toMatchObject({ class: "verified", subject: "support-agent", grant: "absent", token: "verified" });
    expect(readFileSync(join(dfx.receiptsDir, `${p.receiptId}.json`), "utf8")).not.toContain(token.split(".")[2]);
  });

  it("a token out of scope for the route, or expired, is a claim: the refund is refused and the receipt verifies without a token", async () => {
    for (const [token, outcome] of [[as.mint({ scope: "api" }), "out-of-scope"], [as.mint({ scope: "refund", claims: { exp: seconds() - 120 } }), "invalid"]] as const) {
      const res = await refund({ authorization: `Bearer ${token}` });
      expect(res.status).toBe(403);
      expect(res.headers.get(CLASS_HEADER)).toBe("claimed");
      const bundle = await receiptOf(res);
      expect(arrivalOf(bundle)).toMatchObject({ class: "claimed", token: outcome });
      expect(statementOf(bundle).predicate.token).toBeUndefined();
      expect(statementOf(bundle).predicate.principal).toEqual({ id: null, provenance: "claimed" });
      expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(dfx.doorPub)], principalKeys: [] }).ok).toBe(true);
    }
  });

  it("fails closed when the authorisation server cannot be reached: the arrival is a claim", async () => {
    const gone = await startIssuer(AUDIENCE);
    const token = gone.mint({ scope: "refund" });
    await gone.close();
    const ofx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-gone-")), origin.url, { oauth: { issuer: gone.issuer, audience: AUDIENCE } });
    const other = await createDoorHost(loadDoorConfig(ofx.configFile));
    const running = await serveDoor(other, { port: 0, log: () => {} });
    try {
      const res = await refund({ authorization: `Bearer ${token}` }, running.url);
      expect(res.status).toBe(403);
      expect(arrivalOf(await receiptOf(res, ofx.receiptsDir))).toMatchObject({ class: "claimed", token: "unavailable", tokenError: expect.stringMatching(/cannot be used/) });
    } finally {
      await running.close();
      await other.close();
    }
  });
});

describe("the oauth config", () => {
  it("names an https issuer, or http to a loopback address", () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-token-config-")));
    withConfig(fx.configFile, (c) => { c.oauth = { issuer: "http://as.example", audience: AUDIENCE }; });
    expect(() => loadConfig(fx.configFile)).toThrow(/oauth\.issuer: the issuer is an https URL, or http to a loopback address/);
    withConfig(fx.configFile, (c) => { c.oauth = { issuer: "https://as.example", audience: AUDIENCE }; });
    expect(loadConfig(fx.configFile).oauth).toEqual({ issuer: "https://as.example", audience: AUDIENCE, algorithms: ["RS256"], clockSkewSeconds: 60, timeoutMs: 3000, cacheSeconds: 300 });
  });
});
