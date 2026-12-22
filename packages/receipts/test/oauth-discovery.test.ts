// A client that holds only a client id and secret must find its own way to a token: the gateway's 401 names the
// protected resource metadata (RFC 9728), the metadata names the authorisation server, and the server issues a token
// for the resource. The door gives the same challenge on a refusal that a token could change. Without `oauth`, nothing
// changes: a refusal stays 403 with no challenge, and nothing is served at the metadata's path. The authorisation
// server is a stand-in on a loopback port with keys of its own.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import express from "express";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ClientCredentialsProvider } from "@modelcontextprotocol/sdk/client/auth-extensions.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { bearerChallenge, resourceMetadata } from "../src/access-token.ts";
import { loadConfig, loadDoorConfig } from "../src/config.ts";
import { generateKeyPair, loadPublicKey } from "../src/crypto.ts";
import { createDelegation } from "../src/delegation.ts";
import { door as inProcessDoor } from "../src/door-app.ts";
import { CLASS_HEADER, ORIGINAL_METHOD_HEADER, ORIGINAL_URI_HEADER, RECEIPT_HEADER, createDoorHost, serveDoor, type DoorHost, type RunningDoor } from "../src/door.ts";
import { createGatewayHost, RECEIPT_META_KEY, type GatewayHost } from "../src/gateway.ts";
import { GRANT_HEADER, grantHeader, serveHttp, type RunningHttpGateway } from "../src/gateway-http.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildDoorFixture, startOrigin, type DoorFixture, type Origin } from "../scripts/door-fixture.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";
import { startIssuer, type FixtureIssuer } from "../scripts/oauth-issuer.ts";

const seconds = () => Math.floor(Date.now() / 1000);
const statementOf = (bundle: ReceiptBundle) => JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement;
const readBundle = (dir: string, id: string) => JSON.parse(readFileSync(join(dir, `${id}.json`), "utf8")) as ReceiptBundle;
const withConfig = (file: string, edit: (c: Record<string, any>) => void) => {
  const c = JSON.parse(readFileSync(file, "utf8")) as Record<string, any>;
  edit(c);
  writeFileSync(file, JSON.stringify(c, null, 2));
};
const freePort = () => new Promise<number>((resolve) => {
  const s = createServer().listen(0, "127.0.0.1", () => {
    const p = (s.address() as AddressInfo).port;
    s.close(() => resolve(p));
  });
});
const initialize = (url: string, headers: Record<string, string> = {}) =>
  fetch(url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "probe", version: "0" } } }) });
const strangerGrant = (scopes: string[]) => grantHeader(createDelegation(generateKeyPair(), { version: "0.1", principal: "user_456", agent: "stranger", scopes, issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString() }));

describe("an MCP client at a gateway with oauth", () => {
  let as: FixtureIssuer;
  let fx: Fixture;
  let host: GatewayHost;
  let running: RunningHttpGateway;
  let resource = "";
  let metadataUrl = "";
  const keys = () => ({ issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [], upstreamKeys: [loadPublicKey(fx.upstreamPub)] });

  beforeAll(async () => {
    // the resource is the gateway's own address: the client checks the metadata it is sent against the server it asked
    const port = await freePort();
    resource = `http://127.0.0.1:${port}/mcp`;
    metadataUrl = `http://127.0.0.1:${port}/.well-known/oauth-protected-resource/mcp`;
    as = await startIssuer(resource);
    fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-oauth-discovery-")));
    withConfig(fx.configFile, (c) => { c.oauth = { issuer: as.issuer, audience: resource, scopePrefix: "tools:" }; });
    host = await createGatewayHost(loadConfig(fx.configFile));
    running = await serveHttp(host, { port, idleMs: 60_000, log: () => {} });
  }, 60_000);
  afterAll(async () => {
    await running?.close();
    await host?.close();
    await as?.close();
  });

  it("sends a client with no credential to the authorisation server: the 401 names the metadata, the metadata the server, the server issues a token for the resource, and the call in scope is admitted with a receipt that verifies", async () => {
    const seen: { method: string; url: string; status: number; challenge: string | null }[] = [];
    const recording: typeof fetch = async (input, init) => {
      const res = await fetch(input, init);
      seen.push({ method: init?.method ?? "GET", url: input instanceof Request ? input.url : String(input), status: res.status, challenge: res.headers.get("www-authenticate") });
      return res;
    };
    const client = new Client({ name: "client-credentials-agent", version: "0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(running.url), { authProvider: new ClientCredentialsProvider({ clientId: as.client.id, clientSecret: as.client.secret, scope: "tools:customer.lookup" }), fetch: recording }));
    try {
      expect(seen.slice(0, 5).map((s) => [s.method, s.url, s.status])).toEqual([
        ["POST", resource, 401],
        ["GET", metadataUrl, 200],
        ["GET", `${as.issuer}/.well-known/oauth-authorization-server`, 200],
        ["POST", `${as.issuer}/token`, 200],
        ["POST", resource, 200],
      ]);
      expect(seen[0]!.challenge).toBe(`Bearer resource_metadata="${metadataUrl}"`);
      expect((await client.listTools()).tools.map((t) => t.name)).toEqual(["customer.lookup"]);
      const r = (await client.callTool({ name: "customer.lookup", arguments: { customer_id: "cust_123" } })) as CallToolResult;
      expect(r.isError).toBeFalsy();
      const bundle = readBundle(fx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
      expect(verifyBundle(bundle, keys()).checks.filter((c) => !c.ok)).toEqual([]);
      const p = statementOf(bundle).predicate;
      expect(p.execution.status).toBe("executed");
      // the token the client fetched is from the server the metadata named, for the resource it named
      expect(p.token).toMatchObject({ issuer: as.issuer, audience: resource, scopes: ["tools:customer.lookup"], provenance: "observed" });
    } finally {
      await client.close();
    }
  });

  it("answers a request with a body that is not JSON, or one over the limit, by its credential first: 401 with the challenge for none, invalid_token for a token that fails", async () => {
    const send = (body: string, headers: Record<string, string> = {}) => fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers }, body });
    const tooMany = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { pad: new Array(100_001).fill(0) } });
    for (const body of ["not json", tooMany]) {
      const none = await send(body);
      expect(none.status).toBe(401);
      expect(none.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${metadataUrl}"`);
      const expired = await send(body, { authorization: `Bearer ${as.mint({ claims: { exp: seconds() - 120 } })}` });
      expect(expired.status).toBe(401);
      expect(expired.headers.get("www-authenticate")).toBe(`Bearer error="invalid_token", resource_metadata="${metadataUrl}"`);
    }
  });

  it("a session takes a refreshed token of its own client and subject, as an MCP client sends, and refuses the token of another", async () => {
    const opened = await initialize(running.url, { authorization: `Bearer ${as.mint()}` });
    expect(opened.status).toBe(200);
    await opened.text();
    const list = async (token: string) => {
      const res = await fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-session-id": opened.headers.get("mcp-session-id")!, authorization: `Bearer ${token}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) });
      await res.text();
      return res;
    };
    expect((await list(as.mint({ claims: { jti: "refreshed" } }))).status).toBe(200);
    expect((await list(as.mint({ claims: { sub: "someone-else" } }))).status).toBe(403);
    expect((await list(as.mint({ claims: { client_id: "another-client" } }))).status).toBe(403);
    // a token that fails its check is challenged, so that the client fetches another
    const failed = await list(as.mint({ claims: { exp: seconds() - 3_600 } }));
    expect(failed.status).toBe(401);
    expect(failed.headers.get("www-authenticate")).toContain("invalid_token");
    expect((await list(as.mint({ claims: { jti: "refreshed" } }))).status).toBe(200);
  });

  it("closes the session of an access token whose request is refused for its body: its token is gone", async () => {
    const opened: { accessToken(): string }[] = [];
    const real = host.openToken.bind(host);
    const spy = vi.spyOn(host, "openToken").mockImplementation(async (token) => {
      const g = await real(token);
      opened.push(g);
      return g;
    });
    try {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "x", version: "0" }, pad: new Array(1_001).fill(0) } });
      const res = await fetch(running.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${as.mint()}` }, body });
      expect(res.status).toBe(413);
      expect(opened).toHaveLength(1);
      expect(() => opened[0]!.accessToken()).toThrow();
    } finally {
      spy.mockRestore();
    }
  });

  it("serves the metadata at the path RFC 9728 makes from the resource: the resource, the authorisation server, and the scope that names each of the gateway's tools", async () => {
    const res = await fetch(metadataUrl);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/json");
    const doc = (await res.json()) as { scopes_supported: string[] };
    expect({ ...doc, scopes_supported: [...doc.scopes_supported].sort() }).toEqual({ resource, authorization_servers: [as.issuer], scopes_supported: ["tools:customer.lookup", "tools:stripe.payout", "tools:stripe.refund"] });
    // the metadata is read, never written to
    expect((await fetch(metadataUrl, { method: "POST" })).status).toBe(404);
  });

  it("challenges a token from its issuer that fails its check with invalid_token, and keeps a plain 403 for a grant that fails and for a token from anywhere else", async () => {
    const expired = await initialize(running.url, { authorization: `Bearer ${as.mint({ claims: { exp: seconds() - 120 } })}` });
    expect(expired.status).toBe(401);
    expect(expired.headers.get("www-authenticate")).toBe(`Bearer error="invalid_token", resource_metadata="${metadataUrl}"`);
    expect(await expired.json()).toMatchObject({ error: { message: expect.stringMatching(/^access token rejected: the access token has expired/) } });
    // a grant is no OAuth credential: a client told to fetch a token would not mend it
    const stranger = await initialize(running.url, { authorization: `Bearer ${strangerGrant(["customer.lookup"])}` });
    expect(stranger.status).toBe(403);
    expect(stranger.headers.get("www-authenticate")).toBeNull();
    expect(await stranger.json()).toMatchObject({ error: { message: expect.stringMatching(/^delegation grant rejected/) } });
    // nor is a token that this gateway's authorisation server did not issue, or a value with a dot that is no JWT
    const other = await startIssuer(resource);
    try {
      for (const value of [other.mint(), "not.a-jwt"]) {
        const res = await initialize(running.url, { authorization: `Bearer ${value}` });
        expect(res.status, value).toBe(403);
        expect(res.headers.get("www-authenticate")).toBeNull();
        expect(await res.json()).toMatchObject({ error: { message: expect.stringMatching(/^access token rejected: /) } });
      }
    } finally {
      await other.close();
    }
  });

  it("challenges only a request that sent no credential: a cut grant, a grant header that is not one, an opaque Bearer, and Basic are a 403 that says what is needed", async () => {
    const bare = await initialize(running.url);
    expect(bare.status).toBe(401);
    expect(bare.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${metadataUrl}"`);
    const grant = grantHeader(JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")));
    for (const headers of [{ authorization: `Bearer ${grant.slice(0, 40)}` }, { [GRANT_HEADER]: "!!not-base64url" }, { authorization: "Bearer opaque123" }, { authorization: "Basic dTpw" }] as Record<string, string>[]) {
      const res = await initialize(running.url, headers);
      expect(res.status, JSON.stringify(headers)).toBe(403);
      expect(res.headers.get("www-authenticate")).toBeNull();
      expect(await res.json()).toMatchObject({ error: { message: expect.stringMatching(/^a grant is required: /) } });
    }
  });

  it("serves the metadata on GET at its own path only: a query string is ignored, and HEAD, a trailing slash, an encoded slash, and other methods are not found", async () => {
    expect(await (await fetch(`${metadataUrl}?v=1`)).json()).toMatchObject({ resource });
    const base = new URL(running.url).origin;
    for (const [method, target] of [["HEAD", "/.well-known/oauth-protected-resource/mcp"], ["GET", "/.well-known/oauth-protected-resource/mcp/"], ["GET", "/.well-known/oauth-protected-resource%2Fmcp"], ["GET", "/.well-known/oauth-protected-resource"], ["OPTIONS", "/.well-known/oauth-protected-resource/mcp"], ["DELETE", "/.well-known/oauth-protected-resource/mcp"]] as const) {
      const res = await fetch(`${base}${target}`, { method });
      expect(res.status, `${method} ${target}`).toBe(404);
    }
  });

  it("checks the Host of a request for the metadata, against DNS rebinding, and not its Origin: a page on another origin may read it", async () => {
    // fetch cannot set the Host
    const get = (url: string, headers: Record<string, string>) =>
      new Promise<{ status: number; text: string }>((resolve, reject) => {
        const u = new URL(url);
        const req = httpRequest({ host: u.hostname, port: u.port, path: u.pathname, headers }, (res) => {
          let text = "";
          res.on("data", (chunk) => (text += chunk));
          res.on("end", () => resolve({ status: res.statusCode!, text }));
        });
        req.on("error", reject);
        req.end();
      });
    const port = new URL(metadataUrl).port;
    for (const name of ["evil.example", `evil.example:${port}`, "localhost"]) {
      const refused = await get(metadataUrl, { host: name });
      expect(refused.status, name).toBe(403);
      expect(JSON.parse(refused.text)).toEqual({ error: expect.stringMatching(/^the Host \S+ is not a name of this gateway/) });
    }
    for (const name of [`127.0.0.1:${port}`, `localhost:${port}`]) expect((await get(metadataUrl, { host: name })).status, name).toBe(200);
    const page = await get(metadataUrl, { origin: "https://app.example.com" });
    expect(page.status).toBe(200);
    expect(JSON.parse(page.text)).toMatchObject({ resource });
    // while the same Origin may not use the gateway itself
    expect((await get(running.url, { origin: "https://app.example.com" })).status).toBe(403);
  });

  it("keeps a plain 403 when the authorisation server cannot be read: another token would fail the same way", async () => {
    const gone = await startIssuer("https://tools.example/mcp");
    const token = gone.mint();
    await gone.close();
    const file = join(fx.dir, "gateway-gone.json");
    writeFileSync(file, readFileSync(fx.configFile));
    withConfig(file, (c) => { c.oauth = { issuer: gone.issuer, audience: "https://tools.example/mcp" }; });
    const other = await createGatewayHost(loadConfig(file));
    const served = await serveHttp(other, { port: 0, log: () => {} });
    try {
      const res = await initialize(served.url, { authorization: `Bearer ${token}` });
      expect(res.status).toBe(403);
      expect(res.headers.get("www-authenticate")).toBeNull();
      expect(await res.json()).toMatchObject({ error: { message: expect.stringMatching(/^access token rejected: the authorisation server .* cannot be used/) } });
    } finally {
      await served.close();
      await other.close();
    }
  }, 60_000);

  it("keeps a client that presents a grant working as before", async () => {
    const grant = JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8"));
    const client = new Client({ name: "grant-agent", version: "0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: `Bearer ${grantHeader(grant)}` } } }));
    try {
      expect((await client.listTools()).tools.map((t) => t.name).sort()).toEqual(["customer.lookup", "stripe.refund"]);
    } finally {
      await client.close();
    }
  });
});

describe("a gateway without oauth", () => {
  it("answers as before: a first request with no credential is a 403 with no challenge, nothing is served at the metadata's path, and a client that could fetch a token is not sent anywhere", async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-no-oauth-")));
    const host = await createGatewayHost(loadConfig(fx.configFile));
    const running = await serveHttp(host, { port: 0, log: () => {} });
    try {
      const bare = await initialize(running.url);
      expect(bare.status).toBe(403);
      expect(bare.headers.get("www-authenticate")).toBeNull();
      expect(await bare.json()).toMatchObject({ error: { message: `a grant is required: send the delegation envelope as base64url in Authorization: Bearer or ${GRANT_HEADER}` } });
      const metadata = await fetch(new URL("/.well-known/oauth-protected-resource/mcp", running.url));
      expect(metadata.status).toBe(404);
      expect(await metadata.json()).toEqual({ error: "not found" });
      const seen: string[] = [];
      const client = new Client({ name: "client-credentials-agent", version: "0" });
      const transport = new StreamableHTTPClientTransport(new URL(running.url), { authProvider: new ClientCredentialsProvider({ clientId: "support-agent", clientSecret: "not-sent", scope: "customer.lookup" }), fetch: async (input, init) => { seen.push(`${init?.method ?? "GET"} ${String(input)}`); return fetch(input, init); } });
      await expect(client.connect(transport)).rejects.toThrow(/a grant is required/);
      expect(seen).toEqual([`POST ${running.url}`]);
    } finally {
      await running.close();
      await host.close();
    }
  }, 60_000);
});

describe("a door with oauth", () => {
  // an audience that is not a URL, as Entra gives one: the metadata names the resource the config gives instead
  const AUDIENCE = "api://shop-door";
  const RESOURCE = "https://shop.example";
  const METADATA = "https://shop.example/.well-known/oauth-protected-resource";
  let as: FixtureIssuer;
  let origin: Origin;
  let dfx: DoorFixture;
  let host: DoorHost;
  let running: RunningDoor;
  const oauth = () => ({ issuer: as.issuer, audience: AUDIENCE, resource: RESOURCE });
  const refund = (headers: Record<string, string>, amount = 1000, url = running.url) => fetch(`${url}/refunds`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify({ order: "o_1", amount }) });
  const verified = (res: Response, fixture: DoorFixture = dfx) => verifyBundle(readBundle(fixture.receiptsDir, res.headers.get(RECEIPT_HEADER)!), { issuerKeys: [loadPublicKey(fixture.doorPub)], principalKeys: [] }).ok;

  beforeAll(async () => {
    as = await startIssuer(AUDIENCE);
    origin = await startOrigin();
    dfx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-discovery-")), origin.url, { oauth: oauth() });
    host = await createDoorHost(loadDoorConfig(dfx.configFile));
    running = await serveDoor(host, { port: 0, log: () => {} });
  });
  afterAll(async () => {
    await running?.close();
    await host?.close();
    await origin?.close();
    await as?.close();
  });

  it("serves the metadata of the resource it is given, with its routes as scopes, without deciding, receipting, or relaying it", async () => {
    const reached = origin.seen.length;
    const res = await fetch(`${running.url}/.well-known/oauth-protected-resource`);
    expect(res.status).toBe(200);
    expect(res.headers.get(RECEIPT_HEADER)).toBeNull();
    expect(await res.json()).toEqual({ resource: RESOURCE, authorization_servers: [as.issuer], scopes_supported: ["catalogue", "refund", "api", "other"] });
    expect(origin.seen).toHaveLength(reached);
  });

  it("challenges a refusal that a token could change: 401 for nothing presented and for a token that failed its check, 403 insufficient_scope for a token without the route", async () => {
    const none = await refund({});
    expect(none.status).toBe(401);
    expect(none.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${METADATA}"`);
    expect(none.headers.get(CLASS_HEADER)).toBe("unknown");
    // the body is the refusal it always was
    expect(await none.json()).toMatchObject({ error: "refused by the door's policy", receipt: none.headers.get(RECEIPT_HEADER) });
    expect(verified(none)).toBe(true);
    const expired = await refund({ authorization: `Bearer ${as.mint({ scope: "refund", claims: { exp: seconds() - 120 } })}` });
    expect(expired.status).toBe(401);
    expect(expired.headers.get("www-authenticate")).toBe(`Bearer error="invalid_token", resource_metadata="${METADATA}"`);
    expect(verified(expired)).toBe(true);
    const narrow = await refund({ authorization: `Bearer ${as.mint({ scope: "api" })}` });
    expect(narrow.status).toBe(403);
    expect(narrow.headers.get("www-authenticate")).toBe(`Bearer error="insufficient_scope", scope="refund", resource_metadata="${METADATA}"`);
    expect(verified(narrow)).toBe(true);
    // the token's aud names the audience, not the resource, and it is admitted
    const admitted = await refund({ authorization: `Bearer ${as.mint({ scope: "refund" })}` });
    expect(admitted.status).toBe(200);
    expect(admitted.headers.get(CLASS_HEADER)).toBe("verified");
  });

  it("keeps a plain 403 for a refusal no token would change: a policy that says no to a verified token, a grant out of scope, and a public route is not challenged at all", async () => {
    // over the £50 the policy allows: a new token would be refused the same way
    const over = await refund({ authorization: `Bearer ${as.mint({ scope: "refund" })}` }, 9000);
    expect(over.status).toBe(403);
    expect(over.headers.get("www-authenticate")).toBeNull();
    const grant = grantHeader(createDelegation(dfx.principalKey, { version: "0.1", principal: "shop-owner", agent: "buyer-bot", scopes: ["api"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString() }));
    const outOfScope = await refund({ [GRANT_HEADER]: grant });
    expect(outOfScope.status).toBe(403);
    expect(outOfScope.headers.get("www-authenticate")).toBeNull();
    const catalogue = await fetch(`${running.url}/catalogue/shoes`);
    expect(catalogue.status).toBe(200);
    expect(catalogue.headers.get("www-authenticate")).toBeNull();
  });

  it("challenges only an arrival that sent no credential: a cut grant, a grant header that is not one, an opaque or Basic Authorization, and another issuer's JWT keep a plain 403, and a declared name is no credential", async () => {
    const grant = grantHeader(createDelegation(dfx.principalKey, { version: "0.1", principal: "shop-owner", agent: "buyer-bot", scopes: ["refund"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString() }));
    const other = await startIssuer(AUDIENCE);
    try {
      for (const headers of [{ authorization: `Bearer ${grant.slice(0, 40)}` }, { [GRANT_HEADER]: "!!not-base64url" }, { authorization: "Bearer app-session-123" }, { authorization: "Basic dTpw" }, { authorization: `Bearer ${other.mint({ scope: "refund" })}` }] as Record<string, string>[]) {
        const res = await refund(headers);
        expect(res.status, JSON.stringify(headers)).toBe(403);
        expect(res.headers.get("www-authenticate")).toBeNull();
        expect(verified(res)).toBe(true);
      }
    } finally {
      await other.close();
    }
    const declared = await refund({ "x-agent-custody-agent": "buyer-bot" });
    expect(declared.status).toBe(401);
    expect(declared.headers.get(CLASS_HEADER)).toBe("claimed");
    expect(declared.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${METADATA}"`);
  });

  it("keeps a plain 403 when the authorisation server cannot be read", async () => {
    const gone = await startIssuer(AUDIENCE);
    const token = gone.mint({ scope: "refund" });
    await gone.close();
    const ofx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-discovery-gone-")), origin.url, { oauth: { issuer: gone.issuer, audience: AUDIENCE, resource: RESOURCE } });
    const other = await createDoorHost(loadDoorConfig(ofx.configFile));
    const served = await serveDoor(other, { port: 0, log: () => {} });
    try {
      const res = await refund({ authorization: `Bearer ${token}` }, 1000, served.url);
      expect(res.status).toBe(403);
      expect(res.headers.get("www-authenticate")).toBeNull();
      expect(await res.json()).toMatchObject({ error: "refused by the door's policy" });
    } finally {
      await served.close();
      await other.close();
    }
  });

  it("answers an authz check the same way, for nginx or Envoy to pass on, and serves the metadata to the proxy that routes it there; a scope prefix names every scope", async () => {
    const afx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-discovery-authz-")), "http://unused.invalid", { authz: true, trustProxy: true, oauth: { ...oauth(), scopePrefix: "shop:" } });
    const ahost = await createDoorHost(loadDoorConfig(afx.configFile));
    const served = await serveDoor(ahost, { port: 0, log: () => {} });
    const checkOf = (headers: Record<string, string> = {}) => fetch(`${served.url}/_custody`, { headers: { [ORIGINAL_METHOD_HEADER]: "GET", [ORIGINAL_URI_HEADER]: "/api/orders", ...headers } });
    try {
      const none = await checkOf();
      expect(none.status).toBe(401);
      expect(none.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${METADATA}"`);
      const narrow = await checkOf({ authorization: `Bearer ${as.mint({ scope: "shop:catalogue" })}` });
      expect(narrow.status).toBe(403);
      expect(narrow.headers.get("www-authenticate")).toBe(`Bearer error="insufficient_scope", scope="shop:api", resource_metadata="${METADATA}"`);
      expect(await (await fetch(`${served.url}/.well-known/oauth-protected-resource`)).json()).toEqual({ resource: RESOURCE, authorization_servers: [as.issuer], scopes_supported: ["shop:catalogue", "shop:refund", "shop:api", "shop:other"] });
    } finally {
      await served.close();
      await ahost.close();
    }
  });

  it("in authz mode, decides a check wherever the proxy sends it: at the door's status, its form script, or its metadata, a check gets a decision and a receipt, never the document", async () => {
    process.env.DOOR_DISCOVERY_TEST_TURNSTILE = "test-secret";
    const afx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-discovery-checks-")), "http://unused.invalid", { authz: true, trustProxy: true, oauth: oauth(), challenge: { provider: "turnstile", siteKey: "site-1", secretEnv: "DOOR_DISCOVERY_TEST_TURNSTILE", hostnames: ["shop.example"] } });
    const ahost = await createDoorHost(loadDoorConfig(afx.configFile));
    const served = await serveDoor(ahost, { port: 0, log: () => {} });
    try {
      // the documents are still served to a request that is not a check
      expect((await fetch(`${served.url}/.well-known/agent-custody-door/form.js`)).status).toBe(200);
      for (const at of ["/.well-known/agent-custody-door", "/.well-known/agent-custody-door/form.js", "/.well-known/oauth-protected-resource"]) {
        const res = await fetch(`${served.url}${at}`, { headers: { [ORIGINAL_METHOD_HEADER]: "POST", [ORIGINAL_URI_HEADER]: "/refunds" } });
        expect(res.status, at).toBe(401);
        expect(res.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${METADATA}"`);
        expect(await res.json()).toMatchObject({ error: "refused by the door's policy", receipt: res.headers.get(RECEIPT_HEADER) });
        expect(verified(res, afx)).toBe(true);
      }
    } finally {
      await served.close();
      await ahost.close();
      delete process.env.DOOR_DISCOVERY_TEST_TURNSTILE;
    }
  });

  it("with a resource that has a path, serves the metadata on GET at that path only: a query string is ignored, and the bare well-known path, HEAD, a trailing slash, an encoded slash, POST, and a request that names an original request are arrivals that the door decides", async () => {
    const pfx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-discovery-path-")), origin.url, { oauth: { ...oauth(), resource: `${RESOURCE}/shop` } });
    const phost = await createDoorHost(loadDoorConfig(pfx.configFile));
    const served = await serveDoor(phost, { port: 0, log: () => {} });
    try {
      for (const target of ["/.well-known/oauth-protected-resource/shop", "/.well-known/oauth-protected-resource/shop?v=1"]) {
        const res = await fetch(`${served.url}${target}`);
        expect(res.headers.get(RECEIPT_HEADER), target).toBeNull();
        expect(await res.json()).toEqual({ resource: `${RESOURCE}/shop`, authorization_servers: [as.issuer], scopes_supported: ["catalogue", "refund", "api", "other"] });
      }
      const reached = origin.seen.length;
      for (const [method, target] of [["GET", "/.well-known/oauth-protected-resource"], ["HEAD", "/.well-known/oauth-protected-resource/shop"], ["GET", "/.well-known/oauth-protected-resource/shop/"], ["GET", "/.well-known/oauth-protected-resource%2Fshop"], ["POST", "/.well-known/oauth-protected-resource/shop"]] as const) {
        const res = await fetch(`${served.url}${target}`, { method });
        expect(res.status, `${method} ${target}`).toBe(401);
        expect(res.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${RESOURCE}/.well-known/oauth-protected-resource/shop"`);
        expect(verified(res, pfx)).toBe(true);
      }
      const named = await fetch(`${served.url}/.well-known/oauth-protected-resource/shop`, { headers: { [ORIGINAL_URI_HEADER]: "/.well-known/oauth-protected-resource/shop" } });
      expect(named.status).toBe(401);
      expect(verified(named, pfx)).toBe(true);
      expect(origin.seen).toHaveLength(reached);
    } finally {
      await served.close();
      await phost.close();
    }
  });

  it("in-process: the middleware serves the metadata and gives the same challenge, and a route handler's site has the metadata from the door", async () => {
    const pfx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-discovery-app-")), "http://unused.invalid", { origin: undefined, oauth: oauth() });
    const guard = inProcessDoor(pfx.configFile, { autoFlush: false });
    const app = express();
    app.use(guard);
    app.post("/refunds", (_req, res) => { res.json({ refunded: true }); });
    let server: Server | undefined;
    try {
      await new Promise<void>((r) => { server = app.listen(0, "127.0.0.1", () => r()); });
      const base = `http://127.0.0.1:${(server!.address() as AddressInfo).port}`;
      expect(await (await fetch(`${base}/.well-known/oauth-protected-resource`)).json()).toEqual({ resource: RESOURCE, authorization_servers: [as.issuer], scopes_supported: ["catalogue", "refund", "api", "other"] });
      const res = await refund({}, 1000, base);
      expect(res.status).toBe(401);
      expect(res.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${METADATA}"`);
      // a Next.js site serves the metadata from a route of its own, and its wrapped handlers give the challenge
      expect(guard.resourceMetadata()).toEqual({ url: METADATA, path: "/.well-known/oauth-protected-resource", metadata: { resource: RESOURCE, authorization_servers: [as.issuer], scopes_supported: ["catalogue", "refund", "api", "other"] } });
      const POST = guard.route(async () => Response.json({ refunded: true }));
      const wrapped = await POST(new Request(`${RESOURCE}/refunds`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ order: "o_1", amount: 1000 }) }));
      expect(wrapped.status).toBe(401);
      expect(wrapped.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${METADATA}"`);
    } finally {
      await new Promise<void>((r) => (server ? server.close(() => r()) : r()));
      guard.close();
    }
  });
});

describe("a door without oauth", () => {
  it("answers as before: a refusal is a 403 with no challenge, and the metadata's path is an arrival like any other", async () => {
    const origin = await startOrigin();
    const dfx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-no-oauth-")), origin.url);
    const host = await createDoorHost(loadDoorConfig(dfx.configFile));
    const running = await serveDoor(host, { port: 0, log: () => {} });
    try {
      const res = await fetch(`${running.url}/refunds`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ order: "o_1", amount: 1000 }) });
      expect(res.status).toBe(403);
      expect(res.headers.get("www-authenticate")).toBeNull();
      const metadata = await fetch(`${running.url}/.well-known/oauth-protected-resource`);
      expect(metadata.status).toBe(403);
      expect(metadata.headers.get("www-authenticate")).toBeNull();
      expect(metadata.headers.get(RECEIPT_HEADER)).not.toBeNull();
    } finally {
      await running.close();
      await host.close();
      await origin.close();
    }
  });
});

describe("the oauth resource", () => {
  it("is a URL that can name a protected resource; an audience that is one is the default, and an audience that is not one needs it", () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-oauth-resource-")));
    for (const audience of ["api://tools", "https://Tools.example/mcp"]) {
      withConfig(fx.configFile, (c) => { c.oauth = { issuer: "https://as.example", audience }; });
      expect(() => loadConfig(fx.configFile), audience).toThrow(/oauth\.resource: the audience is not an https URL, or http to a loopback address, with no credentials, query, or fragment, in normal form, so it cannot name the resource in its metadata: set resource/);
    }
    // a resource the metadata could name differently from the one its address is made from: an empty query or fragment,
    // a host in capitals, a default port, dot segments, or a backslash, which a URL parser reads as a slash
    for (const resource of ["http://tools.example/mcp", "https://tools.example/mcp#top", "https://tools.example/mcp?tenant=a", "https://tools.example/mcp#", "https://tools.example/mcp?", "https://Tools.example/mcp", "https://tools.example:443/mcp", "https://tools.example/a/../mcp", "https://tools.example/a\\mcp", "https://user:secret@tools.example/mcp", "tools.example/mcp"]) {
      withConfig(fx.configFile, (c) => { c.oauth = { issuer: "https://as.example", audience: "api://tools", resource }; });
      expect(() => loadConfig(fx.configFile), resource).toThrow(/oauth\.resource: the resource is an https URL, or http to a loopback address, with no credentials, query, or fragment, in normal form/);
    }
    // and the metadata of one that is accepted names it as it is served: a resource with no path may leave out its slash
    for (const [resource, url] of [["https://x.example", "https://x.example/.well-known/oauth-protected-resource"], ["https://x.example/", "https://x.example/.well-known/oauth-protected-resource"], ["https://x.example/mcp", "https://x.example/.well-known/oauth-protected-resource/mcp"]] as const) {
      withConfig(fx.configFile, (c) => { c.oauth = { issuer: "https://as.example", audience: "api://tools", resource }; });
      const oauth = loadConfig(fx.configFile).oauth!;
      expect(resourceMetadata(oauth, []), resource).toMatchObject({ url, metadata: { resource } });
    }
    withConfig(fx.configFile, (c) => { c.oauth = { issuer: "https://as.example", audience: "api://tools", resource: "https://tools.example/mcp" }; });
    expect(loadConfig(fx.configFile).oauth).toMatchObject({ audience: "api://tools", resource: "https://tools.example/mcp" });
    withConfig(fx.configFile, (c) => { c.oauth = { issuer: "https://as.example", audience: "http://127.0.0.1:8790/mcp" }; });
    expect(loadConfig(fx.configFile).oauth?.resource).toBeUndefined();
    const dfx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-oauth-resource-door-")), "http://unused.invalid", { oauth: { issuer: "https://as.example", audience: "api://shop" } });
    expect(() => loadDoorConfig(dfx.configFile)).toThrow(/oauth\.resource: the audience is not an https URL/);
  });
});

describe("the challenge header", () => {
  it("quotes the metadata URL as RFC 9110 asks, and names only a scope that a token could carry", () => {
    expect(bearerChallenge("https://x.example/.well-known/oauth-protected-resource")).toBe('Bearer resource_metadata="https://x.example/.well-known/oauth-protected-resource"');
    expect(bearerChallenge('https://x.example/a"b\\c')).toBe('Bearer resource_metadata="https://x.example/a\\"b\\\\c"');
    expect(bearerChallenge("https://x.example/m", "insufficient_scope", "tools:refund")).toBe('Bearer error="insufficient_scope", scope="tools:refund", resource_metadata="https://x.example/m"');
    expect(bearerChallenge("https://x.example/m", "insufficient_scope", 'a "b"')).toBe('Bearer error="insufficient_scope", resource_metadata="https://x.example/m"');
  });
});
