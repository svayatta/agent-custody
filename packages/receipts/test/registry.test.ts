// The agent registry. An organisation registers an agent on the portal with the agent's own did:key, and the portal
// signs it a passport. A door that holds only the registry's key, read from the registry's key document, admits that
// agent as verified when the request carries the passport and is signed by the passport's key: no grant, no setup per
// agent, nothing asked of the registry at request time. A passport is public, so it is worth nothing on its own: under
// another key's signature, or with no signature, the arrival is claimed. Revoking an agent stops its passports.
// Postgres runs in-process through PGlite, or on the server that TEST_DATABASE_URL names (test/pg.ts); the portal and the door run on loopback.
import { createHash, sign as edSign } from "node:crypto";
import { request as httpRequest } from "node:http";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { testDb, type TestDb } from "./pg.ts";
import { loadDoorConfig } from "../src/config.ts";
import { checkDoorConfig } from "../src/check.ts";
import { generateKeyPair, loadPublicKey, publicKeyFromPem, type Envelope, type KeyPair } from "../src/crypto.ts";
import { createDelegation } from "../src/delegation.ts";
import { didKeyOf } from "../src/did-key.ts";
import { ARRIVAL_FACT, RECEIPT_HEADER, classifyArrival, createDoorHost, serveDoor, type Arrival, type DoorHost, type DoorRequest, type RunningDoor } from "../src/door.ts";
import { grantHeader } from "../src/gateway-http.ts";
import { PostgresTenancy } from "../src/log-store.ts";
import { PortalStore, servePortal, signSession, type RunningPortal } from "../src/portal.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { issuePassport, MAX_AGENT_HISTORY, MAX_ENDPOINT_CHARS, MAX_PASSPORT_HEADER, parsePassportHeader, passportHeader, PASSPORT_HEADER, PASSPORT_TYPE, REGISTRY_DOCUMENT_PATH, registrationProof, RegistryInputError, RegistryStore, verifyPassport, type AgentEntry } from "../src/registry.ts";
import { localSigner } from "../src/signer.ts";
import { verifyBundle } from "../src/verify.ts";
import { parseDictionary, signatureBase, type SfInnerList } from "../src/web-bot-auth.ts";
import { buildDoorFixture, startOrigin, type DoorFixture, type Origin } from "../scripts/door-fixture.ts";

const SECRET = "portal-secret-for-registry-tests-32-chars";
const PORTAL_URL = "https://app.example.test/";
const AUTHORITY = "shop.example";
const inDays = (d: number) => new Date(Date.now() + d * 86_400_000).toISOString();

const registryKey = generateKeyPair();
const signer = localSigner(registryKey);

/** a valid endpoint of 181 characters: three long host labels under 63 each */
const longEndpoint = (i: number) => `https://${"m".repeat(60)}.${"n".repeat(60)}.${"o".repeat(40)}${String(i).padStart(2, "0")}.example/`;

describe("a passport", () => {
  const agent = generateKeyPair();
  const entry = (o: Partial<AgentEntry> = {}): AgentEntry => ({ id: "agt_0123456789abcdef", owner: "acme", name: "Acme shopper", contact: "agents@acme.example", capabilities: ["refunds"], agent: didKeyOf(agent.publicKey), createdAt: new Date().toISOString(), expiresAt: inDays(30), revokedAt: null, ...o });

  it("stays small enough for a door to read with the largest of every field the registry accepts, and is refused beyond it", async () => {
    // a passport the door cannot read puts its agent on no list, and the owner would not know why: the limits must hold together
    const host = (i: number) => `e${String(i).padStart(2, "0")}.${"a".repeat(24)}.com`; // 32 characters each
    const endpoints = Array.from({ length: 32 }, (_, i) => host(i));
    expect(endpoints.join("").length).toBe(MAX_ENDPOINT_CHARS);
    const largest = entry({
      owner: "o".repeat(40),
      name: "n".repeat(100),
      contact: "c".repeat(200),
      capabilities: Array.from({ length: 32 }, (_, i) => `cap${String(i).padStart(2, "0")}${"x".repeat(59)}`),
      version: "999999999.999999999.999999999",
      endpoints,
    });
    const erc8004 = { agentRegistry: `eip155:999999999999:0x${"f".repeat(40)}`, agentId: "9".repeat(77), owner: `0x${"e".repeat(40)}`, block: Number.MAX_SAFE_INTEGER, fileDigest: "d".repeat(64), checkedAt: new Date().toISOString() };
    const env = await issuePassport(signer, `https://${"r".repeat(180)}.example/`, largest, 3600, Date.now(), erc8004);
    expect(passportHeader(env).length).toBeLessThanOrEqual(MAX_PASSPORT_HEADER);
    expect(parsePassportHeader({ [PASSPORT_HEADER]: passportHeader(env) })).not.toBeNull();
    // past the endpoints' budget the registry refuses to sign rather than hand out a passport no door reads
    await expect(issuePassport(signer, PORTAL_URL, entry({ endpoints: Array.from({ length: 32 }, (_, i) => longEndpoint(i)) }), 3600)).rejects.toThrow(RegistryInputError);
  });

  it("verifies under the registry's key while it lives, and names the agent's key, owner, contact, and capabilities", async () => {
    const env = await issuePassport(signer, PORTAL_URL, entry(), 3600);
    const r = verifyPassport(env, [registryKey], new Date().toISOString());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.passport).toMatchObject({ registry: PORTAL_URL, agentId: "agt_0123456789abcdef", agent: didKeyOf(agent.publicKey), owner: "acme", contact: "agents@acme.example", capabilities: ["refunds"] });
    expect(Date.parse(r.passport.expiresAt) - Date.parse(r.passport.issuedAt)).toBe(3600_000);
    expect(r.keyid).toBe(registryKey.keyid);
  });

  it("never outlives the registration it was issued under", async () => {
    const soon = new Date(Date.now() + 60_000).toISOString();
    const env = await issuePassport(signer, PORTAL_URL, entry({ expiresAt: soon }), 86_400);
    const r = verifyPassport(env, [registryKey], new Date().toISOString());
    expect(r.ok && r.passport.expiresAt).toBe(soon);
  });

  it("is refused for a revoked or expired agent", async () => {
    await expect(issuePassport(signer, PORTAL_URL, entry({ revokedAt: new Date().toISOString() }))).rejects.toThrow("is revoked");
    await expect(issuePassport(signer, PORTAL_URL, entry({ expiresAt: new Date(Date.now() - 1000).toISOString() }))).rejects.toThrow("is expired");
  });

  it("does not verify under another key, outside its window, edited, or as another type", async () => {
    const env = await issuePassport(signer, PORTAL_URL, entry(), 3600);
    const now = new Date().toISOString();
    expect(verifyPassport(env, [generateKeyPair()], now)).toMatchObject({ ok: false, error: expect.stringContaining("not signed by a trusted registry key") });
    expect(verifyPassport(env, [], now)).toMatchObject({ ok: false, error: "the door trusts no registry key" });
    expect(verifyPassport(env, [registryKey], inDays(1))).toMatchObject({ ok: false, error: expect.stringContaining("the passport is valid from") });
    const payload = JSON.parse(Buffer.from(env.payload, "base64").toString("utf8"));
    const edited: Envelope = { ...env, payload: Buffer.from(JSON.stringify({ ...payload, capabilities: ["refunds", "payouts"] })).toString("base64") };
    expect(verifyPassport(edited, [registryKey], now).ok).toBe(false);
    expect(verifyPassport({ ...env, payloadType: "application/vnd.agent-custody.delegation+json" }, [registryKey], now)).toMatchObject({ ok: false, error: expect.stringContaining(`not ${PASSPORT_TYPE}`) });
    // signed by the registry, and still not a passport: the agent is not a did:key
    const notDid = await signer.sign(PASSPORT_TYPE, { ...payload, agent: "shopping-agent" });
    expect(verifyPassport(notDid, [registryKey], now)).toMatchObject({ ok: false, error: expect.stringContaining("not well formed") });
  });
});

describe("the agent registry on the portal", () => {
  let db: TestDb;
  let tenancy: PostgresTenancy;
  let portal: RunningPortal;
  let plain: RunningPortal;

  // each person calls from an address of their own, so the portal's per-address limit on registrations is not reached
  let addresses = 0;
  const browser = (base: () => string, initialCookie = "") => {
    let cookie = initialCookie;
    const from = `10.9.0.${++addresses}`;
    return async (method: string, path: string, body?: unknown) => {
      const res = await fetch(new URL(path, base()), { method, headers: { "x-forwarded-for": from, ...(cookie ? { cookie } : {}), ...(body !== undefined ? { "content-type": "application/json" } : {}) }, body: body !== undefined ? JSON.stringify(body) : undefined });
      const set = res.headers.get("set-cookie");
      if (set) cookie = set.split(";")[0]!;
      return { status: res.status, json: (await res.json().catch(() => ({}))) as any };
    };
  };
  /** the agent's did:key and its proof of holding the key, for registering it with `tenant` */
  const keyed = (tenant: string, key: KeyPair = generateKeyPair()) => registrationProof(key, PORTAL_URL, tenant);
  const open = (path: string) => fetch(new URL(path, portal.url)).then(async (r) => ({ status: r.status, json: (await r.json()) as any }));
  const owner = async (tenant: string) => {
    const call = browser(() => portal.url);
    expect((await call("POST", "/api/register", { email: `${tenant}@example.com`, password: "a-long-enough-password", tenant, name: "Dana", company: tenant })).status).toBe(200);
    return call;
  };

  beforeAll(async () => {
    db = await testDb();
    await db.query("SELECT 1");
    tenancy = new PostgresTenancy(db);
    portal = await servePortal({ tenancy, client: db, secret: SECRET, publicUrl: "https://log.example.test/", portalUrl: PORTAL_URL, registry: { signer, passportSeconds: 3600 }, trustProxy: true, log: () => {} }, { port: 0 });
    plain = await servePortal({ tenancy, client: db, secret: SECRET, publicUrl: "https://log.example.test/", portalUrl: PORTAL_URL, trustProxy: true, log: () => {}, prefix: "plain_" }, { port: 0 });
  }, 60_000);
  afterAll(async () => {
    await portal?.close();
    await plain?.close();
    await db?.close();
  });

  it("publishes its keys at a well-known path", async () => {
    const doc = await open(REGISTRY_DOCUMENT_PATH);
    expect(doc.status).toBe(200);
    expect(doc.json).toMatchObject({ registry: PORTAL_URL, passportType: PASSPORT_TYPE, passportHeader: PASSPORT_HEADER, passportSeconds: 3600, keys: [{ keyid: registryKey.keyid, alg: "ed25519" }] });
    expect(publicKeyFromPem(doc.json.keys[0].publicKeyPem).keyid).toBe(registryKey.keyid);
  });

  it("registers an agent with its key, owner, contact, capabilities, and expiry, and hands back a passport that verifies", async () => {
    const call = await owner("acme");
    const agent = generateKeyPair();
    const r = await call("POST", "/api/agents", { name: "Acme shopper", contact: "agents@acme.example", capabilities: ["refunds", "catalogue", "refunds"], ...keyed("acme", agent), expiresAt: inDays(90) });
    expect(r.status).toBe(200);
    expect(r.json.agent).toMatchObject({ id: expect.stringMatching(/^agt_[0-9a-f]{16}$/), name: "Acme shopper", owner: "acme", contact: "agents@acme.example", capabilities: ["catalogue", "refunds"], agent: didKeyOf(agent.publicKey), status: "active" });
    expect(r.json.agent.keys).toEqual([{ kty: "OKP", crv: "Ed25519", x: agent.publicKey.export({ format: "jwk" }).x, kid: didKeyOf(agent.publicKey), exp: Math.floor(Date.parse(r.json.agent.expiresAt) / 1000) }]);
    const v = verifyPassport(r.json.passport, [registryKey], new Date().toISOString());
    expect(v.ok && v.passport).toMatchObject({ agentId: r.json.agent.id, owner: "acme", capabilities: ["catalogue", "refunds"] });

    // anyone may read the entry and fetch a fresh passport: it is worth nothing without the agent's key
    expect((await open(`/registry/agents/${r.json.agent.id}`)).json).toEqual(r.json.agent);
    const fresh = await open(`/registry/agents/${r.json.agent.id}/passport`);
    expect(fresh.status).toBe(200);
    expect(verifyPassport(fresh.json, [registryKey], new Date().toISOString()).ok).toBe(true);
    expect((await open("/registry/agents/agt_ffffffffffffffff")).status).toBe(404);
    expect((await open("/registry/agents/../api/me")).status).toBe(404);

    expect((await call("GET", "/api/agents")).json.agents.map((a: { id: string }) => a.id)).toEqual([r.json.agent.id]);
    const audit = await tenancy.audit({ tenant: "acme" });
    expect(audit.find((e) => e.action === "agent.register")?.detail).toMatchObject({ agent: r.json.agent.id, key: didKeyOf(agent.publicKey) });
  });

  it("refuses a key that is not an Ed25519 did:key, an expiry in the past or over a year out, and a key another agent holds", async () => {
    const call = await owner("bravo");
    const key = generateKeyPair();
    const base = { name: "Bravo bot", contact: "ops@bravo.example", ...keyed("bravo", key), expiresAt: inDays(30) };
    for (const [body, error] of [
      [{ ...base, agent: "did:key:z6Mk0bad" }, "agent:"],
      [{ ...base, agent: "https://bravo.example" }, "agent:"],
      [{ ...base, expiresAt: inDays(-1) }, "must expire in the future"],
      [{ ...base, expiresAt: inDays(400) }, "at most 366 days"],
      [{ ...base, capabilities: ["Refunds!"] }, "capabilities"],
      [{ ...base, name: "" }, "name"],
      [{ ...base, contact: "line\nbreak" }, "control characters"],
    ] as const) {
      const r = await call("POST", "/api/agents", body);
      expect(r.status, JSON.stringify(body)).toBe(400);
      expect(r.json.error).toContain(error);
    }
    expect((await call("POST", "/api/agents", base)).status).toBe(200);
    expect((await call("POST", "/api/agents", { ...base, name: "Copy" })).json.error).toContain("already registered to an agent");
  });

  it("registers a key only with its holder's proof, for this registry and this tenant", async () => {
    const call = await owner("kilo");
    const key = generateKeyPair();
    const body = { name: "Kilo bot", contact: "k@kilo.example", expiresAt: inDays(30) };
    // a did:key seen in a grant or a signature, without its holder's proof
    expect((await call("POST", "/api/agents", { ...body, agent: didKeyOf(key.publicKey) })).json.error).toContain("proof: a key is registered with its proof");
    // a proof made for another tenant, or for another registry, does not carry over
    const forLima = keyed("lima", key);
    expect((await call("POST", "/api/agents", { ...body, ...forLima })).json.error).toContain("proof: the signature does not verify");
    const elsewhere = registrationProof(key, "https://registry.example/", "kilo");
    expect((await call("POST", "/api/agents", { ...body, ...elsewhere })).json.error).toContain("proof: the signature does not verify");
    // a proof by another key for this key
    const { proof, proofIssuedAt } = keyed("kilo");
    expect((await call("POST", "/api/agents", { ...body, agent: didKeyOf(key.publicKey), proof, proofIssuedAt })).json.error).toContain("proof: the signature does not verify");
    expect((await call("POST", "/api/agents", { ...body, ...keyed("kilo", key) })).status).toBe(200);
  });

  it("takes a proof only within ten minutes of the time it signs, for a registration and for a key rotation", async () => {
    const call = await owner("quebec");
    const key = generateKeyPair();
    const body = { name: "Quebec bot", contact: "q@quebec.example", expiresAt: inDays(30) };
    const at = (k: KeyPair, ms: number) => registrationProof(k, PORTAL_URL, "quebec", Date.now() + ms);
    expect((await call("POST", "/api/agents", { ...body, ...at(key, -11 * 60_000) })).json.error).toContain("proofIssuedAt: the registry takes a proof for 10 minutes after it was made");
    expect((await call("POST", "/api/agents", { ...body, ...at(key, 5 * 60_000) })).json.error).toContain("proofIssuedAt: the time is more than 60 seconds ahead of the registry's clock");
    // the time is signed: an old proof with a new time does not verify
    expect((await call("POST", "/api/agents", { ...body, ...at(key, -11 * 60_000), proofIssuedAt: new Date().toISOString() })).json.error).toContain("proof: the signature does not verify");
    // a proof that names no time is refused
    const { proofIssuedAt: _time, ...untimed } = at(key, 0);
    expect((await call("POST", "/api/agents", { ...body, ...untimed })).json.error).toContain("proofIssuedAt: a proof names the time it was made");
    const r = await call("POST", "/api/agents", { ...body, ...at(key, -9 * 60_000) });
    expect(r.status).toBe(200);
    const next = generateKeyPair();
    expect((await call("POST", `/api/agents/${r.json.agent.id}`, at(next, -11 * 60_000))).json.error).toContain("proofIssuedAt: the registry takes a proof for 10 minutes after it was made");
    expect((await call("POST", `/api/agents/${r.json.agent.id}`, at(next, 30_000))).json.agent.agent).toBe(didKeyOf(next.publicKey));
  });

  it("lets only one of two registrations of one key at once through, and holds the cap under a burst", async () => {
    const store = new RegistryStore(db, PORTAL_URL, "race_");
    const key = generateKeyPair();
    const both = await Promise.allSettled([store.register("mike", { name: "a", contact: "m@mike.example", ...registrationProof(key, PORTAL_URL, "mike"), expiresAt: inDays(5) }), store.register("november", { name: "b", contact: "n@november.example", ...registrationProof(key, PORTAL_URL, "november"), expiresAt: inDays(5) })]);
    expect(both.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(both.find((r) => r.status === "rejected")).toMatchObject({ reason: { message: "agent: this key is already registered to an agent; each agent has its own key" } });
    const burst = await Promise.allSettled(Array.from({ length: 110 }, (_, i) => store.register("oscar", { name: `bot ${i}`, contact: "o@oscar.example", ...registrationProof(generateKeyPair(), PORTAL_URL, "oscar"), expiresAt: inDays(5) })));
    expect(burst.filter((r) => r.status === "fulfilled")).toHaveLength(100);
    expect((await store.list("oscar")).length).toBe(100);
  }, 60_000);

  it("rotates an agent's key: the new passport names the new key", async () => {
    const call = await owner("charlie");
    const first = generateKeyPair();
    const second = generateKeyPair();
    const r = await call("POST", "/api/agents", { name: "Charlie agent", contact: "c@charlie.example", ...keyed("charlie", first), expiresAt: inDays(30) });
    // a new key needs its holder's proof too
    expect((await call("POST", `/api/agents/${r.json.agent.id}`, { agent: didKeyOf(second.publicKey) })).json.error).toContain("proof:");
    const u = await call("POST", `/api/agents/${r.json.agent.id}`, { ...keyed("charlie", second), capabilities: ["checkout"] });
    expect(u.status).toBe(200);
    expect(u.json.agent).toMatchObject({ agent: didKeyOf(second.publicKey), capabilities: ["checkout"], name: "Charlie agent" });
    const v = verifyPassport(u.json.passport, [registryKey], new Date().toISOString());
    expect(v.ok && v.passport.agent).toBe(didKeyOf(second.publicKey));
    expect((await call("POST", `/api/agents/${r.json.agent.id}`, {})).json.error).toContain("nothing to change");
    expect((await tenancy.audit({ tenant: "charlie" })).find((e) => e.action === "agent.update")?.detail).toMatchObject({ changed: ["agent", "capabilities", "proof", "proofIssuedAt"] });
  });

  it("revokes an agent: its entry says so and it gets no more passports; another tenant cannot touch it", async () => {
    const call = await owner("delta");
    const other = await owner("echo");
    const r = await call("POST", "/api/agents", { name: "Delta agent", contact: "d@delta.example", ...keyed("delta"), expiresAt: inDays(30) });
    const id = r.json.agent.id;
    expect((await other("POST", `/api/agents/${id}/revoke`, {})).status).toBe(404);
    expect((await other("POST", `/api/agents/${id}`, { name: "Mine now" })).status).toBe(404);
    expect((await call("POST", `/api/agents/${id}/revoke`, {})).json).toEqual({ revoked: true });
    expect((await call("POST", `/api/agents/${id}/revoke`, {})).status).toBe(404);
    expect((await open(`/registry/agents/${id}`)).json.status).toBe("revoked");
    expect(await open(`/registry/agents/${id}/passport`)).toEqual({ status: 410, json: { error: "the agent is revoked; the registry issues it no passport", status: "revoked" } });
    expect((await call("POST", `/api/agents/${id}`, { name: "Back" })).status).toBe(404);
  });

  it("lets a read-only member list agents and not register one", async () => {
    await owner("foxtrot");
    const store = new PortalStore(db);
    const reader = await store.createUser("reader@foxtrot.example", "a-long-enough-password");
    await store.addMember(reader.id, "foxtrot", "readonly");
    const call = browser(() => portal.url, `custody_session=${signSession(SECRET, reader.id)}`);
    expect((await call("GET", "/api/agents")).status).toBe(200);
    const r = await call("POST", "/api/agents", { name: "Nope", contact: "n@foxtrot.example", ...keyed("foxtrot"), expiresAt: inDays(30) });
    expect(r.status).toBe(403);
  });

  it("serves nothing of a registry when the portal runs without one", async () => {
    expect((await fetch(new URL(REGISTRY_DOCUMENT_PATH, plain.url))).status).toBe(404);
    const call = browser(() => plain.url);
    expect((await call("POST", "/api/register", { email: "golf@example.com", password: "a-long-enough-password", tenant: "golf", name: "Gil", company: "Golf" })).status).toBe(200);
    expect(await call("GET", "/api/agents")).toEqual({ status: 404, json: { error: "this portal runs no agent registry" } });
  });

  it("caps the agents an owner registers", async () => {
    const store = new RegistryStore(db, PORTAL_URL, "cap_");
    for (let i = 0; i < 100; i++) await store.register("hotel", { name: `bot ${i}`, contact: "h@hotel.example", ...registrationProof(generateKeyPair(), PORTAL_URL, "hotel"), expiresAt: inDays(10) });
    await expect(store.register("hotel", { name: "one more", contact: "h@hotel.example", ...registrationProof(generateKeyPair(), PORTAL_URL, "hotel"), expiresAt: inDays(10) })).rejects.toThrow("at most 100 agents");
  }, 60_000);

  it("keeps an agent's versions and keys as history, and its passport carries the version and the declared endpoints", async () => {
    const call = await owner("lima");
    const first = generateKeyPair();
    const r = await call("POST", "/api/agents", { name: "Lima agent", contact: "l@lima.example", capabilities: ["orders"], ...keyed("lima", first), expiresAt: inDays(30), version: "1.4.0", endpoints: ["api.stripe.com", "https://mcp.lima.example/mcp"] });
    expect(r.status).toBe(200);
    expect(r.json.agent).toMatchObject({ version: "1.4.0", replaces: null, endpoints: ["api.stripe.com", "https://mcp.lima.example/mcp"], history: [] });
    const passportOf = (env: Envelope) => verifyPassport(env, [registryKey], new Date().toISOString());
    expect(passportOf(r.json.passport)).toMatchObject({ ok: true, passport: { agentVersion: "1.4.0", endpoints: ["api.stripe.com", "https://mcp.lima.example/mcp"] } });
    const id = r.json.agent.id as string;

    // a change that is not a new version or key leaves the history alone
    expect((await call("POST", `/api/agents/${id}`, { name: "Lima shopper" })).json.agent.history).toEqual([]);
    // a new version: the one it replaces is kept, with when it was in force
    const v15 = await call("POST", `/api/agents/${id}`, { version: "1.5.0" });
    expect(v15.json.agent).toMatchObject({ version: "1.5.0", replaces: "1.4.0", history: [{ version: "1.4.0", agent: didKeyOf(first.publicKey), from: r.json.agent.versionSince, to: v15.json.agent.versionSince }] });
    expect(passportOf(v15.json.passport)).toMatchObject({ ok: true, passport: { agentVersion: "1.5.0" } });
    // a key rotation at the same version is part of the history too
    const second = generateKeyPair();
    const rotated = await call("POST", `/api/agents/${id}`, keyed("lima", second));
    expect(rotated.json.agent.history.map((h: { version: string; agent: string }) => [h.version, h.agent])).toEqual([["1.5.0", didKeyOf(first.publicKey)], ["1.4.0", didKeyOf(first.publicKey)]]);
    // the public entry shows it all
    expect((await open(`/registry/agents/${id}`)).json).toMatchObject({ version: "1.5.0", replaces: "1.5.0", agent: didKeyOf(second.publicKey), history: [{ version: "1.5.0" }, { version: "1.4.0" }] });
    // a URL is kept in one spelling, its href
    expect((await call("POST", `/api/agents/${id}`, { endpoints: ["HTTPS://MCP.lima.example/x", "https:mcp.lima.example", "api.stripe.com"] })).json.agent.endpoints).toEqual(["https://mcp.lima.example/x", "https://mcp.lima.example/", "api.stripe.com"]);
    // no version: the passport carries none, and the history records the version it had
    const none = await call("POST", `/api/agents/${id}`, { version: null, endpoints: [] });
    expect(none.json.agent).toMatchObject({ version: null, endpoints: [], replaces: "1.5.0" });
    const p = passportOf(none.json.passport);
    expect(p.ok && p.passport.agentVersion).toBeUndefined();
    expect(p.ok && p.passport.endpoints).toBeUndefined();

    for (const [bad, why] of [
      [{ version: "1.5" }, "version is MAJOR.MINOR.PATCH"],
      [{ version: "01.0.0" }, "version is MAJOR.MINOR.PATCH"],
      [{ endpoints: ["http://plain.example"] }, "an endpoint is"],
      [{ endpoints: ["https://user:pw@mcp.example"] }, "an endpoint is"],
      [{ endpoints: ["API.STRIPE.COM"] }, "an endpoint is"],
      [{ endpoints: [" https://mcp.lima.example/ "] }, "no white space or control characters"],
      [{ endpoints: ["https://mcp\n.lima.example/"] }, "no white space or control characters"],
      [{ endpoints: ["https://mcp.lima.example/\u0000x"] }, "no white space or control characters"],
      [{ endpoints: Array.from({ length: 6 }, (_, i) => longEndpoint(i)) }, `at most ${MAX_ENDPOINT_CHARS} characters together`],
    ] as const) {
      const res = await call("POST", `/api/agents/${id}`, bad);
      expect(res.status, JSON.stringify(bad)).toBe(400);
      expect(res.json.error, JSON.stringify(bad)).toContain(why);
    }
  });

  it("writes one change of two that race on an agent's version, and tells the other to retry, as it does a change that read the old version", async () => {
    const store = new RegistryStore(db, PORTAL_URL, "lineage_");
    const key = generateKeyPair();
    const e = await store.register("mike", { name: "Mike agent", contact: "m@mike.example", ...registrationProof(key, PORTAL_URL, "mike"), expiresAt: inDays(30), version: "3.0.0" });
    // each reads the row, then writes: the first write moves the version, and the others read the version it replaced
    const results = await Promise.allSettled([store.update("mike", e.id, { version: "4.0.0" }), store.update("mike", e.id, { version: "5.0.0" }), store.update("mike", e.id, { name: "racer" })]);
    expect(results.map((r) => r.status)).toEqual(["fulfilled", "rejected", "rejected"]);
    for (const r of results.slice(1)) expect((r as PromiseRejectedResult).reason).toMatchObject({ message: expect.stringContaining("read the entry again and retry") });
    const after = (await store.get(e.id))!;
    expect(after).toMatchObject({ version: "4.0.0", name: "Mike agent", history: [{ version: "3.0.0" }] });
    expect(after.history).toHaveLength(1);
  });

  it("lets every change through for an agent registered before versions existed, starting its history at its registration", async () => {
    // the table as main created it, before the version columns: created_at from now(), with microseconds
    const key = generateKeyPair();
    await db.query(`CREATE TABLE legacy_agents (id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, contact TEXT NOT NULL, capabilities TEXT[] NOT NULL, agent TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL, revoked_at TIMESTAMPTZ)`);
    await db.query(`ALTER TABLE legacy_agents ADD COLUMN erc8004 TEXT`);
    await db.query(`INSERT INTO legacy_agents (id, owner, name, contact, capabilities, agent, expires_at) VALUES ('agt_00000000000000e5', 'oscar', 'Oscar agent', 'o@oscar.example', '{orders}', $1, $2)`, [didKeyOf(key.publicKey), inDays(30)]);
    const store = new RegistryStore(db, PORTAL_URL, "legacy_");
    const before = (await store.get("agt_00000000000000e5"))!;
    expect(before).toMatchObject({ version: null, endpoints: [], history: [], versionSince: before.createdAt });
    expect(await store.update("oscar", before.id, { name: "Oscar shopper" })).toMatchObject({ name: "Oscar shopper", history: [] });
    const versioned = await store.update("oscar", before.id, { version: "1.0.0" });
    expect(versioned).toMatchObject({ version: "1.0.0", history: [{ version: null, agent: didKeyOf(key.publicKey), from: before.createdAt }] });
    const next = generateKeyPair();
    expect(await store.update("oscar", before.id, registrationProof(next, PORTAL_URL, "oscar"))).toMatchObject({ agent: didKeyOf(next.publicKey), history: [{ version: "1.0.0" }, { version: null }] });
  });

  it("keeps the last hundred stretches of an agent's history, dropping the oldest", async () => {
    const store = new RegistryStore(db, PORTAL_URL, "lineage_");
    const e = await store.register("november", { name: "November agent", contact: "n@november.example", ...registrationProof(generateKeyPair(), PORTAL_URL, "november"), expiresAt: inDays(30), version: "1.0.0" });
    for (let i = 1; i <= MAX_AGENT_HISTORY + 1; i++) await store.update("november", e.id, { version: `1.0.${i}` });
    const h = (await store.get(e.id))!.history!;
    expect(h).toHaveLength(MAX_AGENT_HISTORY);
    expect(h[0]!.version).toBe(`1.0.${MAX_AGENT_HISTORY}`);
    expect(h.at(-1)!.version).toBe("1.0.1"); // 1.0.0, the oldest, is gone
  });

  it("takes a disabled tenant's agents out of the registry: no passport, out of search, a closed entry, and no writes", async () => {
    // an operator disables a tenant to offboard it; its agents must stop being vouched for, or a door keeps admitting
    // them on fresh passports, and the tenant's admins must not register new ones
    const call = await owner("sierra");
    const kept = await call("POST", "/api/agents", { name: "Sierra bot", contact: "s@sierra.example", capabilities: ["sierra-refunds"], ...keyed("sierra"), expiresAt: inDays(30) });
    const other = await call("POST", "/api/agents", { name: "Sierra two", contact: "s@sierra.example", ...keyed("sierra"), expiresAt: inDays(30) });
    const id = kept.json.agent.id as string;
    expect((await open(`/registry/agents/${id}/passport`)).status).toBe(200);
    expect((await open("/registry/agents?capability=sierra-refunds")).json.agents).toHaveLength(1);

    await tenancy.disableTenant("sierra", "operator");
    expect(await open(`/registry/agents/${id}/passport`)).toEqual({ status: 410, json: { error: "the agent's owner is disabled; the registry issues it no passport", status: "disabled" } });
    expect((await open(`/registry/agents/${id}`)).json).toEqual({ id, owner: "sierra", status: "disabled", revokedAt: null, expiresAt: kept.json.agent.expiresAt });
    expect((await open("/registry/agents?capability=sierra-refunds")).json.agents).toEqual([]);
    expect((await open("/registry/agents?owner=sierra")).json.agents).toEqual([]);

    const refused = { status: 403, json: { error: "this tenant is disabled; its agents cannot be registered, changed, or revoked" } };
    expect(await call("POST", "/api/agents", { name: "Sierra three", contact: "s@sierra.example", ...keyed("sierra"), expiresAt: inDays(30) })).toEqual(refused);
    expect(await call("POST", `/api/agents/${other.json.agent.id}`, { name: "Renamed" })).toEqual(refused);
    expect(await call("POST", `/api/agents/${other.json.agent.id}/revoke`, {})).toEqual(refused);
    // the tenant still reads what it had
    const listed = await call("GET", "/api/agents");
    expect(listed.json.agents.map((a: { name: string; status: string }) => [a.name, a.status])).toEqual([["Sierra bot", "active"], ["Sierra two", "active"]]);
  });

  it("publishes of a revoked or expired agent only who it was, whose, and when it stopped", async () => {
    // an agent that is out of service keeps no public contact, key history, endpoints, or chain identity
    const call = await owner("tango");
    const body = { name: "Tango bot", contact: "private@tango.example", capabilities: ["orders"], version: "1.0.0", endpoints: ["api.tango.example"], expiresAt: inDays(30) };
    const revoked = (await call("POST", "/api/agents", { ...body, ...keyed("tango") })).json.agent;
    expect((await call("POST", `/api/agents/${revoked.id}/revoke`, {})).status).toBe(200);
    const r = (await open(`/registry/agents/${revoked.id}`)).json;
    expect(r).toEqual({ id: revoked.id, owner: "tango", status: "revoked", revokedAt: expect.any(String), expiresAt: revoked.expiresAt });

    const expired = (await call("POST", "/api/agents", { ...body, ...keyed("tango") })).json.agent;
    await db.query("UPDATE portal_agents SET expires_at = now() - interval '1 day' WHERE id = $1", [expired.id]);
    const e = (await open(`/registry/agents/${expired.id}`)).json;
    expect(e).toEqual({ id: expired.id, owner: "tango", status: "expired", revokedAt: null, expiresAt: expect.any(String) });
    expect(Date.parse(e.expiresAt)).toBeLessThan(Date.now());
    // the owner still sees its own agents in full
    expect((await call("GET", "/api/agents")).json.agents.find((a: { id: string }) => a.id === revoked.id)).toMatchObject({ status: "revoked", contact: "private@tango.example" });
  });

  it("writes an agent change and its audit row together, so neither lands without the other", async () => {
    // the audit trail is the tenant's record of who changed its agents: a change that commits while its row fails
    // would be a registration nobody can account for
    const call = await owner("uniform");
    const first = await call("POST", "/api/agents", { name: "Uniform bot", contact: "u@uniform.example", ...keyed("uniform"), expiresAt: inDays(30) });
    const id = first.json.agent.id as string;
    await db.query(`CREATE FUNCTION refuse_uniform_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.tenant_id = 'uniform' THEN RAISE EXCEPTION 'audit refused'; END IF; RETURN NEW; END $$`);
    await db.query("CREATE TRIGGER refuse_uniform_audit BEFORE INSERT ON log_audit FOR EACH ROW EXECUTE FUNCTION refuse_uniform_audit()");
    try {
      expect((await call("POST", "/api/agents", { name: "Unaudited", contact: "u@uniform.example", ...keyed("uniform"), expiresAt: inDays(30) })).status).toBe(500);
      expect((await call("POST", `/api/agents/${id}`, { name: "Renamed unaudited" })).status).toBe(500);
      expect((await call("POST", `/api/agents/${id}/revoke`, {})).status).toBe(500);
    } finally {
      await db.query("DROP TRIGGER refuse_uniform_audit ON log_audit");
      await db.query("DROP FUNCTION refuse_uniform_audit()");
    }
    const agents = (await call("GET", "/api/agents")).json.agents;
    expect(agents.map((a: { id: string; name: string; status: string }) => [a.id, a.name, a.status])).toEqual([[id, "Uniform bot", "active"]]);
    expect((await tenancy.audit({ tenant: "uniform" })).filter((e) => e.action.startsWith("agent.")).map((e) => e.action)).toEqual(["agent.register"]);
  });

  describe("and a door that holds only the registry's key", () => {
    let origin: Origin;
    let fx: DoorFixture;
    let host: DoorHost;
    let door: RunningDoor;
    let agent: KeyPair;
    let agentId: string;
    let passport: Envelope;
    let n = 0;

    const BODY = (amount: number) => JSON.stringify({ order: "o_1", amount });
    const digestOf = (body: string) => `sha-256=:${createHash("sha256").update(body).digest("base64")}:`;
    /**
     * A request as a registered agent sends it: the passport, a Content-Digest of the body, and an RFC 9421 signature by
     * `key` (its did:key as keyid) over @authority, @method, @path, @query, the passport, and the digest. `cover` replaces the list.
     */
    const signedBy = (key: KeyPair, o: { nonce?: string; passport?: Envelope | null; body?: string; cover?: string[]; digest?: string } = {}) => {
      const body = o.body ?? BODY(100);
      const fields: Record<string, string> = { "content-digest": o.digest ?? digestOf(body), ...(o.passport === null ? {} : { [PASSPORT_HEADER]: passportHeader(o.passport ?? passport) }) };
      const cover = o.cover ?? ["@authority", "@method", "@path", "@query", PASSPORT_HEADER, "content-digest"];
      const created = Math.floor(Date.now() / 1000);
      const input = `sig1=(${cover.map((c) => `"${c}"`).join(" ")});created=${created};expires=${created + 60};keyid="${didKeyOf(key.publicKey)}";alg="ed25519";nonce="${o.nonce ?? `reg-${process.pid}-${++n}`}";tag="web-bot-auth"`;
      const base = signatureBase({ method: "POST", target: "/refunds", authority: AUTHORITY, header: (name) => (fields[name] !== undefined ? [fields[name]!] : undefined) }, parseDictionary(input).get("sig1") as SfInnerList);
      return { ...fields, "signature-input": input, signature: `sig1=:${edSign(null, Buffer.from(base), key.privateKey).toString("base64")}:` };
    };
    // node:http, because fetch does not send a Host other than the URL's
    const send = (headers: Record<string, string>, body = BODY(100), path = "/refunds") => new Promise<{ status: number; st: ReceiptStatement; arrival: Arrival; ok: boolean }>((resolve, reject) => {
      const u = new URL(door.url);
      const req = httpRequest({ host: u.hostname, port: u.port, method: "POST", path, headers: { host: AUTHORITY, "content-type": "application/json", ...headers } }, (res) => {
        res.resume();
        res.on("end", () => {
          const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${res.headers[RECEIPT_HEADER]}.json`), "utf8")) as ReceiptBundle;
          const st = JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString("utf8")) as ReceiptStatement;
          resolve({ status: res.statusCode!, st, arrival: st.predicate.facts[ARRIVAL_FACT]!.value as Arrival, ok: verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.doorPub)], principalKeys: [], logFile: fx.logFile }).ok });
        });
      });
      req.on("error", reject);
      req.end(body);
    });
    /** what the door's signature check reports for a signature by `key` that covered everything a passport needs */
    const bound = (key: KeyPair) => ({ outcome: "verified" as const, agent: didKeyOf(key.publicKey), keyid: didKeyOf(key.publicKey), label: "sig1", nonce: true, covered: ["@authority", "@method", "@path", "@query", PASSPORT_HEADER, "content-digest"] });

    beforeAll(async () => {
      origin = await startOrigin();
      // the agent's organisation registers it and takes the passport the portal hands back
      const call = await owner("india");
      agent = generateKeyPair();
      const r = await call("POST", "/api/agents", { name: "India shopper", contact: "agents@india.example", capabilities: ["refunds"], ...keyed("india", agent), expiresAt: inDays(30) });
      agentId = r.json.agent.id;
      passport = r.json.passport;
      // the site's door: no principal key, no signature agent; the registry's key from its key document, and a policy
      // that reads the registry's capabilities
      fx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-registry-")), origin.url, { trustedPrincipalKeys: [], trustedRegistryKeys: ["keys/registry.pub"], webBotAuth: { authorities: [AUTHORITY] } });
      const doc = (await open(REGISTRY_DOCUMENT_PATH)).json as { keys: { publicKeyPem: string }[] };
      writeFileSync(join(fx.dir, "keys", "registry.pub"), doc.keys[0]!.publicKeyPem);
      writeFileSync(join(fx.dir, "policy.cedar"), `permit(principal, action == Action::"refund", resource)
when {
  context.facts.arrival.class == "verified" &&
  context.facts.arrival has passport &&
  context.facts.arrival.passport.outcome == "verified" &&
  context.facts.arrival.passport.capabilities.contains("refunds") &&
  context.args.body.amount <= 5000
};
`);
      // the did:key carries its key and the passport carries the registry's word: the door fetches nothing but the origin
      host = await createDoorHost(loadDoorConfig(fx.configFile), { fetch: ((input: string | URL | Request, init?: RequestInit) => (String(input instanceof Request ? input.url : input).startsWith(origin.url) ? fetch(input, init) : Promise.reject(new Error("the door fetched something other than the origin")))) as typeof fetch });
      door = await serveDoor(host, { port: 0, log: () => {} });
    }, 60_000);
    afterAll(async () => {
      await door?.close();
      await host?.close();
      await origin?.close();
    });

    it("admits the registered agent as verified, the policy reads its capabilities, and the receipt verifies", async () => {
      const r = await send(signedBy(agent));
      expect(r.status).toBe(200);
      expect(r.arrival).toMatchObject({ class: "verified", subject: didKeyOf(agent.publicKey), grant: "absent", signature: "verified", signatureAgent: didKeyOf(agent.publicKey) });
      expect(r.arrival.signatureError).toBeUndefined();
      expect(r.arrival.passport).toMatchObject({ outcome: "verified", registry: PORTAL_URL, registryKeyid: registryKey.keyid, agentId, agent: didKeyOf(agent.publicKey), owner: "india", capabilities: ["refunds"], envelope: passport });
      expect(r.st.predicate.agent).toEqual({ id: didKeyOf(agent.publicKey), provenance: "observed" });
      expect(r.st.predicate.principal).toEqual({ id: null, provenance: "claimed" });
      expect(r.ok).toBe(true);
      // the passport is the door's credential, not the origin's
      expect(origin.seen.at(-1)!.headers[PASSPORT_HEADER]).toBeUndefined();
      // the recorded passport checks again under the registry's key
      expect(verifyPassport(r.arrival.passport!.envelope!, [registryKey], r.st.predicate.timestamp).ok).toBe(true);
    });

    it("refuses the amount the policy does not allow, as a verified agent", async () => {
      const r = await send(signedBy(agent, { body: BODY(9000) }), BODY(9000));
      expect(r).toMatchObject({ status: 403, arrival: { class: "verified" }, ok: true });
    });

    it("treats the passport under another key's signature as handed on: claimed, and refused", async () => {
      const thief = generateKeyPair();
      const r = await send(signedBy(thief));
      expect(r.status).toBe(403);
      expect(r.arrival).toMatchObject({ class: "claimed", subject: didKeyOf(agent.publicKey), signature: "invalid", passport: { outcome: "wrong-sender", agent: didKeyOf(agent.publicKey), registry: PORTAL_URL, error: `the passport names ${didKeyOf(agent.publicKey)}, and the request is signed by ${didKeyOf(thief.publicKey)}` } });
      expect(r.arrival.signatureError).toContain("nor a passport from a trusted registry");
      // a passport the signer is not bound to carries none of the registry's word into the policy
      expect(Object.keys(r.arrival.passport!).sort()).toEqual(["agent", "error", "outcome", "registry"]);
      expect(r.st.predicate.agent).toEqual({ id: didKeyOf(agent.publicKey), provenance: "claimed" });
      expect(r.ok).toBe(true);
    });

    it("treats a passport with no signature as a claim", async () => {
      const r = await send({ [PASSPORT_HEADER]: passportHeader(passport) });
      expect(r).toMatchObject({ status: 403, arrival: { class: "claimed", signature: "absent", passport: { outcome: "wrong-sender" } }, ok: true });
    });

    it("refuses a replayed signature, so a passport and one captured request do not admit anyone twice", async () => {
      const headers = signedBy(agent);
      expect((await send(headers)).arrival.class).toBe("verified");
      const again = await send(headers);
      expect(again.arrival).toMatchObject({ class: "claimed", signature: "invalid", signatureError: "sig1 repeats a nonce already used", passport: { outcome: "wrong-sender" } });
    });

    it("keeps the nonce of a signature whose passport is not yet valid at the door, so it is not admitted once the window opens", async () => {
      // the registry's clock is ahead of the door's: the passport's window opens 1.5 s from now
      const early = await issuePassport(signer, PORTAL_URL, { id: agentId, owner: "india", name: "India shopper", contact: "agents@india.example", capabilities: ["refunds"], agent: didKeyOf(agent.publicKey), createdAt: new Date().toISOString(), expiresAt: inDays(30), revokedAt: null }, 3600, Date.now() + 1500);
      const headers = signedBy(agent, { passport: early });
      const first = await send(headers);
      expect(first.arrival).toMatchObject({ class: "claimed", passport: { outcome: "invalid", error: expect.stringContaining("the passport is valid from") } });
      // the same request again, before or after the window opens, is a replay
      const again = await send(headers);
      expect(again.arrival).toMatchObject({ class: "claimed", signature: "invalid", signatureError: "sig1 repeats a nonce already used" });
    });

    it("refuses a replayed signature with a grant header attached, so a grant cannot stop the door keeping the nonce", async () => {
      // the grant header is not a covered component, so the signature still verifies; a grant from a key the door does
      // not trust must not keep the door from recording the nonce of the signature the passport is checked against
      const headers = signedBy(agent);
      expect((await send(headers)).arrival.class).toBe("verified");
      const stranger = createDelegation(generateKeyPair(), { version: "0.1", principal: "nobody", agent: didKeyOf(agent.publicKey), scopes: ["refund"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: inDays(1) });
      const again = await send({ ...headers, authorization: `Bearer ${grantHeader(stranger)}` });
      expect(again.arrival).toMatchObject({ class: "claimed", grant: "invalid", signature: "invalid", signatureError: "sig1 repeats a nonce already used", passport: { outcome: "wrong-sender" } });
      expect(again.arrival.passport!.capabilities).toBeUndefined();
    });

    it("binds a passport to the query: a signature without @query is unbound, and one with it does not serve another query", async () => {
      const noQuery = await send(signedBy(agent, { cover: ["@authority", "@method", "@path", PASSPORT_HEADER, "content-digest"] }));
      expect(noQuery.arrival).toMatchObject({ class: "claimed", passport: { outcome: "unbound", error: expect.stringContaining("@query") } });
      // signed for /refunds with no query, sent to /refunds?order=o_2
      const moved = await send(signedBy(agent), BODY(100), "/refunds?order=o_2");
      expect(moved.arrival).toMatchObject({ class: "claimed", signature: "invalid" });
      expect(moved.arrival.passport!.outcome).not.toBe("verified");
    });

    it("does not admit on a passport from another registry, an edited one, or a header that is not a passport", async () => {
      const elsewhere = await issuePassport(localSigner(generateKeyPair()), "https://registry.example/", { id: agentId, owner: "india", name: "India shopper", contact: "x@india.example", capabilities: ["refunds"], agent: didKeyOf(agent.publicKey), createdAt: new Date().toISOString(), expiresAt: inDays(1), revokedAt: null });
      const foreign = await send(signedBy(agent, { passport: elsewhere }));
      expect(foreign.arrival).toMatchObject({ class: "claimed", signature: "invalid", passport: { outcome: "invalid", error: expect.stringContaining("not signed by a trusted registry key") } });
      const junkHeaders = signedBy(agent, { passport: null, cover: ["@authority", "@method", "@path", "content-digest"] });
      const junk = await send({ ...junkHeaders, [PASSPORT_HEADER]: "not-a-passport" });
      expect(junk.arrival).toMatchObject({ class: "claimed", passport: { outcome: "invalid", error: expect.stringContaining("is not a base64url DSSE envelope") } });
      expect(junk.ok).toBe(true);
    });

    it("does not admit on a signature that does not bind the passport to this request", async () => {
      // a signature over @authority alone: the agent's, made for some request, with the public passport attached later
      const loose = await send(signedBy(agent, { cover: ["@authority"] }));
      expect(loose.arrival).toMatchObject({ class: "claimed", signature: "invalid", passport: { outcome: "unbound", error: "the signature does not cover @method, @path, @query, x-agent-custody-passport, content-digest, which bind the passport to this request" } });
      expect(loose.arrival.passport!.capabilities).toBeUndefined();
      // covering everything but the passport
      const noPassport = await send(signedBy(agent, { cover: ["@authority", "@method", "@path", "content-digest"] }));
      expect(noPassport.arrival.passport).toMatchObject({ outcome: "unbound", error: expect.stringContaining("x-agent-custody-passport") });
      // a write without the digest, and a digest that is not of this body
      expect((await send(signedBy(agent, { cover: ["@authority", "@method", "@path", "@query", PASSPORT_HEADER] }))).arrival.passport).toMatchObject({ outcome: "unbound", error: expect.stringContaining("content-digest") });
      const swapped = await send(signedBy(agent), BODY(4999));
      expect(swapped).toMatchObject({ status: 403, arrival: { class: "claimed", passport: { outcome: "unbound", error: expect.stringContaining("does not match the body"), agent: didKeyOf(agent.publicKey) } }, ok: true });
    });

    it("does not let a signature made without a passport be replayed with one", async () => {
      // the agent signed a request when it held no passport the door would take; the door kept no nonce for it
      const unpassported = signedBy(agent, { passport: null, cover: ["@authority", "@method", "@path", "content-digest"] });
      expect((await send(unpassported)).arrival.class).toBe("claimed");
      // someone who saw it attaches the public passport and sends it again
      const replayed = await send({ ...unpassported, [PASSPORT_HEADER]: passportHeader(passport) });
      expect(replayed.arrival).toMatchObject({ class: "claimed", passport: { outcome: "unbound" } });
    });

    it("judges an arrival that presents a grant by its grant, and only records the passport", () => {
      const principal = generateKeyPair();
      const grant = createDelegation(principal, { version: "0.1", principal: "shop-owner", agent: didKeyOf(agent.publicKey), scopes: ["other"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: inDays(1) });
      const req = { method: "POST", url: "/refunds", headers: { host: AUTHORITY, authorization: `Bearer ${grantHeader(grant)}`, [PASSPORT_HEADER]: passportHeader(passport) }, socket: { remoteAddress: "203.0.113.9" } } as unknown as DoorRequest;
      const a = classifyArrival(req, [principal], "refund", false, new Date().toISOString(), bound(agent), undefined, [registryKey], true).arrival;
      expect(a).toMatchObject({ class: "claimed", grant: "out-of-scope", passport: { outcome: "verified" } });
    });

    it("keeps another agent's passport out of the policy when the arrival is verified by its own grant", () => {
      // verified as the thief, by the thief's own grant, carrying the registered agent's public passport
      const principal = generateKeyPair();
      const thief = generateKeyPair();
      const grant = createDelegation(principal, { version: "0.1", principal: "shop-owner", agent: didKeyOf(thief.publicKey), scopes: ["refund"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: inDays(1) });
      const req = { method: "POST", url: "/refunds", headers: { host: AUTHORITY, authorization: `Bearer ${grantHeader(grant)}`, [PASSPORT_HEADER]: passportHeader(passport) }, socket: { remoteAddress: "203.0.113.9" } } as unknown as DoorRequest;
      const a = classifyArrival(req, [principal], "refund", false, new Date().toISOString(), bound(thief), undefined, [registryKey], true).arrival;
      expect(a).toMatchObject({ class: "verified", subject: didKeyOf(thief.publicKey), passport: { outcome: "wrong-sender" } });
      expect(a.passport!.capabilities).toBeUndefined();
      expect(a.passport!.owner).toBeUndefined();
    });

    it("holds a bound registry key to its own URL, so one registry cannot vouch for another's agents", async () => {
      // two registries the door trusts; B signs a passport that names A's URL and an agent id from A
      const a = generateKeyPair();
      const b = generateKeyPair();
      const urls = { [a.keyid]: "https://registry-a.example/", [b.keyid]: "https://registry-b.example/" };
      const entry: AgentEntry = { id: "agt_00000000000000a1", owner: "india", name: "India shopper", contact: "x@india.example", capabilities: ["refunds"], agent: didKeyOf(agent.publicKey), createdAt: new Date().toISOString(), expiresAt: inDays(30), revokedAt: null };
      const classify = async (signer: KeyPair, url: string, bindings: Record<string, string> = urls) => {
        const req = { method: "POST", url: "/refunds", headers: { host: AUTHORITY, [PASSPORT_HEADER]: passportHeader(await issuePassport(localSigner(signer), url, entry)) }, socket: { remoteAddress: "203.0.113.9" } } as unknown as DoorRequest;
        return classifyArrival(req, [], "refund", false, new Date().toISOString(), bound(agent), undefined, [a, b], true, bindings).arrival;
      };
      const forged = await classify(b, "https://registry-a.example/");
      expect(forged).toMatchObject({ class: "claimed", passport: { outcome: "invalid", error: `the passport names the registry https://registry-a.example/, and the key ${b.keyid} that signed it is trusted for https://registry-b.example/ only` } });
      expect(forged.passport!.agentId).toBeUndefined();
      expect(await classify(b, "https://registry-b.example/")).toMatchObject({ class: "verified", passport: { outcome: "verified", registry: "https://registry-b.example/" } });
      // the bound URL in any spelling of the same registry
      expect(await classify(a, "https://registry-a.example/", { [a.keyid]: "https://REGISTRY-A.example:443" })).toMatchObject({ passport: { outcome: "verified" } });
      // a key the door does not bind may still name any registry, as before
      expect(await classify(b, "https://registry-a.example/", {})).toMatchObject({ passport: { outcome: "verified", registry: "https://registry-a.example/" } });
    });

    it("applies the binding at a door started from its config: another registry's key cannot vouch for this one's agent", async () => {
      // the door's own wiring, from the config file to the passport check: a door that read the binding and dropped it would pass the test above
      const other = generateKeyPair();
      const dir = mkdtempSync(join(tmpdir(), "agent-custody-registry-wired-"));
      const wired = buildDoorFixture(dir, origin.url, { trustedPrincipalKeys: [], webBotAuth: { authorities: [AUTHORITY] }, trustedRegistryKeys: [{ key: "keys/registry.pub", registry: PORTAL_URL }, { key: "keys/other.pub", registry: "https://registry-b.example/" }] });
      writeFileSync(join(dir, "keys", "registry.pub"), registryKey.publicKey.export({ type: "spki", format: "pem" }) as string);
      writeFileSync(join(dir, "keys", "other.pub"), other.publicKey.export({ type: "spki", format: "pem" }) as string);
      writeFileSync(join(dir, "policy.cedar"), `permit(principal, action == Action::"refund", resource) when { context.facts.arrival.class == "verified" };\n`);
      const wiredHost = await createDoorHost(loadDoorConfig(wired.configFile));
      const wiredDoor = await serveDoor(wiredHost, { port: 0, log: () => {} });
      try {
        const through = (headers: Record<string, string>) => new Promise<Arrival>((resolve, reject) => {
          const u = new URL(wiredDoor.url);
          const req = httpRequest({ host: u.hostname, port: u.port, method: "POST", path: "/refunds", headers: { host: AUTHORITY, "content-type": "application/json", ...headers } }, (res) => {
            res.resume();
            res.on("end", () => {
              const bundle = JSON.parse(readFileSync(join(wired.receiptsDir, `${res.headers[RECEIPT_HEADER]}.json`), "utf8")) as ReceiptBundle;
              resolve((JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString("utf8")) as ReceiptStatement).predicate.facts[ARRIVAL_FACT]!.value as Arrival);
            });
          });
          req.on("error", reject);
          req.end(BODY(100));
        });
        const entry: AgentEntry = { id: agentId, owner: "india", name: "India shopper", contact: "x@india.example", capabilities: ["refunds"], agent: didKeyOf(agent.publicKey), createdAt: new Date().toISOString(), expiresAt: inDays(30), revokedAt: null };
        const forged = await through(signedBy(agent, { passport: await issuePassport(localSigner(other), PORTAL_URL, entry, 3600) }));
        expect(forged).toMatchObject({ class: "claimed", passport: { outcome: "invalid", error: expect.stringContaining(`trusted for https://registry-b.example/ only`) } });
        expect((await through(signedBy(agent))).passport).toMatchObject({ outcome: "verified", registry: PORTAL_URL });
      } finally {
        await wiredDoor.close();
        await wiredHost.close();
      }
    });

    it("reads a bound registry key from the door config, and check warns about keys bound to no URL", () => {
      const dir = mkdtempSync(join(tmpdir(), "agent-custody-registry-bound-"));
      const bound2 = buildDoorFixture(dir, origin.url, { webBotAuth: { authorities: [AUTHORITY] }, trustedRegistryKeys: [{ key: "keys/principal.pub", registry: PORTAL_URL }, { key: "keys/door.pub", registry: "https://other.example/" }] });
      const cfg = loadDoorConfig(bound2.configFile);
      expect(cfg.trustedRegistryKeys[0]).toEqual({ key: join(dir, "keys/principal.pub"), registry: PORTAL_URL });
      expect(checkDoorConfig(bound2.configFile).filter((f) => f.check === "registry keys").map((f) => f.level)).toEqual(["ok"]);
      const mixed = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-registry-mixed-")), origin.url, { webBotAuth: { authorities: [AUTHORITY] }, trustedRegistryKeys: [{ key: "keys/principal.pub", registry: PORTAL_URL }, "keys/door.pub"] });
      expect(checkDoorConfig(mixed.configFile).find((f) => f.check === "registry keys" && f.level === "warn")?.message).toContain("1 of 2 registry keys are bound to no registry URL");
      const one = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-registry-one-")), origin.url, { webBotAuth: { authorities: [AUTHORITY] }, trustedRegistryKeys: ["keys/principal.pub"] });
      expect(checkDoorConfig(one.configFile).filter((f) => f.check === "registry keys" && f.level === "warn")).toEqual([]);
      for (const bad of [{ key: "keys/principal.pub", registry: "not a url" }, { key: "keys/principal.pub", registry: "mailto:ops@registry.example" }, { key: "", registry: PORTAL_URL }, ""]) {
        expect(() => loadDoorConfig(buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-registry-bad-")), origin.url, { trustedRegistryKeys: [bad] }).configFile), JSON.stringify(bad)).toThrow();
      }
      // one key for two registries cannot both hold: check says so, and the door does not start
      const twice = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-registry-twice-")), origin.url, { webBotAuth: { authorities: [AUTHORITY] }, trustedRegistryKeys: [{ key: "keys/principal.pub", registry: PORTAL_URL }, { key: "keys/principal.pub", registry: "https://other.example/" }] });
      expect(checkDoorConfig(twice.configFile).find((f) => f.check === "registry keys" && f.level === "error")?.message).toContain("is listed twice");
      return expect(createDoorHost(loadDoorConfig(twice.configFile))).rejects.toThrow("is listed twice");
    });

    it("records a passport as unchecked at a door that trusts no registry", () => {
      const req = { method: "POST", url: "/refunds", headers: { host: AUTHORITY, [PASSPORT_HEADER]: passportHeader(passport) }, socket: { remoteAddress: "203.0.113.9" } } as unknown as DoorRequest;
      expect(classifyArrival(req, [], "refund", false, new Date().toISOString(), bound(agent)).arrival).toMatchObject({ class: "claimed", signature: "invalid", passport: { outcome: "unchecked" } });
    });

    it("refuses to start with registry keys and no webBotAuth to check the agent's signature", async () => {
      const bare = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-registry-bare-")), origin.url, { trustedRegistryKeys: ["keys/principal.pub"] });
      await expect(createDoorHost(loadDoorConfig(bare.configFile))).rejects.toThrow("trustedRegistryKeys needs webBotAuth");
    });

    it("loses the agent at the door once its passport expires after a revocation", async () => {
      const call = await owner("juliet");
      const key = generateKeyPair();
      const r = await call("POST", "/api/agents", { name: "Juliet agent", contact: "j@juliet.example", capabilities: ["refunds"], ...keyed("juliet", key), expiresAt: inDays(30) });
      expect((await call("POST", `/api/agents/${r.json.agent.id}/revoke`, {})).status).toBe(200);
      expect((await open(`/registry/agents/${r.json.agent.id}/passport`)).status).toBe(410);
      // the passport it already held lives out its hour; then the door sees it as expired
      const req = { method: "POST", url: "/refunds", headers: { host: AUTHORITY, [PASSPORT_HEADER]: passportHeader(r.json.passport) }, socket: { remoteAddress: "203.0.113.9" } } as unknown as DoorRequest;
      expect(classifyArrival(req, [], "refund", false, new Date().toISOString(), bound(key), undefined, [registryKey], true).arrival.class).toBe("verified");
      const later = new Date(Date.now() + 3601_000).toISOString();
      expect(classifyArrival(req, [], "refund", false, later, bound(key), undefined, [registryKey], true).arrival).toMatchObject({ class: "claimed", passport: { outcome: "invalid", error: expect.stringContaining("the passport is valid from") } });
    });
  });
});

