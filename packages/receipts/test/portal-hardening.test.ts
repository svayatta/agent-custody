// Rules that the portal and the hosted log enforce against a hostile caller: a request never ends the process, a
// registration never changes a tenant that exists, an account that never verified its address cannot keep the address
// from a single sign-on member, the page writes user data as text, and a disabled tenant reads its log and gets no
// new key. Postgres runs in-process through PGlite; the identity provider and Stripe are stand-ins.
import { createHmac } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PGlite } from "@electric-sql/pglite";
import { generateKeyPair } from "../src/crypto.ts";
import { postgresResolver, serveLog, type RunningLog } from "../src/log-sink.ts";
import { PostgresTenancy } from "../src/log-store.ts";
import { PortalStore, readSession, servePortal, signSession, verifyStripeSignature, type RunningPortal } from "../src/portal.ts";
import { standInIdp } from "../scripts/idp-standin.ts";

const SECRET = "portal-secret-for-tests-at-least-32-chars-long";
const WHSEC = "whsec_test_secret";
const PASSWORD = "a-long-enough-password";
const idp = standInIdp("https://idp.corp.example", "client-1", "s3cret");
const stripeCalls: string[] = [];
const stripeFetch: typeof fetch = async (url) => {
  stripeCalls.push(String(url));
  return new Response(JSON.stringify({ id: "cs_test_1", url: "https://checkout.stripe.com/c/pay/cs_test_1" }), { status: 200, headers: { "content-type": "application/json" } });
};

let db: PGlite;
let tenancy: PostgresTenancy;
let store: PortalStore;
let log: RunningLog;
let portal: RunningPortal;
let address = 0;

beforeAll(async () => {
  db = new PGlite();
  await db.query("SELECT 1");
  tenancy = new PostgresTenancy(db);
  store = new PortalStore(db);
  await tenancy.addTenant("default", "log.example.test");
  log = await serveLog(postgresResolver(tenancy), generateKeyPair(), { port: 0 });
  portal = await servePortal({ tenancy, client: db, secret: SECRET, publicUrl: log.url, portalUrl: "https://app.example.test/", trustProxy: true, ssoFetch: idp.fetch, stripe: { secretKey: "sk_test_x", webhookSecret: WHSEC, priceTeam: "price_team", fetch: stripeFetch }, log: () => {} }, { port: 0 });
}, 60_000);

afterAll(async () => {
  await portal?.close();
  await log?.close();
  await db?.close();
});

// each call comes from its own address, so the registration throttle does not decide a test
const send = async (base: string, method: string, path: string, o: { body?: unknown; cookie?: string; token?: string } = {}) => {
  const res = await fetch(`${base}${path}`, { method, redirect: "manual", signal: AbortSignal.timeout(10_000), headers: { "x-forwarded-for": `10.9.${address >> 8}.${address++ & 255}`, ...(o.body !== undefined ? { "content-type": "application/json" } : {}), ...(o.cookie ? { cookie: o.cookie } : {}), ...(o.token ? { authorization: `Bearer ${o.token}` } : {}) }, body: o.body !== undefined ? JSON.stringify(o.body) : undefined });
  const text = await res.text();
  let json: any = {};
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text, res };
};
const get = (path: string, cookie?: string) => send(portal.url, "GET", path, { cookie });
const post = (path: string, body: unknown, cookie?: string) => send(portal.url, "POST", path, { body, cookie });
const sessionOf = (r: { res: Response }) => r.res.headers.getSetCookie().find((c) => c.startsWith("custody_session="))?.split(";")[0];
const account = async (email: string, o: { verified?: boolean; tenant?: string } = {}) => {
  const u = await store.createUser(email, PASSWORD);
  if (o.verified) await store.markEmailVerified(u.id);
  if (o.tenant) await store.addMember(u.id, o.tenant);
  return { id: u.id, cookie: `custody_session=${signSession(SECRET, u.id)}` };
};
// a signature of the right number of characters, one of them two bytes long in UTF-8
const wide = (signature: string) => `é${signature.slice(1)}`;

describe("a request never ends the portal or the log", () => {
  it("a session cookie and a Stripe signature whose length in bytes differs from the expected one are refused, not thrown", () => {
    const [body, mac] = signSession(SECRET, "user-1").split(".") as [string, string];
    expect(readSession(SECRET, `${body}.${mac}`)).toBe("user-1");
    expect(readSession(SECRET, `${body}.${wide(mac)}`)).toBeNull();
    const t = Math.floor(Date.now() / 1000);
    const v1 = createHmac("sha256", WHSEC).update(`${t}.{}`).digest("hex");
    expect(verifyStripeSignature(`t=${t},v1=${v1}`, "{}", WHSEC)).toBe(true);
    expect(verifyStripeSignature(`t=${t},v1=${wide(v1)}`, "{}", WHSEC)).toBe(false);
  });

  it("the portal answers such a cookie with 401, a request target that is not a path with 400, and stays up", async () => {
    const [body, mac] = signSession(SECRET, "user-1").split(".") as [string, string];
    expect((await get("api/me", `custody_session=${body}.${wide(mac)}`)).status).toBe(401);
    expect((await get("/")).status).toBe(400);
    expect((await get("health")).status).toBe(200);
  });

  it("the portal answers 500 when its handler rejects", async () => {
    const failing = await servePortal({ tenancy, client: { query: async () => { throw new Error("the database is down"); } }, secret: SECRET, publicUrl: log.url, log: () => { throw new Error("the log sink is down"); } }, { port: 0 });
    try {
      const r = await send(failing.url, "POST", "api/login", { body: { email: "a@b.example", password: "x" } });
      expect(r.status).toBe(500);
      expect(r.json).toEqual({ error: "internal error" });
      expect((await send(failing.url, "GET", "health")).status).toBe(200);
    } finally {
      await failing.close();
    }
  });

  it("the log answers a request target that is not a path with 400, and stays up", async () => {
    expect((await send(log.url, "GET", "/")).status).toBe(400);
    expect((await send(log.url, "GET", "health")).status).toBe(200);
  });
});

describe("a registration never changes a tenant that exists", () => {
  it("createTenant makes a tenant once and leaves an existing one as it is", async () => {
    expect(await tenancy.createTenant("made-once", "made-once", "test")).toMatchObject({ id: "made-once", logId: "made-once" });
    expect(await tenancy.createTenant("made-once", "another-log", "test")).toBeNull();
    expect((await tenancy.tenant("made-once"))?.logId).toBe("made-once");
    expect((await tenancy.audit({ tenant: "made-once" })).map((e) => e.action)).toEqual(["tenant.add"]);
  });

  it("onboarding to an id that another process created is refused, when this process still caches the id as free", async () => {
    // the portal's process read the id while it was free
    expect(await tenancy.tenant("first-co")).toBeNull();
    // another process on the same database creates the tenant, with its owner and a log id of its own
    const elsewhere = new PostgresTenancy(db);
    await elsewhere.addTenant("first-co", "first-co-eu", "operator");
    const first = await account("owner@first-co.example", { verified: true, tenant: "first-co" });

    const late = await account("late@elsewhere.example", { verified: true });
    const r = await post("api/onboard", { tenant: "first-co", name: "Late", company: "Elsewhere" }, late.cookie);
    expect(r.status).toBe(409);
    expect(r.json.token).toBeUndefined();
    expect((await elsewhere.tenant("first-co"))?.logId).toBe("first-co-eu");
    expect((await store.members("first-co")).map((m) => m.id)).toEqual([first.id]);
    expect(await elsewhere.listTokens("first-co")).toEqual([]);
    expect(await store.tenantOf(late.id)).toBeNull();
  });
});

describe("an account that never verified its address does not keep the address from single sign-on", () => {
  it("such an account invites nobody, so its tenant has no other member and the provider's sign-in takes the address", async () => {
    await tenancy.addTenant("corp", "corp", "test");
    await store.setSso({ tenant: "corp", protocol: "oidc", config: { issuer: "https://idp.corp.example", clientId: "client-1", clientSecret: "s3cret" }, domains: ["corp.example"], defaultRole: "readonly", enforced: false });
    // someone registers the employee's address first, with a tenant, and never verifies the address
    const first = await post("api/register", { email: "employee@corp.example", password: PASSWORD, tenant: "squat-co", name: "Not Them", company: "Squat" });
    expect(first.status).toBe(200);
    const squatter = sessionOf(first)!;
    const helper = await account("helper@elsewhere.example", { verified: true });

    const invite = await post("api/members", { email: "helper@elsewhere.example", role: "admin" }, squatter);
    expect(invite.status).toBe(403);
    expect(invite.json.error).toMatch(/verify your email address/);
    expect((await post("api/invites/accept", { tenant: "squat-co" }, helper.cookie)).status).toBe(404);
    expect(await store.members("squat-co")).toHaveLength(1);

    const start = await get("auth/sso/corp");
    const back = new URL(idp.signIn(start.res.headers.get("location")!, { sub: "employee-1", email: "employee@corp.example" }));
    const signedIn = await get(back.pathname.slice(1) + back.search, start.res.headers.get("set-cookie")!.split(";")[0]!);
    expect(signedIn.status).toBe(200);
    expect((await get("api/me", sessionOf(signedIn)!)).json).toMatchObject({ email: "employee@corp.example", tenant: "corp", role: "readonly" });
  });

  it("an account that verified its address invites as before", async () => {
    await tenancy.addTenant("inviting-co", "inviting-co", "test");
    const owner = await account("owner@inviting-co.example", { verified: true, tenant: "inviting-co" });
    expect((await post("api/members", { email: "new@inviting-co.example", role: "reviewer" }, owner.cookie)).status).toBe(200);
  });
});

describe("user data in the page", () => {
  it.each(["a<b@example.com", "a>b@example.com", 'a"b@example.com', "a b@example.com", "a@exa<mple.com", "a@example.c>m"])("the address %s is refused at registration and at an invite", async (email) => {
    await tenancy.addTenant("mail-co", "mail-co", "test");
    const owner = await account(`owner${address}@mail-co.example`, { verified: true, tenant: "mail-co" });
    for (const r of [await post("api/register", { email, password: PASSWORD }), await post("api/members", { email, role: "readonly" }, owner.cookie)]) {
      expect(r.status).toBe(400);
      expect(r.json.error).toMatch(/valid email/);
    }
    expect(await store.userByEmail(email)).toBeNull();
  });

  it("an address with an apostrophe still registers", async () => {
    expect((await post("api/register", { email: "o'brien@example.com", password: PASSWORD })).status).toBe(200);
  });

  it("the notice about an address that is not verified writes the address as text", async () => {
    const page = (await get("")).text;
    const esc = /\n  const esc = (.*);\n/.exec(page)![1]!;
    const notice = /\n  const accountNotice = (\(me\) => \{[\s\S]*?\n  \});\n/.exec(page)![1]!;
    const el = { innerHTML: "", hidden: true };
    const accountNotice = new Function("$", "document", "api", `const esc = ${esc}; return ${notice};`)(() => el, { getElementById: () => null }, async () => ({})) as (me: unknown) => void;
    accountNotice({ emailVerified: false, mail: true, email: "<img src=x onerror=alert(1)>@example.com", providers: [], identities: [] });
    expect(el.hidden).toBe(false);
    expect(el.innerHTML).toContain("&lt;img src=x onerror=alert(1)&gt;@example.com");
    expect(el.innerHTML).not.toContain("<img");
  });
});

describe("a disabled tenant", () => {
  it("reads and exports its log, and appends nothing", async () => {
    await tenancy.addTenant("leaving-co", "leaving-co", "test");
    const { token } = await tenancy.addToken("leaving-co", "gateway");
    const append = (leafHash: string) => send(log.url, "POST", "t/leaving-co/append", { body: { leafHash }, token });
    expect((await append("ab".repeat(32))).status).toBe(200);
    expect((await append("cd".repeat(32))).status).toBe(200);
    const before = (await send(log.url, "GET", "t/leaving-co/root")).json;
    await tenancy.disableTenant("leaving-co", "operator");

    expect((await send(log.url, "GET", "t/leaving-co/root")).json).toEqual(before);
    expect((await send(log.url, "GET", "t/leaving-co/head")).status).toBe(200);
    expect((await send(log.url, "GET", "t/leaving-co/consistency?old=1&new=2")).json.hashes).toHaveLength(1);
    expect((await send(log.url, "GET", "t/leaving-co/checkpoints")).status).toBe(200);
    expect((await send(log.url, "GET", "t/leaving-co/leaves", { token })).json).toMatchObject({ size: 2, leaves: ["ab".repeat(32), "cd".repeat(32)] });
    expect((await send(log.url, "GET", "t/leaving-co/usage", { token })).json).toMatchObject({ totalLeaves: 2 });
    expect((await send(log.url, "GET", "t/leaving-co/audit", { token })).json.entries.map((e: { action: string }) => e.action)).toContain("tenant.disable");
    // the tenant's reads still need the tenant's token
    expect((await send(log.url, "GET", "t/leaving-co/leaves")).status).toBe(401);
    expect((await send(log.url, "GET", "t/leaving-co/leaves", { token: "f".repeat(64) })).status).toBe(401);
    const refused = await append("ef".repeat(32));
    expect(refused.status).toBe(404);
    expect(refused.json.error).toMatch(/disabled/);
    expect((await send(log.url, "GET", "t/leaving-co/root")).json).toEqual(before);
  });

  it("gets no new API key and starts no checkout in the portal, and still reads, revokes a key, and opens its billing", async () => {
    await tenancy.addTenant("closing-co", "closing-co", "test");
    const { tokenHash } = await tenancy.addToken("closing-co", "gateway");
    const owner = await account("owner@closing-co.example", { verified: true, tenant: "closing-co" });
    await tenancy.disableTenant("closing-co", "operator");

    const key = await post("api/keys", { label: "after" }, owner.cookie);
    expect(key.status).toBe(403);
    expect(key.json.token).toBeUndefined();
    const checkout = await post("api/checkout", {}, owner.cookie);
    expect(checkout.status).toBe(403);
    expect(stripeCalls).toEqual([]);
    expect((await tenancy.listTokens("closing-co")).map((k) => k.label)).toEqual(["gateway"]);

    expect((await get("api/me", owner.cookie)).json).toMatchObject({ tenant: "closing-co", disabled: true });
    expect((await get("api/keys", owner.cookie)).json.keys).toHaveLength(1);
    expect((await post(`api/keys/${tokenHash.slice(0, 12)}/revoke`, {}, owner.cookie)).json).toEqual({ revoked: 1 });
    // the billing portal is where a subscription is cancelled: 409 here only because this tenant has no billing record
    expect((await post("api/billing-portal", {}, owner.cookie)).status).toBe(409);
  });
});
