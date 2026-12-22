// Rules that the portal and the hosted log enforce against a hostile caller: a request never ends the process, a
// registration never changes a tenant that exists, an account that never verified its address cannot keep the address
// from a single sign-on member, the page writes user data as text, and a disabled tenant reads its log and gets no
// new key. Postgres runs in-process through PGlite, or on the server that TEST_DATABASE_URL names (test/pg.ts); the identity provider and Stripe are stand-ins.
import { createHash, createHmac } from "node:crypto";
import { request } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { testDb, type TestDb } from "./pg.ts";
import { generateKeyPair } from "../src/crypto.ts";
import type { GatewayHost } from "../src/gateway.ts";
import { serveHttp } from "../src/gateway-http.ts";
import { postgresResolver, serveLog, type RunningLog } from "../src/log-sink.ts";
import { PostgresTenancy, type LogBackend } from "../src/log-store.ts";
import { PortalStore, readSession, servePortal, signSession, totp, verifyStripeSignature, type RunningPortal } from "../src/portal.ts";
import { serveSigner } from "../src/signer.ts";
import { standInIdp } from "../scripts/idp-standin.ts";

const SECRET = "portal-secret-for-tests-at-least-32-chars-long";
const WHSEC = "whsec_test_secret";
const PASSWORD = "a-long-enough-password";
const ADMIN_HOST = "admin.example.test";
const idp = standInIdp("https://idp.corp.example", "client-1", "s3cret");
const stripeCalls: string[] = [];
const stripeFetch: typeof fetch = async (url) => {
  stripeCalls.push(String(url));
  return new Response(JSON.stringify({ id: "cs_test_1", url: "https://checkout.stripe.com/c/pay/cs_test_1" }), { status: 200, headers: { "content-type": "application/json" } });
};

let db: TestDb;
let tenancy: PostgresTenancy;
let store: PortalStore;
let log: RunningLog;
let portal: RunningPortal;
let address = 0;
const logged: string[] = [];

beforeAll(async () => {
  db = await testDb();
  await db.query("SELECT 1");
  tenancy = new PostgresTenancy(db);
  store = new PortalStore(db);
  await tenancy.addTenant("default", "log.example.test");
  log = await serveLog(postgresResolver(tenancy), generateKeyPair(), { port: 0, admin: { tenancy, host: ADMIN_HOST, portal: store, publicUrl: "https://log.example.test/" } });
  portal = await servePortal({ tenancy, client: db, secret: SECRET, publicUrl: log.url, portalUrl: "https://app.example.test/", trustProxy: true, ssoFetch: idp.fetch, mail: { apiKey: "re_test", from: "hello@example.test", fetch: async () => new Response("{}", { status: 200 }) }, stripe: { secretKey: "sk_test_x", webhookSecret: WHSEC, priceTeam: "price_team", fetch: stripeFetch }, log: (line) => void logged.push(line) }, { port: 0 });
}, 60_000);

afterAll(async () => {
  await portal?.close();
  await log?.close();
  await db?.close();
});

// each call comes from its own address, so the registration throttle does not decide a test
const send = async (base: string, method: string, path: string, o: { body?: unknown; cookie?: string; token?: string } = {}) => {
  const started = Date.now();
  const res = await fetch(`${base}${path}`, { method, redirect: "manual", signal: AbortSignal.timeout(10_000), headers: { "x-forwarded-for": `10.9.${address >> 8}.${address++ & 255}`, ...(o.body !== undefined ? { "content-type": "application/json" } : {}), ...(o.cookie ? { cookie: o.cookie } : {}), ...(o.token ? { authorization: `Bearer ${o.token}` } : {}) }, body: o.body !== undefined ? JSON.stringify(o.body) : undefined });
  const text = await res.text();
  let json: any = {};
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text, res, ms: Date.now() - started };
};
// the first definition of a function in a page's script, as source
const fromPage = (page: string, name: string) => new RegExp(`\\n +const ${name} = (.*);\\n`).exec(page)![1]!;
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

  it("the signer and the gateway answer a request target that is not a path with 400, and stay up", async () => {
    const signer = await serveSigner(generateKeyPair(), { port: 0 });
    const gateway = await serveHttp({ keyid: "k", pendingReceipts: () => 0, refusedReceipts: () => 0 } as unknown as GatewayHost, { port: 0, log: () => {} });
    try {
      for (const base of [signer.url, new URL("/", gateway.url).toString()]) {
        expect([base, (await send(base, "GET", "/")).status]).toEqual([base, 400]);
        expect([base, (await send(base, "GET", "health")).status]).toEqual([base, 200]);
      }
    } finally {
      await signer.close();
      await gateway.close();
    }
  });

  it("the log answers a failure with a fixed text and writes the detail for the operator", async () => {
    const detail = "connect ECONNREFUSED postgres://admin:s3cr3t@10.0.0.5:5432/custody, relation log_leaves";
    const fail = async (): Promise<never> => { throw new Error(detail); };
    const logged: string[] = [];
    const signer = { keyid: "k", sign: fail, keys: fail };
    const backend = { size: async () => 0, root: fail } as unknown as LogBackend;
    const down = await serveLog({ resolve: fail, tenants: async () => [] }, signer, { port: 0, log: (m) => logged.push(m) });
    const broken = await serveLog({ resolve: async () => ({ backend, logId: undefined, authorize: async () => true }), tenants: async () => [null] }, signer, { port: 0, log: (m) => logged.push(m) });
    try {
      const answers = [await send(down.url, "GET", "health"), await send(down.url, "GET", ".well-known/agent-custody-log.json"), await send(down.url, "GET", "root"), await send(broken.url, "GET", "root")];
      expect(answers.map((r) => [r.status, r.json.error])).toEqual([[503, "the signer or the log did not answer"], [503, "keys unavailable"], [503, "log unavailable"], [500, "internal error"]]);
      for (const r of answers) expect(r.text).not.toMatch(/s3cr3t|log_leaves|ECONNREFUSED/);
      expect(logged.filter((m) => m.includes(detail))).toHaveLength(4);
    } finally {
      await down.close();
      await broken.close();
    }
  });

  it("the log answers 500 when its handler rejects", async () => {
    const failing = await serveLog({ resolve: async () => { throw new Error("the database is down"); }, tenants: async () => [] }, generateKeyPair(), { port: 0, log: () => { throw new Error("the log sink is down"); } });
    try {
      const r = await send(failing.url, "GET", "root");
      expect(r.status).toBe(500);
      expect(r.json).toEqual({ error: "internal error" });
    } finally {
      await failing.close();
    }
  });

  it("the portal answers a JSON body that is not an object with 400", async () => {
    for (const body of [null, [], "text", 7]) {
      const r = await post("api/register", body);
      expect([body, r.status]).toEqual([body, 400]);
      expect(r.json.error).toMatch(/JSON object/);
    }
  });
});

describe("a registration never changes a tenant that exists", () => {
  it("createTenant makes a tenant once and leaves an existing one as it is", async () => {
    expect(await tenancy.createTenant("made-once", "made-once", "test")).toMatchObject({ id: "made-once", logId: "made-once" });
    expect(await tenancy.createTenant("made-once", "another-log", "test")).toBeNull();
    expect((await tenancy.tenant("made-once"))?.logId).toBe("made-once");
    expect((await tenancy.audit({ tenant: "made-once" })).map((e) => e.action)).toEqual(["tenant.add"]);
  });

  it("a registration cannot take the log id of a tenant that the operator onboarded", async () => {
    await tenancy.addTenant("clinic", "clinic-eu", "operator");
    const other = await account("other@clinic-eu.example", { verified: true });
    const r = await post("api/onboard", { tenant: "clinic-eu", name: "Other", company: "Other" }, other.cookie);
    expect(r.status).toBe(409);
    expect(r.json.token).toBeUndefined();
    expect(await new PostgresTenancy(db).tenant("clinic-eu")).toBeNull();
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

  it("an account that verified its address invites as before, and the invite is accepted", async () => {
    await tenancy.addTenant("inviting-co", "inviting-co", "test");
    const owner = await account("owner@inviting-co.example", { verified: true, tenant: "inviting-co" });
    expect((await post("api/members", { email: "new@inviting-co.example", role: "reviewer" }, owner.cookie)).status).toBe(200);
    const invited = await account("new@inviting-co.example", { verified: true });
    expect((await get("api/me", invited.cookie)).json.invites).toEqual([{ tenant: "inviting-co", role: "reviewer" }]);
    expect((await post("api/invites/accept", { tenant: "inviting-co" }, invited.cookie)).status).toBe(200);
  });

  it("an invite whose sender is no longer a member does not count", async () => {
    await tenancy.addTenant("parting-co", "parting-co", "test");
    const owner = await account("owner@parting-co.example", { verified: true, tenant: "parting-co" });
    const admin = await account("admin@parting-co.example", { verified: true });
    await store.addMember(admin.id, "parting-co", "admin");
    expect((await post("api/members", { email: "friend@elsewhere.example", role: "admin" }, admin.cookie)).status).toBe(200);
    expect((await post(`api/members/${admin.id}/remove`, {}, owner.cookie)).status).toBe(200);
    const friend = await account("friend@elsewhere.example", { verified: true });
    expect((await get("api/me", friend.cookie)).json.invites).toEqual([]);
    expect((await post("api/invites/accept", { tenant: "parting-co" }, friend.cookie)).status).toBe(404);
  });

  it("an invite whose sender may no longer give its role does not count, and the list says so", async () => {
    await tenancy.addTenant("demoting-co", "demoting-co", "test");
    const owner = await account("owner@demoting-co.example", { verified: true, tenant: "demoting-co" });
    const second = await account("second@demoting-co.example", { verified: true });
    await store.addMember(second.id, "demoting-co", "owner");
    expect((await post("api/members", { email: "asowner@elsewhere.example", role: "owner" }, second.cookie)).status).toBe(200);
    expect((await post("api/members", { email: "asadmin@elsewhere.example", role: "admin" }, second.cookie)).status).toBe(200);
    const listed = async () => Object.fromEntries((await get("api/members", owner.cookie)).json.invites.map((i: { email: string; valid: boolean }) => [i.email.split("@")[0], i.valid]));
    const [asOwner, asAdmin] = [await account("asowner@elsewhere.example", { verified: true }), await account("asadmin@elsewhere.example", { verified: true })];
    expect(await listed()).toEqual({ asowner: true, asadmin: true });
    // an admin gives admin, but not owner
    expect((await post(`api/members/${second.id}/role`, { role: "admin" }, owner.cookie)).status).toBe(200);
    expect(await listed()).toEqual({ asowner: false, asadmin: true });
    expect((await post("api/invites/accept", { tenant: "demoting-co" }, asOwner.cookie)).status).toBe(404);
    expect((await post(`api/members/${second.id}/role`, { role: "readonly" }, owner.cookie)).status).toBe(200);
    expect(await listed()).toEqual({ asowner: false, asadmin: false });
    expect((await get("api/me", asAdmin.cookie)).json.invites).toEqual([]);
    expect((await post("api/invites/accept", { tenant: "demoting-co" }, asAdmin.cookie)).status).toBe(404);
  });

  it("an invite whose sender never verified their address does not count: it is not shown and not accepted", async () => {
    await tenancy.addTenant("early-co", "early-co", "test");
    const sender = await account("sender@early-co.example", { tenant: "early-co" });
    // a row that an earlier version stored
    await store.invite("early-co", "guest@elsewhere.example", "admin", "sender@early-co.example");
    const guest = await account("guest@elsewhere.example", { verified: true });

    expect((await get("api/me", guest.cookie)).json.invites).toEqual([]);
    expect((await post("api/invites/accept", { tenant: "early-co" }, guest.cookie)).status).toBe(404);
    expect((await store.members("early-co")).map((m) => m.id)).toEqual([sender.id]);
    // the invite counts from the time its sender verifies the address
    await store.markEmailVerified(sender.id);
    expect((await get("api/me", guest.cookie)).json.invites).toEqual([{ tenant: "early-co", role: "admin" }]);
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

  it("an address of 65,000 characters is refused at once, at registration, at an invite, and at a password reset", async () => {
    await tenancy.addTenant("mail-co", "mail-co", "test");
    const owner = await account("long@mail-co.example", { verified: true, tenant: "mail-co" });
    const email = `a@${".".repeat(65_000)}"`;
    for (const r of [await post("api/register", { email, password: PASSWORD }), await post("api/password/forgot", { email }), await post("api/members", { email, role: "readonly" }, owner.cookie)]) {
      expect(r.status).toBe(400);
      expect(r.ms).toBeLessThan(2_000);
    }
  });

  it("the pages escape an apostrophe, and the admin page's mail link holds the address only", async () => {
    const page = (await get("")).text;
    // the admin page answers on its own host only, and fetch always names the socket's address
    const admin = await new Promise<string>((resolve, reject) => {
      const req = request(new URL("admin", log.url), { headers: { host: ADMIN_HOST } }, (res) => {
        let body = "";
        res.on("data", (c) => (body += c));
        res.on("end", () => resolve(body));
      });
      req.on("error", reject);
      req.end();
    });
    for (const html of [page, admin]) {
      const esc = new Function(`return ${fromPage(html, "esc")};`)() as (s: string) => string;
      expect(esc(`o'brien "<&>`)).toBe("o&#39;brien &quot;&lt;&amp;&gt;");
    }
    const reach = new Function(`const esc = ${fromPage(admin, "esc")}; return ${fromPage(admin, "reach")};`)() as (x: unknown) => string;
    expect(reach({ email: "o'brien@example.com?cc=other@example.com&subject=s" })).toMatch(/^<a href="mailto:o&#39;brien@example\.com%3Fcc%3Dother@example\.com%26subject%3Ds">/);
    const u = await store.createUser("d'arcy@example.com", PASSWORD);
    expect((await get(`verify-email?token=${signSession(SECRET, `verify:${u.id}`)}`)).text).toContain("Confirming d&#39;arcy@example.com");
  });

  it("an address with an apostrophe still registers", async () => {
    expect((await post("api/register", { email: "o'brien@example.com", password: PASSWORD })).status).toBe(200);
  });

  it("the notice about an address that is not verified writes the address as text", async () => {
    const page = (await get("")).text;
    const esc = fromPage(page, "esc");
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
    // a caller with no token of the tenant learns nothing about the disable
    expect((await send(log.url, "POST", "t/leaving-co/append", { body: { leafHash: "ef".repeat(32) } })).status).toBe(401);
    const refused = await append("ef".repeat(32));
    expect(refused.status).toBe(404);
    expect(refused.json.error).toMatch(/disabled/);
    expect((await send(log.url, "GET", "t/leaving-co/root")).json).toEqual(before);
  });

  it("gets no new API key and starts no checkout in the portal, and still reads, revokes a key, and opens its billing", async () => {
    await tenancy.addTenant("closing-co", "closing-co", "test");
    const { tokenHash } = await tenancy.addToken("closing-co", "gateway");
    const owner = await account("owner@closing-co.example", { verified: true, tenant: "closing-co" });
    const policy = await tenancy.addPolicy("closing-co", "v1", "permit(principal, action, resource);", "test");
    expect((await post("api/members", { email: "before@closing-co.example", role: "readonly" }, owner.cookie)).status).toBe(200);
    await tenancy.disableTenant("closing-co", "operator");

    for (const [path, body] of [["api/policies", { name: "v2", text: "forbid(principal, action, resource);" }], [`api/policies/${policy.id}/remove`, {}], ["api/members", { email: "after@closing-co.example", role: "readonly" }]] as const) {
      const r = await post(path, body, owner.cookie);
      expect([path, r.status]).toEqual([path, 403]);
      expect(r.json.error).toMatch(/disabled/);
    }
    expect((await tenancy.listPolicies("closing-co")).map((p) => p.name)).toEqual(["v1"]);
    expect((await store.invitesOf("closing-co")).map((i) => i.email)).toEqual(["before@closing-co.example"]);
    expect((await post("api/invites/remove", { email: "before@closing-co.example" }, owner.cookie)).json).toEqual({ removed: true });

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

  it("takes no new member: an invite from before the disable is not accepted, and single sign-on adds nobody", async () => {
    await tenancy.addTenant("late-co", "late-co", "test");
    const owner = await account("owner@late.example", { verified: true, tenant: "late-co" });
    expect((await post("api/members", { email: "after-disable@elsewhere.example", role: "admin" }, owner.cookie)).status).toBe(200);
    await store.setSso({ tenant: "late-co", protocol: "oidc", config: { issuer: "https://idp.corp.example", clientId: "client-1", clientSecret: "s3cret" }, domains: ["late.example"], defaultRole: "readonly", enforced: false });
    await tenancy.disableTenant("late-co", "operator");

    const late = await account("after-disable@elsewhere.example", { verified: true });
    const accepted = await post("api/invites/accept", { tenant: "late-co" }, late.cookie);
    expect(accepted.status).toBe(403);
    expect(accepted.json.error).toMatch(/disabled/);
    const ssoAs = async (sub: string, email: string) => {
      const start = await get("auth/sso/late-co");
      const back = new URL(idp.signIn(start.res.headers.get("location")!, { sub, email }));
      return get(back.pathname.slice(1) + back.search, start.res.headers.get("set-cookie")!.split(";")[0]!);
    };
    expect((await ssoAs("newbie-1", "newbie@late.example")).status).toBe(403);
    expect(logged).toContain("agent-custody portal: single sign-on for late-co refused: late-co is disabled; it takes no new member");
    expect((await store.members("late-co")).map((m) => m.email)).toEqual(["owner@late.example"]);
    // a member signs in as before
    expect((await ssoAs("owner-1", "owner@late.example")).status).toBe(200);
  });

  it("as the default tenant, keeps the log's health at 503 as before, while its reads answer", async () => {
    const own = new PostgresTenancy(db, { prefix: "h_" });
    await own.addTenant("default", "h.example.test");
    await own.disableTenant("default", "operator");
    const server = await serveLog(postgresResolver(own), generateKeyPair(), { port: 0 });
    try {
      const health = await send(server.url, "GET", "health");
      expect([health.status, health.json.ok]).toEqual([503, false]);
      expect((await send(server.url, "GET", "root")).status).toBe(200);
    } finally {
      await server.close();
    }
  });
});

describe("a session ends on the server", () => {
  const login = async (email: string) => sessionOf(await post("api/login", { email, password: PASSWORD }))!;
  const b32decode = (t: string) => Buffer.from([...t].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("").match(/.{8}/g)!.map((b) => parseInt(b, 2)));

  it("a sign-out ends the session that it signs out, and needs a JSON request like every other write", async () => {
    await account("leave@example.com", { verified: true });
    const session = await login("leave@example.com");
    const other = await login("leave@example.com");
    expect((await send(portal.url, "POST", "api/logout", { cookie: session })).status).toBe(415);
    expect((await get("api/me", session)).status).toBe(200);
    expect((await post("api/logout", {}, session)).status).toBe(200);
    expect((await get("api/me", session)).status).toBe(401);
    // the signed part names the session: a cookie with more parts is not another session
    expect((await get("api/me", `${session}.x`)).status).toBe(401);
    expect((await get("api/me", `${session}.`)).status).toBe(401);
    expect((await get("api/me", other)).status).toBe(200);
    // the record stays an hour past the cookie's end, for a database clock that is behind
    const body = session.split("=")[1]!.split(".")[0]!;
    const spent = (await db.query("SELECT expires_at FROM portal_spent WHERE id = $1", [`session:${createHash("sha256").update(body).digest("hex")}`])).rows as { expires_at: string }[];
    expect(new Date(spent[0]!.expires_at).getTime()).toBe(JSON.parse(Buffer.from(body, "base64url").toString()).e + 3_600_000);
  });

  it("turning on two-step sign-in ends the sessions of the account in the same write", async () => {
    const u = await account("mfa-store@example.com", { verified: true });
    expect((await get("api/me", u.cookie)).status).toBe(200);
    await store.enableMfa(u.id);
    expect((await get("api/me", u.cookie)).status).toBe(401);
  });

  it("a change of two-step sign-in ends the other sessions of the account and goes in the audit; the session that made the change goes on", async () => {
    const u = await account("twostep@example.com", { verified: true });
    const other = await login("twostep@example.com");
    const key = b32decode((await post("api/mfa/setup", {}, u.cookie)).json.secret);
    // each code is one step after the last, so none is a used code
    const code = (k: number) => totp(key, Math.floor(Date.now() / 30_000) + k);
    const on = await post("api/mfa/enable", { code: code(-1) }, u.cookie);
    expect(on.json.mfa).toBe(true);
    expect((await get("api/me", other)).status).toBe(401);
    expect((await get("api/me", u.cookie)).status).toBe(401);
    const current = sessionOf(on)!;
    expect((await get("api/me", current)).json).toMatchObject({ mfa: true });
    expect((await post("api/mfa/recovery", { code: code(0) }, current)).json.recoveryCodes).toHaveLength(10);
    const off = await post("api/mfa/disable", { code: code(1) }, current);
    expect(off.json).toEqual({ mfa: false });
    expect((await get("api/me", current)).status).toBe(401);
    expect((await get("api/me", sessionOf(off)!)).json).toMatchObject({ mfa: false });
    const audit = (await tenancy.audit({})).filter((e) => e.detail.email === "twostep@example.com").reverse();
    expect(audit.map((e) => [e.action, e.actor])).toEqual([["user.mfa-on", "portal:twostep@example.com"], ["user.mfa-recovery", "portal:twostep@example.com"], ["user.mfa-off", "portal:twostep@example.com"]]);
  });
});

describe("members", () => {
  it("each change of a member or a role goes in the audit, with the actor, the member, and the change", async () => {
    await tenancy.addTenant("audit-co", "audit-co", "test");
    const owner = await account("owner@audit.example", { verified: true, tenant: "audit-co" });
    expect((await post("api/members", { email: "pia@audit.example", role: "admin" }, owner.cookie)).status).toBe(200);
    expect((await post("api/invites/remove", { email: "pia@audit.example" }, owner.cookie)).json).toEqual({ removed: true });
    expect((await post("api/members", { email: "pia@audit.example", role: "reviewer" }, owner.cookie)).status).toBe(200);
    const pia = await account("pia@audit.example", { verified: true });
    expect((await post("api/invites/accept", { tenant: "audit-co" }, pia.cookie)).status).toBe(200);
    expect((await post(`api/members/${pia.id}/role`, { role: "admin" }, owner.cookie)).status).toBe(200);
    expect((await post(`api/members/${pia.id}/remove`, {}, owner.cookie)).status).toBe(200);
    const by = "portal:owner@audit.example";
    expect((await tenancy.audit({ tenant: "audit-co" })).reverse().slice(1).map((e) => [e.action, e.actor, e.detail])).toEqual([
      ["member.invite", by, { email: "pia@audit.example", role: "admin" }],
      ["member.uninvite", by, { email: "pia@audit.example" }],
      ["member.invite", by, { email: "pia@audit.example", role: "reviewer" }],
      ["member.join", "portal:pia@audit.example", { email: "pia@audit.example", role: "reviewer", by: "invite" }],
      ["member.role", by, { member: pia.id, email: "pia@audit.example", from: "reviewer", to: "admin" }],
      ["member.remove", by, { member: pia.id, email: "pia@audit.example", role: "admin" }],
    ]);
  });

  it("a tenant that must sign in through its identity provider invites only addresses in the provider's domains", async () => {
    await tenancy.addTenant("only-co", "only-co", "test");
    await store.setSso({ tenant: "only-co", protocol: "oidc", config: { issuer: "https://idp.only.example", clientId: "c", clientSecret: "s" }, domains: ["only.example"], defaultRole: "readonly", enforced: true });
    const owner = `custody_session=${signSession(SECRET, (await account("owner@only.example", { verified: true, tenant: "only-co" })).id, undefined, "sso:only-co")}`;
    expect((await post("api/members", { email: "out@elsewhere.example", role: "readonly" }, owner)).status).toBe(400);
    expect((await post("api/members", { email: "in@only.example", role: "readonly" }, owner)).status).toBe(200);
  });

  it("invites and verification mails have a limit per address and per account", async () => {
    await tenancy.addTenant("mail-co", "mail-co", "test");
    const owner = await account("owner@mail.example", { verified: true, tenant: "mail-co" });
    for (let i = 0; i < 20; i++) expect((await post("api/members", { email: `n${i}@mail.example`, role: "readonly" }, owner.cookie)).status).toBe(200);
    expect((await post("api/members", { email: "n20@mail.example", role: "readonly" }, owner.cookie)).status).toBe(429);
    const admin = await account("admin@mail.example", { verified: true, tenant: "mail-co" });
    for (let i = 0; i < 3; i++) expect((await post("api/members", { email: "often@mail.example", role: "readonly" }, admin.cookie)).status).toBe(200);
    expect((await post("api/members", { email: "often@mail.example", role: "readonly" }, admin.cookie)).status).toBe(429);
    const unverified = await account("unsure@mail.example");
    for (let i = 0; i < 3; i++) expect((await post("api/verify-email/resend", {}, unverified.cookie)).status).toBe(200);
    expect((await post("api/verify-email/resend", {}, unverified.cookie)).status).toBe(429);
  });
});

describe("a Stripe webhook changes a plan only as payment and the operator allow", () => {
  const t0 = Math.floor(Date.now() / 1000);
  let n = 0;
  const hook = async (created: number, type: string, object: Record<string, unknown>) => {
    const payload = JSON.stringify({ id: `evt_rule_${n++}`, created, type, data: { object } });
    const t = Math.floor(Date.now() / 1000);
    const signature = `t=${t},v1=${createHmac("sha256", WHSEC).update(`${t}.${payload}`).digest("hex")}`;
    expect((await fetch(`${portal.url}stripe/webhook`, { method: "POST", headers: { "content-type": "application/json", "stripe-signature": signature }, body: payload })).status).toBe(200);
  };
  const checkout = (tenant: string, payment_status: string) => ({ id: `cs_${tenant}`, client_reference_id: tenant, customer: `cus_${tenant}`, subscription: `sub_${tenant}`, payment_status });
  const state = async (tenant: string) => [(await tenancy.tenant(tenant))!.plan, (await store.billing(tenant))?.status];

  it("a paid checkout raises the free plan only, and a subscription event leaves the plan that the operator set last", async () => {
    await tenancy.addTenant("ent-co", "ent-co", "test");
    await tenancy.setPlan("ent-co", "enterprise", "operator");
    await hook(t0, "checkout.session.completed", checkout("ent-co", "paid"));
    expect(await state("ent-co")).toEqual(["enterprise", "active"]);

    await tenancy.addTenant("comp-co", "comp-co", "test");
    await hook(t0, "checkout.session.completed", checkout("comp-co", "paid"));
    expect(await state("comp-co")).toEqual(["team", "active"]);
    await tenancy.setPlan("comp-co", "team", "operator");
    await hook(t0 + 1, "customer.subscription.deleted", { id: "sub_comp-co", status: "canceled" });
    expect(await state("comp-co")).toEqual(["team", "canceled"]);
    expect(logged.some((l) => l.includes("left tenant comp-co on team: an operator set the plan last (operator)"))).toBe(true);
  });

  it("a checkout that is not paid yet changes no plan; the payment that follows decides", async () => {
    await tenancy.addTenant("bank-co", "bank-co", "test");
    await hook(t0, "checkout.session.completed", checkout("bank-co", "unpaid"));
    expect(await state("bank-co")).toEqual(["free", "incomplete"]);
    await hook(t0 + 1, "checkout.session.async_payment_failed", checkout("bank-co", "unpaid"));
    expect(await state("bank-co")).toEqual(["free", "payment_failed"]);
    await hook(t0 + 2, "checkout.session.async_payment_succeeded", checkout("bank-co", "paid"));
    expect(await state("bank-co")).toEqual(["team", "active"]);
  });

  it("a cancellation that arrives before its checkout holds, also in the same second", async () => {
    await tenancy.addTenant("quick-co", "quick-co", "test");
    await hook(t0 + 5, "customer.subscription.deleted", { id: "sub_quick-co", status: "canceled", metadata: { tenant: "quick-co" } });
    await hook(t0 + 5, "checkout.session.completed", checkout("quick-co", "paid"));
    expect(await state("quick-co")).toEqual(["free", "canceled"]);
  });

  it("a cancellation that arrives before the checkout of a second subscription holds", async () => {
    await tenancy.addTenant("again-co", "again-co", "test");
    await hook(t0, "checkout.session.completed", checkout("again-co", "paid"));
    await hook(t0 + 1, "customer.subscription.deleted", { id: "sub_again-co", status: "canceled" });
    expect(await state("again-co")).toEqual(["free", "canceled"]);
    await hook(t0 + 2, "customer.subscription.deleted", { id: "sub_again-2", status: "canceled", metadata: { tenant: "again-co" } });
    await hook(t0 + 2, "checkout.session.completed", { ...checkout("again-co", "paid"), id: "cs_again-2", subscription: "sub_again-2" });
    expect([...(await state("again-co")), (await store.billing("again-co"))?.subscriptionId]).toEqual(["free", "canceled", "sub_again-2"]);
  });

  it("after a checkout that did not pay, the subscription of a new checkout counts before its checkout arrives", async () => {
    await tenancy.addTenant("retry-co", "retry-co", "test");
    await hook(t0, "checkout.session.completed", checkout("retry-co", "unpaid"));
    await hook(t0 + 1, "checkout.session.async_payment_failed", checkout("retry-co", "unpaid"));
    await hook(t0 + 2, "customer.subscription.updated", { id: "sub_retry-2", status: "active", metadata: { tenant: "retry-co" } });
    expect([...(await state("retry-co")), (await store.billing("retry-co"))?.subscriptionId]).toEqual(["team", "active", "sub_retry-2"]);
  });

  it("while a subscription is live, the metadata of another subscription does not replace it", async () => {
    await tenancy.addTenant("live-co", "live-co", "test");
    await hook(t0, "checkout.session.completed", checkout("live-co", "paid"));
    await hook(t0 + 1, "customer.subscription.deleted", { id: "sub_other", status: "canceled", metadata: { tenant: "live-co" } });
    expect([...(await state("live-co")), (await store.billing("live-co"))?.subscriptionId]).toEqual(["team", "active", "sub_live-co"]);
  });
});
