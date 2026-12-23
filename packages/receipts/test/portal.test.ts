// The portal is the tenant's own door: register and get a tenant and a key shown once, sign in, see the numbers
// the log keeps, mint and revoke keys, pay. Nothing here is reachable without a session except the Stripe webhook,
// which is reachable only with Stripe's signature. Postgres runs in-process through PGlite, or on the server that TEST_DATABASE_URL names (test/pg.ts); the log server runs
// beside the portal on the same tenancy so the dashboard's numbers come from real appends; Stripe is a stand-in
// that answers the two calls the portal makes.
import { createHash, createHmac, generateKeyPairSync } from "node:crypto";
import { Script } from "node:vm";
import { inflateRawSync } from "node:zlib";
import { SignedXml } from "xml-crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { testDb, type TestDb } from "./pg.ts";
import { generateKeyPair } from "../src/crypto.ts";
import { httpLog, postgresResolver, serveLog, type RunningLog } from "../src/log-sink.ts";
import { readFileSync } from "node:fs";
import { AUDIT_ACTIONS, PLAN_QUOTAS, PostgresTenancy } from "../src/log-store.ts";
import { deliverMail, founderNote, PLAN_CARDS, PortalStore, qrMatrix, qrSvg, renderMail, readSession, readSessionVia, ROLES, sendFollowUps, servePortal, signSession, totp, verifyStripeSignature, type Role, type RunningPortal } from "../src/portal.ts";
import { policyDigest } from "../src/policy.ts";
import { standInIdp } from "../scripts/idp-standin.ts";

let db: TestDb;
let tenancy: PostgresTenancy;
let log: RunningLog;
let portal: RunningPortal;
const stripeCalls: { path: string; body: URLSearchParams }[] = [];
const mails: { to: string[]; subject: string; text: string; html: string; from: string; reply_to?: string; headers?: Record<string, string> }[] = [];
/** who GitHub says the signed-in user is; a test changes it to play another person */
let gh = { id: 4242, email: "Octo@Example.com" };
/** the emails GitHub reports for the signed-in user; a test changes it to play a user with no verified email */
let ghEmails: { email: string; primary: boolean; verified: boolean }[] | null = null;
/** the claims Google's id token carries; a test changes it to play a user whose email is not verified */
let googleClaims = { sub: "g-1", email: "Gina@Example.com", email_verified: true };
// GitHub's and Google's endpoints, stood in: a code becomes a token, a token becomes a subject and a verified email
const oauthFetch: typeof fetch = async (url, init) => {
  const u = String(url);
  const j = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
  if (u === "https://github.com/login/oauth/access_token") { const b = JSON.parse(String(init?.body)); return j(b.code === "gh-code" && b.client_secret === "gh_secret" ? { access_token: "gh-token" } : { error: "bad_verification_code" }); }
  if (u === "https://api.github.com/user") return j({ id: gh.id, login: "octo" });
  if (u === "https://api.github.com/user/emails") return j(ghEmails ?? [{ email: "old@example.com", primary: false, verified: false }, { email: gh.email, primary: true, verified: true }]);
  if (u === "https://oauth2.googleapis.com/token") { const b = new URLSearchParams(String(init?.body)); const claims = Buffer.from(JSON.stringify(googleClaims)).toString("base64url"); return j(b.get("code") === "g-code" ? { id_token: `h.${claims}.s` } : { error: "invalid_grant" }); }
  return new Response("not stood in: " + u, { status: 500 });
};
const mailFetch: typeof fetch = async (_url, init) => { mails.push(JSON.parse(String(init?.body))); return new Response("{}", { status: 200 }); };
const stripeFetch: typeof fetch = async (url, init) => {
  const path = String(url).replace("https://api.stripe.com/v1/", "");
  stripeCalls.push({ path, body: new URLSearchParams(String(init?.body ?? "")) });
  if (path === "checkout/sessions") return new Response(JSON.stringify({ id: "cs_test_1", url: "https://checkout.stripe.com/c/pay/cs_test_1" }), { status: 200, headers: { "content-type": "application/json" } });
  if (path === "billing_portal/sessions") return new Response(JSON.stringify({ url: "https://billing.stripe.com/p/session/x" }), { status: 200, headers: { "content-type": "application/json" } });
  return new Response(JSON.stringify({ error: { message: "no such route" } }), { status: 404 });
};
const SECRET = "portal-secret-for-tests-at-least-32-chars-long";
const WHSEC = "whsec_test_secret";

beforeAll(async () => {
  db = await testDb();
  await db.query("SELECT 1");
  tenancy = new PostgresTenancy(db, { quotas: { free: 3 } });
  await tenancy.addTenant("default", "log.example.test");
  log = await serveLog(postgresResolver(tenancy), generateKeyPair(), { port: 0 });
  portal = await servePortal({ tenancy, client: db, secret: SECRET, publicUrl: log.url, checkpointsUrl: "https://checkpoints.example.test/", keyid: "abc123", portalUrl: "https://app.example.test/", stripe: { secretKey: "sk_test_x", webhookSecret: WHSEC, priceTeam: "price_team", fetch: stripeFetch }, mail: { apiKey: "re_test", from: "hello@example.test", notify: "sales@example.test", replyTo: "team@example.test", fetch: mailFetch }, oauth: { github: { clientId: "gh_id", clientSecret: "gh_secret" }, google: { clientId: "g_id", clientSecret: "g_secret" }, fetch: oauthFetch }, log: () => {} }, { port: 0 });
}, 60_000);

afterAll(async () => {
  await portal?.close();
  await log?.close();
  await db?.close();
});

/** a browser: keeps the cookie, sends JSON; pass a session cookie to start signed in */
function browser(initialCookie = "") {
  let cookie = initialCookie;
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(new URL(path, portal.url), { method, headers: { ...(cookie ? { cookie } : {}), ...(body !== undefined ? { "content-type": "application/json" } : {}) }, body: body !== undefined ? JSON.stringify(body) : undefined });
    const set = res.headers.get("set-cookie");
    if (set) cookie = set.split(";")[0]!;
    return { status: res.status, json: (await res.json().catch(() => ({}))) as any };
  };
  return { call, cookieValue: () => cookie };
}

describe("the tenant portal", () => {
  it("registers an account with a tenant and a first key shown once, then the dashboard shows the log's numbers as appends land", async () => {
    const b = browser();
    const bad = await b.call("POST", "/api/register", { email: "dana@example.com", password: "short", tenant: "acme" });
    expect(bad.status).toBe(400);
    const taken = await b.call("POST", "/api/register", { email: "dana@example.com", password: "a-long-enough-password", tenant: "default" });
    expect(taken.status).toBe(400); // reserved
    // who is registering is part of the record: a name and an organisation are required, the rest is optional and checked for shape
    const nameless = await b.call("POST", "/api/register", { email: "dana@example.com", password: "a-long-enough-password", tenant: "acme", company: "Acme" });
    expect(nameless.status).toBe(400);
    expect(nameless.json.error).toMatch(/your name/);
    const badHandle = await b.call("POST", "/api/register", { email: "dana@example.com", password: "a-long-enough-password", tenant: "acme", name: "Dana", company: "Acme", telegram: "@no spaces" });
    expect(badHandle.status).toBe(400);
    const r = await b.call("POST", "/api/register", { email: "Dana@Example.com", password: "a-long-enough-password", tenant: "acme", name: "Dana Ortiz", company: "Acme Ltd", role: "Head of Platform", phone: "+44 20 7946 0000", telegram: "@dana_ortiz" });
    expect(r.status).toBe(200);
    expect(await new PortalStore(db).registrations()).toEqual([{ tenantId: "acme", email: "dana@example.com", registeredAt: expect.any(String), billing: null, name: "Dana Ortiz", company: "Acme Ltd", role: "Head of Platform", phone: "+44 20 7946 0000", telegram: "dana_ortiz" }]);
    expect(r.json).toMatchObject({ tenant: "acme", logId: "acme", plan: "free" });
    expect(r.json.token).toMatch(/^[0-9a-f]{64}$/);
    expect(r.json.welcome).toContain("t/acme/");
    // the same sheet as data, so the page can show it as steps at registration and again under Setup
    expect(r.json.setup).toMatchObject({ log: expect.stringContaining("t/acme/"), logId: "acme", checkpoints: "https://checkpoints.example.test/acme/latest.json", keyid: "abc123", config: expect.stringContaining('"hashOnly": true'), verify: expect.stringContaining("--log-id acme"), export: expect.stringContaining("--tenant acme") });
    expect(r.json.exportCommand).toContain("--tenant acme");
    expect(readSession(SECRET, b.cookieValue().split("=")[1])).toBeTruthy();
    // the same email or tenant again is refused
    expect((await browser().call("POST", "/api/register", { email: "dana@example.com", password: "a-long-enough-password", tenant: "other", name: "Someone", company: "Somewhere" })).status).toBe(409);
    expect((await browser().call("POST", "/api/register", { email: "x@example.com", password: "a-long-enough-password", tenant: "acme", name: "Someone", company: "Somewhere" })).status).toBe(409);

    // one email to the operator with the contact details, and only the verification link to an address that nobody confirmed
    await new Promise((r) => setTimeout(r, 50));
    expect(mails.map((m) => [m.to[0], m.subject])).toEqual([["sales@example.test", "New registration: Acme Ltd (acme)"], ["dana@example.com", "Verify your email address for agent-custody"]]);
    expect(mails[1]!.text).toMatch(/verify-email\?token=/);
    expect(mails[1]!.text).not.toMatch(/Dana|Acme/);
    expect(mails.every((m) => m.reply_to === "team@example.test" && m.html.startsWith("<!doctype html>"))).toBe(true);
    expect(mails[1]!.html).toContain("Confirm email address");
    expect(mails[0]!.text).toContain("+44 20 7946 0000");
    expect(mails[0]!.text).toContain("@dana_ortiz");
    const pageRes = await fetch(portal.url);
    const page = await pageRes.text();
    // the page's own script must parse: a quote escaped once inside the TypeScript template literal once left the page blank
    for (const m of page.matchAll(/<script>([\s\S]*?)<\/script>/g)) new Script(m[1]!);
    // browsers compile a pattern attribute with the v flag, and drop one that does not compile
    for (const m of page.matchAll(/ pattern="([^"]*)"/g)) new RegExp(`^(?:${m[1]})$`, "v");
    expect(pageRes.headers.get("content-security-policy")).toContain("img-src 'self'");
    expect(page).toContain('data-view="setup"');
    expect(page).toContain('rel="icon" href="/favicon.svg"');
    expect(page).toContain('id="themeToggle"');
    // dialogs and messages are in the page, not in the browser: no confirm(), a live region for results, and a Retry for a failed load
    expect(page).not.toMatch(/\bconfirm\(/);
    expect(page).toContain('<dialog id="dlg"');
    expect(page).toContain('id="toast" class="toast" role="status" aria-live="polite"');
    expect(page).toContain('id="retry"');
    expect(page).toContain("Paste a receipt file or a 64-character digest.");
    expect(page).toContain("Read-only");
    expect(page).toMatch(/id="themeToggle" type="button" aria-label="Dark mode" aria-pressed="false"[^>]*><svg/);
    expect(page).toContain(':root[data-theme="dark"]');
    const icon = await fetch(new URL("favicon.svg", portal.url));
    expect(icon.status).toBe(200);
    expect(icon.headers.get("content-type")).toBe("image/svg+xml");
    const me = await b.call("GET", "/api/me");
    expect(me.json).toMatchObject({ email: "dana@example.com", tenant: "acme", plan: "free", used: 0, quota: 3, billing: true });
    // the key works on the log; the dashboard reflects the appends
    const sink = httpLog(`${log.url}t/acme/`, { token: r.json.token, hashOnly: true });
    await sink.append("one");
    await sink.append("two");
    const o = await b.call("GET", "/api/overview");
    expect(o.json).toMatchObject({ tenant: "acme", used: 2, quota: 3, treeSize: 2, latestCheckpoint: null });
    expect(o.json.months.at(-1)).toMatchObject({ appends: 2 });
    expect(o.json.keys).toHaveLength(1);
    expect(o.json.audit.map((e: any) => e.action)).toEqual(["token.add", "tenant.add"]);
    expect(o.json.audit[1].actor).toBe("portal:dana@example.com");
    await vi.waitFor(async () => expect((await b.call("GET", "/api/keys")).json.keys[0].lastUsedAt).toMatch(/^\d{4}-/));
    expect(o.json.urls.checkpoints).toBe("https://checkpoints.example.test/acme/latest.json");
  });

  it("signs in and out, throttles wrong passwords, and refuses every tenant route without a session or with a forged cookie", async () => {
    const b = browser();
    expect((await b.call("POST", "/api/login", { email: "dana@example.com", password: "wrong-password!" })).status).toBe(401);
    expect((await b.call("POST", "/api/login", { email: "dana@example.com", password: "a-long-enough-password" })).status).toBe(200);
    expect((await b.call("GET", "/api/me")).status).toBe(200);
    expect((await b.call("POST", "/api/logout", {})).status).toBe(200);
    expect((await b.call("GET", "/api/me")).status).toBe(401);
    const forged = await fetch(new URL("/api/me", portal.url), { headers: { cookie: `custody_session=${signSession("another-secret-that-is-not-the-one", "someone")}` } });
    expect(forged.status).toBe(401);
    // a write without a JSON body is refused even with a session, which is the cross-site guard
    const c = browser();
    await c.call("POST", "/api/login", { email: "dana@example.com", password: "a-long-enough-password" });
    const noJson = await fetch(new URL("/api/keys", portal.url), { method: "POST", headers: { cookie: c.cookieValue() }, body: "label=x" });
    expect(noJson.status).toBe(415);
    const page = await fetch(portal.url);
    expect(page.headers.get("content-security-policy")).toMatch(/default-src 'none'/);
    const html = await page.text();
    expect(html).toContain("API keys");
    // the website's one nav, on the dashboard's host: every link absolute, and no second docs host
    for (const [text, href] of [["Product", "https://agent-custody.dev/"], ["Docs", "https://agent-custody.dev/guide/getting-started"], ["Pricing", "https://agent-custody.dev/pricing"], ["Blog", "https://agent-custody.dev/blog/"], ["Verify a receipt", "https://agent-custody.dev/verify"]]) expect(html).toContain(`<a href="${href}" target="_blank" rel="noopener">${text}</a>`);
    expect(html).not.toContain("docs.agent-custody.dev");
    expect(html).toContain("https://agent-custody.dev/verify");
  });

  it("mints and revokes keys with the portal user as the actor, and a revoked key stops appending", async () => {
    const b = browser();
    await b.call("POST", "/api/login", { email: "dana@example.com", password: "a-long-enough-password" });
    const m = await b.call("POST", "/api/keys", { label: "second fleet" });
    expect(m.status).toBe(200);
    expect(m.json.token).toMatch(/^[0-9a-f]{64}$/);
    const keys = (await b.call("GET", "/api/keys")).json.keys;
    expect(keys.map((k: any) => k.label)).toEqual(["first key", "second fleet"]);
    const sink = httpLog(`${log.url}t/acme/`, { token: m.json.token, hashOnly: true, retries: 1 });
    await sink.append("three");
    expect((await b.call("POST", `/api/keys/${m.json.tokenHash}/revoke`, {})).json).toEqual({ revoked: 1 });
    await expect(sink.append("four")).rejects.toThrow(/401/);
    const o = await b.call("GET", "/api/overview");
    expect(o.json.audit[0]).toMatchObject({ action: "token.revoke", actor: "portal:dana@example.com" });
    // and the free allowance is now used up: the dashboard says so
    expect(o.json).toMatchObject({ used: 3, quota: 3 });
  });

  it("checkout sends the tenant to Stripe with the right price and reference; the signed webhook moves the plan to team; a cancellation moves it back; a bad signature, a replayed event, and an out-of-order event change nothing", async () => {
    const b = browser();
    await b.call("POST", "/api/login", { email: "dana@example.com", password: "a-long-enough-password" });
    const c = await b.call("POST", "/api/checkout", {});
    expect(c.json.url).toBe("https://checkout.stripe.com/c/pay/cs_test_1");
    const call = stripeCalls.find((x) => x.path === "checkout/sessions")!;
    expect(call.body.get("mode")).toBe("subscription");
    expect(call.body.get("line_items[0][price]")).toBe("price_team");
    expect(call.body.get("client_reference_id")).toBe("acme");
    expect(call.body.get("subscription_data[metadata][tenant]")).toBe("acme");
    expect(call.body.get("success_url")).toBe("https://app.example.test/?upgraded=1");
    const t0 = Math.floor(Date.now() / 1000);
    const event = (id: string, created: number, type: string, object: Record<string, unknown>) => JSON.stringify({ id, created, type, data: { object } });
    const signed = (payload: string, secret = WHSEC) => { const t = Math.floor(Date.now() / 1000); return `t=${t},v1=${createHmac("sha256", secret).update(`${t}.${payload}`).digest("hex")}`; };
    const post = (payload: string, sig: string) => fetch(new URL("/stripe/webhook", portal.url), { method: "POST", headers: { "content-type": "application/json", "stripe-signature": sig }, body: payload });
    const completed = event("evt_1", t0, "checkout.session.completed", { id: "cs_test_1", client_reference_id: "acme", customer: "cus_1", subscription: "sub_1", payment_status: "paid" });
    expect((await post(completed, signed(completed, "whsec_wrong"))).status).toBe(400);
    expect((await post(completed, signed(completed))).status).toBe(200);
    expect((await tenancy.tenant("acme"))!.plan).toBe("team");
    expect((await b.call("GET", "/api/me")).json).toMatchObject({ plan: "team", quota: 1_000_000 });
    expect((await b.call("GET", "/api/overview")).json.billing).toEqual({ status: "active" });
    // paying again is refused; managing billing goes to Stripe's portal for the customer on record
    expect((await b.call("POST", "/api/checkout", {})).status).toBe(409);
    expect((await b.call("POST", "/api/billing-portal", {})).json.url).toBe("https://billing.stripe.com/p/session/x");
    expect(stripeCalls.find((x) => x.path === "billing_portal/sessions")!.body.get("customer")).toBe("cus_1");
    const deleted = event("evt_2", t0 + 10, "customer.subscription.deleted", { id: "sub_1", status: "canceled" });
    expect((await post(deleted, signed(deleted))).status).toBe(200);
    expect((await tenancy.tenant("acme"))!.plan).toBe("free");
    // Stripe redelivers the checkout: the event id was applied already, so the plan stays free (issue #105)
    expect(await (await post(completed, signed(completed))).json()).toEqual({ received: true, duplicate: true });
    expect((await tenancy.tenant("acme"))!.plan).toBe("free");
    // an update created before the cancellation arrives after it: older than the stored state, so ignored
    const late = event("evt_3", t0 + 5, "customer.subscription.updated", { id: "sub_1", status: "active" });
    expect((await post(late, signed(late))).status).toBe(200);
    expect((await tenancy.tenant("acme"))!.plan).toBe("free");
    expect((await b.call("GET", "/api/overview")).json.billing).toEqual({ status: "canceled" });
    // an event without an id or a created time is refused
    const bare = JSON.stringify({ type: "customer.subscription.updated", data: { object: { id: "sub_1", status: "active" } } });
    expect((await post(bare, signed(bare))).status).toBe(400);
    const audit = (await b.call("GET", "/api/overview")).json.audit;
    expect(audit.slice(0, 2).map((e: any) => [e.action, e.actor, e.detail.plan])).toEqual([["tenant.plan", "stripe:customer.subscription.deleted", "free"], ["tenant.plan", "stripe:checkout", "team"]]);
    // an old timestamp is refused even with a valid mac
    const stale = `t=${Math.floor(Date.now() / 1000) - 3600},v1=${createHmac("sha256", WHSEC).update(`${Math.floor(Date.now() / 1000) - 3600}.${deleted}`).digest("hex")}`;
    expect(verifyStripeSignature(stale, deleted, WHSEC)).toBe(false);
  });

  it("pages the activity with a validated limit and cursor, and the page has the Activity view, a sentence for every audit action, and the plan cards", async () => {
    const b = browser();
    await b.call("POST", "/api/login", { email: "dana@example.com", password: "a-long-enough-password" });
    const all = (await tenancy.audit({ tenant: "acme" })).map((e) => e.id);
    const seen: number[] = [];
    let before: number | null = null;
    do {
      const r = await b.call("GET", `/api/audit?limit=2${before ? `&before=${before}` : ""}`);
      expect(r.status).toBe(200);
      expect(r.json.entries.length).toBeLessThanOrEqual(2);
      seen.push(...r.json.entries.map((e: any) => e.id));
      before = r.json.next;
    } while (before !== null);
    expect(seen).toEqual(all);
    for (const q of ["limit=0", "limit=101", "limit=abc", "limit=", "before=0", "before=-1", "before=1e3", "before=x"]) expect((await b.call("GET", `/api/audit?${q}`)).status).toBe(400);
    const page = await (await fetch(portal.url)).text();
    expect(page).toContain('<a href="#activity" data-view="activity">');
    expect(page).not.toMatch(/id="activity"/);
    for (const a of AUDIT_ACTIONS) expect(page).toContain(`"${a}": (`);
    expect(page).toContain('<button type="submit">Create API key</button>');
    expect(page).not.toContain("Mint key");
    expect(page).toContain('<dialog id="publishDialog"');
    expect(page).toContain('<dialog id="policyView"');
    expect(page).toContain('<progress id="usageBar"');
    expect(page).not.toContain("__PLANS__");
    expect(page).toContain('"plan":"team","name":"Team","price":"$50 a month"');
  });

  it("the plan cards agree with the server's plan limits and with the pricing page", () => {
    const md = readFileSync(new URL("../../../site/pricing.md", import.meta.url), "utf8").split("\n");
    const cells = (line: string) => line.split("|").slice(1, -1).map((c) => c.trim().replace(/\*\*/g, ""));
    const row = (name: string) => cells(md.find((l) => l.startsWith(`| **${name}**`))!).slice(1);
    expect(PLAN_CARDS.map((c) => c.plan)).toEqual(Object.keys(PLAN_QUOTAS));
    expect(PLAN_CARDS.map((c) => c.name)).toEqual(cells(md.find((l) => l.startsWith("| | Free"))!).slice(1));
    expect(PLAN_CARDS.map((c) => c.price)).toEqual(row("Price"));
    expect(PLAN_CARDS.map((c) => PLAN_QUOTAS[c.plan]?.toLocaleString("en-US") ?? "no allowance")).toEqual(row("Appends a month"));
  });

  it("password hashing is scrypt with a fresh salt, and a stored hash never verifies the wrong password", () => {
    const h1 = PortalStore.hashPassword("correct horse battery");
    const h2 = PortalStore.hashPassword("correct horse battery");
    expect(h1).not.toBe(h2);
    expect(h1.startsWith("scrypt$")).toBe(true);
    expect(PortalStore.checkPassword("correct horse battery", h1)).toBe(true);
    expect(PortalStore.checkPassword("correct horse batter", h1)).toBe(false);
    expect(PortalStore.checkPassword("x", "garbage")).toBe(false);
  });
});

describe("policies", () => {
  it("a tenant publishes named policy versions whose digest is exactly the policyDigest the gateway writes, matches a receipt's digest to a name, sees the text, removes a version, and every change is in the audit trail; the same text twice is refused", async () => {
    const b = browser();
    expect((await b.call("POST", "/api/register", { email: "pol@example.com", password: "a-long-enough-password", tenant: "polco", name: "Pol", company: "Polco" })).status).toBe(200);
    const text = 'permit(principal, action == Action::"stripe.refund", resource) when { context.args.amount <= 100000 };\n';
    const published = await b.call("POST", "/api/policies", { name: "refunds-v1", text });
    expect(published.status).toBe(200);
    expect(published.json.policy).toMatchObject({ name: "refunds-v1", digest: policyDigest(text), bytes: text.length, createdBy: "portal:pol@example.com" });
    const id = published.json.policy.id as string;
    expect((await b.call("POST", "/api/policies", { name: "refunds-v1-again", text })).status).toBe(409); // same bytes, already named
    expect((await b.call("POST", "/api/policies", { name: "", text })).status).toBe(400);
    const listed = await b.call("GET", "/api/policies");
    expect(listed.json.policies.map((p: { name: string }) => p.name)).toEqual(["refunds-v1"]);
    // the digest a receipt carries reads as the name; a digest nobody published reads as nothing, not an error
    expect((await b.call("GET", `/api/policies?digest=${policyDigest(text)}`)).json.match).toMatchObject({ id, name: "refunds-v1" });
    expect((await b.call("GET", `/api/policies?digest=${"0".repeat(64)}`)).json.match).toBeNull();
    expect((await b.call("GET", "/api/policies?digest=nope")).status).toBe(400);
    expect((await b.call("GET", `/api/policies/${id}`)).json.policy.text).toBe(text);
    expect((await b.call("POST", `/api/policies/${id}/remove`, {})).json).toEqual({ removed: true });
    expect((await b.call("GET", "/api/policies")).json.policies).toEqual([]);
    const audit = (await tenancy.audit({ tenant: "polco" })).map((e) => e.action);
    expect(audit.slice(0, 2)).toEqual(["policy.remove", "policy.add"]);
    // another tenant's session never sees it
    const page = await (await fetch(portal.url)).text();
    expect(page).toContain('data-view="policies"');
  });
});

describe("two-step registration and provider sign-in", () => {
  it("an account first, the tenant on the next screen: register with email and password, /api/me says no tenant, the tenant routes refuse, onboard creates the tenant and the first key and sends the two emails", async () => {
    const b = browser();
    const r = await b.call("POST", "/api/register", { email: "Two@Example.com", password: "a-long-enough-password" });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ email: "two@example.com", tenant: null, emailVerified: false });
    expect((await b.call("GET", "/api/me")).json).toMatchObject({ email: "two@example.com", tenant: null, profile: { name: null, company: null } });
    expect((await b.call("GET", "/api/overview")).status).toBe(409);
    expect((await b.call("POST", "/api/onboard", { tenant: "twoco", company: "Two Co" })).status).toBe(400); // a name is needed
    const before = mails.length;
    const on = await b.call("POST", "/api/onboard", { tenant: "twoco", name: "Tu Two", company: "Two Co", role: "CTO" });
    expect(on.status).toBe(200);
    expect(on.json).toMatchObject({ tenant: "twoco", logId: "twoco", plan: "free" });
    expect(on.json.token).toMatch(/^[0-9a-f]{64}$/);
    expect(on.json.setup.log).toContain("t/twoco/");
    expect((await b.call("GET", "/api/me")).json).toMatchObject({ email: "two@example.com", tenant: "twoco", plan: "free" });
    expect((await b.call("POST", "/api/onboard", { tenant: "twoco2", name: "Tu", company: "Two" })).status).toBe(409); // one tenant per account
    await new Promise((r) => setTimeout(r, 50));
    expect(mails.slice(before).map((m) => [m.to[0], m.subject])).toEqual([["sales@example.test", "New registration: Two Co (twoco)"]]);
    // the setup sheet goes when the address is verified, once, and never holds the key
    const store = new PortalStore(db);
    const link = signSession(SECRET, `verify:${(await store.userByEmail("two@example.com"))!.id}`);
    for (let i = 0; i < 2; i++) expect((await b.call("POST", "/api/verify-email", { token: link })).status).toBe(200);
    await new Promise((r) => setTimeout(r, 50));
    expect(mails.slice(before + 1).map((m) => [m.to[0], m.subject])).toEqual([["two@example.com", 'Your agent-custody log "twoco" is ready']]);
    expect(mails.at(-1)!.text).toContain("Hello Tu Two");
    expect(mails.at(-1)!.text).toContain("t/twoco/");
    expect(mails.at(-1)!.text).not.toContain(on.json.token);
    expect((await store.registrations()).find((x) => x.tenantId === "twoco")).toMatchObject({ email: "two@example.com", name: "Tu Two", company: "Two Co", role: "CTO" });
  });

  it("GitHub and Google sign-in: the start sets a signed state and redirects to the provider; the callback with that state exchanges the code, takes the verified email, links or creates the account, and sets the session; a wrong state is refused; the same subject twice is the same account; the page offers both", async () => {
    const start = await fetch(new URL("auth/github", portal.url), { redirect: "manual" });
    expect(start.status).toBe(302);
    const to = new URL(start.headers.get("location")!);
    expect(to.origin + to.pathname).toBe("https://github.com/login/oauth/authorize");
    expect(to.searchParams.get("client_id")).toBe("gh_id");
    expect(to.searchParams.get("redirect_uri")).toBe("https://app.example.test/auth/github/callback");
    const state = to.searchParams.get("state")!;
    const stateCookie = start.headers.get("set-cookie")!.split(";")[0]!;
    expect(stateCookie).toBe(`custody_oauth=${state}`);
    // a callback whose state is not the one in the cookie is refused before any exchange
    expect((await fetch(new URL(`auth/github/callback?code=gh-code&state=${state}x`, portal.url), { headers: { cookie: stateCookie } })).status).toBe(400);
    expect((await fetch(new URL(`auth/github/callback?code=gh-code&state=${state}`, portal.url))).status).toBe(400); // no cookie
    const cb = await fetch(new URL(`auth/github/callback?code=gh-code&state=${state}`, portal.url), { headers: { cookie: stateCookie } });
    expect(cb.status).toBe(200);
    expect(cb.headers.get("content-type")).toMatch(/text\/html/);
    const setCookies = cb.headers.getSetCookie();
    const session = setCookies.find((c) => c.startsWith("custody_session="))!;
    expect(session).toContain("SameSite=Strict");
    expect(setCookies.find((c) => c.startsWith("custody_oauth="))).toContain("Max-Age=0");
    const meRes = await fetch(new URL("api/me", portal.url), { headers: { cookie: session.split(";")[0]! } });
    expect(await meRes.json()).toMatchObject({ email: "octo@example.com", tenant: null });
    // again with the same subject: the same account, not a second one
    const again = await fetch(new URL("auth/github", portal.url), { redirect: "manual" });
    const st2 = new URL(again.headers.get("location")!).searchParams.get("state")!;
    const cb2 = await fetch(new URL(`auth/github/callback?code=gh-code&state=${st2}`, portal.url), { headers: { cookie: `custody_oauth=${st2}` } });
    const s2 = cb2.headers.getSetCookie().find((c) => c.startsWith("custody_session="))!.split(";")[0]!;
    const uid1 = readSession(SECRET, session.split(";")[0]!.split("=")[1]!);
    expect(readSession(SECRET, s2.split("=")[1]!)).toBe(uid1);
    // a bad code is a provider failure, reported, no session
    const st3 = new URL((await fetch(new URL("auth/github", portal.url), { redirect: "manual" })).headers.get("location")!).searchParams.get("state")!;
    expect((await fetch(new URL(`auth/github/callback?code=wrong&state=${st3}`, portal.url), { headers: { cookie: `custody_oauth=${st3}` } })).status).toBe(502);
    // Google, through the id token
    const g = await fetch(new URL("auth/google", portal.url), { redirect: "manual" });
    const gto = new URL(g.headers.get("location")!);
    expect(gto.origin + gto.pathname).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    expect(gto.searchParams.get("scope")).toBe("openid email");
    const gstate = gto.searchParams.get("state")!;
    const gcb = await fetch(new URL(`auth/google/callback?code=g-code&state=${gstate}`, portal.url), { headers: { cookie: `custody_oauth=${gstate}` } });
    expect(gcb.status).toBe(200);
    const gs = gcb.headers.getSetCookie().find((c) => c.startsWith("custody_session="))!.split(";")[0]!;
    expect(await (await fetch(new URL("api/me", portal.url), { headers: { cookie: gs } })).json()).toMatchObject({ email: "gina@example.com", tenant: null });
    const page = await (await fetch(portal.url)).text();
    expect(page).toContain('["github","google"]');
    expect(page).toContain('id="onboardForm"');
  });
});

describe("email verification and account linking (issue #103)", () => {
  const verifyLinkFor = (email: string) => { const m = [...mails].reverse().find((x) => x.to[0] === email && /Verify your email/.test(x.subject))!; return new URL(/(https?:\S+verify-email\?token=\S+)/.exec(m.text)![1]!); };
  const ghSignIn = async (cookie?: string, link = false) => {
    const start = await fetch(new URL(`auth/github${link ? "?link=1" : ""}`, portal.url), { redirect: "manual", headers: cookie ? { cookie } : {} });
    if (start.status !== 302) return { status: start.status, setCookies: [] as string[], text: await start.text() };
    const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
    // the callback is a cross-site redirect: the Strict session cookie is not sent, only the state cookie
    const cb = await fetch(new URL(`auth/github/callback?code=gh-code&state=${state}`, portal.url), { headers: { cookie: `custody_oauth=${state}` } });
    return { status: cb.status, setCookies: cb.headers.getSetCookie(), text: await cb.text() };
  };

  it("a password account is unverified until its link is used; a provider sign-in for that address is refused and links only once the address is verified", async () => {
    const b = browser();
    expect((await b.call("POST", "/api/register", { email: "vera@example.com", password: "a-long-enough-password" })).json).toEqual({ email: "vera@example.com", tenant: null, emailVerified: false });
    await new Promise((r) => setTimeout(r, 50));
    expect((await b.call("GET", "/api/me")).json).toMatchObject({ emailVerified: false, identities: [], providers: ["github", "google"], mail: true });
    const uid = readSession(SECRET, b.cookieValue().split("=")[1]!);
    // an attacker-shaped situation: GitHub vouches for vera@example.com, but the password account never verified it
    gh = { id: 777, email: "Vera@Example.com" };
    const refused = await ghSignIn();
    expect(refused.status).toBe(409);
    expect(refused.text).toMatch(/Sign in with its password/);
    expect(refused.text).not.toMatch(/verify the address/);
    expect(refused.setCookies.find((c) => c.startsWith("custody_session="))).toBeUndefined();
    // a bad link does nothing
    expect((await fetch(new URL("verify-email?token=nope", portal.url))).status).toBe(400);
    // the attack path: the victim opens the link the attacker's registration caused to be mailed; with no session of the account it verifies nothing
    const link = verifyLinkFor("vera@example.com");
    const opened = await fetch(new URL(link.pathname + link.search, portal.url));
    expect(opened.status).toBe(200);
    const token = link.searchParams.get("token")!;
    const post = (cookie?: string) => fetch(new URL("api/verify-email", portal.url), { method: "POST", headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}) }, body: JSON.stringify({ token }) });
    expect((await post()).status).toBe(401);
    expect((await b.call("GET", "/api/me")).json).toMatchObject({ emailVerified: false });
    expect((await ghSignIn()).status).toBe(409);
    // another account's session does not verify it either
    const other = browser();
    await other.call("POST", "/api/login", { email: "dana@example.com", password: "a-long-enough-password" });
    expect((await post(other.cookieValue())).status).toBe(403);
    // the owner's own session does
    expect((await post(b.cookieValue())).status).toBe(200);
    expect((await b.call("GET", "/api/me")).json).toMatchObject({ emailVerified: true });
    // now the provider sign-in links to the verified account and signs it in: same account, no second one
    const ok = await ghSignIn();
    expect(ok.status).toBe(200);
    const session = ok.setCookies.find((c) => c.startsWith("custody_session="))!.split(";")[0]!;
    expect(readSession(SECRET, session.split("=")[1]!)).toBe(uid);
    // resend is a no-op once verified
    expect((await b.call("POST", "/api/verify-email/resend", {})).json).toEqual({ ok: true, emailVerified: true });
    gh = { id: 4242, email: "Octo@Example.com" };
  });

  it("a signed-in account links a provider from its session even when the provider's email differs, and that identity then signs into the same account", async () => {
    // the verified account from the previous test, signed in with its password (a sixth registration would hit the throttle)
    const b = browser();
    expect((await b.call("POST", "/api/login", { email: "vera@example.com", password: "a-long-enough-password" })).status).toBe(200);
    const uid = readSession(SECRET, b.cookieValue().split("=")[1]!);
    gh = { id: 888, email: "Someone@Else.com" };
    expect((await ghSignIn(undefined, true)).status).toBe(401); // linking needs a session
    const linked = await ghSignIn(b.cookieValue(), true);
    expect(linked.status, linked.text).toBe(200);
    expect(linked.text).toMatch(/GitHub is linked to vera@example.com/);
    expect((await b.call("GET", "/api/me")).json).toMatchObject({ identities: ["github"], emailVerified: true });
    const again = await ghSignIn();
    expect(again.status).toBe(200);
    const session = again.setCookies.find((c) => c.startsWith("custody_session="))!.split(";")[0]!;
    expect(readSession(SECRET, session.split("=")[1]!)).toBe(uid);
    gh = { id: 4242, email: "Octo@Example.com" };
  });

  it("a provider identity stays with the account that has it: another account cannot link it, and another identity of that provider with the account's address does not sign in to the account", async () => {
    const vera = (await new PortalStore(db).userByEmail("vera@example.com"))!;
    const dana = browser(`custody_session=${signSession(SECRET, (await new PortalStore(db).userByEmail("dana@example.com"))!.id)}`);
    gh = { id: 888, email: "Someone@Else.com" };
    try {
      const taken = await ghSignIn(dana.cookieValue(), true);
      expect(taken.status).toBe(409);
      expect(taken.text).toMatch(/linked to another agent-custody account/);
      expect((await dana.call("GET", "/api/me")).json.identities).not.toContain("github");
      const still = await ghSignIn();
      expect(readSession(SECRET, still.setCookies.find((c) => c.startsWith("custody_session="))!.split(";")[0]!.split("=")[1]!)).toBe(vera.id);
      // a GitHub identity that the account does not know, with the address of the account
      gh = { id: 999, email: "Vera@Example.com" };
      const other = await ghSignIn();
      expect([other.status, other.setCookies.some((c) => c.startsWith("custody_session="))]).toEqual([409, false]);
      expect(other.text).toMatch(/signs in with another GitHub account/);
    } finally { gh = { id: 4242, email: "Octo@Example.com" }; }
  });
});

describe("provider sign-in rejections (issue #282)", () => {
  // Each rejection answers its status, and no session cookie is set.
  const oauthStart = async (provider: "github" | "google", cookie?: string, link = false) => {
    const start = await fetch(new URL(`auth/${provider}${link ? "?link=1" : ""}`, portal.url), { redirect: "manual", headers: cookie ? { cookie } : {} });
    if (start.status !== 302) return { status: start.status, state: "", stateCookie: "" };
    const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
    return { status: 302, state, stateCookie: start.headers.get("set-cookie")!.split(";")[0]! };
  };
  const oauthCallback = async (provider: "github" | "google", code: string, state: string) =>
    fetch(new URL(`auth/${provider}/callback?code=${code}&state=${state}`, portal.url), { headers: { cookie: `custody_oauth=${state}` } });
  const noSession = (res: Response) => res.headers.getSetCookie().find((c) => c.startsWith("custody_session=")) === undefined;

  it("GitHub with no verified email is refused with 502 and no session", async () => {
    ghEmails = [{ email: "old@example.com", primary: false, verified: false }];
    try {
      const { state } = await oauthStart("github");
      const cb = await oauthCallback("github", "gh-code", state);
      expect(cb.status).toBe(502);
      expect((await cb.json()) as { error: string }).toMatchObject({ error: expect.stringContaining("GitHub gave no verified email") });
      expect(noSession(cb)).toBe(true);
    } finally { ghEmails = null; }
  });

  it("Google with no id token is refused with 502 and no session", async () => {
    const { state } = await oauthStart("google");
    const cb = await oauthCallback("google", "wrong", state);
    expect(cb.status).toBe(502);
    expect((await cb.json()) as { error: string }).toMatchObject({ error: expect.stringContaining("invalid_grant") });
    expect(noSession(cb)).toBe(true);
  });

  it("Google with an unverified email is refused with 502 and no session", async () => {
    googleClaims = { sub: "g-1", email: "Gina@Example.com", email_verified: false };
    try {
      const { state } = await oauthStart("google");
      const cb = await oauthCallback("google", "g-code", state);
      expect(cb.status).toBe(502);
      expect((await cb.json()) as { error: string }).toMatchObject({ error: expect.stringContaining("Google gave no verified email") });
      expect(noSession(cb)).toBe(true);
    } finally { googleClaims = { sub: "g-1", email: "Gina@Example.com", email_verified: true }; }
  });

  it("Stripe's webhook without a signature is refused with 400", async () => {
    const res = await fetch(new URL("stripe/webhook", portal.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ id: "evt_nosig", created: 1_700_000_000, type: "checkout.session.completed", data: { object: {} } }) });
    expect(res.status).toBe(400);
    expect((await res.json()) as { error: string }).toEqual({ error: "bad signature" });
  });

  it("a mail failure is logged and reported as not sent", async () => {
    const logged: string[] = [];
    const failing: typeof fetch = async () => new Response("nope", { status: 500 });
    const refused = await deliverMail({ apiKey: "re_test", from: "hello@example.test", fetch: failing }, { to: "x@example.com", subject: "s", text: "t" }, (m) => { logged.push(m); });
    expect(refused).toBe(false);
    expect(logged).toEqual([expect.stringContaining("mail to x@example.com refused: 500")]);
    const throwing: typeof fetch = async () => { throw new Error("the provider is down"); };
    expect(await deliverMail({ apiKey: "re_test", from: "hello@example.test", fetch: throwing }, { to: "y@example.com", subject: "s", text: "t" }, (m) => { logged.push(m); })).toBe(false);
    expect(logged[1]).toContain("mail to y@example.com failed: the provider is down");
  });

  it("linking GitHub verifies the owner's address when the emails match", async () => {
    // Own account + signed session cookie: /api/login charges the shared
    // per-address limiter on every attempt, so earlier tests in this file
    // spend the 127.0.0.1 bucket and this login gets 429.
    const u = await new PortalStore(db).createUser("link-gh@example.com", "a-long-enough-password");
    const b = browser(`custody_session=${signSession(SECRET, u.id)}`);
    gh = { id: 999, email: "Link-Gh@Example.com" };
    try {
      const start = await fetch(new URL("auth/github?link=1", portal.url), { redirect: "manual", headers: { cookie: b.cookieValue() } });
      expect(start.status).toBe(302);
      const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
      const cb = await fetch(new URL(`auth/github/callback?code=gh-code&state=${state}`, portal.url), { headers: { cookie: `custody_oauth=${state}` } });
      expect(cb.status).toBe(200);
      expect(await cb.text()).toContain("GitHub is linked to link-gh@example.com");
      expect((await b.call("GET", "/api/me")).json).toMatchObject({ emailVerified: true, identities: ["github"] });
    } finally { gh = { id: 4242, email: "Octo@Example.com" }; }
  });

  it("a link started before a password change is refused: the account that started it is gone", async () => {
    // Own account + signed session cookie (see the test above): no /api/login,
    // so no 429 from the shared limiter, and the password change below cannot
    // break a later test that logs in as another describe's account.
    const u = await new PortalStore(db).createUser("link-pw@example.com", "a-long-enough-password");
    const b = browser(`custody_session=${signSession(SECRET, u.id)}`);
    const start = await fetch(new URL("auth/github?link=1", portal.url), { redirect: "manual", headers: { cookie: b.cookieValue() } });
    expect(start.status).toBe(302);
    const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
    // the password change must land strictly after the state was signed, or the state still counts as fresh
    await new Promise((r) => setTimeout(r, 10));
    expect((await b.call("POST", "/api/password/change", { current: "a-long-enough-password", password: "a-different-long-password" })).status).toBe(200);
    const cb = await fetch(new URL(`auth/github/callback?code=gh-code&state=${state}`, portal.url), { headers: { cookie: `custody_oauth=${state}` } });
    expect(cb.status).toBe(401);
    expect((await cb.json()) as { error: string }).toEqual({ error: "the account that started the link no longer exists" });
    expect(noSession(cb)).toBe(true);
  });
});

describe("the founder's note", () => {
  it("goes once to each registration between an hour and a week old, by name and tenant, never to the operator's own domains, is retried after a provider failure, and a dry run sends nothing", async () => {
    const store = new PortalStore(db);
    const t0 = new Date("2026-09-29T07:00:00Z");
    const mk = async (email: string, name: string, tenant: string, at: Date) => {
      const u = await store.createUser(email, "a-long-enough-password", { name, company: "Co " + tenant });
      await store.markEmailVerified(u.id);
      await tenancy.addTenant(tenant, tenant, "test");
      await store.addMember(u.id, tenant);
      await db.query("UPDATE portal_users SET created_at = $2 WHERE id = $1", [u.id, at.toISOString()]);
      return u;
    };
    await mk("burak@example.com", "Burak Yilmaz", "zyai", new Date(t0.getTime() - 2 * 3_600_000));     // two hours old: due
    await mk("fresh@example.com", "Fresh One", "fresh", new Date(t0.getTime() - 10 * 60_000));           // ten minutes old: not yet
    await mk("old@example.com", "Old One", "oldco", new Date(t0.getTime() - 9 * 86_400_000));           // nine days old: too late, left alone
    await mk("ops@example.test", "Us", "usco", new Date(t0.getTime() - 3 * 3_600_000));                  // our own domain: marked, not written to
    const captured: { to: string[]; subject: string; text: string; html: string; headers: Record<string, string> }[] = [];
    let refuse = false;
    const mailFetch: typeof fetch = async (_u, init) => { if (refuse) return new Response("nope", { status: 500 }); captured.push(JSON.parse(String(init?.body))); return new Response("{}", { status: 200 }); };
    const mail = { apiKey: "re", from: "Team <team@example.test>", notify: "team@example.test", fetch: mailFetch };
    const dry = await sendFollowUps(store, mail, { portalUrl: "https://app.example.test/", secret: SECRET, now: t0, dryRun: true, log: () => {} });
    expect(dry.sent).toEqual(["burak@example.com"]);
    expect(captured).toHaveLength(0);
    refuse = true;
    const first = await sendFollowUps(store, mail, { portalUrl: "https://app.example.test/", secret: SECRET, now: t0, log: () => {} });
    expect(first).toEqual({ sent: [], skipped: ["ops@example.test"], failed: ["burak@example.com"] });
    refuse = false;
    const second = await sendFollowUps(store, mail, { portalUrl: "https://app.example.test/", secret: SECRET, now: t0, log: () => {} });
    expect(second).toEqual({ sent: ["burak@example.com"], skipped: [], failed: [] });
    expect(captured).toHaveLength(1);
    expect(captured[0]!.to).toEqual(["burak@example.com"]);
    expect(captured[0]!.subject).toBe("Welcome to agent-custody, and one question");
    expect(captured[0]!.text).toContain("Hi Burak,");
    expect(captured[0]!.text).toContain("registering zyai");
    expect(captured[0]!.text).toContain("at Co zyai?");
    expect(captured[0]!.text).toContain('"mode": "observe"');
    expect(captured[0]!.text).toContain("The agent-custody team");
    expect(captured[0]!.text).not.toMatch(/Partha/);
    expect(captured[0]!.html).toContain("Do not send me these messages");
    const optOut = /(https:\/\/app\.example\.test\/unsubscribe\?token=\S+)/.exec(captured[0]!.text)![1]!;
    expect(captured[0]!.headers).toEqual({ "List-Unsubscribe": `<${optOut}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" });
    // once only, and the ten-minute-old one becomes due later
    expect((await sendFollowUps(store, mail, { portalUrl: "https://app.example.test/", secret: SECRET, now: t0, log: () => {} })).sent).toEqual([]);
    expect((await sendFollowUps(store, mail, { portalUrl: "https://app.example.test/", secret: SECRET, signer: "Ada Rowe", signerRole: "Founder", now: new Date(t0.getTime() + 2 * 3_600_000), log: () => {} })).sent).toContain("fresh@example.com"); // other tests' registrations may be due too
    expect(captured.at(-1)!.text).toContain("Ada Rowe, Founder");
    expect(captured.at(-1)!.text).toContain("I am Ada Rowe, the founder; you will get me, not a queue.");
    expect(captured.at(-1)!.text).not.toMatch(/\bwe (send|do|move)\b/);
    expect(founderNote({ name: "Solo", tenant: "t", company: null, portalUrl: "https://p/", unsubscribeUrl: "https://p/unsubscribe?token=x" }).text).toContain("What are you building?");
  });

  it("the opt-out link shows a confirm page on GET and changes nothing; only a POST sets the flag, from the form or from a one-click request; a bad token is refused on both", async () => {
    const store = new PortalStore(db);
    const t0 = new Date("2026-10-05T07:00:00Z");
    const mk = async (email: string, tenant: string) => {
      const u = await store.createUser(email, "a-long-enough-password", { name: "Quiet One", company: "Quiet" });
      await store.markEmailVerified(u.id);
      await tenancy.addTenant(tenant, tenant, "test");
      await store.addMember(u.id, tenant);
      await db.query("UPDATE portal_users SET created_at = $2 WHERE id = $1", [u.id, new Date(t0.getTime() - 2 * 3_600_000).toISOString()]);
      return u;
    };
    const u = await mk("quiet@example.com", "quiet");
    const v = await mk("loud@example.com", "loud");
    const mail = { apiKey: "re", from: "team@example.test", fetch: (async () => new Response("{}", { status: 200 })) as typeof fetch };
    const dry = () => sendFollowUps(store, mail, { portalUrl: "https://app.example.test/", secret: SECRET, now: t0, dryRun: true, log: () => {} });
    const at = (token: string, method: string, body?: string) => fetch(new URL(`unsubscribe?token=${token}`, portal.url), { method, ...(body ? { headers: { "content-type": "application/x-www-form-urlencoded" }, body } : {}) });
    const tok = signSession(SECRET, `unsub:${u.id}`);
    expect((await dry()).sent).toContain("quiet@example.com");

    // a scanner's GET opens the page and opts nobody out
    const get = await at(tok, "GET");
    expect(get.status).toBe(200);
    expect(get.headers.get("content-security-policy")).toBe("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
    const html = await get.text();
    expect(html).toMatch(new RegExp(`<form method="post" action="/unsubscribe\\?token=${tok.replace(/\./g, "\\.")}"`));
    expect(html).toContain("Stop these emails</button>");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("You are unsubscribed");
    expect((await dry()).sent).toContain("quiet@example.com");

    // a bad token, a token of another purpose, and a token of no account are refused on both methods and change nothing
    for (const bad of ["nope", signSession(SECRET, `verify:${u.id}`), signSession(SECRET, "unsub:no-such-user")]) {
      for (const method of ["GET", "POST"]) expect((await at(bad, method)).status).toBe(400);
    }
    expect((await dry()).sent).toEqual(expect.arrayContaining(["quiet@example.com", "loud@example.com"]));

    // the form posts with no body to read; the provider's one-click request posts the form-encoded body
    const form = await at(tok, "POST");
    expect(form.status).toBe(200);
    expect(await form.text()).toContain("You are unsubscribed");
    expect((await dry()).sent).not.toContain("quiet@example.com");
    expect((await dry()).sent).toContain("loud@example.com");
    const one = await at(signSession(SECRET, `unsub:${v.id}`), "POST", "List-Unsubscribe=One-Click");
    expect(one.status).toBe(200);
    expect((await dry()).sent).not.toContain("loud@example.com");
  });
});

describe("the email template", () => {
  it("builds the HTML and the text from the same fields: one button, a link below it, the logo with its size and alt text, a title, and a preheader", () => {
    const m = renderMail({ heading: "Confirm it", preheader: "Short summary", paragraphs: ["Hello,", "Do the thing."], button: { label: "Do it", url: "https://app.example.test/go?a=1&b=2" }, footer: ["A footer line.", { label: "Opt out", url: "https://app.example.test/out" }] });
    expect(m.html).toContain("<title>Confirm it</title>");
    expect(m.html).toMatch(/<img src="https:\/\/agent-custody\.dev\/[^"]+\.png" width="32" height="32" alt="logo"/);
    expect(m.html).toContain("max-width:560px");
    expect(m.html).toContain('href="https://app.example.test/go?a=1&amp;b=2"');
    expect(m.html.match(/>Do it</g)).toHaveLength(1);
    expect(m.html.match(/href="https:\/\/app\.example\.test\/go/g)).toHaveLength(2);
    expect(m.html).not.toMatch(/<script|<link|@import|@font-face|url\(/i);
    expect(m.text).toBe(["Confirm it", "", "Hello,", "", "Do the thing.", "", "Do it:", "https://app.example.test/go?a=1&b=2", "", "A footer line.", "Opt out: https://app.example.test/out", "agent-custody"].join("\n"));
  });

  it("escapes every value in the HTML and links only an http or https URL", () => {
    const evil = `<script>alert(1)</script> "x" 'y' &`;
    const m = renderMail({ heading: evil, preheader: evil, paragraphs: [evil], code: evil, button: { label: evil, url: `https://x.test/"><script>alert(2)</script>` }, footer: [evil, { label: evil, url: `https://x.test/" onmouseover="alert(3)` }] });
    expect(m.html).not.toContain("<script");
    expect(m.html).not.toMatch(/"\s*onmouseover=/);
    expect(m.html).toContain("&lt;script&gt;alert(1)&lt;/script&gt; &quot;x&quot; &#39;y&#39; &amp;");
    const bad = renderMail({ heading: "h", paragraphs: ["p"], button: { label: "Go", url: "javascript:alert(1)" }, footer: [{ label: "Out", url: "data:text/html,x" }] });
    expect(bad.html).not.toMatch(/javascript:|data:text/);
    expect(bad.text).not.toMatch(/javascript:|data:text/);
  });
});

// A second portal behind a "proxy": each test plays its own address, so it has its own throttle bucket.
describe("roles, invites, and two-step sign-in", () => {
  let p2: RunningPortal;
  const hit = async (method: string, path: string, body?: unknown, cookie?: string, ip = "10.9.9.9") => {
    const res = await fetch(new URL(path, p2.url), { method, headers: { "x-forwarded-for": ip, ...(cookie ? { cookie } : {}), ...(body !== undefined ? { "content-type": "application/json" } : {}) }, body: body !== undefined ? JSON.stringify(body) : undefined });
    return { status: res.status, json: (await res.json().catch(() => ({}))) as any, cookies: res.headers.getSetCookie() };
  };
  const as = (id: string) => `custody_session=${signSession(SECRET, id)}`;
  const account = async (email: string, tenant?: string, role: Role = "owner", verified = true) => {
    const u = await new PortalStore(db).createUser(email, "a-long-enough-password");
    if (verified) await new PortalStore(db).markEmailVerified(u.id);
    if (tenant) await new PortalStore(db).addMember(u.id, tenant, role);
    return { ...u, cookie: as(u.id) };
  };
  const b32decode = (s: string) => Buffer.from([...s].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("").match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const cookieOf = (cookies: string[], name: string) => cookies.find((c) => c.startsWith(`${name}=`));

  beforeAll(async () => {
    p2 = await servePortal({ tenancy, client: db, secret: SECRET, publicUrl: log.url, portalUrl: "https://app.example.test/", trustProxy: true, stripe: { secretKey: "sk_test_x", webhookSecret: WHSEC, priceTeam: "price_team", fetch: stripeFetch }, mail: { apiKey: "re_test", from: "hello@example.test", fetch: mailFetch }, oauth: { github: { clientId: "gh_id", clientSecret: "gh_secret" }, fetch: oauthFetch }, log: () => {} }, { port: 0 });
  }, 60_000);
  afterAll(async () => { await p2?.close(); });
  afterEach(() => { vi.restoreAllMocks(); });

  it("each role may do its tier and the tiers below it, and a refusal is a 403 that names the role needed", async () => {
    await tenancy.addTenant("rbac", "rbac", "test");
    await new PortalStore(db).setBilling("rbac", { customerId: "cus_rbac", status: "active" });
    const writes: { least: Role; call: (cookie: string, who: Role) => ReturnType<typeof hit> }[] = [
      { least: "readonly", call: (c) => hit("GET", "/api/members", undefined, c) },
      { least: "reviewer", call: (c, who) => hit("POST", "/api/policies", { name: `v-${who}`, text: `permit(principal, action, resource); // ${who}` }, c) },
      { least: "reviewer", call: async (c, who) => hit("POST", `/api/policies/${(await tenancy.addPolicy("rbac", `rm-${who}`, `permit(principal, action, resource); // rm ${who}`, "test")).id}/remove`, {}, c) },
      { least: "admin", call: (c, who) => hit("POST", "/api/keys", { label: who }, c) },
      { least: "owner", call: (c) => hit("POST", "/api/checkout", {}, c) },
      { least: "owner", call: (c) => hit("POST", "/api/billing-portal", {}, c) },
    ];
    for (const role of ROLES) {
      const { cookie } = await account(`${role}@rbac.example`, "rbac", role);
      for (const w of writes) {
        const r = await w.call(cookie, role);
        expect([role, w.least, r.status]).toEqual([role, w.least, ROLES.indexOf(role) >= ROLES.indexOf(w.least) ? 200 : 403]);
        if (r.status === 403) expect(r.json.error).toContain(`${w.least} role`);
      }
      expect((await hit("GET", "/api/me", undefined, cookie)).json.role).toBe(role);
    }
  });

  it("an admin never touches an owner or grants owner, the last owner stays, and an owner can hand the tenant over", async () => {
    await tenancy.addTenant("rbac2", "rbac2", "test");
    const owner = await account("o1@rbac2.example", "rbac2", "owner");
    const admin = await account("ad@rbac2.example", "rbac2", "admin");
    const reviewer = await account("rv@rbac2.example", "rbac2", "reviewer");
    const roleOf = (id: string, role: string, who: { cookie: string }) => hit("POST", `/api/members/${id}/role`, { role }, who.cookie);
    expect((await roleOf(owner.id, "reviewer", admin)).status).toBe(403);
    expect((await roleOf(reviewer.id, "owner", admin)).status).toBe(403);
    expect((await hit("POST", `/api/members/${owner.id}/remove`, {}, admin.cookie)).status).toBe(403);
    expect((await hit("POST", "/api/members", { email: "x@rbac2.example", role: "owner" }, admin.cookie)).status).toBe(403);
    expect((await hit("POST", "/api/members", { email: "x2@rbac2.example", role: "owner" }, owner.cookie)).status).toBe(200);
    expect((await hit("POST", "/api/invites/remove", { email: "x2@rbac2.example" }, admin.cookie)).status).toBe(403);
    expect((await hit("POST", "/api/members", { email: "x2@rbac2.example", role: "readonly" }, admin.cookie)).status).toBe(403);
    expect((await hit("POST", "/api/invites/remove", { email: "x2@rbac2.example" }, owner.cookie)).json).toEqual({ removed: true });
    expect((await roleOf(reviewer.id, "admin", admin)).status).toBe(200);
    expect((await roleOf(owner.id, "admin", owner)).status).toBe(409);
    expect((await hit("POST", `/api/members/${owner.id}/remove`, {}, owner.cookie)).status).toBe(409);
    expect((await roleOf(admin.id, "owner", owner)).status).toBe(200);
    expect((await roleOf(owner.id, "admin", owner)).status).toBe(200);
    expect((await roleOf(admin.id, "reviewer", admin)).status).toBe(409);
    const list = (await hit("GET", "/api/members", undefined, admin.cookie)).json;
    expect(list.members.map((m: any) => [m.email, m.role, m.mfa])).toEqual([["o1@rbac2.example", "admin", false], ["ad@rbac2.example", "owner", false], ["rv@rbac2.example", "admin", false]]);
    expect(list.members[0].joinedAt).toEqual(expect.any(String));
  });

  it("a hostile name and company reach the welcome email only as escaped text", async () => {
    const before = mails.length;
    const r = await hit("POST", "/api/register", { email: "evil@hostile.example", password: "a-long-enough-password", tenant: "hostile-co", name: `<script>alert(1)</script> "Eve"`, company: `<img src=x onerror=alert(2)> & Co` }, undefined, "10.7.7.7");
    expect(r.status).toBe(200);
    const evil = (await new PortalStore(db).userByEmail("evil@hostile.example"))!;
    expect((await hit("POST", "/api/verify-email", { token: signSession(SECRET, `verify:${evil.id}`) }, `custody_session=${signSession(SECRET, evil.id)}`)).status).toBe(200);
    await new Promise((res) => setTimeout(res, 50));
    const welcome = mails.slice(before).find((m) => m.to[0] === "evil@hostile.example" && /is ready/.test(m.subject))!;
    expect(welcome.html).not.toMatch(/<script|<img src=x/);
    expect(welcome.html).toContain("&lt;script&gt;alert(1)&lt;/script&gt; &quot;Eve&quot;");
  });

  it("the last owner cannot demote or remove themselves; with a second owner they can leave", async () => {
    await tenancy.addTenant("rbac2b", "rbac2b", "test");
    const first = await account("a@rbac2b.example", "rbac2b", "owner");
    const demote = await hit("POST", `/api/members/${first.id}/role`, { role: "admin" }, first.cookie);
    expect(demote.status).toBe(409);
    expect(demote.json.error).toContain("last owner");
    expect((await hit("POST", `/api/members/${first.id}/remove`, {}, first.cookie)).status).toBe(409);
    expect((await hit("GET", "/api/members", undefined, first.cookie)).json.members.map((m: any) => m.role)).toEqual(["owner"]);
    const second = await account("b@rbac2b.example", "rbac2b", "owner");
    expect((await hit("POST", `/api/members/${first.id}/remove`, {}, first.cookie)).json).toEqual({ removed: true });
    expect((await hit("POST", `/api/members/${second.id}/remove`, {}, second.cookie)).status).toBe(409);
  });

  it("an invite mails the invitee; accepting needs a verified address and an account with no tenant; an old invite is gone; a removed member loses access on its next request", async () => {
    await tenancy.addTenant("rbac3", "rbac3", "test");
    const owner = await account("o@rbac3.example", "rbac3", "owner");
    const before = mails.length;
    expect((await hit("POST", "/api/members", { email: "New@Rbac3.example", role: "reviewer" }, owner.cookie)).json).toEqual({ invited: "new@rbac3.example", role: "reviewer", emailSent: true });
    expect((await hit("POST", "/api/members", { email: "new@rbac3.example", role: "readonly" }, owner.cookie)).status).toBe(200);
    await new Promise((r) => setTimeout(r, 50));
    expect(mails.slice(before).map((m) => m.to[0])).toEqual(["new@rbac3.example", "new@rbac3.example"]);
    expect(mails[before]!.text).toContain("https://app.example.test/");
    expect(mails[before]!.html).toContain('href="https://app.example.test/"');
    expect(mails[before]!.html).toContain("Accept the invite");
    expect(mails[before]!.html).not.toMatch(/token=/);
    expect((await hit("GET", "/api/members", undefined, owner.cookie)).json.invites).toMatchObject([{ email: "new@rbac3.example", role: "readonly", invitedBy: "o@rbac3.example" }]);

    // a refused delivery keeps the invite, tells the inviter, and leaks no provider text
    const refusing = await servePortal({ tenancy, client: db, secret: SECRET, publicUrl: log.url, portalUrl: "https://app.example.test/", mail: { apiKey: "re_test", from: "hello@example.test", fetch: async () => new Response("provider-internal-detail", { status: 500 }) }, log: () => {} }, { port: 0 });
    try {
      const failed = await fetch(new URL("api/members", refusing.url), { method: "POST", headers: { "content-type": "application/json", cookie: owner.cookie }, body: JSON.stringify({ email: "nomail@rbac3.example", role: "readonly" }) });
      expect(failed.status).toBe(200);
      const text = await failed.text();
      expect(JSON.parse(text)).toEqual({ invited: "nomail@rbac3.example", role: "readonly", emailSent: false });
      expect(text).not.toContain("provider-internal-detail");
      expect((await hit("GET", "/api/members", undefined, owner.cookie)).json.invites.map((i: any) => i.email)).toContain("nomail@rbac3.example");
    } finally { await refusing.close(); }
    expect(await (await fetch(p2.url)).text()).toContain("The invite is saved, but the email did not go out to");
    await hit("POST", "/api/invites/remove", { email: "nomail@rbac3.example" }, owner.cookie);

    const invitee = await account("new@rbac3.example", undefined, "owner", false);
    expect((await hit("GET", "/api/me", undefined, invitee.cookie)).json).toMatchObject({ tenant: null, invites: [{ tenant: "rbac3", role: "readonly" }] });
    const refused = await hit("POST", "/api/invites/accept", { tenant: "rbac3" }, invitee.cookie);
    expect(refused.status).toBe(403);
    expect(refused.json.error).toMatch(/verify your email/);
    await new PortalStore(db).markEmailVerified(invitee.id);
    expect((await hit("POST", "/api/invites/accept", { tenant: "rbac3" }, invitee.cookie)).json).toEqual({ tenant: "rbac3", role: "readonly" });
    expect((await hit("GET", "/api/me", undefined, invitee.cookie)).json).toMatchObject({ tenant: "rbac3", role: "readonly" });
    expect((await hit("GET", "/api/members", undefined, owner.cookie)).json.invites).toEqual([]);

    const busy = await account("busy@rbac3.example", "rbac", "owner");
    await hit("POST", "/api/members", { email: "busy@rbac3.example", role: "admin" }, owner.cookie);
    expect((await hit("POST", "/api/invites/accept", { tenant: "rbac3" }, busy.cookie)).status).toBe(409);
    const late = await account("late@rbac3.example");
    await hit("POST", "/api/members", { email: "late@rbac3.example", role: "admin" }, owner.cookie);
    await db.query("UPDATE portal_invites SET created_at = now() - interval '8 days' WHERE email = 'late@rbac3.example'");
    expect((await hit("GET", "/api/me", undefined, late.cookie)).json.invites).toEqual([]);
    expect((await hit("POST", "/api/invites/accept", { tenant: "rbac3" }, late.cookie)).status).toBe(404);
    expect((await hit("POST", "/api/invites/remove", { email: "late@rbac3.example" }, owner.cookie)).json).toEqual({ removed: true });

    expect((await hit("GET", "/api/overview", undefined, invitee.cookie)).status).toBe(200);
    expect((await hit("POST", `/api/members/${invitee.id}/remove`, {}, owner.cookie)).json).toEqual({ removed: true });
    // the removal ends the sessions of the removed member
    expect((await hit("GET", "/api/overview", undefined, invitee.cookie)).status).toBe(401);
  });

  it("an invite sent before the tenant enforced single sign-on cannot be accepted afterwards", async () => {
    await tenancy.addTenant("rbac4", "rbac4", "test");
    const owner = await account("o@rbac4.example", "rbac4", "owner");
    expect((await hit("POST", "/api/members", { email: "late@rbac4.example", role: "admin" }, owner.cookie)).status).toBe(200);
    await new PortalStore(db).setSso({ tenant: "rbac4", protocol: "oidc", config: { issuer: "https://idp.rbac4.example", clientId: "c", clientSecret: "s" }, domains: ["rbac4.example"], defaultRole: "readonly", enforced: true });
    const invitee = await account("late@rbac4.example");
    const refused = await hit("POST", "/api/invites/accept", { tenant: "rbac4" }, invitee.cookie);
    expect(refused.status).toBe(409);
    expect(refused.json.error).toMatch(/identity provider/);
    expect(await new PortalStore(db).roleOf(invitee.id, "rbac4")).toBeNull();
  });

  // Time stands still in the middle of a step, so the window does not move during a test.
  const midStep = () => { const t = Math.floor(Date.now() / 30_000) * 30_000 + 15_000; vi.spyOn(Date, "now").mockReturnValue(t); return Math.floor(t / 30_000); };

  it("TOTP matches the RFC 6238 vectors", () => {
    const key = Buffer.from("12345678901234567890");
    // the last six digits of the RFC's eight-digit codes
    expect([1, 37037036, 37037037, 41152263, 66666666].map((step) => totp(key, step))).toEqual(["287082", "081804", "050471", "005924", "279037"]);
  });

  it("turns on with a code from the secret it shows, signs in in two steps with no session in between, refuses a replayed code, and turns off with a current code", async () => {
    const step = midStep();
    await tenancy.addTenant("mfa1", "mfa1", "test");
    const user = await account("mfa1@example.com", "mfa1");
    const ip = "10.1.0.1";
    const plain = await hit("POST", "/api/login", { email: "mfa1@example.com", password: "a-long-enough-password" }, undefined, ip);
    expect(cookieOf(plain.cookies, "custody_session")).toBeDefined();
    const setup = await hit("POST", "/api/mfa/setup", {}, user.cookie, ip);
    expect(setup.json.uri).toMatch(/^otpauth:\/\/totp\/agent-custody:mfa1%40example\.com\?secret=[A-Z2-7]{32}&issuer=agent-custody$/);
    expect(setup.json.uri).toContain(`secret=${setup.json.secret}`);
    const key = b32decode(setup.json.secret);
    expect(key).toHaveLength(20);
    expect((await hit("POST", "/api/mfa/enable", { code: totp(key, step + 5) }, user.cookie, ip)).status).toBe(401);
    expect((await hit("POST", "/api/mfa/enable", { code: totp(key, step - 1) }, user.cookie, ip)).json).toMatchObject({ mfa: true });
    expect((await hit("POST", "/api/mfa/setup", {}, user.cookie, ip)).status).toBe(409);

    const first = await hit("POST", "/api/login", { email: "mfa1@example.com", password: "a-long-enough-password" }, undefined, ip);
    expect(first.json).toEqual({ mfa: true });
    expect(cookieOf(first.cookies, "custody_session")).toBeUndefined();
    const half = cookieOf(first.cookies, "custody_mfa")!;
    expect(half).toMatch(/Path=\/api\/login; HttpOnly; SameSite=Strict; Secure/);
    const halfCookie = half.split(";")[0]!;
    expect((await hit("GET", "/api/me", undefined, halfCookie.replace("custody_mfa", "custody_session"), ip)).status).toBe(401);
    expect((await hit("POST", "/api/login/mfa", { code: totp(key, step) }, undefined, ip)).status).toBe(401);
    const second = await hit("POST", "/api/login/mfa", { code: totp(key, step) }, halfCookie, ip);
    expect(second.status).toBe(200);
    const session = cookieOf(second.cookies, "custody_session")!;
    expect(session).toMatch(/HttpOnly; SameSite=Strict/);
    expect(cookieOf(second.cookies, "custody_mfa")).toContain("Max-Age=0");
    expect((await hit("GET", "/api/me", undefined, session.split(";")[0], ip)).json).toMatchObject({ mfa: true, tenant: "mfa1" });
    const again = await hit("POST", "/api/login", { email: "mfa1@example.com", password: "a-long-enough-password" }, undefined, ip);
    expect((await hit("POST", "/api/login/mfa", { code: totp(key, step) }, cookieOf(again.cookies, "custody_mfa")!.split(";")[0], ip)).status).toBe(401);

    expect((await hit("POST", "/api/mfa/disable", { code: totp(key, step + 1) }, user.cookie, ip)).json).toEqual({ mfa: false });
    expect(cookieOf((await hit("POST", "/api/login", { email: "mfa1@example.com", password: "a-long-enough-password" }, undefined, ip)).cookies, "custody_session")).toBeDefined();
  });

  it("a stolen session cannot turn MFA off: no code, a wrong code, and the code that just signed in are all refused, and MFA stays on", async () => {
    const step = midStep();
    await tenancy.addTenant("mfa3", "mfa3", "test");
    const user = await account("mfa3@example.com", "mfa3");
    const key = Buffer.from("s".repeat(20));
    await new PortalStore(db).setMfaSecret(user.id, key.toString("hex"));
    await new PortalStore(db).enableMfa(user.id);
    const ip = "10.5.0.1";
    const half = cookieOf((await hit("POST", "/api/login", { email: "mfa3@example.com", password: "a-long-enough-password" }, undefined, ip)).cookies, "custody_mfa")!.split(";")[0];
    expect((await hit("POST", "/api/login/mfa", { code: totp(key, step) }, half, ip)).status).toBe(200);
    for (const body of [{}, { code: "000000" }, { code: totp(key, step) }]) {
      expect([JSON.stringify(body), (await hit("POST", "/api/mfa/disable", body, user.cookie, ip)).status]).toEqual([JSON.stringify(body), 401]);
    }
    expect((await new PortalStore(db).mfa(user.id)).enabled).toBe(true);
    expect((await hit("POST", "/api/mfa/disable", { code: totp(key, step + 1) }, user.cookie, ip)).json).toEqual({ mfa: false });
  });

  it("a code only moves MFA to the state it asks for: enabling when it is on, and disabling when it was never turned on, are refused with a valid code", async () => {
    const step = midStep();
    await tenancy.addTenant("mfa4", "mfa4", "test");
    const on = await account("mfa4@example.com", "mfa4");
    const onKey = Buffer.from("o".repeat(20));
    await new PortalStore(db).setMfaSecret(on.id, onKey.toString("hex"));
    await new PortalStore(db).enableMfa(on.id);
    expect((await hit("POST", "/api/mfa/enable", { code: totp(onKey, step) }, on.cookie, "10.6.0.1")).status).toBe(409);

    const half = await account("mfa5@example.com", "mfa4");
    const halfKey = Buffer.from("h".repeat(20));
    await new PortalStore(db).setMfaSecret(half.id, halfKey.toString("hex"));
    expect((await hit("POST", "/api/mfa/disable", { code: totp(halfKey, step) }, half.cookie, "10.6.0.2")).status).toBe(409);
    expect((await new PortalStore(db).mfa(half.id)).secret).toBe(halfKey.toString("hex"));
  });

  it("wrong codes are throttled per account whatever the address, and per address whatever the account", async () => {
    const step = midStep();
    const user = await account("mfa2@example.com");
    const key = Buffer.from("k".repeat(20));
    await new PortalStore(db).setMfaSecret(user.id, key.toString("hex"));
    await new PortalStore(db).enableMfa(user.id);
    const half = cookieOf((await hit("POST", "/api/login", { email: "mfa2@example.com", password: "a-long-enough-password" }, undefined, "10.2.0.0")).cookies, "custody_mfa")!.split(";")[0]!;
    for (let i = 1; i <= 5; i++) expect((await hit("POST", "/api/login/mfa", { code: totp(key, step + 5) }, half, `10.2.0.${i}`)).status).toBe(401);
    const locked = await hit("POST", "/api/login/mfa", { code: totp(key, step) }, half, "10.2.0.6");
    expect(locked.status).toBe(429);
    expect(cookieOf(locked.cookies, "custody_session")).toBeUndefined();
    const statuses: number[] = [];
    for (let i = 0; i < 9; i++) statuses.push((await hit("POST", "/api/login/mfa", { code: "000000" }, undefined, "10.3.0.1")).status);
    expect(statuses).toEqual([401, 401, 401, 401, 401, 401, 401, 401, 429]);
  });

  it("a provider sign-in for an account with MFA on sets no session, only the half-signed-in cookie, and the code finishes it", async () => {
    const step = midStep();
    gh = { id: 5151, email: "Mfa-Octo@Example.com" };
    try {
      await tenancy.addTenant("mfa1", "mfa1", "test");
      const u = await new PortalStore(db).findOrCreateOAuthUser("github", "5151", "mfa-octo@example.com");
      await new PortalStore(db).addMember(u.id, "mfa1", "readonly");
      const key = Buffer.from("m".repeat(20));
      await new PortalStore(db).setMfaSecret(u.id, key.toString("hex"));
      await new PortalStore(db).enableMfa(u.id);
      const start = await fetch(new URL("auth/github", p2.url), { redirect: "manual" });
      const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
      const cb = await fetch(new URL(`auth/github/callback?code=gh-code&state=${state}`, p2.url), { headers: { cookie: `custody_oauth=${state}`, "x-forwarded-for": "10.4.0.1" } });
      const cookies = cb.headers.getSetCookie();
      expect(cookieOf(cookies, "custody_session")).toBeUndefined();
      expect(await cb.text()).toContain("url=/?mfa=1");
      const done = await hit("POST", "/api/login/mfa", { code: totp(key, step) }, cookieOf(cookies, "custody_mfa")!.split(";")[0], "10.4.0.1");
      expect((await hit("GET", "/api/me", undefined, cookieOf(done.cookies, "custody_session")!.split(";")[0], "10.4.0.1")).json).toMatchObject({ email: "mfa-octo@example.com", role: "readonly" });
    } finally {
      gh = { id: 4242, email: "Octo@Example.com" };
    }
  });

  it("turns on with ten recovery codes shown once and stored as hashes; a recovery code signs in once in place of a code, is throttled like a code, and new codes need a current code and replace the old ones", async () => {
    const step = midStep();
    const t0 = Date.now();
    // the per-account code limit counts every try, so each part runs a quarter of an hour after the last
    const later = (min: number) => { vi.spyOn(Date, "now").mockReturnValue(t0 + min * 60_000); return step + min * 2; };
    await tenancy.addTenant("rec1", "rec1", "test");
    const user = await account("rec1@example.com", "rec1");
    const ip = "10.7.0.1";
    const key = b32decode((await hit("POST", "/api/mfa/setup", {}, user.cookie, ip)).json.secret);
    const on = await hit("POST", "/api/mfa/enable", { code: totp(key, step) }, user.cookie, ip);
    expect(on.json.mfa).toBe(true);
    const codes: string[] = on.json.recoveryCodes;
    expect(codes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    for (const c of codes) expect(c).toMatch(/^[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}$/);
    const stored = ((await db.query("SELECT mfa_recovery FROM portal_users WHERE id = $1", [user.id])).rows[0] as any).mfa_recovery as string[];
    expect(stored).toHaveLength(10);
    for (const c of codes) expect(stored.join()).not.toContain(c.replace(/-/g, ""));
    expect((await hit("GET", "/api/me", undefined, user.cookie, ip)).json.recoveryCodes).toBe(10);

    const half = async () => cookieOf((await hit("POST", "/api/login", { email: "rec1@example.com", password: "a-long-enough-password" }, undefined, ip)).cookies, "custody_mfa")!.split(";")[0]!;
    const h1 = await half();
    const signedIn = await hit("POST", "/api/login/mfa", { code: codes[0]!.toUpperCase() }, h1, ip);
    expect(signedIn.status).toBe(200);
    expect(cookieOf(signedIn.cookies, "custody_session")).toBeDefined();
    expect((await hit("POST", "/api/login/mfa", { code: codes[0] }, await half(), ip)).status).toBe(401);
    expect((await hit("GET", "/api/me", undefined, user.cookie, ip)).json.recoveryCodes).toBe(9);

    // new codes need a code; a stolen session has none
    expect((await hit("POST", "/api/mfa/recovery", {}, user.cookie, ip)).status).toBe(401);
    const fresh = await hit("POST", "/api/mfa/recovery", { code: totp(key, later(15)) }, user.cookie, ip);
    expect(fresh.json.recoveryCodes).toHaveLength(10);
    expect((await hit("POST", "/api/login/mfa", { code: codes[1] }, await half(), ip)).status).toBe(401);
    expect((await hit("POST", "/api/login/mfa", { code: fresh.json.recoveryCodes[0] }, await half(), ip)).status).toBe(200);

    // wrong recovery codes count against the same per-account limit as wrong codes
    later(30);
    const h2 = await half();
    for (let i = 0; i < 5; i++) await hit("POST", "/api/login/mfa", { code: `wrong-code-${i}` }, h2, `10.7.1.${i}`);
    expect((await hit("POST", "/api/login/mfa", { code: fresh.json.recoveryCodes[1] }, h2, "10.7.2.1")).status).toBe(429);
    // an operator's mfa-reset clears the codes too
    await new PortalStore(db).resetMfa("rec1@example.com");
    expect((await new PortalStore(db).mfa(user.id)).recoveryCodes).toBe(0);
  });
});

describe("password reset and password change", () => {
  let p4: RunningPortal;
  const hit = async (method: string, path: string, body?: unknown, cookie?: string, ip = "10.20.0.1") => {
    const res = await fetch(new URL(path, p4.url), { method, headers: { "x-forwarded-for": ip, ...(cookie ? { cookie } : {}), ...(body !== undefined ? { "content-type": "application/json" } : {}) }, body: body !== undefined ? JSON.stringify(body) : undefined });
    return { status: res.status, json: (await res.json().catch(() => ({}))) as any, cookies: res.headers.getSetCookie() };
  };
  const store = () => new PortalStore(db);
  const account = async (email: string, o: { tenant?: string; verified?: boolean } = {}) => {
    const u = await store().createUser(email, "the-old-password");
    if (o.verified !== false) await store().markEmailVerified(u.id);
    if (o.tenant) await store().addMember(u.id, o.tenant, "owner");
    return { ...u, cookie: `custody_session=${signSession(SECRET, u.id)}` };
  };
  const cookieOf = (cookies: string[], name: string) => cookies.find((c) => c.startsWith(`${name}=`));
  const session = (cookies: string[]) => cookieOf(cookies, "custody_session")?.split(";")[0];
  /** the reset link mailed to the address after `since` mails, if one comes */
  const resetLink = async (email: string, since: number) => {
    for (let i = 0; i < 40; i++) {
      const m = mails.slice(since).find((x) => x.to[0] === email && /Reset your/.test(x.subject));
      if (m) return new URL(/(https?:\S+reset-password\?token=\S+)/.exec(m.text)![1]!);
      await new Promise((r) => setTimeout(r, 10));
    }
    return null;
  };
  const login = (email: string, password: string, ip = "10.20.9.9") => hit("POST", "/api/login", { email, password }, undefined, ip);

  beforeAll(async () => {
    p4 = await servePortal({ tenancy, client: db, secret: SECRET, publicUrl: log.url, portalUrl: "https://app.example.test/", trustProxy: true, mail: { apiKey: "re_test", from: "hello@example.test", fetch: mailFetch }, oauth: { github: { clientId: "gh_id", clientSecret: "gh_secret" }, fetch: oauthFetch }, log: () => {} }, { port: 0 });
  }, 60_000);
  afterAll(async () => { await p4?.close(); });
  afterEach(() => { vi.restoreAllMocks(); });

  it("answers the same for a known and an unknown address, mails a single-use link only to an account, stores only the token's hash, ends every session, and signs nobody in", async () => {
    const u = await account("reset1@example.com");
    const before = mails.length;
    const known = await hit("POST", "/api/password/forgot", { email: "Reset1@Example.com" }, undefined, "10.20.1.1");
    const unknown = await hit("POST", "/api/password/forgot", { email: "nobody-here@example.com" }, undefined, "10.20.1.2");
    expect([known.status, known.json]).toEqual([200, { ok: true }]);
    expect([unknown.status, unknown.json]).toEqual([200, { ok: true }]);
    const link = (await resetLink("reset1@example.com", before))!;
    expect(link.origin + link.pathname).toBe("https://app.example.test/reset-password");
    expect(await resetLink("nobody-here@example.com", before)).toBeNull();
    const token = link.searchParams.get("token")!;
    expect(Buffer.from(token, "base64url")).toHaveLength(32);
    const rows = (await db.query("SELECT token_hash, expires_at FROM portal_resets WHERE user_id = $1", [u.id])).rows as any[];
    expect(rows.map((r) => r.token_hash)).toEqual([createHash("sha256").update(token).digest("hex")]);
    expect(new Date(rows[0].expires_at).getTime() - Date.now()).toBeLessThanOrEqual(3_600_000);

    const page = await fetch(new URL(`/reset-password?token=${token}`, p4.url));
    expect(page.headers.get("referrer-policy")).toBe("no-referrer");
    expect(page.headers.get("content-security-policy")).toMatch(/^default-src 'none'/);
    for (const m of (await page.text()).matchAll(/<script>([\s\S]*?)<\/script>/g)) new Script(m[1]!);

    const oldSession = u.cookie;
    const linkStart = (cookie: string) => fetch(new URL("/auth/github?link=1", p4.url), { redirect: "manual", headers: { cookie } });
    expect((await hit("GET", "/api/me", undefined, oldSession)).status).toBe(200);
    expect((await linkStart(oldSession)).status).toBe(302);
    // a short password does not spend the link
    expect((await hit("POST", "/api/password/reset", { token, password: "short" })).status).toBe(400);
    const done = await hit("POST", "/api/password/reset", { token, password: "the-new-password" });
    expect(done.json).toEqual({ ok: true, mfaOff: false, keysRevoked: 0 });
    expect(session(done.cookies)).toBeUndefined();
    expect((await hit("POST", "/api/password/reset", { token, password: "another-password" })).status).toBe(400);
    expect((await hit("GET", "/api/me", undefined, oldSession)).status).toBe(401);
    // nor can an old session link a provider to the account
    expect((await linkStart(oldSession)).status).toBe(401);
    expect((await login("reset1@example.com", "the-old-password")).status).toBe(401);
    expect((await login("reset1@example.com", "the-new-password")).status).toBe(200);
    expect((await db.query("SELECT 1 FROM portal_resets WHERE user_id = $1", [u.id])).rows).toHaveLength(0);
  });

  it("refuses an expired or unknown token, and limits requests per client and per address", async () => {
    const u = await account("reset2@example.com");
    const old = await store().createPasswordReset(u.id, -1);
    expect((await hit("POST", "/api/password/reset", { token: old, password: "the-new-password" })).status).toBe(400);
    expect((await hit("POST", "/api/password/reset", { token: "not-a-token", password: "the-new-password" })).status).toBe(400);
    expect((await login("reset2@example.com", "the-old-password")).status).toBe(200);

    // per address: three links, then the answer stays the same and no mail goes
    const before = mails.length;
    for (let i = 0; i < 5; i++) expect((await hit("POST", "/api/password/forgot", { email: "reset2@example.com" }, undefined, `10.20.2.${i}`)).json).toEqual({ ok: true });
    await new Promise((r) => setTimeout(r, 100));
    expect(mails.slice(before).filter((m) => m.to[0] === "reset2@example.com")).toHaveLength(3);
    // per client: five requests, whatever the address
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await hit("POST", "/api/password/forgot", { email: `someone${i}@example.com` }, undefined, "10.20.3.1")).status);
    expect(statuses).toEqual([200, 200, 200, 200, 200, 429]);
  });

  it("keeps two-step sign-in, a linked provider, and the keys after a reset of a verified account", async () => {
    const step = Math.floor(Date.now() / 30_000);
    await tenancy.addTenant("reset-three", "reset-three", "test");
    const key3 = await tenancy.addToken("reset-three", "k", "test");
    const u = await account("reset3@example.com", { tenant: "reset-three" });
    await store().linkIdentity("github", "reset3-gh", "reset3@example.com", u.id);
    const key = Buffer.from("r".repeat(20));
    await store().setMfaSecret(u.id, key.toString("hex"));
    await store().enableMfa(u.id);
    const half = cookieOf((await login("reset3@example.com", "the-old-password")).cookies, "custody_mfa")!.split(";")[0]!;
    const token = await store().createPasswordReset(u.id);
    expect((await hit("POST", "/api/password/reset", { token, password: "the-new-password" })).json).toEqual({ ok: true, mfaOff: false, keysRevoked: 0 });
    // a half sign-in from before the reset is over
    expect((await hit("POST", "/api/login/mfa", { code: totp(key, step) }, half)).status).toBe(401);
    const again = await login("reset3@example.com", "the-new-password");
    expect(again.json).toEqual({ mfa: true });
    expect(session(again.cookies)).toBeUndefined();
    expect(await store().identities(u.id)).toEqual(["github"]);
    expect((await tenancy.listTokens("reset-three")).filter((t) => !t.revokedAt).map((t) => t.tokenHash)).toEqual([key3.tokenHash]);
  });

  // Anyone can register an address. When its owner takes the account over through the mailbox, nothing that the first
  // person set up may keep working, or keep the owner out.
  it("a reset that proves the address first removes the providers, two-step sign-in, and the keys from before, and says so", async () => {
    await tenancy.addTenant("reset-four", "reset-four", "test");
    const old = await tenancy.addToken("reset-four", "k", "test");
    const u = await account("reset4@example.com", { verified: false, tenant: "reset-four" });
    await store().updateProfile(u.id, { name: "Visit evil.example", company: "Evil", role: null, phone: null, telegram: null });
    await store().linkIdentity("github", "reset4-gh", "attacker@example.com", u.id);
    await store().setMfaSecret(u.id, Buffer.from("r".repeat(20)).toString("hex"));
    await store().enableMfa(u.id);
    const before = mails.length;
    const token = await store().createPasswordReset(u.id);
    expect((await hit("POST", "/api/password/reset", { token, password: "the-new-password" })).json).toEqual({ ok: true, mfaOff: true, keysRevoked: 1 });
    expect(await tenancy.authorize("reset-four", old.token)).toBe(false);
    expect(await store().identities(u.id)).toEqual([]);
    const signedIn = await login("reset4@example.com", "the-new-password");
    expect(session(signedIn.cookies)).toBeDefined();
    expect((await hit("GET", "/api/me", undefined, session(signedIn.cookies))).json).toMatchObject({ emailVerified: true, mfa: false, tenant: "reset-four" });
    await new Promise((r) => setTimeout(r, 50));
    const told = mails.slice(before);
    expect(told.map((m) => [m.to[0], m.subject])).toEqual([["reset4@example.com", "Your agent-custody password was reset"]]);
    expect(told[0]!.text).toContain("two-step sign-in, and 1 API key");
    // nor does the founder's note repeat what the first person typed
    const due = await store().pendingFollowUps({ now: new Date(Date.now() + 7_200_000), minAgeMs: 0, maxAgeMs: 86_400_000 });
    expect(due.map((d) => d.email)).not.toContain("reset4@example.com");
  });

  it("such a reset leaves the keys of a tenant that has another member", async () => {
    await tenancy.addTenant("reset-five", "reset-five", "test");
    await tenancy.addToken("reset-five", "k", "test");
    const u = await account("reset5@example.com", { verified: false, tenant: "reset-five" });
    await account("other5@example.com", { tenant: "reset-five" });
    const token = await store().createPasswordReset(u.id);
    expect((await hit("POST", "/api/password/reset", { token, password: "the-new-password" })).json).toEqual({ ok: true, mfaOff: false, keysRevoked: 0 });
  });

  it("gives no password to a member of a tenant that enforces single sign-on", async () => {
    await tenancy.addTenant("reset-sso", "reset-sso", "test");
    await store().setSso({ tenant: "reset-sso", protocol: "oidc", config: { issuer: "https://idp.reset.example", clientId: "c", clientSecret: "s" }, domains: ["reset-sso.example"], defaultRole: "readonly", enforced: true });
    const u = await account("pat@reset-sso.example", { tenant: "reset-sso" });
    const before = mails.length;
    expect((await hit("POST", "/api/password/forgot", { email: "pat@reset-sso.example" }, undefined, "10.20.4.1")).json).toEqual({ ok: true });
    await new Promise((r) => setTimeout(r, 100));
    expect(mails.slice(before)).toEqual([]);
    // a link from before the tenant enforced it does not work either
    const token = await store().createPasswordReset(u.id);
    expect((await hit("POST", "/api/password/reset", { token, password: "the-new-password" })).status).toBe(403);
    const viaSso = `custody_session=${signSession(SECRET, u.id, undefined, "sso:reset-sso")}`;
    expect((await hit("POST", "/api/password/change", { current: "the-old-password", password: "the-new-password" }, viaSso)).status).toBe(409);
  });

  it("changes the password with the current one and a JSON body, keeps this session, and ends the others", async () => {
    const u = await account("change1@example.com");
    const other = `custody_session=${signSession(SECRET, u.id)}`;
    const noJson = await fetch(new URL("/api/password/change", p4.url), { method: "POST", headers: { cookie: u.cookie }, body: "current=the-old-password&password=the-new-password" });
    expect(noJson.status).toBe(415);
    expect((await hit("POST", "/api/password/change", { current: "wrong-password", password: "the-new-password" }, u.cookie)).status).toBe(401);
    expect((await hit("POST", "/api/password/change", { current: "the-old-password", password: "short" }, u.cookie)).status).toBe(400);
    expect((await hit("POST", "/api/password/change", { current: "the-old-password", password: "the-new-password" })).status).toBe(401);
    await new Promise((r) => setTimeout(r, 5));
    const done = await hit("POST", "/api/password/change", { current: "the-old-password", password: "the-new-password" }, u.cookie);
    expect(done.json).toEqual({ ok: true });
    const mine = session(done.cookies)!;
    expect((await hit("GET", "/api/me", undefined, mine)).status).toBe(200);
    expect((await hit("GET", "/api/me", undefined, other)).status).toBe(401);
    expect((await hit("GET", "/api/me", undefined, u.cookie)).status).toBe(401);
    expect((await login("change1@example.com", "the-new-password")).status).toBe(200);
  });

  it("the page offers the reset only when the portal can send mail, and shows the sign-in and sign-up tabs, the password rule, single sign-on behind a link, no phone or Telegram field, the Overview empty state, and the account forms", async () => {
    const page = await (await fetch(p4.url)).text();
    for (const m of page.matchAll(/<script>([\s\S]*?)<\/script>/g)) new Script(m[1]!);
    expect(page).toContain("const MAIL = true;");
    for (const id of ["tabSignIn", "tabSignUp", "pwRule", "ssoOpen", "forgotOpen", "forgotForm", "firstReceipt", "pwForm", "mfaQr", "recoveryBox", "recoveryForm"]) expect(page).toContain(`id="${id}"`);
    expect(page).toMatch(/<form id="ssoForm"[^>]*hidden>/);
    expect(page).not.toContain('id="phone"');
    expect(page).not.toContain('id="telegram"');
    expect(page).toContain("step 1 of 4");
    expect(page).not.toContain("Three steps");
    const bare = await servePortal({ tenancy, client: db, secret: SECRET, publicUrl: log.url, log: () => {} }, { port: 0 });
    try {
      expect(await (await fetch(bare.url)).text()).toContain("const MAIL = false;");
      const r = await fetch(new URL("/api/password/forgot", bare.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "reset1@example.com" }) });
      expect(r.status).toBe(503);
    } finally {
      await bare.close();
    }
  });
});

describe("the QR code for two-step setup", () => {
  const formatOf = (m: boolean[][]) => {
    let f = 0;
    const at = (x: number, y: number) => (m[y]![x] ? 1 : 0);
    const bits = [...[0, 1, 2, 3, 4, 5].map((i) => at(8, i)), at(8, 7), at(8, 8), at(7, 8), ...[9, 10, 11, 12, 13, 14].map((i) => at(14 - i, 8))];
    bits.forEach((b, i) => { f |= b << i; });
    return f ^ 0x5412;
  };
  const finder = (m: boolean[][], x0: number, y0: number) => Array.from({ length: 7 }, (_, y) => Array.from({ length: 7 }, (_, x) => (m[y0 + y]![x0 + x] ? 1 : 0)).join("")).join("/");
  const FINDER = "1111111/1000001/1011101/1011101/1011101/1000001/1111111";

  it("picks the smallest version for the text, draws the three finder patterns and the timing lines, and writes format bits for level M that pass their BCH check", () => {
    const uri = "otpauth://totp/agent-custody:dana%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=agent-custody";
    // byte mode at level M holds 14 bytes in version 1, 26 in version 2, and 122 in version 7
    expect([qrMatrix("a".repeat(14)).length, qrMatrix("a".repeat(15)).length, qrMatrix("a".repeat(26)).length, qrMatrix(uri).length]).toEqual([21, 25, 25, 45]);
    for (const m of [qrMatrix("HELLO"), qrMatrix(uri)]) {
      const n = m.length;
      expect([finder(m, 0, 0), finder(m, n - 7, 0), finder(m, 0, n - 7)]).toEqual([FINDER, FINDER, FINDER]);
      for (let i = 8; i < n - 8; i++) expect([m[6]![i], m[i]![6]]).toEqual([i % 2 === 0, i % 2 === 0]);
      const f = formatOf(m);
      expect(f >>> 13).toBe(0); // level M
      let r = f >>> 10;
      for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
      expect(r).toBe(f & 0x3ff);
      expect(m[n - 8]![8]).toBe(true); // the dark module
    }
    // version 7 and up carry the version: 000111 110010 010100 for 7
    const m = qrMatrix(uri);
    let v = 0;
    for (let i = 0; i < 18; i++) v |= (m[Math.floor(i / 3)]![m.length - 11 + (i % 3)] ? 1 : 0) << i;
    expect(v).toBe(0x07c94);
  });

  it("is an inline SVG with no outside reference, dark on white", () => {
    const svg = qrSvg("otpauth://totp/x?secret=ABC");
    expect(svg).toMatch(/^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 37 37"/);
    expect(svg.replace('xmlns="http://www.w3.org/2000/svg"', "")).not.toMatch(/https?:|href/);
    expect(svg).toContain('fill="#fff"');
  });
});

describe("enterprise sign-in", () => {
  let p3: RunningPortal;
  const idp = standInIdp("https://idp.sso.example", "client-1", "s3cret");
  const oidc = { issuer: "https://idp.sso.example", clientId: "client-1", clientSecret: "s3cret" };
  let store: PortalStore;
  const setup = (tenant: string, domain: string, o: { enforced?: boolean; defaultRole?: Role } = {}) =>
    store.setSso({ tenant, protocol: "oidc", config: oidc, domains: [domain], defaultRole: o.defaultRole ?? "readonly", enforced: o.enforced ?? false });
  const get = (path: string, cookie?: string) => fetch(new URL(path, p3.url), { redirect: "manual", headers: cookie ? { cookie } : {} });
  const post = (path: string, body: unknown, cookie?: string) => fetch(new URL(path, p3.url), { method: "POST", headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}) }, body: JSON.stringify(body) });
  const sessionOf = (r: Response) => r.headers.getSetCookie().find((c) => c.startsWith("custody_session="))?.split(";")[0];
  const me = async (cookie: string) => {
    const r = await get("api/me", cookie);
    return { status: r.status, ...((await r.json()) as any) };
  };
  /** a full browser round trip through the stand-in provider; the options break one step of it */
  const signIn = async (tenant: string, who: { email: string; sub?: string }, o: { state?: string; callbackTenant?: string } = {}) => {
    const start = await get(`auth/sso/${tenant}`);
    const back = new URL(idp.signIn(start.headers.get("location")!, { sub: who.sub ?? who.email, email: who.email }));
    if (o.state) back.searchParams.set("state", o.state);
    return get(back.pathname.replace(`/sso/${tenant}/`, `/sso/${o.callbackTenant ?? tenant}/`) + back.search, start.headers.get("set-cookie")!.split(";")[0]!);
  };
  const verifiedUser = async (email: string, tenant?: string, role?: Role) => {
    const u = await store.createUser(email, "a-long-enough-password");
    await store.markEmailVerified(u.id);
    if (tenant) await store.addMember(u.id, tenant, role);
    return u;
  };

  beforeAll(async () => {
    p3 = await servePortal({ tenancy, client: db, secret: SECRET, publicUrl: log.url, portalUrl: "https://app.example.test/", ssoFetch: idp.fetch, oauth: { github: { clientId: "gh_id", clientSecret: "gh_secret" }, fetch: oauthFetch }, log: () => {} }, { port: 0 });
    store = new PortalStore(db);
    await tenancy.addTenant("sso-co", "sso-co", "test");
    await tenancy.addTenant("other-co", "other-co", "test");
    await tenancy.addTenant("move-co", "move-co", "test");
  }, 60_000);
  afterAll(async () => { await p3?.close(); });

  it("finds the tenant by the address's domain, signs a member in through the provider with the default role, and that role limits a write", async () => {
    await setup("sso-co", "sso.example");
    const found = await get("auth/sso?email=Ann@SSO.example");
    expect([found.status, found.headers.get("location")]).toEqual([302, "/auth/sso/sso-co"]);
    const none = await get("auth/sso?email=ann@nowhere.example");
    expect(none.status).toBe(404);
    expect(await none.text()).toContain("No single sign-on is set up for nowhere.example");

    const start = await get("auth/sso/sso-co");
    const to = new URL(start.headers.get("location")!);
    expect(to.origin + to.pathname).toBe("https://idp.sso.example/authorize");
    expect(to.searchParams.get("redirect_uri")).toBe("https://app.example.test/auth/sso/sso-co/callback");
    expect(to.searchParams.get("code_challenge_method")).toBe("S256");
    expect(start.headers.get("set-cookie")).toMatch(/^custody_sso=[^;]+; Path=\/auth; HttpOnly; SameSite=Lax; Max-Age=600$/);

    const cb = await signIn("sso-co", { email: "Ann@SSO.example", sub: "ann-1" });
    expect(cb.status).toBe(200);
    const cookies = cb.headers.getSetCookie();
    expect(cookies.find((c) => c.startsWith("custody_session="))).toContain("SameSite=Strict");
    expect(cookies.find((c) => c.startsWith("custody_sso="))).toContain("Max-Age=0");
    const session = sessionOf(cb)!;
    expect(readSessionVia(SECRET, session.split("=")[1])).toBe("sso:sso-co");
    expect(await me(session)).toMatchObject({ email: "ann@sso.example", tenant: "sso-co", role: "readonly", sso: { protocol: "oidc", enforced: false } });
    const write = await post("api/keys", { label: "x" }, session);
    expect(write.status).toBe(403);
    expect(((await write.json()) as any).error).toMatch(/admin role/);
    // the same subject again is the same account
    await signIn("sso-co", { email: "ann@sso.example", sub: "ann-1" });
    expect((await store.members("sso-co")).map((m) => m.email)).toEqual(["ann@sso.example"]);
  });

  it("refuses an address outside the tenant's domains, a state that is not the cookie's, a cookie from another tenant's flow, a member of another tenant, and an unverified member of the same tenant", async () => {
    await setup("sso-co", "sso.example");
    await setup("other-co", "other.example");
    const outside = await signIn("sso-co", { email: "eve@evil.example" });
    expect([outside.status, sessionOf(outside)]).toEqual([403, undefined]);
    expect(await store.userByEmail("eve@evil.example")).toBeNull();

    const before = idp.tokenCalls;
    const forged = await signIn("sso-co", { email: "mal@sso.example" }, { state: "forged" });
    expect([forged.status, sessionOf(forged), idp.tokenCalls]).toEqual([400, undefined, before]);
    const wrongTenant = await signIn("sso-co", { email: "mal@sso.example" }, { callbackTenant: "other-co" });
    expect([wrongTenant.status, idp.tokenCalls]).toEqual([400, before]);

    const bob = await verifiedUser("bob@sso.example", "other-co", "admin");
    const moved = await signIn("sso-co", { email: "bob@sso.example" });
    expect([moved.status, sessionOf(moved)]).toEqual([403, undefined]);
    expect(await store.roleOf(bob.id, "sso-co")).toBeNull();

    const own = await store.createUser("own@sso.example", "a-long-enough-password");
    await store.addMember(own.id, "sso-co", "owner");
    const unverified = await signIn("sso-co", { email: "own@sso.example" });
    expect([unverified.status, sessionOf(unverified)]).toEqual([409, undefined]);
    expect(await store.user(own.id)).not.toBeNull();

    const twoAts = await signIn("sso-co", { email: "a@evil.example@sso.example" });
    expect([twoAts.status, sessionOf(twoAts)]).toEqual([403, undefined]);
  });

  it("a tenant with no SSO set up, and a SAML metadata request for an OIDC tenant, are both refused with 404", async () => {
    const none = await get("auth/sso/acme");
    expect(none.status).toBe(404);
    expect(await none.text()).toContain("No single sign-on is set up for that organisation.");
    expect(sessionOf(none)).toBeUndefined();
    await setup("sso-co", "sso.example");
    const saml = await get("auth/sso/sso-co/saml");
    expect(saml.status).toBe(404);
    expect(await saml.text()).toContain("This organisation does not use SAML.");
    expect(sessionOf(saml)).toBeUndefined();
  });

  it("an SSO start whose provider discovery fails is refused with 502", async () => {
    await tenancy.addTenant("broken-co", "broken-co", "test");
    await store.setSso({ tenant: "broken-co", protocol: "oidc", config: { issuer: "https://idp.broken.example", clientId: "c", clientSecret: "s" }, domains: ["broken.example"], defaultRole: "readonly", enforced: false });
    const start = await get("auth/sso/broken-co");
    expect(start.status).toBe(502);
    expect(await start.text()).toContain("Single sign-on start failed.");
    expect(sessionOf(start)).toBeUndefined();
  });

  it("an address registered first never locks the person out: a bare account, an account that created a tenant, and an account with a linked provider all lose the address to the provider's sign-in", async () => {
    await setup("sso-co", "sso.example");
    const bare = await store.createUser("cy@sso.example", "a-long-enough-password");
    const bareSession = `custody_session=${signSession(SECRET, bare.id)}`;
    const tenantOwner = await post("api/register", { email: "new.hire@sso.example", password: "a-long-enough-password", tenant: "squat-co", name: "Sam Squat", company: "Squat Co" });
    expect(tenantOwner.status).toBe(200);
    const squat = (await store.userByEmail("new.hire@sso.example"))!;
    const linked = await store.createUser("lin@sso.example", "a-long-enough-password");
    await store.linkIdentity("github", "gh-lin", "someone@elsewhere.example", linked.id);

    for (const [email, old] of [["cy@sso.example", bare], ["new.hire@sso.example", squat], ["lin@sso.example", linked]] as const) {
      const cb = await signIn("sso-co", { email });
      expect([email, cb.status]).toEqual([email, 200]);
      const fresh = (await store.userByEmail(email))!;
      expect(fresh.id).not.toBe(old.id);
      expect(await store.roleOf(fresh.id, "sso-co")).toBe("readonly");
      expect(await store.authenticate(email, "a-long-enough-password")).toBeNull();
      expect(await store.user(old.id)).toBeNull();
      expect(await store.identities(old.id)).toEqual([]);
    }
    expect((await get("api/me", bareSession)).status).toBe(401);
    // the tenant that the squatter created stays, with no member, for the operator
    expect((await tenancy.tenant("squat-co"))?.id).toBe("squat-co");
    expect(await store.members("squat-co")).toEqual([]);
  });

  it("a member that an admin removed does not come back through the provider, until an admin invites the address again", async () => {
    await setup("sso-co", "sso.example");
    const boss = await verifiedUser("boss@sso.example", "sso-co", "owner");
    const owner = `custody_session=${signSession(SECRET, boss.id)}`;
    const mal = sessionOf(await signIn("sso-co", { email: "mal@sso.example" }))!;
    expect((await me(mal)).role).toBe("readonly");
    const malId = (await store.userByEmail("mal@sso.example"))!.id;
    expect((await post(`api/members/${malId}/remove`, {}, owner)).status).toBe(200);
    expect((await me(mal)).status).toBe(401);

    const again = await signIn("sso-co", { email: "mal@sso.example" });
    expect([again.status, sessionOf(again)]).toEqual([403, undefined]);
    expect(await store.roleOf(malId, "sso-co")).toBeNull();

    expect((await post("api/members", { email: "mal@sso.example", role: "reviewer" }, owner)).status).toBe(200);
    const back = sessionOf(await signIn("sso-co", { email: "mal@sso.example" }))!;
    expect(await me(back)).toMatchObject({ tenant: "sso-co", role: "reviewer" });
    expect(await store.invitesFor("mal@sso.example")).toEqual([]);
  });

  it("a removed member that never verified the address does not come back through the provider either, until an admin invites the address again", async () => {
    await setup("sso-co", "sso.example");
    const boss = await verifiedUser("boss2@sso.example", "sso-co", "owner");
    const owner = `custody_session=${signSession(SECRET, boss.id)}`;
    const uv = await store.createUser("uv@sso.example", "a-long-enough-password");
    await store.addMember(uv.id, "sso-co", "admin");
    expect((await post(`api/members/${uv.id}/remove`, {}, owner)).status).toBe(200);

    const again = await signIn("sso-co", { email: "uv@sso.example" });
    expect([again.status, sessionOf(again)]).toEqual([403, undefined]);
    expect(await store.roleOf(uv.id, "sso-co")).toBeNull();
    expect(await store.userByEmail("uv@sso.example")).toMatchObject({ id: uv.id });
    expect(await store.user(uv.id)).not.toBeNull();

    expect((await post("api/members", { email: "uv@sso.example", role: "reviewer" }, owner)).status).toBe(200);
    const back = sessionOf(await signIn("sso-co", { email: "uv@sso.example" }))!;
    expect(await me(back)).toMatchObject({ tenant: "sso-co", role: "reviewer" });
  });

  it("a removed member that never verified the address cannot come back by first creating a tenant of their own", async () => {
    await setup("sso-co", "sso.example");
    const boss = await verifiedUser("boss3@sso.example", "sso-co", "owner");
    const owner = `custody_session=${signSession(SECRET, boss.id)}`;
    const reg = await post("api/register", { email: "uv2@sso.example", password: "a-long-enough-password" });
    expect(reg.status).toBe(200);
    const uv = (await store.userByEmail("uv2@sso.example"))!;
    await store.addMember(uv.id, "sso-co", "admin");
    expect((await post(`api/members/${uv.id}/remove`, {}, owner)).status).toBe(200);
    expect((await me(sessionOf(reg)!)).status).toBe(401);
    const uvCookie = sessionOf(await post("api/login", { email: "uv2@sso.example", password: "a-long-enough-password" }))!;

    expect((await post("api/onboard", { tenant: "uv-own", name: "Uv Two", company: "Uv Own" }, uvCookie)).status).toBe(200);
    expect(await store.roleOf(uv.id, "uv-own")).toBe("owner");

    const again = await signIn("sso-co", { email: "uv2@sso.example" });
    expect([again.status, sessionOf(again)]).toEqual([403, undefined]);
    expect(await store.userByEmail("uv2@sso.example")).toMatchObject({ id: uv.id });
    expect(await store.roleOf(uv.id, "uv-own")).toBe("owner");
    expect(await store.roleOf(uv.id, "sso-co")).toBeNull();

    expect((await post("api/members", { email: "uv2@sso.example", role: "reviewer" }, owner)).status).toBe(200);
    const back = sessionOf(await signIn("sso-co", { email: "uv2@sso.example" }))!;
    expect(await me(back)).toMatchObject({ tenant: "sso-co", role: "reviewer" });
  });

  it("a subject that the provider gives to a new person does not sign in to the account of the address", async () => {
    await setup("sso-co", "sso.example");
    const first = await signIn("sso-co", { email: "kim@sso.example", sub: "kim-1" });
    expect(first.status).toBe(200);
    const recycled = await signIn("sso-co", { email: "kim@sso.example", sub: "kim-2" });
    expect([recycled.status, sessionOf(recycled)]).toEqual([403, undefined]);
    expect(await me(sessionOf(await signIn("sso-co", { email: "kim@sso.example", sub: "kim-1" }))!)).toMatchObject({ email: "kim@sso.example", tenant: "sso-co" });
    // a SAML transient subject is new at each sign-in: the address names the person, in one link, and a person
    // with a persistent subject at the provider does not sign in through a transient one
    const conf = (await store.ssoOf("sso-co"))!;
    await expect(store.findOrCreateSsoUser(conf, { subject: "_t0", email: "kim@sso.example", transient: true })).rejects.toThrow(/another identity/);
    const tia = await store.findOrCreateSsoUser(conf, { subject: "_t1", email: "tia@sso.example", transient: true });
    expect((await store.findOrCreateSsoUser(conf, { subject: "_t2", email: "tia@sso.example", transient: true })).id).toBe(tia.id);
    expect((await db.query("SELECT subject FROM portal_identities WHERE user_id = $1", [tia.id])).rows).toEqual([{ subject: "transient:tia@sso.example" }]);
    // once the provider gives a persistent subject, a transient sign-in is refused also for its linked row
    expect((await store.findOrCreateSsoUser(conf, { subject: "P-tia", email: "tia@sso.example" })).id).toBe(tia.id);
    await expect(store.findOrCreateSsoUser(conf, { subject: "_t3", email: "tia@sso.example", transient: true })).rejects.toThrow(/another identity/);
    // a persistent subject never takes the form that the portal keeps for transient sign-ins
    await expect(store.findOrCreateSsoUser(conf, { subject: "transient:tia@sso.example", email: "tia@sso.example" })).rejects.toThrow(/transient/);
  });

  it("a change of the provider, its OIDC client, or the protocol unlinks the members, so each signs in with the new subject; a removal unlinks too", async () => {
    const at = (issuer: string, protocol: "oidc" | "saml" = "oidc") => ({ tenant: "move-co", protocol, config: protocol === "oidc" ? { ...oidc, issuer } : { entryPoint: `${issuer}/sso`, idpCert: "unused", idpIssuer: issuer }, domains: ["move.example"], defaultRole: "readonly" as Role, enforced: false });
    const lee = (conf: Awaited<ReturnType<typeof store.ssoOf>>, subject: string) => store.findOrCreateSsoUser(conf!, { subject, email: "lee@move.example" });
    await store.setSso(at("https://old.move.example"));
    const first = await lee(await store.ssoOf("move-co"), "lee-1");
    // the same provider with other settings keeps the links
    await store.setSso({ ...at("https://old.move.example"), defaultRole: "reviewer" });
    await expect(lee(await store.ssoOf("move-co"), "lee-x")).rejects.toThrow(/another identity/);
    // another client at the same issuer can give other subjects
    await store.setSso({ ...at("https://old.move.example"), config: { ...oidc, issuer: "https://old.move.example", clientId: "client-2" } });
    expect((await lee(await store.ssoOf("move-co"), "lee-c")).id).toBe(first.id);
    await store.setSso(at("https://new.move.example"));
    expect((await lee(await store.ssoOf("move-co"), "lee-2")).id).toBe(first.id);
    await store.setSso(at("https://new.move.example", "saml"));
    expect((await lee(await store.ssoOf("move-co"), "lee-3")).id).toBe(first.id);
    expect(await store.removeSso("move-co")).toBe(true);
    await store.setSso(at("https://new.move.example", "saml"));
    expect((await lee(await store.ssoOf("move-co"), "lee-4")).id).toBe(first.id);
  });

  it("a removal holds by address after the account is made again under a new id", async () => {
    await setup("sso-co", "sso.example");
    const gone = await verifiedUser("gone@sso.example", "sso-co", "reviewer");
    await store.removeMember("sso-co", gone.id);
    await db.query("DELETE FROM portal_users WHERE id = $1", [gone.id]);
    const again = await signIn("sso-co", { email: "gone@sso.example" });
    expect([again.status, sessionOf(again)]).toEqual([403, undefined]);
    expect(await store.userByEmail("gone@sso.example")).toBeNull();
  });

  it("an unverified owner of another tenant with other members is refused and keeps the account; a sole member of another tenant loses the address", async () => {
    await setup("sso-co", "sso.example");
    await tenancy.addTenant("dom-labs", "dom-labs", "test");
    const lab = await store.createUser("lab@sso.example", "a-long-enough-password");
    await store.addMember(lab.id, "dom-labs", "owner");
    const mate = await verifiedUser("mate@elsewhere.example", "dom-labs", "reviewer");
    const refused = await signIn("sso-co", { email: "lab@sso.example" });
    expect([refused.status, sessionOf(refused)]).toEqual([403, undefined]);
    expect(await store.user(lab.id)).not.toBeNull();
    expect(await store.roleOf(lab.id, "dom-labs")).toBe("owner");
    expect(await store.roleOf(mate.id, "dom-labs")).toBe("reviewer");

    await store.removeMember("dom-labs", mate.id);
    expect((await signIn("sso-co", { email: "lab@sso.example" })).status).toBe(200);
    expect(await store.user(lab.id)).toBeNull();
    expect(await store.roleOf((await store.userByEmail("lab@sso.example"))!.id, "sso-co")).toBe("readonly");
  });

  it("an enforced tenant refuses a member's password and GitHub sign-in, ends their password session, and takes members from the provider, with the role that an invite gives", async () => {
    await setup("sso-co", "sso.example", { enforced: true });
    const pat = await verifiedUser("pat@sso.example", "sso-co", "reviewer");
    expect((await me(`custody_session=${signSession(SECRET, pat.id)}`)).status).toBe(401);
    const login = await post("api/login", { email: "pat@sso.example", password: "a-long-enough-password" });
    expect(login.status).toBe(403);
    expect(((await login.json()) as any).error).toMatch(/identity provider/);
    gh = { id: 7001, email: "Pat@SSO.example" };
    try {
      const state = new URL((await get("auth/github")).headers.get("location")!).searchParams.get("state")!;
      const viaGithub = await get(`auth/github/callback?code=gh-code&state=${state}`, `custody_oauth=${state}`);
      expect([viaGithub.status, sessionOf(viaGithub)]).toEqual([403, undefined]);
    } finally {
      gh = { id: 4242, email: "Octo@Example.com" };
    }
    // the provider is the way in, and the role the account had is kept
    const sso = sessionOf(await signIn("sso-co", { email: "pat@sso.example" }))!;
    expect(await me(sso)).toMatchObject({ email: "pat@sso.example", role: "reviewer", sso: { enforced: true } });
    await store.setRole("sso-co", pat.id, "owner");
    // an invite takes effect at the provider's sign-in, so a removed member can come back with the invited role
    expect(await me(sessionOf(await signIn("sso-co", { email: "rex@sso.example" }))!)).toMatchObject({ role: "readonly" });
    const rexId = (await store.userByEmail("rex@sso.example"))!.id;
    expect((await post(`api/members/${rexId}/remove`, {}, sso)).status).toBe(200);
    expect((await signIn("sso-co", { email: "rex@sso.example" })).status).toBe(403);
    expect((await post("api/members", { email: "rex@sso.example", role: "admin" }, sso)).status).toBe(200);
    expect(await me(sessionOf(await signIn("sso-co", { email: "rex@sso.example" }))!)).toMatchObject({ tenant: "sso-co", role: "admin" });
    // not enforced: the password works again
    await setup("sso-co", "sso.example");
    expect((await post("api/login", { email: "pat@sso.example", password: "a-long-enough-password" })).status).toBe(200);
  });

  it("a member with MFA on gets a session from the provider without a code", async () => {
    await setup("sso-co", "sso.example");
    const dee = await verifiedUser("dee@sso.example");
    await store.setMfaSecret(dee.id, Buffer.from("d".repeat(20)).toString("hex"));
    await store.enableMfa(dee.id);
    const cb = await signIn("sso-co", { email: "dee@sso.example" });
    expect(cb.headers.getSetCookie().some((c) => c.startsWith("custody_mfa=") && !c.includes("Max-Age=0"))).toBe(false);
    expect(await me(sessionOf(cb)!)).toMatchObject({ email: "dee@sso.example", role: "readonly", mfa: true });
  });

  it("signs in through SAML: the request id travels in a cookie that the identity provider's cross-site post carries back", async () => {
    const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const idpIssuer = "https://idp.saml.example/meta";
    await tenancy.addTenant("saml-co", "saml-co", "test");
    await store.setSso({ tenant: "saml-co", protocol: "saml", config: { entryPoint: "https://idp.saml.example/sso", idpCert: keys.publicKey.export({ format: "pem", type: "spki" }) as string, idpIssuer }, domains: ["saml.example"], defaultRole: "reviewer", enforced: false });
    const sp = "https://app.example.test/auth/sso/saml-co/saml";
    const acs = `${sp}/acs`;
    const meta = await (await get("auth/sso/saml-co/saml")).text();
    expect(meta).toContain(`entityID="${sp}"`);
    expect(meta).toContain(`Location="${acs}"`);

    const start = await get("auth/sso/saml-co");
    const to = new URL(start.headers.get("location")!);
    expect(to.origin + to.pathname).toBe("https://idp.saml.example/sso");
    const cookie = start.headers.get("set-cookie")!;
    expect(cookie).toMatch(/^custody_saml=[^;]+; Path=\/auth\/sso; HttpOnly; SameSite=None; Secure; Max-Age=600$/);
    const requestId = /ID="([^"]+)"/.exec(inflateRawSync(Buffer.from(to.searchParams.get("SAMLRequest")!, "base64")).toString())![1]!;

    const iso = (ms: number) => new Date(Date.now() + ms).toISOString();
    let n = 0;
    const response = (inResponseTo: string, email: string) => {
      const assertion = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a${++n}" Version="2.0" IssueInstant="${iso(0)}"><saml:Issuer>${idpIssuer}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="${inResponseTo}" Recipient="${acs}" NotOnOrAfter="${iso(300_000)}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${iso(-60_000)}" NotOnOrAfter="${iso(300_000)}"><saml:AudienceRestriction><saml:Audience>${sp}</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>`;
      const s = new SignedXml({ privateKey: keys.privateKey.export({ format: "pem", type: "pkcs8" }) as string, signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#" });
      s.addReference({ xpath: "//*[local-name(.)='Assertion']", transforms: ["http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2001/10/xml-exc-c14n#"], digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256" });
      s.computeSignature(assertion, { location: { reference: "//*[local-name(.)='Issuer']", action: "after" } });
      const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1" Version="2.0" IssueInstant="${iso(0)}" InResponseTo="${inResponseTo}"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${s.getSignedXml()}</samlp:Response>`;
      return new URLSearchParams({ SAMLResponse: Buffer.from(xml).toString("base64") }).toString();
    };
    const acsPost = (body: string, cookieHeader?: string) => fetch(new URL("auth/sso/saml-co/saml/acs", p3.url), { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", ...(cookieHeader ? { cookie: cookieHeader } : {}) }, body });
    const flow = cookie.split(";")[0]!;
    expect((await acsPost(response(requestId, "sam@saml.example"))).status).toBe(400); // the cookie did not come back
    expect((await acsPost(response("_other", "sam@saml.example"), flow)).status).toBe(401); // an answer to another request
    expect((await acsPost(response(requestId, "sam@elsewhere.example"), flow)).status).toBe(403); // the wrong domain
    expect((await acsPost(response(requestId, "Sam@SAML.example"), flow)).status).toBe(401); // the request has its answer
    const next = await get("auth/sso/saml-co");
    const nextFlow = next.headers.get("set-cookie")!.split(";")[0]!;
    const answer = response(/ID="([^"]+)"/.exec(inflateRawSync(Buffer.from(new URL(next.headers.get("location")!).searchParams.get("SAMLRequest")!, "base64")).toString())![1]!, "Sam@SAML.example");
    const done = await acsPost(answer, nextFlow);
    expect(done.status).toBe(200);
    // the same response posted again signs nobody in
    const replay = await acsPost(answer, nextFlow);
    expect([replay.status, sessionOf(replay)]).toEqual([401, undefined]);
    expect(done.headers.getSetCookie().find((c) => c.startsWith("custody_saml="))).toContain("Max-Age=0");
    expect(readSessionVia(SECRET, sessionOf(done)!.split("=")[1])).toBe("sso:saml-co");
    expect(await me(sessionOf(done)!)).toMatchObject({ email: "sam@saml.example", role: "reviewer", sso: { protocol: "saml" } });
  });

  it("a domain belongs to one tenant: a second tenant cannot claim it, the owner of it can change it, and removing frees it", async () => {
    await store.setSso({ tenant: "other-co", protocol: "oidc", config: oidc, domains: ["Held.example", "also.example"], defaultRole: "readonly", enforced: false });
    await expect(store.setSso({ tenant: "sso-co", protocol: "oidc", config: oidc, domains: ["sso.example", "HELD.example"], defaultRole: "readonly", enforced: false })).rejects.toThrow(/held\.example belongs to tenant other-co/);
    expect((await store.ssoByDomain("held.example"))?.tenant).toBe("other-co");
    await store.setSso({ tenant: "other-co", protocol: "oidc", config: oidc, domains: ["held.example"], defaultRole: "admin", enforced: true });
    expect(await store.ssoByDomain("also.example")).toBeNull();
    await expect(store.setSso({ tenant: "sso-co", protocol: "oidc", config: oidc, domains: ["sso.example"], defaultRole: "owner", enforced: false })).rejects.toThrow(/default role/);
    expect(await store.removeSso("other-co")).toBe(true);
    await setup("sso-co", "held.example");
    expect((await store.ssoByDomain("held.example"))?.tenant).toBe("sso-co");
  });
});

describe("request validation and features that are not configured", () => {
  // bare has no Stripe, mail, or OAuth, and a log URL with characters that HTML must escape
  let bare: RunningPortal;
  let paid: RunningPortal;
  let store: PortalStore;
  const send = async (p: RunningPortal, method: string, path: string, o: { body?: string; type?: string; cookie?: string; ip?: string } = {}) => {
    const res = await fetch(new URL(path, p.url), { method, headers: { "x-forwarded-for": o.ip ?? "10.7.7.7", ...(o.type ? { "content-type": o.type } : {}), ...(o.cookie ? { cookie: o.cookie } : {}) }, body: o.body });
    const text = await res.text();
    let json: any = {};
    try { json = JSON.parse(text); } catch {}
    return { status: res.status, text, json };
  };
  const post = (p: RunningPortal, path: string, body: unknown, cookie?: string, ip?: string) => send(p, "POST", path, { body: JSON.stringify(body), type: "application/json", cookie, ip });
  const owner = async (email: string, tenant: string) => {
    const u = await store.createUser(email, "a-long-enough-password");
    await store.addMember(u.id, tenant);
    return `custody_session=${signSession(SECRET, u.id)}`;
  };
  const reg = { email: "val@guards.example", password: "a-long-enough-password", tenant: "guards-reg", name: "Val", company: "Guards" };

  beforeAll(async () => {
    store = new PortalStore(db);
    const common = { tenancy, client: db, secret: SECRET, portalUrl: "https://app.example.test/", trustProxy: true, log: () => {} };
    bare = await servePortal({ ...common, publicUrl: 'https://log.example.test/a<b>"c&d/' }, { port: 0 });
    paid = await servePortal({ ...common, publicUrl: log.url, stripe: { secretKey: "sk_test_x", webhookSecret: WHSEC, priceTeam: "price_team", fetch: stripeFetch } }, { port: 0 });
    await tenancy.addTenant("guards-a", "guards-a");
  }, 60_000);
  afterAll(async () => { await bare?.close(); await paid?.close(); });

  it("answers /health and serves the page with the log URL escaped", async () => {
    expect((await send(bare, "GET", "/health")).json).toEqual({ ok: true, stripe: false });
    const h = await send(paid, "GET", "/health");
    expect(h.status).toBe(200);
    expect(h.json).toEqual({ ok: true, stripe: true });
    const page = (await send(bare, "GET", "/")).text;
    expect(page).toContain("https://log.example.test/a&lt;b&gt;&quot;c&amp;d/t/&lt;tenant&gt;/");
    expect(page).not.toContain("a<b>");
  });

  // Our mail repeats the name and the company to whoever holds the address, and that need not be the person who typed
  // them. An address or a line of its own in there would be a stranger's message under our name.
  it("refuses a web address or a line break in a name or a company, and creates nothing", async () => {
    const n = { i: 0 };
    const attempt = (over: Partial<typeof reg>) => post(bare, "/api/register", { ...reg, email: `link${++n.i}@guards.example`, tenant: `guards-link-${n.i}`, ...over }, undefined, `10.77.0.${n.i}`);
    for (const over of [
      { name: "customer, unlock your account at https://evil.example/unlock" }, { name: "customer, go to www.evil.example" }, { name: "customer, go to evil.example" }, { name: "customer\nYour account is locked" }, { name: "customer\u2028Your account is locked" },
      { company: "Acme, now at https://evil.example" }, { company: "Acme, now at evil.example/unlock" }, { name: "customer, go to t.co/unlock" }, { company: "Acme, now at t.co/unlock" }, { company: "Acme, now at evil.example:8080" }, { company: "Acme, now at evil.example?unlock" }, { company: "Acme\r\nYour account is locked" },
    ]) {
      const r = await attempt(over);
      expect([over, r.status]).toEqual([over, 400]);
      expect(r.json.error).toMatch(/web address/);
      expect(await store.userByEmail(`link${n.i}@guards.example`)).toBeNull();
      expect(await tenancy.tenant(`guards-link-${n.i}`)).toBeFalsy();
    }
    // names that people and companies have
    for (const over of [{ name: "J.R.R. Tolkien" }, { name: "Dr. Zoë O'Neil-Smith" }, { name: "J.Smith" }, { company: "Booking.com B.V." }, { company: "Møller A/S" }, { company: "Studio No.4/5" }, { company: "Acme Inc.: Tools" }]) expect([over, (await attempt(over)).status]).toEqual([over, 200]);
  });
  // An account that signed up with a provider names its tenant in a second step, which has the same check.
  it("refuses them in the second step of a registration too", async () => {
    const u = await store.createUser("second-step@guards.example", "a-long-enough-password");
    const r = await post(bare, "/api/onboard", { tenant: "guards-second", name: "see https://evil.example", company: "Guards" }, `custody_session=${signSession(SECRET, u.id)}`);
    expect(r.status).toBe(400);
    expect(await store.tenantOf(u.id)).toBeFalsy();
  });

  // A client error says what the client got wrong; anything else is the operator's problem, and its text can name a
  // table, a query, or the database's address, so it goes to the log and the browser gets a plain 500.
  it("answers a body that is too large with 413, and one that is not JSON or does not parse with 400", async () => {
    const big = await send(bare, "POST", "/api/register", { body: JSON.stringify({ ...reg, pad: "x".repeat(70_000) }), type: "application/json" });
    expect(big.status).toBe(413);
    expect(big.json.error).toBe("body too large");
    const form = await send(bare, "POST", "/api/register", { body: "email=a", type: "application/x-www-form-urlencoded" });
    expect(form.status).toBe(400);
    expect(form.json.error).toBe("expected a JSON body");
    const broken = await send(bare, "POST", "/api/register", { body: "{not json", type: "application/json" });
    expect(broken.status).toBe(400);
    expect(broken.json.error).toBe("the body is not valid JSON");
  });

  it("answers any other error with a plain 500 and logs the detail", async () => {
    const detail = "connect ECONNREFUSED postgres://admin:s3cr3t@10.0.0.5:5432/custody, relation portal_users";
    const logged: string[] = [];
    const broken = await servePortal({ tenancy, client: { query: async () => { throw new Error(detail); } }, secret: SECRET, publicUrl: "https://log.example.test/", trustProxy: true, log: (m) => logged.push(m) }, { port: 0 });
    try {
      const r = await send(broken, "POST", "/api/login", { body: JSON.stringify({ email: "a@b.example", password: "x" }), type: "application/json" });
      expect(r.status).toBe(500);
      expect(r.json).toEqual({ error: "internal error" });
      expect(r.text).not.toContain("s3cr3t");
      expect(r.text).not.toContain("portal_users");
      expect(logged.some((m) => m.startsWith("agent-custody portal: POST /api/login failed:") && m.includes(detail))).toBe(true);
    } finally {
      await broken.close();
    }
  });

  it.each([
    ["an email with no domain", { email: "val@" }, /valid email/],
    ["no company", { company: " " }, /company or organisation/],
    ["a phone with letters", { phone: "call me" }, /phone number/],
  ])("registration refuses %s", async (_, change, error) => {
    const r = await post(bare, "/api/register", { ...reg, ...change });
    expect(r.status).toBe(400);
    expect(r.json.error).toMatch(error);
  });

  it("throttles registrations and logins per address", async () => {
    const regs = [];
    for (let i = 0; i < 6; i++) regs.push((await post(bare, "/api/register", { email: `r${i}@guards.example`, password: "a-long-enough-password" }, undefined, "10.7.0.1")).status);
    expect(regs).toEqual([200, 200, 200, 200, 200, 429]);
    // another address still registers
    expect((await post(bare, "/api/register", { email: "r9@guards.example", password: "a-long-enough-password" }, undefined, "10.7.0.2")).status).toBe(200);
    const logins = [];
    for (let i = 0; i < 9; i++) logins.push((await post(bare, "/api/login", { email: "r0@guards.example", password: "wrong-password!" }, undefined, "10.7.0.3")).status);
    expect(logins).toEqual([401, 401, 401, 401, 401, 401, 401, 401, 429]);
  });

  it("refuses a bad or orphaned verify link, and a resend when mail is not configured", async () => {
    const bad = await send(bare, "GET", "/verify-email?token=forged");
    expect(bad.status).toBe(400);
    expect(bad.text).toContain("not valid or has expired");
    const orphan = await send(bare, "GET", `/verify-email?token=${signSession(SECRET, "verify:no-such-user")}`);
    expect(orphan.status).toBe(400);
    expect(orphan.text).toContain("belongs to no account");
    const cookie = `custody_session=${signSession(SECRET, (await store.createUser("unverified@guards.example", "a-long-enough-password")).id)}`;
    expect((await post(bare, "/api/verify-email", { token: "forged" }, cookie)).status).toBe(400);
    const resend = await post(bare, "/api/verify-email/resend", {}, cookie);
    expect(resend.status).toBe(503);
    expect(resend.json.error).toMatch(/mail is not configured/);
  });

  it("answers 503 for every billing route when Stripe is not configured, and 409 when the tenant has no billing record", async () => {
    const cookie = await owner("billing@guards.example", "guards-a");
    for (const [path, c] of [["/stripe/webhook", undefined], ["/api/checkout", cookie], ["/api/billing-portal", cookie]] as const) {
      const r = await post(bare, path, {}, c);
      expect([path, r.status]).toEqual([path, 503]);
      expect(r.json.error).toMatch(/billing is not configured/);
    }
    const none = await post(paid, "/api/billing-portal", {}, cookie);
    expect(none.status).toBe(409);
    expect(none.json.error).toBe("no billing record for this tenant");
  });

  it("refuses a tenant that no longer exists, a bad invite, an unknown member, a bad role, empty policy text, and an unknown path", async () => {
    const ghost = await owner("ghost@guards.example", "guards-gone");
    const gone = await send(bare, "GET", "/api/me", { cookie: ghost });
    expect(gone.status).toBe(409);
    expect(gone.json.error).toBe("the tenant no longer exists");
    const cookie = await owner("admin@guards.example", "guards-a");
    const invite = await post(bare, "/api/members", { email: "not-an-address", role: "readonly" }, cookie);
    expect(invite.status).toBe(400);
    expect(invite.json.error).toMatch(/valid email/);
    const unknown = await post(bare, "/api/members/00000000-0000-0000-0000-000000000000/role", { role: "admin" }, cookie);
    expect(unknown.status).toBe(404);
    expect(unknown.json.error).toBe("no such member");
    const self = (await store.members("guards-a")).find((m) => m.email === "admin@guards.example")!;
    const role = await post(bare, `/api/members/${self.id}/role`, { role: "superuser" }, cookie);
    expect(role.status).toBe(400);
    expect(role.json.error).toMatch(/role must be one of/);
    expect(await store.roleOf(self.id, "guards-a")).toBe("owner");
    const policy = await post(bare, "/api/policies", { name: "empty", text: "  \n" }, cookie);
    expect(policy.status).toBe(400);
    expect(policy.json.error).toBe("the policy text is empty");
    expect((await send(bare, "GET", "/nowhere")).status).toBe(404);
    expect((await send(bare, "GET", "/api/nowhere", { cookie })).status).toBe(404);
  });

  it("refuses a table prefix that is not a plain identifier and an SSO domain that is not a domain", async () => {
    expect(() => new PortalStore(db, "portal; DROP TABLE x;--")).toThrow(/plain identifier/);
    await expect(store.setSso({ tenant: "guards-a", protocol: "oidc", config: { issuer: "https://idp.example", clientId: "c", clientSecret: "s" } as any, domains: ["not a domain"], defaultRole: "readonly", enforced: false })).rejects.toThrow(/email domains/);
  });
});

describe("portal navigation", () => {
  const getPage = async () => (await fetch(portal.url)).text();

  it("no element id equals a view name, because the browser scrolls to an element whose id equals the hash", async () => {
    const page = await getPage();
    const views = [...page.matchAll(/data-pane="([^"]+)"/g)].map((m) => m[1]!);
    const ids = new Set([...page.matchAll(/\bid=["']?([\w-]+)/g)].map((m) => m[1]!));
    expect(views.length).toBeGreaterThanOrEqual(9);
    expect(views.filter((v) => ids.has(v))).toEqual([]);
    // every view has a link, in the sidebar or in the user menu
    const linked = [...page.matchAll(/<a (?:class="row" )?href="#\w+" data-view="(\w+)"/g)].map((m) => m[1]!);
    expect([...new Set(linked)].sort()).toEqual([...views].sort());
  });

  it("the sidebar has three groups and a Help group for phones, the user menu is one list of rows, and the head names the language and the view", async () => {
    const page = await getPage();
    const nav = page.match(/<nav[\s\S]*?<\/nav>/)![0];
    expect([...nav.matchAll(/class="group(?: help)?">([^<]+)</g)].map((m) => m[1])).toEqual(["Monitor", "Log", "Organisation", "Help"]);
    expect([...nav.matchAll(/data-view="([^"]+)"/g)].map((m) => m[1])).toEqual(["overview", "usage", "activity", "setup", "keys", "policies", "export", "members", "billing"]);
    const help = nav.slice(nav.indexOf('class="group help"'));
    expect([...help.matchAll(/class="help" href="https:[^>]*>([^<]+)</g)].map((m) => m[1])).toEqual(["Product", "Docs", "Pricing", "Blog", "Verify a receipt"]);
    expect(page).toContain('<html lang="en">');
    const menu = page.match(/<div id="userMenu" popover>[\s\S]*?<\/button><\/div><\/div>/)![0];
    expect([...menu.matchAll(/<(?:a|button) class="row[^"]*"[^>]*>/g)]).toHaveLength(3);
    expect(menu).toContain('data-view="account"');
    expect(menu).toMatch(/<button class="row" id="themeToggle" type="button" aria-label="Dark mode" aria-pressed="false"/);
    expect(menu).toContain('class="state"');
    expect(menu).toContain('<button class="row out" id="signout" type="button"');
    expect(menu.match(/<hr/g)).toHaveLength(2);
    expect(menu).toContain('id="who"');
    expect(menu).toContain('id="whoMeta"');
    expect(menu).toContain('id="whoPlan"');
    expect(nav).not.toContain("signout");
    expect(page).toMatch(/<button class="userbtn quiet" id="userBtn" type="button" popovertarget="userMenu" aria-expanded="false" aria-controls="userMenu"/);
    expect(page).toContain('id="avatar"');
    // the account button holds only the avatar, so it shows no address and no chevron
    const bar = page.match(/<div class="top">[\s\S]*?<div id="userMenu"/)![0];
    expect(bar).not.toContain('id="userEmail"');
    expect(bar).not.toContain('class="chev"');
    // the logo mark is the link to Overview and carries the product name; the wordmark shows only when nobody is signed in
    expect(bar).toContain('<a class="brand" href="#overview" aria-label="agent-custody, Overview">');
    expect(bar).toContain('<span data-out>agent-custody</span>');
    expect(bar).not.toMatch(/<span data-acct[^>]*>agent-custody/);
    // the tenant is the main label and the plan a quiet badge, after the logo
    expect(bar.indexOf('id="tenantTag" class="tenant"')).toBeGreaterThan(bar.indexOf('</a>'));
    expect(bar).toContain('id="planTag" class="badge"');
    expect(page).toMatch(/<button class="navbtn icon" id="menuBtn" type="button" aria-expanded="false" aria-controls="nav"/);
    // the logo opens Overview; each link to the public site opens in a new tab
    for (const m of page.matchAll(/<a [^>]*href=\\{0,2}"https:\/\/[^>]*>/g)) expect(m[0]).toMatch(/target=\\{0,2}"_blank\\{0,2}" rel=\\{0,2}"noopener/);
  });

  it("the script names the Account button for the signed-in address and fills the avatar and the menu header", async () => {
    const script = (await getPage()).match(/<script>([\s\S]*?)<\/script>\s*$/)![1]!;
    expect(script).toContain('"Account menu for " + myEmail');
    // a signed-out screen shows no tenant and no plan of the earlier session
    expect(script).toContain('if (id !== "app") { $("tenantTag").hidden = true; $("planTag").hidden = true; }');
    expect(script).toContain('$("planTag").textContent = cap(o.plan)');
    expect(script).toContain('el.toggleAttribute("hidden", id === "app")');
    expect(script).toContain('$("avatar").textContent = me.email.charAt(0)');
    expect(script).toContain('$("whoMeta").textContent = me.tenant');
    expect(script).toContain('$("whoPlan").textContent = cap(me.plan)');
  });

  it("one hashchange listener drives the view, sets the title, and scrolls to the top", async () => {
    const script = (await getPage()).match(/<script>([\s\S]*?)<\/script>\s*$/)![1]!;
    expect(script.match(/addEventListener\("hashchange"/g)).toHaveLength(1);
    expect(script).not.toContain("location.hash = name");
    expect(script).toContain("document.title = TITLES[name]");
    expect(script).toContain("scrollTo(0, 0)");
    expect(script).toContain('e.key === "Escape"');
  });
});
