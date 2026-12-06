// The admin surface is the operator's, not the tenant's. It decides every tenant's keys and plan, so three things
// must hold whatever a browser does: nothing but the page answers without an operator's own token, a request that
// another site starts cannot change anything, and the audit trail names the account that acted, never a name the
// caller typed. It exists on its own host only. A minted tenant token works on the tenant's path and stops working
// when revoked, and the page ships with no outside requests. Postgres runs in-process through PGlite, or on the server that TEST_DATABASE_URL names (test/pg.ts).
import { readFileSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { Script } from "node:vm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { testDb, type TestDb } from "./pg.ts";
import { generateKeyPair } from "../src/crypto.ts";
import { postgresResolver, serveLog, type RunningLog } from "../src/log-sink.ts";
import { PostgresTenancy, type AuditEntry } from "../src/log-store.ts";
import { csvCell, welcomeSheet } from "../src/log-admin.ts";
import { PortalStore } from "../src/portal.ts";

let db: TestDb;
let log: RunningLog;
let tenancy: PostgresTenancy;
let portal: PortalStore;
/** The token of the operator "ada", minted in beforeAll. */
let OPERATOR: string;
const ADMIN_HOST = "admin.example.test";

/**
 * One request as the proxy passes it on: the Host header names the site, whatever address the socket is on. fetch
 * always names the socket's address, so this goes through node:http.
 */
function send(base: string, method: string, path: string, headers: Record<string, string> = {}, body?: string): Promise<Response> {
  return new Promise((resolve, reject) => {
    const req = request(new URL(path, base), { method, headers: { host: ADMIN_HOST, ...headers } }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve(new Response(Buffer.concat(chunks), { status: res.statusCode ?? 0, headers: Object.entries(res.headers).map(([k, v]) => [k, String(v)] as [string, string]) })));
    });
    req.on("error", reject);
    req.end(body);
  });
}
/** What the admin page and an operator's script send: the operator's token as a bearer, and JSON on a write. */
const as = (base: string, token: string | null) => (method: string, path: string, body?: unknown, extra: Record<string, string> = {}) =>
  send(base, method, path, { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(method === "GET" ? {} : { "content-type": "application/json" }), ...extra }, method === "GET" ? undefined : JSON.stringify(body ?? {}));
const call = (method: string, path: string, body?: unknown, token: string | null = OPERATOR) => as(log.url, token)(method, path, body);
const basic = (user: string, password: string) => `Basic ${Buffer.from(`${user}:${password}`).toString("base64")}`;

/** A log of its own with one tenant and one operator, behind a proxy it trusts, so a test can name the address a request comes from. */
async function fresh(): Promise<{ t: PostgresTenancy; url: string; token: string; denied(): Promise<AuditEntry[]>; close(): Promise<void> }> {
  const d = await testDb();
  await d.query("SELECT 1");
  const t = new PostgresTenancy(d);
  await t.addTenant("default", "x");
  const { token } = await t.addOperator("ada", "test");
  const srv = await serveLog(postgresResolver(t), generateKeyPair(), { port: 0, trustProxy: true, admin: { tenancy: t, host: ADMIN_HOST } });
  return { t, url: srv.url, token, denied: async () => (await t.audit({ limit: 100 })).filter((e) => e.action === "admin.denied").reverse(), close: async () => { await srv.close(); await d.close(); } };
}

beforeAll(async () => {
  db = await testDb();
  await db.query("SELECT 1");
  tenancy = new PostgresTenancy(db);
  await tenancy.addTenant("default", "log.example.test");
  OPERATOR = (await tenancy.addOperator("ada", "test")).token;
  portal = new PortalStore(db);
  log = await serveLog(postgresResolver(tenancy), generateKeyPair(), { port: 0, admin: { tenancy, host: ADMIN_HOST, portal, publicUrl: "https://log.example.test/", checkpointsUrl: "https://checkpoints.example.test/" } });
}, 60_000);
afterAll(async () => {
  await log.close();
  await db.close();
});

describe("the admin surface", () => {
  it("the page is served without a credential and holds none; everything else needs an operator's token as a bearer, and a 401 carries no challenge; the page has a strict CSP", async () => {
    const page = await call("GET", "admin", undefined, null);
    expect(page.status).toBe(200);
    expect(page.headers.get("content-type")).toMatch(/text\/html/);
    expect(page.headers.get("content-security-policy")).toMatch(/default-src 'none'/);
    const html = await page.text();
    expect(html).toContain("Log admin");
    for (const m of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) new Script(m[1]!); // every inline script parses
    expect(page.headers.get("content-security-policy")).toContain("img-src 'self'");
    expect(html).not.toMatch(/https?:\/\/(?!agent-custody\.dev)/); // no third-party requests
    // the token is asked for by the page and kept in a variable: not in storage, not in a cookie, and never as a
    // credential the browser would attach by itself to a request another site starts
    expect(html).toContain('<form id="signin"');
    expect(html).not.toContain("sessionStorage");
    expect(html).not.toContain("document.cookie");
    expect(html).not.toMatch(/localStorage\.setItem\((?!"agent-custody-theme")/);
    expect(html).toContain('credentials: "omit"');
    expect(html).not.toContain('credentials: "same-origin"');
    expect(html).toContain('id="themeToggle"');
    expect(html).toContain('<html lang="en">');
    // Tabs: one link per section; a tab hash never equals an element id; the plan dialog names old and new plan; tables scroll.
    const hashes = [...html.matchAll(/<a href="#(tab-[a-z]+)"/g)].map((m) => m[1]!);
    expect(hashes).toHaveLength(5);
    const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]!));
    for (const h of hashes) expect(ids.has(h)).toBe(false);
    expect(html).toContain('<dialog id="planDialog"');
    expect(html).toContain("dialog.showModal()");
    expect(html.match(/class="scroll"/g)).toHaveLength(5);
    expect(html).toContain('role="status" data-status="addTenant"');
    expect(html).toContain(':root[data-theme="dark"]');
    for (const [m, p] of [["GET", "admin/tenants"], ["POST", "admin/tenants"], ["GET", "admin/info"]] as const) {
      const bare = await call(m, p, m === "POST" ? { id: "x" } : undefined, null);
      expect(bare.status).toBe(401);
      // a browser that is challenged for Basic credentials keeps them, and sends them wherever a page points it
      expect(bare.headers.get("www-authenticate")).toBeNull();
    }
    // Basic is no way in, with any name and the right token as the password
    expect((await send(log.url, "GET", "admin/info", { authorization: basic("ada", OPERATOR) })).status).toBe(401);
    const info = await call("GET", "admin/info");
    expect(info.status).toBe(200);
    expect(await info.json()).toMatchObject({ operator: "ada" });
  });

  it("the throttle counts an IPv6 client by its /64, and the audit trail keeps the full address", async () => {
    const f = await fresh();
    try {
      const attempt = (ip: string) => send(f.url, "GET", "admin/info", { authorization: "Bearer wrong", "x-forwarded-for": ip });
      let last = 0;
      for (let i = 1; i <= 8; i++) last = (await attempt(`2001:db8:5:6::${i}`)).status;
      expect(last).toBe(429);
      expect((await attempt("2001:db8:5:7::1")).status).toBe(401);
      expect((await f.denied()).map((e) => e.actor)).toContain("admin:unauthenticated@2001:db8:5:6::2");
    } finally {
      await f.close();
    }
  });

  it("behind a trusted proxy the throttle keys on the address the proxy appended, the rightmost, so one client's failures do not lock out another and a forged leftmost entry does not escape", async () => {
    const f = await fresh();
    try {
      // the proxy appends the real client to whatever the client sent: "<client-supplied>, <real>"
      const attempt = (ip: string, token: string, spoof = "10.0.0.1") => send(f.url, "GET", "admin/info", { authorization: `Bearer ${token}`, "x-forwarded-for": `${spoof}, ${ip}` });
      let last = 0;
      for (let i = 0; i < 8; i++) last = (await attempt("203.0.113.5", "wrong", `198.51.100.${i}`)).status; // a rotating forged entry changes nothing
      expect(last).toBe(429);
      expect((await attempt("203.0.113.5", "wrong", "198.51.100.99")).status).toBe(429);
      expect((await attempt("203.0.113.6", "wrong")).status).toBe(401); // a different real client is not throttled
      expect((await attempt("203.0.113.6", f.token)).status).toBe(200);
    } finally {
      await f.close();
    }
    // without trustProxy the header is ignored: every request here is the same socket address
    const spoofed = await send(log.url, "GET", "admin/info", { authorization: `Bearer ${OPERATOR}`, "x-forwarded-for": "198.51.100.9" });
    expect(spoofed.status).toBe(200);
  }, 30_000);

  it("wrong tokens from one address are throttled after a handful of tries", async () => {
    let last = 0;
    for (let i = 0; i < 8; i++) last = (await call("GET", "admin/info", undefined, `wrong-${i}`)).status;
    expect(last).toBe(429);
    // the right token still works from the same address: the throttle is on failures, not on the address
    expect((await call("GET", "admin/info")).status).toBe(200);
  });

  it("creates a tenant, mints a token shown once with the welcome sheet, the token appends on the tenant's path, and revocation stops it", async () => {
    const info = (await (await call("GET", "admin/info")).json()) as { publicUrl: string; keyid: string };
    expect(info.publicUrl).toBe("https://log.example.test/");
    expect(info.keyid).toMatch(/^[0-9a-f]{64}$/);
    const made = (await (await call("POST", "admin/tenants", { id: "acme", logId: "acme-eu" })).json()) as { id: string; logId: string };
    expect(made).toMatchObject({ id: "acme", logId: "acme-eu" });
    expect((await call("POST", "admin/tenants", { id: "bad id" })).status).toBe(400);
    const listed = (await (await call("GET", "admin/tenants")).json()) as { id: string; tokens: number }[];
    expect(listed.map((t) => [t.id, t.tokens])).toEqual([["default", 0], ["acme", 0]]);
    const minted = (await (await call("POST", "admin/tenants/acme/tokens", { label: "support fleet" })).json()) as { token: string; tokenHash: string; welcome: string };
    expect(minted.token).toMatch(/^[0-9a-f]{64}$/);
    expect(minted.welcome).toContain("https://log.example.test/t/acme/");
    expect(minted.welcome).toContain("--log-id acme-eu");
    expect(minted.welcome).toContain("https://checkpoints.example.test/acme/latest.json");
    expect(minted.welcome).toContain(info.keyid);
    const append = (token: string) => fetch(new URL("t/acme/append", log.url), { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify({ leafHash: "ab".repeat(32) }) });
    expect((await append(minted.token)).status).toBe(200);
    expect((await append(OPERATOR)).status).toBe(401); // an operator's token is not a tenant token
    expect((await call("GET", "admin/info", undefined, minted.token)).status).not.toBe(200); // and a tenant's is not an operator's
    const tokens = (await (await call("GET", "admin/tenants/acme/tokens")).json()) as { label: string; tokenHash: string; revokedAt: string | null }[];
    expect(tokens).toEqual([{ label: "support fleet", tokenHash: minted.tokenHash, createdAt: expect.any(String), revokedAt: null, lastUsedAt: expect.any(String), tenantId: "acme" }]);
    expect(await (await call("POST", `admin/tenants/acme/tokens/${minted.tokenHash.slice(0, 12)}/revoke`)).json()).toEqual({ revoked: 1 });
    expect((await append(minted.token)).status).toBe(401);
    expect((await call("POST", "admin/tenants/nobody/tokens", { label: "x" })).status).toBe(404);
    await call("POST", "admin/tenants/acme/disable");
    expect((await (await call("GET", "admin/tenants")).json() as { id: string; disabledAt: string | null }[]).find((t) => t.id === "acme")?.disabledAt).not.toBeNull();
  });

  it("the welcome sheet is the same text the server script prints, with the tenant's URL, id, and commands", () => {
    const sheet = welcomeSheet({ tenant: "globex", logId: "globex-us", publicUrl: "https://log.example.test", checkpointsUrl: "https://checkpoints.example.test", keyid: "abc" });
    expect(sheet).toContain('"url": "https://log.example.test/t/globex/"');
    expect(sheet).toContain("--log-url https://log.example.test/t/globex/ --log-id globex-us");
    expect(sheet).toContain("https://checkpoints.example.test/globex/latest.json");
    expect(sheet).toContain("(current keyid abc)");
    expect(sheet).toContain("hashOnly");
  });
});

// An operator's browser visits other sites. A page there can make it send a form, or a fetch, to the admin origin. If
// such a request could act, any page the operator opened could disable a tenant, and a disabled tenant's appends are
// refused. So a write is refused unless it is JSON and names this origin, before anyone looks at a credential.
describe("a request that another site starts", () => {
  it("cannot change a tenant: a form post is refused whatever credential comes with it, and so is JSON from another origin; the page's own request goes through", async () => {
    const f = await fresh();
    try {
      await f.t.addTenant("victim", "victim", "test");
      const disabledAt = async () => (await f.t.listTenants()).find((t) => t.id === "victim")!.disabledAt;
      const from = (ip: string) => ({ "x-forwarded-for": ip });
      // what a browser sends when a page on another site submits a hidden form to this origin
      const form = { "content-type": "application/x-www-form-urlencoded", origin: "https://elsewhere.example", "sec-fetch-site": "cross-site" };
      const credentials: Record<string, string>[] = [{ authorization: `Bearer ${f.token}` }, { authorization: basic("ada", f.token) }, {}];
      for (const credential of credentials) {
        expect((await send(f.url, "POST", "admin/tenants/victim/disable", { ...form, ...credential, ...from("203.0.113.1") }, "")).status).toBe(415);
      }
      expect(await disabledAt()).toBeNull();
      // JSON from another origin: either header that says so is enough, and so is a sibling host of this one
      const signedIn = as(f.url, f.token);
      const elsewhere: Record<string, string>[] = [{ origin: "https://elsewhere.example", "sec-fetch-site": "cross-site" }, { origin: "https://elsewhere.example" }, { "sec-fetch-site": "cross-site" }, { origin: "https://log.example.test", "sec-fetch-site": "same-site" }, { origin: "null" }];
      for (const headers of elsewhere) {
        const r = await signedIn("POST", "admin/tenants/victim/disable", {}, { ...headers, ...from("203.0.113.2") });
        expect([r.status, await r.json()], JSON.stringify(headers)).toEqual([403, { error: "an admin write must come from the admin page's own origin" }]);
      }
      expect(await disabledAt()).toBeNull();
      // every refusal is in the trail, with no credential in it. One that came with an operator's token is under
      // that account: a token that someone else uses shows up beside its owner's name, not among the anonymous guesses
      const denied = await f.denied();
      expect(denied.map((e) => [e.actor, e.detail.reason])).toEqual([
        ["admin:ada@203.0.113.1", "an admin write needs content-type: application/json"],
        ...Array.from({ length: 2 }, () => ["admin:unauthenticated@203.0.113.1", "an admin write needs content-type: application/json"]),
        ...Array.from({ length: 5 }, () => ["admin:ada@203.0.113.2", "an admin write must come from the admin page's own origin"]),
      ]);
      expect(denied[0]!.detail).toEqual({ method: "POST", path: "/admin/tenants/victim/disable", reason: "an admin write needs content-type: application/json" });
      expect(JSON.stringify(denied)).not.toContain(f.token);
      // and an operator's refused requests leave the address its budget for guesses: a guess from there is still answered as one
      expect((await send(f.url, "GET", "admin/info", { authorization: `Bearer ${"0".repeat(64)}`, ...from("203.0.113.2") })).status).toBe(401);

      // the page's own request, as a browser sends it, and a script that is no browser
      const own = await signedIn("POST", "admin/tenants/victim/disable", {}, { origin: `https://${ADMIN_HOST}`, "sec-fetch-site": "same-origin" });
      expect(own.status).toBe(200);
      expect(await disabledAt()).not.toBeNull();
      expect((await signedIn("POST", "admin/tenants/victim/enable")).status).toBe(200);
      expect(await disabledAt()).toBeNull();
    } finally {
      await f.close();
    }
  }, 30_000);
});

// The log's public host is where every tenant and every verifier goes. The admin surface shares nothing with it: on
// any host but its own there is no /admin, so a page, a cookie, or a mistake on the public origin cannot reach it.
describe("the admin host", () => {
  it("serves /admin for its own host name only: on the log's public host, and on the bare address, there is nothing there, with or without an operator's token", async () => {
    const f = await fresh();
    try {
      await f.t.addTenant("victim", "victim", "test");
      for (const host of ["log.example.test", `127.0.0.1:${new URL(f.url).port}`, `x.${ADMIN_HOST}`]) {
        for (const [method, path] of [["GET", "admin"], ["GET", "admin/tenants"], ["POST", "admin/tenants/victim/disable"]] as const) {
          const r = await as(f.url, f.token)(method, path, undefined, { host });
          expect([r.status, await r.json()], `${method} ${path} on ${host}`).toEqual([404, { error: "not found" }]);
        }
      }
      expect((await f.t.listTenants()).find((t) => t.id === "victim")!.disabledAt).toBeNull();
      // the name is compared as a host name is: case does not matter
      expect((await as(f.url, f.token)("GET", "admin/info", undefined, { host: ADMIN_HOST.toUpperCase() })).status).toBe(200);
      // and the log's own routes do not care which host asked
      expect((await fetch(new URL("head", f.url))).status).toBe(200);
    } finally {
      await f.close();
    }
  }, 30_000);

  it("the deployment keeps both gates: the proxy answers /admin on the log's host itself, admits only listed addresses to the admin host, and the log is started for that host", () => {
    const deploy = (name: string) => readFileSync(join(import.meta.dirname, "..", "..", "..", "deploy", name), "utf8");
    const block = (start: string) => {
      const text = deploy("Caddyfile");
      const from = text.indexOf(`\n${start} {\n`);
      expect(from, start).toBeGreaterThan(-1);
      return text.slice(from, text.indexOf("\n}\n", from));
    };
    const logHost = block("{$LOG_HOST}");
    expect(logHost).toMatch(/\n\t@admin path \/admin \/admin\/\*\n\terror @admin 404\n\treverse_proxy log:8787$/);
    const adminHost = block("{$ADMIN_HOST:admin.localhost}");
    expect(adminHost).toMatch(/\n\t@outside not remote_ip \{\$ADMIN_ALLOW:127\.0\.0\.1\/32\}\n\trespond @outside 403\n/);
    expect(adminHost.indexOf("respond @outside 403")).toBeLessThan(adminHost.indexOf("reverse_proxy log:8787"));
    // an allow-list that is empty in .env must not reach the proxy as an empty one by accident of quoting: it means nobody
    expect(deploy("docker-compose.yaml")).toContain("ADMIN_ALLOW: ${ADMIN_ALLOW:-127.0.0.1/32}");
    expect(deploy("docker-entrypoint.sh")).toContain('log_id_args="$log_id_args --admin-host $ADMIN_HOST"');
    expect(deploy("docker-entrypoint.sh")).not.toContain("--admin-token-env");
  });
});

describe("the audit trail", () => {
  it("records every tenant and token change with the operator account that made it, shows it on the page and the API, and a tenant sees only their own rows in their export route", async () => {
    const dana = as(log.url, (await tenancy.addOperator("dana", "cli:test@host")).token);
    const eli = as(log.url, (await tenancy.addOperator("eli@ops.example", "cli:test@host")).token);
    expect((await dana("POST", "admin/tenants", { id: "audited", logId: "audited-eu" })).status).toBe(200);
    const minted = (await (await dana("POST", "admin/tenants/audited/tokens", { label: "fleet-a" })).json()) as { token: string; tokenHash: string };
    const second = (await (await eli("POST", "admin/tenants/audited/tokens", { label: "fleet-b" })).json()) as { token: string; tokenHash: string };
    expect((await eli("POST", `admin/tenants/audited/tokens/${second.tokenHash.slice(0, 12)}/revoke`)).status).toBe(200);
    await tenancy.addTenant("bystander", "bystander", "cli:test@host");

    const all = ((await (await call("GET", "admin/audit?limit=10")).json()) as { entries: any[] }).entries;
    expect(all[0]).toMatchObject({ actor: "cli:test@host", action: "tenant.add", tenantId: "bystander", detail: { logId: "bystander" } });
    const mine = all.filter((e) => e.tenantId === "audited");
    expect(mine.map((e) => e.action)).toEqual(["token.revoke", "token.add", "token.add", "tenant.add"]);
    expect(mine.map((e) => e.actor.replace(/@[^@]*$/, ""))).toEqual(["admin:eli@ops.example", "admin:eli@ops.example", "admin:dana", "admin:dana"]);
    expect(mine[0].detail).toEqual({ hashPrefix: second.tokenHash.slice(0, 12), revoked: 1 });
    expect(mine[2].detail).toEqual({ label: "fleet-a", tokenHash: minted.tokenHash.slice(0, 12) });
    expect(mine.every((e) => typeof e.at === "string" && !JSON.stringify(e).includes(minted.token))).toBe(true);
    const html = await (await call("GET", "admin")).text();
    expect(html).toContain("<h2>Activity</h2>");
    expect(html).toContain("/admin/audit");

    // the tenant's own view, with their token: their rows and nobody else's
    const own = (await (await fetch(new URL("t/audited/audit", log.url), { headers: { authorization: `Bearer ${minted.token}` } })).json()) as { entries: any[] };
    expect(own.entries.map((e) => e.action)).toEqual(["token.revoke", "token.add", "token.add", "tenant.add"]);
    expect(own.entries.some((e) => e.tenantId !== "audited")).toBe(false);
    expect((await fetch(new URL("t/audited/audit", log.url))).status).toBe(401);
    expect((await call("GET", "admin/audit?limit=0")).status).toBe(400);
  });

  it("names an account, never a name the caller chose: the name comes from the token, a typed name is no way in, and a revoked operator is refused at once", async () => {
    const f = await fresh();
    try {
      const eve = (await f.t.addOperator("eve", "cli:root@host")).token;
      const from = (ip: string) => ({ "x-forwarded-for": ip });
      // the header a browser prompt used to send: any name the caller liked, with a token as the password
      const typed = await send(f.url, "POST", "admin/tenants", { authorization: basic("the-ceo", eve), "content-type": "application/json", ...from("203.0.113.7") }, JSON.stringify({ id: "forged" }));
      expect(typed.status).toBe(401);
      expect(await f.t.tenant("forged")).toBeNull();
      expect((await as(f.url, eve)("POST", "admin/tenants", { id: "real" }, from("203.0.113.8"))).status).toBe(200);
      expect((await f.t.audit({ tenant: "real" }))[0]!.actor).toBe("admin:eve@203.0.113.8");
      // an operator account is made and revoked on the server's command line, and both are in the trail
      await expect(f.t.addOperator("eve")).rejects.toThrow(/has a live token; revoke it first/);
      await expect(f.t.addOperator("not a name")).rejects.toThrow(/an operator name is/);
      expect(await f.t.revokeOperator("eve", "cli:root@host")).toBe(true);
      expect(await f.t.revokeOperator("eve", "cli:root@host")).toBe(false);
      expect((await as(f.url, eve)("GET", "admin/info", undefined, from("203.0.113.9"))).status).toBe(401);
      const again = (await f.t.addOperator("eve", "cli:root@host")).token;
      expect(again).not.toBe(eve);
      expect((await as(f.url, eve)("GET", "admin/info", undefined, from("203.0.113.9"))).status).toBe(401);
      expect((await (await as(f.url, again)("GET", "admin/info")).json()) as { operator: string }).toMatchObject({ operator: "eve" });
      const trail = (await f.t.audit({ limit: 100 })).reverse();
      expect(trail.filter((e) => e.action.startsWith("operator.")).map((e) => [e.actor, e.action, e.detail.name])).toEqual([["test", "operator.add", "ada"], ["cli:root@host", "operator.add", "eve"], ["cli:root@host", "operator.revoke", "eve"], ["cli:root@host", "operator.add", "eve"]]);
      expect((await f.t.listOperators()).map((o) => [o.name, o.revokedAt])).toEqual([["ada", null], ["eve", null]]);
      // a failed attempt is in the trail with where it came from and what it asked for, and without what it presented
      expect((await f.denied()).map((e) => [e.actor, e.detail])).toEqual([
        ["admin:unauthenticated@203.0.113.7", { method: "POST", path: "/admin/tenants", reason: "an operator's token is required" }],
        ["admin:unauthenticated@203.0.113.9", { method: "GET", path: "/admin/info", reason: "an operator's token is required" }],
        ["admin:unauthenticated@203.0.113.9", { method: "GET", path: "/admin/info", reason: "an operator's token is required" }],
      ]);
      expect(JSON.stringify(trail)).not.toContain(eve);
      expect(JSON.stringify(trail)).not.toContain(again);
      // a flood from one address leaves a handful of rows, not one a request
      for (let i = 0; i < 12; i++) await as(f.url, "f".repeat(64))("GET", "admin/info", undefined, from("203.0.113.10"));
      expect((await f.denied()).filter((e) => e.actor.endsWith("@203.0.113.10"))).toHaveLength(5);
    } finally {
      await f.close();
    }
  }, 30_000);
});

// Disabling a tenant refuses its appends. An operator who disabled the wrong one, or a tenant who paid, needs the way
// back, and a disable aimed at a name that is no tenant must say so and leave no entry that reads as if it had worked.
describe("disabling a tenant and enabling it again", () => {
  it("disables a tenant that another instance made a moment ago: the answer comes from the database, not from this instance's cache of lookups", async () => {
    const d = await testDb();
    await d.query("SELECT 1");
    const [here, other] = [new PostgresTenancy(d), new PostgresTenancy(d)];
    await here.addTenant("default", "x");
    const { token } = await here.addOperator("ada", "test");
    const srv = await serveLog(postgresResolver(here), generateKeyPair(), { port: 0, trustProxy: true, admin: { tenancy: here, host: ADMIN_HOST } });
    try {
      // this instance looks the name up before the tenant exists, and keeps the miss for ten seconds
      expect(await here.tenant("late")).toBeNull();
      await other.addTenant("late", "late", "test");
      const r = await as(srv.url, token)("POST", "admin/tenants/late/disable");
      expect([r.status, await r.json()]).toEqual([200, { disabled: "late" }]);
      expect((await other.tenant("late"))!.disabledAt).not.toBeNull();
    } finally {
      await srv.close();
      await d.close();
    }
  }, 30_000);

  // "Disabled" is an answer that an operator acts on. A tenant that did not exist when the statement ran was not
  // disabled by it, even when another instance makes it a moment later.
  it("does not answer a disable as done for a tenant that another instance made right after the statement ran", async () => {
    const d = await testDb();
    await d.query("SELECT 1");
    const other = new PostgresTenancy(d);
    await other.addTenant("default", "x");
    const { token } = await other.addOperator("ada", "test");
    let made = false;
    const here = new PostgresTenancy({
      query: async (text, values) => {
        const answer = await d.query(text, values);
        if (!made && /SET disabled_at/.test(text)) {
          made = true;
          await other.addTenant("late", "late", "test");
        }
        return answer;
      },
    });
    const srv = await serveLog(postgresResolver(here), generateKeyPair(), { port: 0, trustProxy: true, admin: { tenancy: here, host: ADMIN_HOST } });
    try {
      const r = await as(srv.url, token)("POST", "admin/tenants/late/disable");
      expect(made).toBe(true);
      expect([r.status, await r.json()]).toEqual([404, { error: "unknown tenant" }]);
      expect((await other.tenant("late"))!.disabledAt).toBeNull();
      // the next request finds the tenant and disables it
      expect(await (await as(srv.url, token)("POST", "admin/tenants/late/disable")).json()).toEqual({ disabled: "late" });
      expect((await new PostgresTenancy(d).tenant("late"))!.disabledAt).not.toBeNull();
    } finally {
      await srv.close();
      await d.close();
    }
  }, 30_000);

  it("a disabled tenant's appends are refused until it is enabled; each change is one entry; a tenant that does not exist answers 404 and leaves none", async () => {
    const f = await fresh();
    try {
      const op = as(f.url, f.token);
      await f.t.addTenant("acme", "acme", "test");
      const { token } = await f.t.addToken("acme", "fleet", "test");
      const append = async () => (await fetch(new URL("t/acme/append", f.url), { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify({ leafHash: "ab".repeat(32) }) })).status;
      expect(await append()).toBe(200);
      expect(await (await op("POST", "admin/tenants/acme/disable")).json()).toEqual({ disabled: "acme" });
      expect(await (await op("POST", "admin/tenants/acme/disable")).json()).toEqual({ disabled: "acme" });
      expect(await append()).not.toBe(200);
      expect(await (await op("POST", "admin/tenants/acme/enable")).json()).toEqual({ enabled: "acme" });
      expect(await append()).toBe(200);
      for (const verb of ["disable", "enable"]) {
        const r = await op("POST", `admin/tenants/nobody/${verb}`);
        expect([r.status, await r.json()]).toEqual([404, { error: "unknown tenant" }]);
      }
      await expect(f.t.disableTenant("nobody", "test")).rejects.toThrow(/unknown tenant nobody/);
      await expect(f.t.enableTenant("nobody", "test")).rejects.toThrow(/unknown tenant nobody/);
      const trail = (await f.t.audit({ limit: 100 })).reverse().filter((e) => e.action === "tenant.disable" || e.action === "tenant.enable");
      expect(trail.map((e) => [e.action, e.tenantId, e.actor.replace(/@.*/, "")])).toEqual([["tenant.disable", "acme", "admin:ada"], ["tenant.enable", "acme", "admin:ada"]]);
    } finally {
      await f.close();
    }
  }, 30_000);
});

describe("plans and quotas", () => {
  it("a tenant starts on free, the operator moves it, the move is audited, and an append past the plan's monthly allowance is refused with the numbers until the plan grows", async () => {
    const db2 = await testDb();
    await db2.query("SELECT 1");
    // quotas overridden so the test does not need ten thousand appends
    const t2 = new PostgresTenancy(db2, { prefix: "plan_", quotas: { free: 2, team: 5 } });
    await t2.addTenant("default", "log.example.test");
    await t2.addTenant("acme", "acme-eu", "cli:test@host");
    const tok = (await t2.addToken("acme", "fleet")).token;
    const srv = await serveLog(postgresResolver(t2), generateKeyPair(), { port: 0, admin: { tenancy: t2, host: ADMIN_HOST } });
    const op = as(srv.url, (await t2.addOperator("ada", "test")).token);
    try {
      expect((await t2.tenant("acme"))!.plan).toBe("free");
      const append = () => fetch(new URL("t/acme/append", srv.url), { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${tok}` }, body: JSON.stringify({ leafHash: "cd".repeat(32) }) });
      expect((await append()).status).toBe(200);
      expect((await append()).status).toBe(200);
      const over = await append();
      expect(over.status).toBe(429);
      expect(Number(over.headers.get("retry-after"))).toBeGreaterThan(0);
      expect(((await over.json()) as { error: string }).error).toMatch(/monthly quota reached: 2 of 2 appends on the free plan/);
      expect(await t2.quota("acme")).toEqual({ plan: "free", used: 2, quota: 2 });
      // the tenant sees its plan and quota on its usage route
      const usage = (await (await fetch(new URL("t/acme/usage", srv.url), { headers: { authorization: `Bearer ${tok}` } })).json()) as { plan: string; quota: number; appends: number };
      expect(usage).toMatchObject({ plan: "free", quota: 2, appends: 2 });
      // the operator moves the tenant up; the next append lands; the change is in the audit trail and the usage table
      const set = await op("POST", "admin/tenants/acme/plan", { plan: "team" });
      expect(set.status).toBe(200);
      expect(((await set.json()) as { plan: string }).plan).toBe("team");
      expect((await append()).status).toBe(200);
      const audit = ((await (await op("GET", "admin/audit?tenant=acme&limit=5")).json()) as { entries: { action: string; detail: unknown }[] }).entries;
      expect(audit[0]).toMatchObject({ action: "tenant.plan", detail: { plan: "team" } });
      const u = (await (await op("GET", `admin/usage?month=${new Date().toISOString().slice(0, 7)}`)).json()) as { tenants: { id: string; plan: string; quota: number | null; appends: number }[] };
      expect(u.tenants.find((x) => x.id === "acme")).toMatchObject({ plan: "team", quota: 5, appends: 3 });
      // an unknown plan is refused
      expect((await op("POST", "admin/tenants/acme/plan", { plan: "gold" })).status).toBe(400);
      // enterprise has no allowance
      await t2.setPlan("acme", "enterprise");
      expect(await t2.quota("acme")).toMatchObject({ plan: "enterprise", quota: null });
      const html = await (await op("GET", "admin")).text();
      expect(html).toContain("<th>plan</th>");
    } finally {
      await srv.close();
      await db2.close();
    }
  });
});

describe("registrations", () => {
  it("lists every tenant with who registered it through the portal, its plan and billing state, appends in the month asked for and leaves in total, with totals; a scripted tenant has no email; the CSV carries the same rows", async () => {
    // the operator wants one screen answering: who signed up, on what plan, paying or not, how much have they logged
    const user = await portal.createUser("ops@buyer.example", "correct horse battery staple", { name: "Ola Buyer", company: "Buyer GmbH", role: "CISO", phone: "+49 30 1234", telegram: "olabuyer" });
    await tenancy.addTenant("buyer", "buyer-eu", "test");
    await portal.addMember(user.id, "buyer");
    // registered earlier than the owner, but not the owner
    const colleague = await portal.createUser("rev@buyer.example", "correct horse battery staple");
    await db.query("UPDATE portal_users SET created_at = created_at - interval '1 day' WHERE id = $1", [colleague.id]);
    await portal.addMember(colleague.id, "buyer", "reviewer");
    await portal.setBilling("buyer", { customerId: "cus_1", subscriptionId: "sub_1", status: "active" });
    await tenancy.setPlan("buyer", "team", "test");
    const { token } = await tenancy.addToken("buyer", "fleet", "test");
    for (const h of ["01", "02", "03"]) expect((await fetch(new URL("t/buyer/append", log.url), { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify({ leafHash: h.repeat(32) }) })).status).toBe(200);
    const month = new Date().toISOString().slice(0, 7);
    const r = (await (await call("GET", `admin/registrations?month=${month}`)).json()) as { month: string; rows: Record<string, unknown>[]; totals: Record<string, number> };
    expect(r.month).toBe(month);
    const buyer = r.rows.find((x) => x.tenant === "buyer");
    expect(buyer).toMatchObject({ tenant: "buyer", logId: "buyer-eu", plan: "team", email: "ops@buyer.example", name: "Ola Buyer", company: "Buyer GmbH", role: "CISO", phone: "+49 30 1234", telegram: "olabuyer", billing: "active", appends: 3, quota: 1_000_000, totalLeaves: 3, liveTokens: 1, disabled: false });
    expect(typeof buyer?.registeredAt).toBe("string");
    // "default" was added by the test setup, not through the portal: it is listed, with nothing to say about who
    expect(r.rows.find((x) => x.tenant === "default")).toMatchObject({ email: null, name: null, company: null, registeredAt: null, billing: null });
    expect(r.totals.tenants).toBe(r.rows.length);
    expect(r.totals.registered).toBe(1);
    expect(r.totals.appends).toBe(r.rows.reduce((n, x) => n + (x.appends as number), 0));
    expect(r.totals.totalLeaves).toBe(r.rows.reduce((n, x) => n + (x.totalLeaves as number), 0));
    // a month with no appends shows the same tenants at zero, so a quiet month is visible rather than missing
    const quiet = (await (await call("GET", "admin/registrations?month=2020-01")).json()) as { rows: Record<string, unknown>[]; totals: Record<string, number> };
    expect(quiet.rows.find((x) => x.tenant === "buyer")).toMatchObject({ appends: 0, totalLeaves: 3, email: "ops@buyer.example" });
    expect(quiet.totals.appends).toBe(0);
    const csv = await call("GET", `admin/registrations.csv?month=${month}`);
    expect(csv.headers.get("content-type")).toMatch(/text\/csv/);
    const lines = (await csv.text()).trim().split("\n");
    expect(lines[0]).toBe("month,tenant,log_id,plan,email,name,company,role,phone,telegram,registered_at,billing,appends,quota,total_leaves,live_tokens,disabled");
    expect(lines.find((l) => l.includes(",buyer,"))).toMatch(new RegExp(`^${month},buyer,buyer-eu,team,ops@buyer.example,Ola Buyer,Buyer GmbH,CISO,'\\+49 30 1234,olabuyer,\\d{4}-.*,active,3,1000000,3,1,false$`));
    // the usage export is what is billed: a column out of place bills the wrong number
    const usageCsv = await call("GET", `admin/usage.csv?month=${month}`);
    expect(usageCsv.headers.get("content-type")).toBe("text/csv; charset=utf-8");
    expect(usageCsv.headers.get("content-disposition")).toBe(`attachment; filename="agent-custody-usage-${month}.csv"`);
    const usageLines = (await usageCsv.text()).trim().split("\n");
    expect(usageLines[0]).toBe("month,tenant,log_id,plan,quota,appends,total_leaves,live_tokens,disabled");
    expect(usageLines).toContain(`${month},buyer,buyer-eu,team,1000000,3,3,1,false`);
    // in a quiet month appends and total_leaves differ, so each column is told apart from the other
    expect(await (await call("GET", "admin/usage.csv?month=2020-01")).text()).toContain("2020-01,buyer,buyer-eu,team,1000000,0,3,1,false\n");
    expect([401, 429]).toContain((await call("GET", "admin/registrations", undefined, null)).status); // no token: refused, or throttled by the earlier wrong attempts from this address
    // the page carries the section and its numbers come from the same route
    const html = await (await call("GET", "admin")).text();
    expect(html).toContain("/admin/registrations?month=");
    expect(html).toContain("registered through the portal");
    expect(html).toContain("<th>who</th><th>reach</th>");
  });
});

describe("the CSV exports", () => {
  // An operator opens these in a spreadsheet and bills from them. A comma or a newline in a cell would move the
  // numbers into the wrong column, and a cell that starts with = runs as a formula on the operator's machine.
  it("quotes a comma, a quote, and a newline, and turns a cell a spreadsheet would run into text", () => {
    expect(csvCell("plain")).toBe("plain");
    expect(csvCell("a,b")).toBe('"a,b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    expect(csvCell("line\nbreak")).toBe('"line\nbreak"');
    expect(csvCell("cr\rhere")).toBe('"cr\rhere"');
    for (const lead of ["=", "+", "-", "@", "\t", "\r"]) expect(csvCell(`${lead}1+1`).startsWith(`${lead === "\r" ? '"' : ""}'${lead}`)).toBe(true);
    expect(csvCell('=HYPERLINK("http://x.example","y")')).toBe(`"'=HYPERLINK(""http://x.example"",""y"")"`);
    // numbers and booleans are the billing columns: left as they are
    expect(csvCell(-5)).toBe("-5");
    expect(csvCell(3)).toBe("3");
    expect(csvCell(false)).toBe("false");
    expect(csvCell(null)).toBe("");
    expect(csvCell(undefined)).toBe("");
  });

  it("a log id must be a plain identifier, through the store and through the admin API", async () => {
    for (const bad of ["a,b", "a\nb", "=1+1", "a b", ""]) await expect(tenancy.addTenant("plain", bad)).rejects.toThrow(/log id must be a plain identifier/);
    const r = await call("POST", "admin/tenants", { id: "plain", logId: "=cmd|' /C calc'!A0" });
    expect(r.status).toBe(400);
    expect(await r.json()).toEqual({ error: "logId must be a plain identifier" });
    expect(await tenancy.tenant("plain")).toBeNull();
  });

  it("a row written before log ids were checked, and portal fields with commas, newlines, and formulas, keep every column in place", async () => {
    // a tenant from before the check, written straight to the table as an older version could have
    await db.query("INSERT INTO log_tenants (id, log_id) VALUES ($1, $2)", ["legacy", '=SUM(1,2)\n"x"']);
    const user = await portal.createUser("csv@legacy.example", "correct horse battery staple", { name: "Doe, Jane", company: "@acme\nnext line", role: "-ops", phone: "+1 555", telegram: "=1+1" });
    await portal.addMember(user.id, "legacy");
    const month = new Date().toISOString().slice(0, 7);
    const usage = await (await call("GET", `admin/usage.csv?month=${month}`)).text();
    expect(usage).toContain(`\n${month},legacy,"'=SUM(1,2)\n""x""",free,10000,0,0,0,false\n`);
    const reg = await (await call("GET", `admin/registrations.csv?month=${month}`)).text();
    expect(reg).toContain(`\n${month},legacy,"'=SUM(1,2)\n""x""",free,csv@legacy.example,"Doe, Jane","'@acme\nnext line",'-ops,'+1 555,'=1+1,`);
    // no line outside a quoted cell starts a formula
    expect(reg.split("\n").filter((l) => /^[=+\-@]/.test(l))).toEqual([]);
  });
});
