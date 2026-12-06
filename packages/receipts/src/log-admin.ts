// The operator's admin surface for a hosted log: tenants and their tokens, over HTTP, and a single page at /admin
// that drives it. It is for whoever runs the log, never for tenants. It exists on one host name, its own, and on any
// other host /admin is not found. Every request but the page itself needs an operator's own token as a bearer: an
// operator is a named account made on the server's command line, and that name is who the audit trail says did it.
// A browser never holds the token as a credential it sends by itself: the page asks for it and keeps it in memory,
// so a request another site starts carries none. A write must also be JSON and come from this origin. Refused
// attempts are throttled by address and written to the trail. A minted token is shown once, beside the welcome
// sheet the tenant gets. Nothing here touches receipts; the log holds hashes and the panel holds names.
import type { IncomingMessage, ServerResponse } from "node:http";
import { RateLimiter, type PostgresTenancy, PLANS, type Plan, UnknownTenant } from "./log-store.ts";
import { APP_HEADER_CSS, DESIGN_CSS, THEME_SCRIPT, appHeader } from "./design.ts";
import { addressKey, clientAddress } from "./log-sink.ts";
import type { PortalStore } from "./portal.ts";

export interface AdminOptions {
  tenancy: PostgresTenancy;
  /** the one host the admin surface is served on, as a request's Host header names it: admin.example.com, or 127.0.0.1:8787 */
  host: string;
  /** the log's public base URL, for the welcome sheet, e.g. https://log.example.com/ */
  publicUrl?: string;
  /** the checkpoints host, e.g. https://checkpoints.example.com/ */
  checkpointsUrl?: string;
  /** the current signing keyid, for the sheet */
  keyid?: string;
  /** key the failure throttle by X-Forwarded-For's first address; only behind a proxy you run */
  trustProxy?: boolean;
  /** the portal's tables on the same database, read only, so the registrations list can say who signed up */
  portal?: PortalStore;
}

/** The welcome sheet as text, the same one deploy/onboard-tenant.sh prints. */
export function welcomeSheet(o: { tenant: string; logId: string; publicUrl: string; checkpointsUrl?: string; keyid?: string }): string {
  const base = o.publicUrl.endsWith("/") ? o.publicUrl : `${o.publicUrl}/`;
  const url = `${base}t/${o.tenant}/`;
  const lines = [
    `agent-custody log: welcome sheet for tenant "${o.tenant}"`,
    "",
    `Your log            ${url}`,
    `Your log id         ${o.logId}`,
    ...(o.checkpointsUrl ? [`Your checkpoints    ${o.checkpointsUrl.replace(/\/?$/, "/")}${o.tenant}/latest.json`] : []),
    `The log's keys      ${base}.well-known/agent-custody-log.json${o.keyid ? `  (current keyid ${o.keyid})` : ""}`,
    "",
    "Your token was shown once when it was made; the log keeps only its hash. Lose it and ask for a new one.",
    "",
    "In your gateway or SDK config:",
    `  "log": { "url": "${url}", "tokenEnv": "AGENT_CUSTODY_LOG_TOKEN", "hashOnly": true }`,
    "hashOnly means this log never receives your receipts, only their hashes.",
    "",
    "For whoever verifies your receipts:",
    `  npx @agent-custody/receipts verify receipts/<id>.json --issuer-key <your gateway.pub> --principal-key <your principal.pub> --log-url ${url} --log-id ${o.logId}`,
    `  npx @agent-custody/receipts audit --older receipts/<earlier>.json --newer receipts/<later>.json --log-url ${url} --log-id ${o.logId}`,
    "--log-url fetches this log's published keys and pins them; --log-id makes sure the tree heads are this log's.",
    "",
    "Your log is yours to take, any time, with your token:",
    `  npx @agent-custody/receipts log-export --log-url ${url} --tenant ${o.tenant} --token-env AGENT_CUSTODY_LOG_TOKEN --out custody-export/`,
    "It fetches every leaf hash, the signed head, the keys, the checkpoints, and your usage, checks they add up, and writes",
    "a log copy that verify --log and audit --log read with no server.",
    "",
    "What this log does not do: hold receipt contents, forge a receipt (your gateway key signs those), or, today,",
    "countersign with a second independent witness. The proof table: https://github.com/svayatta/agent-custody/tree/main/packages/receipts#what-a-receipt-proves-and-what-it-does-not",
  ];
  return lines.join("\n");
}

/**
 * Routes under /admin. Returns true when it handled the request.
 *   GET  /admin                                   the page
 *   GET  /admin/info                              { publicUrl, checkpointsUrl, keyid }
 *   GET  /admin/tenants                           [{ id, logId, createdAt, disabledAt, tokens }]
 *   POST /admin/tenants        { id, logId? }     the tenant
 *   POST /admin/tenants/:id/disable
 *   GET  /admin/tenants/:id/tokens                [{ label, tokenHash, createdAt, revokedAt }]
 *   POST /admin/tenants/:id/tokens { label }      { token, tokenHash, welcome }   token shown once
 *   POST /admin/tenants/:id/tokens/:prefix/revoke { revoked }
 *   GET  /admin/usage?month=YYYY-MM              { month, tenants: [{ id, logId, appends, totalLeaves, liveTokens, disabled }] }
 *   GET  /admin/usage.csv?month=YYYY-MM          the same as CSV, for an invoice
 *   GET  /admin/registrations?month=YYYY-MM      { month, rows: [{ tenant, logId, plan, email, name, company, role, phone, telegram, registeredAt, billing, appends, quota, totalLeaves, liveTokens, disabled }], totals }
 *   GET  /admin/registrations.csv?month=YYYY-MM  the same as CSV
 */
/** One row per tenant: who registered it through the portal (null when it was onboarded by script), its plan and billing
 *  state, appends in the month asked for, and leaves in total; plus the totals across tenants. */
export async function registrations(tenancy: PostgresTenancy, portal: PortalStore | undefined, month: string): Promise<{ month: string; rows: RegistrationRow[]; totals: { tenants: number; registered: number; appends: number; totalLeaves: number } }> {
  const usage = await tenancy.usage(month);
  const who = new Map<string, { email: string; registeredAt: string; billing: string | null; name?: string | null; company?: string | null; role?: string | null; phone?: string | null; telegram?: string | null }>();
  for (const r of portal ? await portal.registrations() : []) if (!who.has(r.tenantId)) who.set(r.tenantId, r);
  const rows = usage.tenants.map((t) => {
    const w = who.get(t.id);
    return { tenant: t.id, logId: t.logId, plan: t.plan, email: w?.email ?? null, name: w?.name ?? null, company: w?.company ?? null, role: w?.role ?? null, phone: w?.phone ?? null, telegram: w?.telegram ?? null, registeredAt: w?.registeredAt ?? null, billing: w?.billing ?? null, appends: t.appends, quota: t.quota, totalLeaves: t.totalLeaves, liveTokens: t.liveTokens, disabled: t.disabled };
  });
  return { month: usage.month, rows, totals: { tenants: rows.length, registered: rows.filter((r) => r.email).length, appends: rows.reduce((n, r) => n + r.appends, 0), totalLeaves: rows.reduce((n, r) => n + r.totalLeaves, 0) } };
}
/** One CSV cell: RFC 4180 quoting, and a text cell a spreadsheet would read as a formula gets a leading `'`. */
export function csvCell(v: unknown): string {
  if (v === null || v === undefined) return "";
  let t = String(v);
  if (typeof v === "string" && /^[=+\-@\t\r]/.test(t)) t = `'${t}`;
  return /[",\r\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
}

export interface RegistrationRow { tenant: string; logId: string; plan: Plan; email: string | null; name: string | null; company: string | null; role: string | null; phone: string | null; telegram: string | null; registeredAt: string | null; billing: string | null; appends: number; quota: number | null; totalLeaves: number; liveTokens: number; disabled: boolean }

export function adminRoutes(opts: AdminOptions): (req: IncomingMessage, res: ServerResponse, url: URL) => Promise<boolean> {
  // Five refusals from one address, then one more a minute: enough to stop guessing, not enough to lock out a typo.
  const failures = new RateLimiter({ perSecond: 1 / 60, burst: 5 });
  const host = opts.host.toLowerCase();
  const first = (h: string | string[] | undefined) => (Array.isArray(h) ? h[0] : h);
  return async (req, res, url) => {
    if (url.pathname !== "/admin" && !url.pathname.startsWith("/admin/")) return false;
    const json = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...headers });
      res.end(JSON.stringify(body));
    };
    // On any other host there is no admin surface: the log's public origin shares nothing with this one.
    if ((req.headers.host ?? "").toLowerCase() !== host) return json(404, { error: "not found" }), true;
    // The page holds no data and asks for the operator's token itself, so it is served before anyone has signed in.
    if (req.method === "GET" && url.pathname === "/admin") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY", "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'" });
      res.end(ADMIN_PAGE);
      return true;
    }
    const addr = clientAddress(req, opts.trustProxy);
    const h = req.headers.authorization ?? "";
    const operator = await opts.tenancy.operatorOf(h.startsWith("Bearer ") ? h.slice(7) : null);
    // Who did it, for the audit trail: the account the token belongs to, and the address the request came from.
    const actor = `admin:${operator ?? "unauthenticated"}@${addr}`;
    // A refusal is in the trail, under that name, while the name is within the budget above: an attempt is recorded,
    // a flood is not. An operator's own refused request does not use up the budget of the address for guesses.
    const refuse = async (status: number, error: string): Promise<true> => {
      // the limit counts an IPv6 client by its /64; the trail keeps the full address
      const counted = failures.take(`admin:${operator ?? "unauthenticated"}@${addressKey(addr)}`);
      if (counted) await opts.tenancy.record(actor, "admin.denied", null, { method: req.method ?? "", path: url.pathname.slice(0, 200), reason: error });
      if (!counted && status === 401) json(429, { error: "too many attempts; wait a minute" }, { "retry-after": "60" });
      else json(status, { error });
      return true;
    };
    // A write is JSON, and comes from this origin's own page or from a client that is no browser. A form on another
    // site can send neither a JSON content type nor this origin, whatever credential the browser might attach.
    if (req.method !== "GET") {
      if (!/^application\/json\s*(;|$)/i.test(first(req.headers["content-type"]) ?? "")) return refuse(415, "an admin write needs content-type: application/json");
      const site = first(req.headers["sec-fetch-site"]);
      const origin = first(req.headers.origin);
      let from: string | undefined;
      try {
        from = origin === undefined ? undefined : new URL(origin).host.toLowerCase();
      } catch {
        from = "";
      }
      if ((site !== undefined && site !== "same-origin") || (from !== undefined && from !== host)) return refuse(403, "an admin write must come from the admin page's own origin");
    }
    // No challenge goes with the 401: a browser that is asked for Basic credentials keeps them and sends them on
    // every later request to the origin, another site's included.
    if (operator === null) return refuse(401, "an operator's token is required");
    const body = async (): Promise<Record<string, unknown>> => {
      let text = "";
      for await (const chunk of req) {
        text += chunk;
        if (text.length > 16_384) throw new Error("body too large");
      }
      return text ? (JSON.parse(text) as Record<string, unknown>) : {};
    };
    try {
      const t = opts.tenancy;
      const parts = url.pathname.split("/").filter(Boolean); // ["admin", ...]
      const month = url.searchParams.get("month") ?? new Date().toISOString().slice(0, 7);
      if (req.method === "GET" && parts.length === 2 && parts[1] === "usage") {
        json(200, await t.usage(month));
      } else if (req.method === "GET" && parts.length === 2 && parts[1] === "usage.csv") {
        const u = await t.usage(month);
        const csv = ["month,tenant,log_id,plan,quota,appends,total_leaves,live_tokens,disabled", ...u.tenants.map((x) => [u.month, x.id, x.logId, x.plan, x.quota ?? "", x.appends, x.totalLeaves, x.liveTokens, x.disabled].map(csvCell).join(","))].join("\n") + "\n";
        res.writeHead(200, { "content-type": "text/csv; charset=utf-8", "content-disposition": `attachment; filename="agent-custody-usage-${u.month}.csv"`, "cache-control": "no-store" });
        res.end(csv);
      } else if (req.method === "GET" && parts.length === 2 && parts[1] === "registrations") {
        json(200, await registrations(t, opts.portal, month));
      } else if (req.method === "GET" && parts.length === 2 && parts[1] === "registrations.csv") {
        const r = await registrations(t, opts.portal, month);
        const csv = ["month,tenant,log_id,plan,email,name,company,role,phone,telegram,registered_at,billing,appends,quota,total_leaves,live_tokens,disabled", ...r.rows.map((x) => [r.month, x.tenant, x.logId, x.plan, x.email, x.name, x.company, x.role, x.phone, x.telegram, x.registeredAt, x.billing, x.appends, x.quota, x.totalLeaves, x.liveTokens, x.disabled].map(csvCell).join(","))].join("\n") + "\n";
        res.writeHead(200, { "content-type": "text/csv; charset=utf-8", "content-disposition": `attachment; filename="agent-custody-registrations-${r.month}.csv"`, "cache-control": "no-store" });
        res.end(csv);
      } else if (req.method === "GET" && parts.length === 2 && parts[1] === "audit") {
        const tenant = url.searchParams.get("tenant");
        const limit = url.searchParams.has("limit") ? Number(url.searchParams.get("limit")) : 200;
        if (!Number.isInteger(limit) || limit < 1 || limit > 1000) return json(400, { error: "limit must be an integer in 1..1000" }), true;
        json(200, { entries: await t.audit({ ...(tenant ? { tenant } : {}), limit }) });
      } else if (req.method === "GET" && parts.length === 2 && parts[1] === "info") {
        json(200, { operator, publicUrl: opts.publicUrl ?? null, checkpointsUrl: opts.checkpointsUrl ?? null, keyid: opts.keyid ?? null });
      } else if (req.method === "GET" && parts.length === 2 && parts[1] === "tenants") {
        const tenants = await t.listTenants();
        json(200, await Promise.all(tenants.map(async (x) => ({ ...x, tokens: (await t.listTokens(x.id)).filter((k) => !k.revokedAt).length }))));
      } else if (req.method === "POST" && parts.length === 2 && parts[1] === "tenants") {
        const b = await body();
        if (typeof b.id !== "string" || !/^[A-Za-z0-9_.-]+$/.test(b.id)) return json(400, { error: "id must be a plain identifier" }), true;
        if (b.logId !== undefined && b.logId !== "" && (typeof b.logId !== "string" || !/^[A-Za-z0-9_.-]+$/.test(b.logId))) return json(400, { error: "logId must be a plain identifier" }), true;
        json(200, await t.addTenant(b.id, typeof b.logId === "string" && b.logId ? b.logId : b.id, actor));
      } else if (req.method === "POST" && parts.length === 4 && parts[1] === "tenants" && parts[3] === "plan") {
        const b = await body();
        if (typeof b.plan !== "string" || !(PLANS as readonly string[]).includes(b.plan)) return json(400, { error: `plan must be one of ${PLANS.join(", ")}` }), true;
        json(200, await t.setPlan(parts[2]!, b.plan as Plan, actor));
      } else if (req.method === "POST" && parts.length === 4 && parts[1] === "tenants" && (parts[3] === "disable" || parts[3] === "enable")) {
        // The method asks the database. `tenant` answers from a cache, and a miss in it can be older than the tenant.
        try {
          if (parts[3] === "disable") await t.disableTenant(parts[2]!, actor);
          else await t.enableTenant(parts[2]!, actor);
        } catch (e) {
          if (!(e instanceof UnknownTenant)) throw e;
          return json(404, { error: "unknown tenant" }), true;
        }
        json(200, { [parts[3] === "disable" ? "disabled" : "enabled"]: parts[2] });
      } else if (req.method === "GET" && parts.length === 4 && parts[1] === "tenants" && parts[3] === "tokens") {
        json(200, await t.listTokens(parts[2]!));
      } else if (req.method === "POST" && parts.length === 4 && parts[1] === "tenants" && parts[3] === "tokens") {
        const b = await body();
        const label = typeof b.label === "string" && b.label.trim() ? b.label.trim() : "fleet";
        const tenant = await t.tenant(parts[2]!);
        if (!tenant) return json(404, { error: "unknown tenant" }), true;
        const minted = await t.addToken(tenant.id, label, actor);
        const welcome = opts.publicUrl ? welcomeSheet({ tenant: tenant.id, logId: tenant.logId, publicUrl: opts.publicUrl, ...(opts.checkpointsUrl ? { checkpointsUrl: opts.checkpointsUrl } : {}), ...(opts.keyid ? { keyid: opts.keyid } : {}) }) : null;
        json(200, { ...minted, welcome });
      } else if (req.method === "POST" && parts.length === 6 && parts[1] === "tenants" && parts[3] === "tokens" && parts[5] === "revoke") {
        json(200, { revoked: await t.revokeToken(parts[2]!, parts[4]!, actor) });
      } else {
        json(404, { error: "not found" });
      }
    } catch (e) {
      json(400, { error: e instanceof Error ? e.message : String(e) });
    }
    return true;
  };
}

/** The page. One file, no framework, no third-party requests; it holds the operator's token in memory until the tab closes or reloads. */
const TABS = ["registrations", "tenants", "tokens", "usage", "activity"] as const;
const ADMIN_PAGE = `<!doctype html>
<html lang="en">
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>agent-custody log admin</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<script>(() => { try { const t = localStorage.getItem("agent-custody-theme"); if (t === "dark" || t === "light") document.documentElement.dataset.theme = t; } catch {} })();</script>
<style>
${DESIGN_CSS}${APP_HEADER_CSS}
  main { max-width: 72rem; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
  h1 { margin: 0 0 .25rem; } h2 { margin: 1.5rem 0 .75rem; }
  .sub { color: var(--ink2); margin: 0 0 1.5rem; }
  .row { display: flex; gap: .6rem; flex-wrap: wrap; align-items: end; }
  label { display: grid; gap: .25rem; font-size: .85rem; color: var(--ink2); }
  input { min-width: 14rem; }
  .scroll { overflow-x: auto; }
  table { border-collapse: collapse; width: 100%; font-size: .93rem; }
  th, td { text-align: left; padding: .5rem .6rem; border-bottom: 1px solid var(--line); vertical-align: top; white-space: nowrap; }
  th { font-size: var(--text-xs); font-weight: 600; color: var(--ink2); } th::first-letter { text-transform: uppercase; }
  td.detail { white-space: normal; min-width: 16rem; }
  code, pre { font-size: .86em; }
  pre { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius-sm); padding: .9rem 1rem; overflow-x: auto; white-space: pre-wrap; }
  .once { border-left: 3px solid var(--warn); background: var(--warn-bg); padding: .8rem 1rem; border-radius: 0 var(--radius-sm) var(--radius-sm) 0; margin: 1rem 0; }
  .muted { color: var(--ink2); } .err { color: var(--bad); } .ok { color: var(--ok); }
  .tok { font-family: var(--mono); font-size: 1.05rem; word-break: break-all; user-select: all; }
  .tabs { display: flex; gap: var(--space-1); overflow-x: auto; border-bottom: 1px solid var(--line); margin-bottom: var(--space-4); }
  .tabs a { padding: var(--space-2) var(--space-3); border-bottom: 2px solid transparent; color: var(--ink2); font-weight: 600; text-decoration: none; white-space: nowrap; }
  .tabs a:hover { color: var(--ink); } .tabs a[aria-current] { color: var(--accent); border-bottom-color: var(--accent); }
  .status { margin-left: var(--space-2); font-size: var(--text-sm); }
  .actions { display: flex; gap: var(--space-2); justify-content: flex-end; margin-top: var(--space-5); }
  [hidden] { display: none !important; }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: .6rem; margin: .8rem 0 1rem; }
  .stat { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius-md); padding: .6rem .8rem; }
  .stat b { display: block; font-size: var(--text-xl); font-variant-numeric: tabular-nums; } .stat span { color: var(--ink2); font-size: .8rem; }
</style>
${appHeader("Log admin")}
<main>
  <h1>Log admin</h1>
  <p class="sub" id="where">Tenants and tokens on this log.</p>
  <p class="err" role="status" data-status="page"></p>
  <form id="signin" class="row" autocomplete="off">
    <label>your operator token<input id="optoken" type="password" autocomplete="off" required></label>
    <button type="submit">Sign in</button><span class="status" role="status" data-status="signin"></span>
  </form>
  <nav class="tabs" aria-label="Sections" hidden>${TABS.map((t) => `<a href="#tab-${t}">${t[0]!.toUpperCase()}${t.slice(1)}</a>`).join("")}</nav>
  <section id="app" hidden>
    <div data-tab="registrations">
    <h2>Registrations</h2>
    <div class="row"><label>month<input id="rmonth" type="month"></label><button class="quiet" id="loadRegs">Show</button><button class="quiet" id="rcsv" type="button">Download CSV</button><span class="status" role="status" data-status="regs"></span></div>
    <div class="stats"><div class="stat"><b id="sTenants">–</b><span>tenants</span></div><div class="stat"><b id="sRegistered">–</b><span>registered through the portal</span></div><div class="stat"><b id="sAppends">–</b><span>appends this month</span></div><div class="stat"><b id="sLeaves">–</b><span>leaves in total</span></div></div>
    <div class="scroll" tabindex="0" role="region" aria-label="Registrations"><table><thead><tr><th>who</th><th>reach</th><th>tenant</th><th>plan</th><th>registered</th><th>billing</th><th>appends this month</th><th>leaves in total</th><th>live tokens</th></tr></thead><tbody id="regs"></tbody></table></div>
    </div>
    <div data-tab="tenants" hidden>
    <h2>Tenants</h2>
    <div class="scroll" tabindex="0" role="region" aria-label="Tenants"><table><thead><tr><th>tenant</th><th>log id</th><th>plan</th><th>live tokens</th><th>created</th><th></th></tr></thead><tbody id="tenants"></tbody></table></div>
    <h2>New tenant</h2>
    <div class="row">
      <label>tenant id (in the URL)<input id="tid" placeholder="acme" autocomplete="off"></label>
      <label>log id (on tree heads; default = tenant id)<input id="lid" placeholder="acme-eu" autocomplete="off"></label>
      <button id="addTenant">Create</button><span class="status" role="status" data-status="addTenant"></span>
    </div>
    </div>
    <div data-tab="tokens" hidden>
    <h2>New token</h2>
    <div class="row">
      <label>tenant<input id="ttid" placeholder="acme" autocomplete="off"></label>
      <label>label (which fleet)<input id="label" placeholder="support fleet" autocomplete="off"></label>
      <button id="mint">Mint token</button><span class="status" role="status" data-status="mint"></span>
    </div>
    <div id="minted" class="once" hidden>
      <p><b>Shown once.</b> Hand it over by a channel you trust; the log keeps only its hash.</p>
      <p class="tok" id="tokval"></p>
      <button class="quiet" id="copyTok">Copy token</button> <button class="quiet" id="copySheet">Copy welcome sheet</button><span class="status" role="status" data-status="copy"></span>
      <pre id="sheet"></pre>
    </div>
    <h2>Tokens of a tenant</h2>
    <div class="row"><label>tenant<input id="ltid" placeholder="acme" autocomplete="off"></label><button class="quiet" id="listTokens">List</button><span class="status" role="status" data-status="listTokens"></span></div>
    <div class="scroll" tabindex="0" role="region" aria-label="Tokens of a tenant"><table><thead><tr><th>label</th><th>hash</th><th>created</th><th>state</th><th></th></tr></thead><tbody id="tokens"></tbody></table></div>
    </div>
    <div data-tab="usage" hidden>
    <h2>Usage</h2>
    <div class="row"><label>month<input id="month" type="month"></label><button class="quiet" id="loadUsage">Show</button><button class="quiet" id="csv" type="button">Download CSV</button><span class="status" role="status" data-status="usage"></span></div>
    <div class="scroll" tabindex="0" role="region" aria-label="Usage"><table><thead><tr><th>tenant</th><th>log id</th><th>plan</th><th>appends this month</th><th>quota</th><th>leaves in total</th><th>live tokens</th></tr></thead><tbody id="usage"></tbody></table></div>
    </div>
    <div data-tab="activity" hidden>
    <h2>Activity</h2>
    <p class="muted">Every tenant and token change on this log, newest first, with who made it: the operator's account, or the command line on the server. A refused attempt is here too. Tenants see their own rows in their export.</p>
    <div class="scroll" tabindex="0" role="region" aria-label="Activity"><table><thead><tr><th>when</th><th>who</th><th>action</th><th>tenant</th><th>detail</th></tr></thead><tbody id="audit"></tbody></table></div>
    </div>
  </section>
  <dialog id="planDialog" aria-labelledby="planTitle">
    <h2 id="planTitle">Change the plan?</h2>
    <p>Tenant <code id="dTenant"></code>: change the plan from <b id="dFrom"></b> to <b id="dTo"></b>.</p>
    <div class="actions"><button class="quiet" id="planCancel" type="button">Cancel</button><button id="planSave" type="button">Save plan</button></div>
  </dialog>
</main>
<script>
(() => {
  const $ = (id) => document.getElementById(id);
  // The operator's token lives in this variable and nowhere else: not in a cookie, not in storage, and not as a
  // credential the browser attaches by itself. Every request names it; a reload forgets it.
  let token = "";
  const send = (method, path, body) => fetch(path, { method, headers: { authorization: "Bearer " + token, ...(method === "GET" ? {} : { "content-type": "application/json" }) }, body: method === "GET" ? undefined : JSON.stringify(body || {}), credentials: "omit" });
  const signedIn = (yes) => { $("signin").hidden = yes; $("app").hidden = !yes; document.querySelector(".tabs").hidden = !yes; };
  const api = async (method, path, body) => {
    const r = await send(method, path, body);
    const j = await r.json().catch(() => ({}));
    if (r.status === 401) { token = ""; signedIn(false); throw new Error("that token was not accepted"); }
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  };
  // A download needs the token too, so it is fetched and handed to the browser as a file.
  const download = async (path, name) => {
    const r = await send("GET", path);
    if (!r.ok) throw new Error(r.status === 401 ? "sign in again" : r.statusText);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(await r.blob()); a.download = name; a.click();
    URL.revokeObjectURL(a.href);
  };
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  // The result of an action shows beside the control that caused it.
  const say = (key, t, cls) => { const el = document.querySelector("[data-status=\\"" + key + "\\"]"); if (el) { el.textContent = t; el.className = "status " + (cls || "muted"); } };
  const statusSpan = (key) => "<span class=status role=status data-status=\\"" + esc(key) + "\\"></span>";
  // A tab is a link to #tab-<name>. No element has that id, so the browser does not scroll.
  const TABS = ${JSON.stringify(TABS)};
  const showTab = () => {
    const name = location.hash.replace(/^#tab-/, "");
    const tab = TABS.includes(name) ? name : TABS[0];
    for (const pane of document.querySelectorAll("[data-tab]")) pane.hidden = pane.dataset.tab !== tab;
    for (const a of document.querySelectorAll(".tabs a")) { if (a.getAttribute("href") === "#tab-" + tab) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); }
  };
  window.addEventListener("hashchange", showTab);
  showTab();
  const loadTenants = async () => {
    const list = await api("GET", "/admin/tenants");
    const planPick = (t) => "<select data-plan=\\"" + esc(t.id) + "\\" data-current=\\"" + esc(t.plan) + "\\" aria-label=\\"Plan of " + esc(t.id) + "\\">" + ["free", "team", "enterprise"].map((p) => "<option" + (p === t.plan ? " selected" : "") + ">" + p + "</option>").join("") + "</select>" + statusSpan("plan:" + t.id);
    $("tenants").innerHTML = list.map((t) => "<tr><td><code>" + esc(t.id) + "</code></td><td><code>" + esc(t.logId) + "</code></td><td>" + planPick(t) + "</td><td>" + t.tokens + "</td><td>" + esc(t.createdAt.slice(0, 10)) + "</td><td>" + (t.disabledAt ? "<span class=muted>disabled</span> <button class=quiet data-enable=\\"" + esc(t.id) + "\\">Enable</button>" : "<button class=quiet data-disable=\\"" + esc(t.id) + "\\">Disable</button>") + statusSpan("disable:" + t.id) + "</td></tr>").join("") || "<tr><td colspan=6 class=muted>none yet</td></tr>";
  };
  const loadTokens = async (id) => {
    const list = await api("GET", "/admin/tenants/" + encodeURIComponent(id) + "/tokens");
    $("tokens").innerHTML = list.map((k) => "<tr><td>" + esc(k.label) + "</td><td><code>" + esc(k.tokenHash.slice(0, 12)) + "</code></td><td>" + esc(k.createdAt.slice(0, 10)) + "</td><td>" + (k.revokedAt ? "revoked " + esc(k.revokedAt.slice(0, 10)) : "<span class=ok>live</span>") + "</td><td>" + (k.revokedAt ? "" : "<button class=quiet data-revoke=\\"" + esc(id) + "|" + esc(k.tokenHash.slice(0, 12)) + "\\">Revoke</button>") + statusSpan("revoke:" + k.tokenHash.slice(0, 12)) + "</td></tr>").join("") || "<tr><td colspan=5 class=muted>no tokens</td></tr>";
  };
  const enter = async () => {
    try {
      const info = await api("GET", "/admin/info");
      signedIn(true);
      $("where").textContent = "Signed in as " + info.operator + " · " + (info.publicUrl || location.origin) + " · keyid " + (info.keyid ? info.keyid.slice(0, 12) : "?") + (info.checkpointsUrl ? " · checkpoints at " + info.checkpointsUrl : "");
      await loadRegs();
      await loadTenants();
      await loadUsage();
      await loadAudit();
      say("signin", "", "muted");
    } catch (e) { say(token ? "page" : "signin", e.message, "err"); }
  };
  $("signin").onsubmit = (e) => { e.preventDefault(); token = $("optoken").value.trim(); $("optoken").value = ""; enter(); };
  $("addTenant").onclick = async () => { try { const t = await api("POST", "/admin/tenants", { id: $("tid").value.trim(), logId: $("lid").value.trim() }); $("ttid").value = t.id; await loadTenants(); await loadAudit(); say("addTenant", "tenant " + t.id + " created; reached at /t/" + t.id + "/", "ok"); } catch (e) { say("addTenant", e.message, "err"); } };
  $("mint").onclick = async () => {
    try {
      const r = await api("POST", "/admin/tenants/" + encodeURIComponent($("ttid").value.trim()) + "/tokens", { label: $("label").value.trim() });
      $("tokval").textContent = r.token; $("sheet").textContent = r.welcome || "(set --public-url on the server for the welcome sheet)"; $("minted").hidden = false;
      await loadTenants();
      await loadAudit();
      say("mint", "token minted for " + $("ttid").value.trim() + "; stored as hash " + r.tokenHash.slice(0, 12), "ok");
    } catch (e) { say("mint", e.message, "err"); }
  };
  $("copyTok").onclick = () => navigator.clipboard.writeText($("tokval").textContent).then(() => say("copy", "token copied", "ok"), (e) => say("copy", e.message, "err"));
  $("copySheet").onclick = () => navigator.clipboard.writeText($("sheet").textContent).then(() => say("copy", "welcome sheet copied", "ok"), (e) => say("copy", e.message, "err"));
  $("listTokens").onclick = () => loadTokens($("ltid").value.trim()).then(() => say("listTokens", "", "muted"), (e) => say("listTokens", e.message, "err"));
  const loadUsage = async () => {
    const month = $("month").value || new Date().toISOString().slice(0, 7);
    const u = await api("GET", "/admin/usage?month=" + encodeURIComponent(month));
    $("usage").innerHTML = u.tenants.map((t) => "<tr><td><code>" + esc(t.id) + "</code>" + (t.disabled ? " <span class=muted>disabled</span>" : "") + "</td><td><code>" + esc(t.logId) + "</code></td><td>" + esc(t.plan) + "</td><td>" + t.appends + "</td><td>" + (t.quota === null ? "none" : t.quota) + "</td><td>" + t.totalLeaves + "</td><td>" + t.liveTokens + "</td></tr>").join("") || "<tr><td colspan=7 class=muted>no tenants</td></tr>";
  };
  const loadRegs = async () => {
    const month = $("rmonth").value || new Date().toISOString().slice(0, 7);
    const r = await api("GET", "/admin/registrations?month=" + encodeURIComponent(month));
    $("sTenants").textContent = r.totals.tenants; $("sRegistered").textContent = r.totals.registered; $("sAppends").textContent = r.totals.appends; $("sLeaves").textContent = r.totals.totalLeaves;
    const who = (x) => x.email ? esc(x.name || "") + (x.company ? " <span class=muted>· " + esc(x.company) + (x.role ? ", " + esc(x.role) : "") + "</span>" : "") : "<span class=muted>onboarded by script</span>";
    const reach = (x) => [x.email ? "<a href=\\"mailto:" + esc(encodeURIComponent(x.email).replace(/%40/g, "@")) + "\\">" + esc(x.email) + "</a>" : "", x.phone ? esc(x.phone) : "", x.telegram ? "telegram @" + esc(x.telegram) : ""].filter(Boolean).join("<br>");
    $("regs").innerHTML = r.rows.map((x) => "<tr><td>" + who(x) + "</td><td>" + reach(x) + "</td><td><code>" + esc(x.tenant) + "</code>" + (x.disabled ? " <span class=muted>disabled</span>" : "") + "</td><td>" + esc(x.plan) + "</td><td>" + (x.registeredAt ? esc(x.registeredAt.slice(0, 10)) : "") + "</td><td>" + (x.billing ? esc(x.billing) : "<span class=muted>none</span>") + "</td><td>" + x.appends + (x.quota === null ? "" : " <span class=muted>/ " + x.quota + "</span>") + "</td><td>" + x.totalLeaves + "</td><td>" + x.liveTokens + "</td></tr>").join("") || "<tr><td colspan=9 class=muted>no tenants</td></tr>";
  };
  const loadAudit = async () => {
    const a = await api("GET", "/admin/audit?limit=100");
    $("audit").innerHTML = a.entries.map((e) => "<tr><td>" + esc(e.at.replace("T", " ").slice(0, 19)) + "</td><td><code>" + esc(e.actor) + "</code></td><td>" + esc(e.action) + "</td><td><code>" + esc(e.tenantId || "") + "</code></td><td class=\\"detail muted\\">" + esc(Object.entries(e.detail).map(([k, v]) => k + "=" + v).join(" ")) + "</td></tr>").join("") || "<tr><td colspan=5 class=muted>nothing yet</td></tr>";
  };
  $("csv").onclick = () => { const month = $("month").value || new Date().toISOString().slice(0, 7); download("/admin/usage.csv?month=" + encodeURIComponent(month), "agent-custody-usage-" + month + ".csv").catch((e) => say("usage", e.message, "err")); };
  $("rcsv").onclick = () => { const month = $("rmonth").value || new Date().toISOString().slice(0, 7); download("/admin/registrations.csv?month=" + encodeURIComponent(month), "agent-custody-registrations-" + month + ".csv").catch((e) => say("regs", e.message, "err")); };
  $("loadUsage").onclick = () => loadUsage().then(() => say("usage", "", "muted"), (e) => say("usage", e.message, "err"));
  $("loadRegs").onclick = () => loadRegs().then(() => say("regs", "", "muted"), (e) => say("regs", e.message, "err"));
  $("month").value = $("rmonth").value = new Date().toISOString().slice(0, 7);
  // A plan change opens the dialog. It saves only when the operator confirms; any other way out puts the old plan back.
  const dialog = $("planDialog");
  let pending = null;
  document.addEventListener("change", (e) => {
    const s = e.target.closest("select[data-plan]"); if (!s) return;
    pending = { select: s, id: s.dataset.plan, from: s.dataset.current, to: s.value };
    $("dTenant").textContent = pending.id; $("dFrom").textContent = pending.from; $("dTo").textContent = pending.to;
    dialog.returnValue = "";
    dialog.showModal();
  });
  $("planCancel").onclick = () => dialog.close("cancel");
  $("planSave").onclick = () => dialog.close("save");
  dialog.addEventListener("close", async () => {
    const p = pending; pending = null;
    if (!p) return;
    if (dialog.returnValue !== "save") { p.select.value = p.from; return; }
    try { await api("POST", "/admin/tenants/" + encodeURIComponent(p.id) + "/plan", { plan: p.to }); await loadTenants(); await loadRegs(); await loadUsage(); await loadAudit(); say("plan:" + p.id, "plan set to " + p.to, "ok"); } catch (err) { p.select.value = p.from; say("plan:" + p.id, err.message, "err"); }
  });
  document.addEventListener("click", async (e) => {
    const b = e.target.closest("button"); if (!b) return;
    if (b.dataset.disable && confirm("Disable tenant " + b.dataset.disable + "? Its paths answer 404 within ten seconds.")) { const id = b.dataset.disable; try { await api("POST", "/admin/tenants/" + encodeURIComponent(id) + "/disable"); await loadTenants(); await loadAudit(); say("disable:" + id, "disabled", "ok"); } catch (err) { say("disable:" + id, err.message, "err"); } }
    if (b.dataset.enable && confirm("Enable tenant " + b.dataset.enable + " again? Its tokens append again within ten seconds.")) { const id = b.dataset.enable; try { await api("POST", "/admin/tenants/" + encodeURIComponent(id) + "/enable"); await loadTenants(); await loadAudit(); say("disable:" + id, "enabled", "ok"); } catch (err) { say("disable:" + id, err.message, "err"); } }
    if (b.dataset.revoke) { const [id, prefix] = b.dataset.revoke.split("|"); if (confirm("Revoke token " + prefix + " of " + id + "?")) { try { await api("POST", "/admin/tenants/" + encodeURIComponent(id) + "/tokens/" + prefix + "/revoke"); await loadTokens(id); await loadTenants(); await loadAudit(); say("revoke:" + prefix, "revoked", "ok"); } catch (err) { say("revoke:" + prefix, err.message, "err"); } } }
  });
})();
</script>
<script>${THEME_SCRIPT}</script>
`;
