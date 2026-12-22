// The review page: the explain command for people who will not open a terminal. It serves, or writes as static
// files, one page per receipt with the ten answers and the verification report, and an index of every receipt in
// the directory. It runs where the receipts are, on the customer's machine, because nobody else holds them; the
// hosted log has only their hashes. No framework, no outside requests, and no authentication of its own: bind it
// to loopback, or put it behind whatever already guards the machine.
import { readdirSync, readFileSync, mkdirSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { APP_HEADER_CSS, appHeader, DESIGN_CSS, THEME_SCRIPT, originChecks, structuralProblem, verifyBundle, type ReceiptBundle, type VerifyOptions, type VerifyResult } from "@agent-custody/receipts";
import { buildActionPack, decodeStatement, formatExplain, oneLine, type ActionPack } from "./explain.ts";
import type { Ledger } from "./ledger.ts";
import { matchesReceiptSearch, receiptSearchTerms, validateReceiptSearch, type ReceiptSearch } from "./search.ts";
import { buildCaseFile, renderCaseFile } from "./case-file.ts";

export interface ReviewOptions {
  receiptsDir: string;
  ledger?: Ledger;
  /** with these, every receipt page carries its verification report */
  keys?: Pick<VerifyOptions, "issuerKeys" | "principalKeys" | "approvalKeys" | "logKeys" | "upstreamKeys" | "logId">;
  /** shown in the page header, e.g. the team or the deployment */
  title?: string;
  /** Initial search; static exports include only the matching receipts. Only public receipt fields are searched. */
  search?: ReceiptSearch;
}

export interface ReceiptRow {
  receiptId: string;
  timestamp: string;
  tool: string;
  status: string;
  agent: string;
  principal: string | null;
  issuer: string;
  verified: boolean | null;
  transactionIds: string[];
  customerIds: string[];
  /** A value was too deep or too long to search. An id filter keeps this row in the list, because the id may be in that value. */
  truncated?: true;
  /** The file name without `.json`. Links use it, because a tampered receipt can name another id inside. */
  file: string;
  /** Set when the record is not what its file name says it is. The row is then never verified. */
  problem?: string;
}

const RECEIPT_ID = /^[0-9a-f-]{36}$/;

const esc = (s: unknown) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);

/**
 * Every receipt in the directory, newest first, with its verdict when keys were given. A record that does not match
 * its file name is listed as NOT VERIFIED, never dropped. A file that cannot be decoded is counted in `unreadable`.
 */
export function scanReceipts(o: ReviewOptions, query: ReceiptSearch = o.search ?? {}): { rows: ReceiptRow[]; unreadable: number } {
  validateReceiptSearch(query);
  const rows: ReceiptRow[] = [];
  let unreadable = 0;
  for (const f of readdirSync(o.receiptsDir)) {
    if (!f.endsWith(".json") || f.endsWith(".authorization.json")) continue;
    try {
      const bundle = JSON.parse(readFileSync(join(o.receiptsDir, f), "utf8")) as ReceiptBundle;
      const p = decodeStatement(bundle).predicate;
      const terms = receiptSearchTerms(p);
      if (!matchesReceiptSearch(p, query)) {
        // A value that the search skipped may hold the id. Keep the row, marked, when only an id filter excludes it.
        const { transaction: _transaction, customer: _customer, ...others } = query;
        if (!terms.truncated || !matchesReceiptSearch(p, others)) continue;
      }
      const file = f.slice(0, -".json".length);
      const problem = structuralProblem(p) ?? (file !== p.receiptId ? "file name does not match receipt id" : !RECEIPT_ID.test(file) ? "receipt id is malformed" : undefined);
      const verified = problem ? false : verifyOf(bundle, o)?.ok ?? null;
      rows.push({ receiptId: String(p.receiptId), timestamp: String(p.timestamp), tool: p.tool.name, status: p.reconciliation ? "reconciled" : p.execution.status, agent: p.agent.id, principal: p.principal.id, issuer: p.issuer.kind, verified, ...terms, file, ...(problem ? { problem } : {}) });
    } catch {
      unreadable++;
    }
  }
  return { rows: rows.sort((a, b) => b.timestamp.localeCompare(a.timestamp)), unreadable };
}

export const listReceipts = (o: ReviewOptions, query: ReceiptSearch = o.search ?? {}): ReceiptRow[] => scanReceipts(o, query).rows;

const STYLE = `${DESIGN_CSS}${APP_HEADER_CSS}
  main { max-width: 74rem; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
  h1 { margin: 0 0 .25rem; } h2 { margin: 1.75rem 0 .6rem; }
  .sub { color: var(--ink2); margin: 0 0 1.25rem; }
  table { border-collapse: collapse; width: 100%; font-size: .93rem; }
  th, td { text-align: left; padding: .5rem .6rem; border-bottom: 1px solid var(--line); vertical-align: top; white-space: nowrap; }
  th { font-size: var(--text-xs); font-weight: 600; color: var(--ink2); } th::first-letter { text-transform: uppercase; }
  code, pre, .mono { font-size: .88em; }
  pre { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius-sm); padding: .9rem 1rem; overflow-x: auto; white-space: pre-wrap; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: .45rem 1.25rem; margin: 0; }
  dt { font-size: var(--text-xs); font-weight: 600; color: var(--ink2); padding-top: .15rem; } dt::first-letter { text-transform: uppercase; }
  dd { margin: 0; white-space: pre-wrap; }
  .ok { color: var(--ok); font-weight: 600; } .bad { color: var(--bad); font-weight: 600; } .muted { color: var(--ink2); }
  .wrap { overflow-x: auto; }
  form { display: flex; flex-wrap: wrap; gap: .8rem; padding: 1rem; border: 1px solid var(--line); border-radius: var(--radius-md); background: var(--panel); margin-bottom: 1rem; }
  label { display: grid; gap: .25rem; font-size: var(--text-xs); font-weight: 600; color: var(--ink2); }
  form button { align-self: end; }
  [hidden] { display: none !important; }
  @media (max-width: 40rem) { dl { grid-template-columns: 1fr; } }
`;

// Static exports filter their exported rows in the browser, including when opened from file://. Live pages use GET.
const SEARCH_SCRIPT = `
${validateReceiptSearch.toString()}
const form = document.getElementById('receipt-search');
form.addEventListener('submit', (event) => {
  event.preventDefault();
  const value = (name) => form.elements.namedItem(name).value.trim();
  const utc = (v) => v ? (v.length === 16 ? v + ':00' : v) + 'Z' : '';
  const from = utc(value('from')), to = utc(value('to'));
  const error = document.getElementById('search-error');
  try {
    validateReceiptSearch({ ...(from ? { from } : {}), ...(to ? { to } : {}) });
  } catch (problem) {
    error.textContent = problem.message;
    return;
  }
  error.textContent = '';
  let count = 0;
  for (const row of document.querySelectorAll('tbody tr')) {
    const data = row.dataset;
    const matches = (!value('transaction') || data.partial || JSON.parse(data.transactions).includes(value('transaction')))
      && (!value('customer') || data.partial || JSON.parse(data.customers).includes(value('customer')))
      && (!value('agent') || data.agent === value('agent'))
      && (!from || Date.parse(data.timestamp) >= Date.parse(from))
      && (!to || Date.parse(data.timestamp) <= Date.parse(to));
    row.hidden = !matches;
    if (matches) count++;
  }
  document.getElementById('receipt-count').textContent = count + ' receipt(s)';
  document.getElementById('no-results').hidden = count !== 0;
});
form.addEventListener('reset', () => {
  for (const input of form.querySelectorAll('input')) input.defaultValue = '';
  queueMicrotask(() => form.requestSubmit());
});
`.replace(/\r\n?/g, "\n");
const REVIEW_CSP = `default-src 'none'; style-src 'unsafe-inline'; script-src ${[SEARCH_SCRIPT, THEME_SCRIPT].map((s) => `'sha256-${createHash("sha256").update(s).digest("base64")}'`).join(" ")}; img-src data:; form-action 'self'; base-uri 'none'`;

const page = (title: string, body: string, script = "") => `<!doctype html>
<html lang="en">
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="content-security-policy" content="${esc(REVIEW_CSP)}">
<title>${esc(title)}</title>
<style>${STYLE}</style>
${appHeader("Review")}
<main>${body}</main>
${script ? `<script>${script}</script>` : ""}
<script>${THEME_SCRIPT}</script>
`;

// The date inputs hold a local-looking value without an offset. The review reads that value as UTC.
const asUtc = (v: string) => (/^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d)?$/.test(v) ? `${v.length === 16 ? `${v}:00` : v}Z` : v);
const inputValue = (v: string | undefined) => (v && Number.isFinite(Date.parse(v)) ? new Date(Date.parse(v)).toISOString().slice(0, 19) : "");

/** The index: one row per receipt, newest first. */
export function renderIndex(rows: ReceiptRow[], o: ReviewOptions, link: (id: string) => string, staticPage = false, unreadable = 0): string {
  const withKeys = !!o.keys;
  const verdict = (r: ReceiptRow) => (r.verified === null ? '<span class="muted">not checked</span>' : r.verified ? '<span class="ok">verified</span>' : `<span class="bad">NOT VERIFIED</span>${r.problem ? ` <span class="muted">(${esc(r.problem)})</span>` : ""}`);
  // A tampered record can name any id inside. Only a file name that is a well formed id is a safe link target.
  const receiptLink = (r: ReceiptRow) => (RECEIPT_ID.test(r.file) ? `<a class="mono" href="${esc(link(r.file))}">${esc(r.file.slice(0, 8))}</a>` : `<span class="mono">${esc(r.file.slice(0, 8))}</span>`);
  const body = `
<h1>${esc(o.title ?? "Receipts")}</h1>
<p class="sub"><span id="receipt-count">${rows.length} receipt(s)</span> in ${esc(o.receiptsDir)}${withKeys ? ", each checked against the keys given" : ", not checked: start the review with the gateway's and principal's public keys to verify"}${o.ledger ? "; beliefs from the ledger" : "; no ledger, so what depended on a call is not known here"}.</p>
${unreadable ? `<p class="bad" role="alert">${unreadable} file(s) could not be read and are not in this list.</p>\n` : ""}<form id="receipt-search" method="get">
${([['transaction', 'Transaction ID', 're_… / pi_… / charge ID'], ['customer', 'Customer ID', 'cust_…'], ['agent', 'Agent', 'support-agent']] as const).map(([name, label, placeholder]) => `<label>${label}<input name="${name}" value="${esc(o.search?.[name] ?? "")}" placeholder="${placeholder}"></label>`).join("\n")}
${([['from', 'From (UTC, inclusive)'], ['to', 'To (UTC, inclusive)']] as const).map(([name, label]) => `<label>${label}<input type="datetime-local" step="1" name="${name}" value="${esc(inputValue(o.search?.[name]))}"></label>`).join("\n")}
<button type="submit">Search receipts</button>${staticPage ? '<button class="quiet" type="reset">Clear filters</button>' : '<a href="/?transaction=&amp;customer=&amp;agent=&amp;from=&amp;to=">Clear filters</a>'}
</form>
<p class="muted">Filters combine and match exact IDs. Search covers public arguments, results and gateway facts; identifiers withheld by a capture rule are unavailable.${staticPage ? ' This export searches only the receipts included here.' : ''}</p>
<p id="search-error" role="alert" class="bad"></p>
<p id="no-results"${rows.length ? ' hidden' : ''}>No receipts match these filters.</p>
<div class="wrap"><table><thead><tr><th>when</th><th>tool</th><th>outcome</th><th>transaction</th><th>customer</th><th>agent</th><th>principal</th><th>producer</th><th>verification</th><th>receipt</th></tr></thead><tbody>
${rows.map((r) => `<tr data-transactions="${esc(JSON.stringify(r.transactionIds))}" data-customers="${esc(JSON.stringify(r.customerIds))}" data-agent="${esc(r.agent)}" data-timestamp="${esc(r.timestamp)}"${r.truncated ? ' data-partial="1"' : ""}><td>${esc(r.timestamp.replace("T", " ").slice(0, 19))}</td><td><code>${esc(r.tool)}</code></td><td>${esc(r.status)}</td><td class="mono">${esc(r.transactionIds.join(', '))}${r.truncated ? ' <span class="muted">(partially indexed: a value was too large to search)</span>' : ""}</td><td class="mono">${esc(r.customerIds.join(', '))}</td><td>${esc(r.agent)}</td><td>${esc(r.principal ?? "")}</td><td>${esc(r.issuer)}</td><td>${verdict(r)}</td><td>${receiptLink(r)}</td></tr>`).join("\n")}
</tbody></table></div>
<p class="muted">A gateway receipt was enforced outside the agent's process; an SDK receipt is the agent's own report. The verification column is the offline check any auditor can repeat with the same public keys.</p>`;
  return page(o.title ?? "Receipts", body, staticPage ? SEARCH_SCRIPT : "");
}

/** The explain text as a definition list: question, answer, continuation lines kept with their answer. */
function explainHtml(text: string): string {
  const items: { q: string; a: string[] }[] = [];
  for (const line of text.split("\n")) {
    const q = line.slice(0, 28).trim();
    const a = line.slice(28).trimEnd();
    if (q && /^[A-Z][A-Z ?]+$/.test(q)) items.push({ q, a: [a] });
    else if (items.length) items[items.length - 1]!.a.push(a);
  }
  return `<dl>${items.map((i) => `<dt>${esc(i.q)}</dt><dd>${esc(i.a.join("\n"))}</dd>`).join("")}</dl>`;
}

/** One receipt's page: the ten answers, the verification report, and the receipt itself. */
export function renderReceipt(pack: ActionPack, verification: VerifyResult | null, o: ReviewOptions, backLink: string, rawLink: string): string {
  const p = decodeStatement(pack.receipt).predicate;
  // pack.receiptId is the file name. A record that names another id inside was changed after it was issued.
  const mismatch = pack.receiptId !== p.receiptId;
  const failed = mismatch || (!!verification && !verification.ok);
  const lines = [...(mismatch ? ["FAIL  file name matches receipt id  (file name does not match receipt id)"] : []), ...(verification ? verification.checks.map((c) => oneLine(`${c.ok ? "PASS" : "FAIL"}  ${c.name}${c.detail ? `  (${c.detail})` : ""}`)) : [])];
  const report = verification || mismatch ? `${lines.join("\n")}\n\nRESULT: ${failed ? "NOT VERIFIED" : "VERIFIED"}` : "Not checked: start the review with --issuer-key and --principal-key to verify every receipt here.";
  const body = `
<p><a href="${esc(backLink)}">All receipts</a></p>
<h1>${esc(p.tool.name)} <span class="muted">${esc(p.reconciliation ? "reconciled" : p.execution.status)}</span></h1>
<p class="sub">${esc(p.timestamp.replace("T", " ").slice(0, 19))} · receipt <span class="mono">${esc(p.receiptId)}</span> · ${failed ? '<span class="bad">NOT VERIFIED</span>' : verification ? '<span class="ok">verified</span>' : '<span class="muted">not checked</span>'}</p>
<h2>What this action is</h2>
${explainHtml(formatExplain(pack, verification, !!o.ledger))}
<h2>Verification</h2>
<pre>${esc(report)}</pre>
<h2>The receipt</h2>
<p><a href="${esc(rawLink)}">The bundle as issued</a>, which any verifier checks with <code>agent-custody verify</code> and the public keys.</p>
<h2>Hand this case to another reviewer</h2>
<p><a download href="${esc(rawLink.replace(/\.json$/, '.case.html'))}">Download offline case file</a> · <a download href="${esc(rawLink.replace(/\.json$/, '.case.json'))}">Case data (JSON)</a></p>
<p>The case file contains the receipts, signed authorizations, public keys, log heads and verification report. Open it in a browser offline to repeat the cryptographic checks. Compare its public key fingerprints with a trusted source.</p>`;
  return page(`${p.tool.name} · ${String(p.receiptId).slice(0, 8)}`, body);
}

/**
 * Why the record in this file cannot be shown, or null. The verifier's own structural check decides it from the record, so
 * an error from the ledger or the disk is never taken for a defect of the record.
 */
function recordProblem(receiptsDir: string, id: string): string | null {
  const bundle = JSON.parse(readFileSync(join(receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle;
  // The tree head and the proof are not in the signed predicate, and the explain reads both.
  const isObj = (v: unknown) => typeof v === "object" && v !== null;
  if (!isObj(bundle.treeHead) || !Array.isArray(bundle.treeHead.signatures) || !isObj(bundle.inclusion)) return "the bundle has no tree head or no inclusion proof";
  return structuralProblem(decodeStatement(bundle).predicate);
}

/** The page for a record that cannot be shown: a part that every check reads is missing or has the wrong type. */
function renderDamaged(file: string, reason: string, backLink: string, rawLink: string): string {
  return page(`Damaged record ${file.slice(0, 8)}`, `
<p><a href="${esc(backLink)}">All receipts</a></p>
<h1>A record that cannot be shown <span class="bad">NOT VERIFIED</span></h1>
<p class="sub">file <span class="mono">${esc(file)}</span></p>
<pre>${esc(`FAIL  the record has the parts of a receipt  (${oneLine(reason)})\n\nRESULT: NOT VERIFIED`)}</pre>
<p><a href="${esc(rawLink)}">The file as stored</a>. Check it with <code>agent-custody verify</code> and the public keys.</p>`);
}

function verifyOf(bundle: ReceiptBundle, o: ReviewOptions): VerifyResult | null {
  return o.keys ? verifyBundle(bundle, o.keys) : null;
}

/** Serves the review on loopback: / is the index, /r/<id> a receipt, /r/<id>.json the bundle. */
export function reviewHandler(o: ReviewOptions): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  return async (req, res) => {
    const url = URL.canParse(req.url ?? "/", "http://localhost") ? new URL(req.url ?? "/", "http://localhost") : null; // URL.parse needs Node 22.1
    if (!url) {
      res.writeHead(400, { "content-type": "text/plain", "cache-control": "no-store" });
      return void res.end("the request target is not a path");
    }
    const send = (status: number, type: string, body: string, caseFile = false) => {
      res.writeHead(status, { "content-type": type, "cache-control": "no-store", "x-frame-options": "DENY", "x-content-type-options": "nosniff", ...(caseFile ? { "content-disposition": `attachment; filename="${url.pathname.split('/').at(-1)}"` } : { "content-security-policy": REVIEW_CSP }) });
      res.end(body);
    };
    try {
      if (url.pathname === "/") {
        const search = { ...o.search };
        for (const name of ['transaction', 'customer', 'agent', 'from', 'to'] as const) {
          if (!url.searchParams.has(name)) continue;
          const value = asUtc(url.searchParams.get(name)!.trim());
          if (value) search[name] = value;
          else delete search[name];
        }
        try { validateReceiptSearch(search); } catch (e) { return send(400, "text/plain", e instanceof Error ? e.message : String(e)); }
        const { rows, unreadable } = scanReceipts(o, search);
        return send(200, "text/html; charset=utf-8", renderIndex(rows, { ...o, search }, (id) => `/r/${id}`, false, unreadable));
      }
      const m = /^\/r\/([0-9a-f-]{36})(\.case\.(?:html|json)|\.json)?$/.exec(url.pathname);
      if (!m) return send(404, "text/plain", "not found");
      if (m[2]?.startsWith('.case.')) {
        const file = await buildCaseFile(o, m[1]!);
        return send(200, m[2].endsWith('html') ? "text/html; charset=utf-8" : "application/json", m[2].endsWith('html') ? renderCaseFile(file) : JSON.stringify(file, null, 2), true);
      }
      if (m[2]) return send(200, "application/json", readFileSync(join(o.receiptsDir, `${m[1]}.json`), "utf8"));
      const defect = recordProblem(o.receiptsDir, m[1]!);
      if (defect) return send(200, "text/html; charset=utf-8", renderDamaged(m[1]!, defect, "/", `/r/${m[1]}.json`));
      const pack = await buildActionPack(o.receiptsDir, m[1]!, o.ledger);
      return send(200, "text/html; charset=utf-8", renderReceipt(pack, verifyOf(pack.receipt, o), o, "/", `/r/${m[1]}.json`));
    } catch (e) {
      return send((e as NodeJS.ErrnoException).code === "ENOENT" ? 404 : 500, "text/plain", e instanceof Error ? e.message : String(e));
    }
  };
}

export interface RunningReview {
  url: string;
  close(): Promise<void>;
}

/**
 * Serves the review pages. They have no sign-in, so on a loopback bind a request whose Host is neither a loopback name
 * nor in `allowedHosts` is refused: DNS rebinding would let a website read the pages under its own name.
 */
export function serveReview(o: ReviewOptions, opts: { port: number; host?: string; allowedHosts?: string[] }): Promise<RunningReview> {
  const host = opts.host ?? "127.0.0.1";
  const handler = reviewHandler(o);
  const checks = originChecks(opts.allowedHosts?.length ? { allowedHosts: opts.allowedHosts } : {}, { server: "review page", hosts: "--allow-host" });
  const server = createServer((req, res) => {
    const refusal = checks.hostRefusal(req.headers.host);
    if (refusal) return void res.writeHead(403, { "content-type": "text/plain", "cache-control": "no-store" }).end(refusal);
    // A handler that rejects answers 500. A rejection that nothing handles ends the process.
    void handler(req, res).catch((e) => {
      console.error(`agent-custody-memory review: ${req.method} request failed: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}`);
      if (res.headersSent) return void res.end();
      res.writeHead(500, { "content-type": "text/plain", "cache-control": "no-store" }).end("internal error");
    });
  });
  return new Promise((resolve) => {
    server.listen(opts.port, host, () => {
      const { address, port } = server.address() as AddressInfo;
      checks.listening(address, port);
      resolve({ url: `http://${host}:${port}/`, close: () => new Promise((r) => server.close(() => r())) });
    });
  });
}

/** Writes the same pages as static files: index.html, and r/<id>.html with r/<id>.json beside it. For a case file or a shared drive. */
export async function writeReview(o: ReviewOptions, outDir: string): Promise<{ receipts: number }> {
  mkdirSync(join(outDir, "r"), { recursive: true });
  const { rows, unreadable } = scanReceipts(o);
  writeFileSync(join(outDir, "index.html"), renderIndex(rows, o, (id) => `r/${id}.html`, true, unreadable));
  // A file name that is not a well formed id has no page. Its row is in the index, flagged.
  for (const r of rows.filter((row) => RECEIPT_ID.test(row.file))) {
    // A record with a structural defect must not stop the export. Its page says NOT VERIFIED and why, and it has no case file.
    const defect = recordProblem(o.receiptsDir, r.file);
    if (defect) {
      writeFileSync(join(outDir, "r", `${r.file}.html`), renderDamaged(r.file, defect, "../index.html", `${r.file}.json`));
      writeFileSync(join(outDir, "r", `${r.file}.json`), readFileSync(join(o.receiptsDir, `${r.file}.json`), "utf8"));
      continue;
    }
    const file = await buildCaseFile(o, r.file);
    const pack = file.pack;
    writeFileSync(join(outDir, "r", `${r.file}.html`), renderReceipt(pack, verifyOf(pack.receipt, o), o, "../index.html", `${r.file}.json`));
    writeFileSync(join(outDir, "r", `${r.file}.json`), JSON.stringify(pack.receipt, null, 2));
    writeFileSync(join(outDir, "r", `${r.file}.case.json`), JSON.stringify(file, null, 2));
    writeFileSync(join(outDir, "r", `${r.file}.case.html`), renderCaseFile(file));
  }
  return { receipts: rows.length };
}
