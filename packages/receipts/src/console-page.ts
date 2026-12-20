// The console's one page. The data it shows is written into the document with textContent only, never as markup, and the
// content-security-policy allows exactly this script and this style by hash, so a value that reaches the page cannot run.
import { createHash } from "node:crypto";
import { DESIGN_CSS } from "./design.ts";

const STYLE = DESIGN_CSS + String.raw`
:root { --muted: var(--ink2); --code: var(--soft); }
header { display: flex; align-items: center; gap: 16px; padding: 12px 24px; border-bottom: 1px solid var(--line); background: var(--panel); flex-wrap: wrap; }
header h1 { font-size: var(--text-md); margin: 0; }
nav { display: flex; gap: 4px; flex-wrap: wrap; flex: 1; }
nav button { background: none; border: 0; padding: 6px 12px; border-radius: var(--radius-sm); color: var(--muted); cursor: pointer; font: inherit; }
nav button[aria-current="page"] { background: var(--code); color: var(--ink); font-weight: 600; }
main { max-width: 1100px; margin: 0 auto; padding: 24px 16px 64px; }
h2 { margin: 0 0 12px; }
h3 { margin: 0 0 8px; }
.card { padding: 16px; margin-bottom: 16px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
.grid .card { margin: 0; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); vertical-align: top; overflow-wrap: anywhere; }
th { color: var(--muted); font-weight: 600; font-size: var(--text-xs); white-space: nowrap; overflow-wrap: normal; }
table.kv th { width: 9em; white-space: nowrap; overflow-wrap: normal; }
tr.click { cursor: pointer; } tr.click:hover { background: var(--code); }
code, pre, textarea { font-family: var(--mono); font-size: var(--text-xs); }
pre { background: var(--code); padding: 10px; border-radius: var(--radius-sm); overflow: auto; max-height: 420px; margin: 8px 0 0; }
textarea { width: 100%; min-height: 280px; background: var(--code); color: var(--ink); border: 1px solid var(--line); border-radius: var(--radius-sm); padding: 10px; resize: vertical; }
.row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin: 8px 0; }
.muted { color: var(--muted); }
.ok { color: var(--ok); } .warn { color: var(--warn); } .error, .bad { color: var(--bad); }
.pill { display: inline-block; padding: 0 8px; border-radius: var(--radius-full); border: 1px solid var(--line); font-size: var(--text-xs); }
.banner { border: 1px solid var(--line); border-left: 4px solid var(--accent); background: var(--panel); border-radius: var(--radius-sm); padding: 10px 14px; margin-bottom: 16px; }
.banner.bad { border-left-color: var(--bad); }
.finding { display: grid; grid-template-columns: 56px 130px 1fr; gap: 8px; padding: 4px 0; border-bottom: 1px solid var(--line); }
#login { max-width: 420px; margin: 96px auto; }
[hidden] { display: none !important; }
.mt { margin-top: 16px; }
textarea.short { min-height: 140px; }
pre.args { white-space: pre-wrap; overflow-wrap: anywhere; max-height: 360px; overflow: auto; }
dialog { background: var(--panel); color: var(--ink); border: 1px solid var(--line); border-radius: 8px; padding: 16px; max-width: min(480px, calc(100vw - 32px)); }
dialog::backdrop { background: rgba(0, 0, 0, .5); }
dialog h3 { margin: 0 0 8px; }
dialog p { margin: 8px 0; overflow-wrap: anywhere; }
.inline { margin-left: 4px; }
button.link { background: none; border: 0; padding: 0; font: inherit; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; color: var(--accent); text-decoration: underline; cursor: pointer; }
details { margin-top: 8px; }
summary { cursor: pointer; color: var(--muted); }
.scroll { overflow-x: auto; } .scroll table { min-width: 640px; }
.detail h3:focus { outline: 2px solid var(--accent); outline-offset: 2px; }
.pair { padding: 1px 0; }
@media (max-width: 600px) { .finding { grid-template-columns: 56px 1fr; } .finding .check { display: none; } }
`;

const SCRIPT = String.raw`
(function () {
  'use strict';
  var KEY = 'agent-custody-console-token';
  var THEME = 'agent-custody-theme';
  try { var t = localStorage.getItem(THEME); if (t) document.documentElement.setAttribute('data-theme', t); } catch (e) {}
  var token = '';
  try { token = sessionStorage.getItem(KEY) || ''; } catch (e) {}
  var view = document.getElementById('view');
  var tabs = ['Overview', 'Check', 'Policy', 'Grants', 'Approvals', 'Receipts', 'Audit'];
  var current = 'Overview';
  var policyDigest = '';
  var dirty = false;

  function h(tag, attrs) {
    var e = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (k === 'class') e.className = v;
      else if (k === 'text') e.textContent = v;
      else if (k.slice(0, 2) === 'on') e.addEventListener(k.slice(2), v);
      else if (v === true) e.setAttribute(k, '');
      else if (v !== false && v != null) e.setAttribute(k, v);
    });
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c == null || c === false) continue;
      e.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
    }
    return e;
  }
  function clear(e) { while (e.firstChild) e.removeChild(e.firstChild); return e; }
  function say(text, bad) {
    var m = document.getElementById('msg');
    clear(m);
    if (text) m.appendChild(h('div', { class: 'banner' + (bad ? ' bad' : ''), role: bad ? 'alert' : 'status', text: text }));
  }
  function api(method, path, body) {
    return fetch(path, { method: method, headers: { 'authorization': 'Bearer ' + token, 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) })
      .then(function (r) {
        return r.json().then(function (data) {
          if (r.status === 401 || r.status === 429) { signOut(); throw new Error(data.error || 'sign in again'); }
          if (!r.ok) throw new Error(data.error || ('request failed: ' + r.status));
          return data;
        });
      });
  }
  function fail(e) { say(e.message || String(e), true); }
  function b64bytes(s) { var bin = atob(s); var u = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; }
  function bytes64(buf) { var u = new Uint8Array(buf); var s = ''; for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }
  function hexOf(buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join(''); }
  // Sign the DSSE bytes with an Ed25519 PKCS8 key from a file the approver picks. The key stays in this page; the keyid is
  // the gateway's own: sha256 of the public key's SPKI DER.
  function signWith(file, paeB64) {
    var key;
    return file.text().then(function (pem) {
      var m = /-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----/.exec(pem);
      if (!m) throw new Error('That is not a private key. Choose the .key file agent-custody keygen wrote for you.');
      return crypto.subtle.importKey('pkcs8', b64bytes(m[1].replace(/\s+/g, '')), { name: 'Ed25519' }, true, ['sign']);
    }).then(function (k) {
      key = k;
      return crypto.subtle.exportKey('jwk', k);
    }).then(function (jwk) {
      var x = jwk.x.replace(/-/g, '+').replace(/_/g, '/');
      while (x.length % 4) x += '=';
      var spki = new Uint8Array(44);
      spki.set([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
      spki.set(b64bytes(x), 12);
      return Promise.all([crypto.subtle.digest('SHA-256', spki), crypto.subtle.sign({ name: 'Ed25519' }, key, b64bytes(paeB64))]);
    }).then(function (r) { return { keyid: hexOf(r[0]), sig: bytes64(r[1]) }; });
  }
  function signOut() {
    token = '';
    try { sessionStorage.removeItem(KEY); } catch (e) {}
    document.getElementById('app').hidden = true;
    document.getElementById('login').hidden = false;
  }
  function kv(rows) {
    var t = h('table', { class: 'kv' });
    rows.forEach(function (r) { t.appendChild(h('tr', null, h('th', { text: r[0] }), h('td', null, r[1] == null ? '-' : r[1]))); });
    return t;
  }
  function mark(level) { return h('span', { class: level, text: level === 'ok' ? 'ok' : level === 'warn' ? 'warn' : 'ERROR' }); }
  function findings(list) {
    var box = h('div');
    list.forEach(function (f) { box.appendChild(h('div', { class: 'finding' }, mark(f.level), h('span', { class: 'muted check', text: f.check }), h('span', { text: f.message }))); });
    return box;
  }
  function short(s) { return s ? String(s).slice(0, 12) + '…' : '-'; }
  // the one place a time is formatted: local time to read, the UTC ISO value in the title and in datetime
  function when(v) {
    var d = v == null || v === '' ? null : new Date(v);
    if (!d || isNaN(d.getTime())) return v == null || v === '' ? '-' : String(v);
    var iso = d.toISOString();
    return h('time', { datetime: iso, title: iso + ' (UTC)', text: d.toLocaleString() });
  }
  function digest(v) { return h('code', { title: String(v), text: short(v) }); }
  function isDigest(v) { return typeof v === 'string' && /^(sha256:)?[0-9a-f]{32,}$/i.test(v); }
  function isIso(v) { return typeof v === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(v); }
  function value(v) {
    if (isDigest(v)) return digest(v);
    if (isIso(v)) return when(v);
    if (typeof v === 'boolean') return v ? 'yes' : 'no';
    if (Array.isArray(v)) return v.length ? v.join(', ') : 'none';
    if (v !== null && typeof v === 'object') return JSON.stringify(v);
    return v == null ? '-' : String(v);
  }
  function pairs(o) {
    var box = h('div');
    Object.keys(o).forEach(function (k) { box.appendChild(h('div', { class: 'pair' }, h('span', { class: 'muted', text: k + ' ' }), value(o[k]))); });
    return box;
  }
  function inline(el, text, bad) { el.className = 'inline ' + (bad ? 'bad' : 'ok'); el.textContent = text; }
  function inlineFail(el) { return function (e) { inline(el, e.message || String(e), true); }; }

  // An in-page question built on the native dialog. It resolves true on the confirm button and false on Cancel or Escape.
  function ask(title, body, label, danger) {
    return new Promise(function (resolve) {
      var dlg = h('dialog', { 'aria-labelledby': 'dlg-title' });
      var cancel = h('button', { type: 'button', class: 'secondary', autofocus: !!danger, onclick: function () { dlg.close('cancel'); } }, 'Cancel');
      var go = h('button', { type: 'button', class: danger ? 'danger' : 'primary', autofocus: !danger, onclick: function () { dlg.close('ok'); } }, label);
      dlg.appendChild(h('h3', { id: 'dlg-title', text: title }));
      body.forEach(function (t) { dlg.appendChild(h('p', { text: t })); });
      dlg.appendChild(h('div', { class: 'row' }, go, cancel));
      dlg.addEventListener('close', function () { document.body.removeChild(dlg); resolve(dlg.returnValue === 'ok'); });
      document.body.appendChild(dlg);
      dlg.showModal();
    });
  }

  var ACTIONS = { 'policy.save': 'Policy saved', 'grant.revoke': 'Grant revoked', 'agent.stop': 'Agent stopped', 'agent.resume': 'Stop lifted', 'approval.sign': 'Approval signed', 'approval.deny': 'Approval denied' };
  function historyTable(files) {
    var t = h('table', null, h('tr', null, h('th', { text: 'saved' }), h('th', { text: 'digest' })));
    files.forEach(function (f) {
      var m = /^(\d{4}-\d\d-\d\d)T(\d\d)-(\d\d)-(\d\d)-(\d+)Z-([0-9a-f]+)\.cedar$/.exec(f);
      t.appendChild(m ? h('tr', null, h('td', null, when(m[1] + 'T' + m[2] + ':' + m[3] + ':' + m[4] + '.' + m[5] + 'Z')), h('td', null, h('code', { text: m[6] })))
        : h('tr', null, h('td', { colspan: 2, text: f })));
    });
    return t;
  }

  var renderers = {
    Overview: function () {
      return api('GET', '/api/overview').then(function (o) {
        var g = o.gateway;
        var gw = g == null ? h('span', { class: 'muted', text: 'not configured (start the console with --gateway-url)' })
          : g.reachable ? h('span', { class: 'ok', text: 'running, ' + g.sessions + ' open session' + (g.sessions === 1 ? '' : 's') }) : h('span', { class: 'bad', text: 'not reachable' + (g.error ? ': ' + g.error : '') });
        var up = h('table', null, h('tr', null, h('th', { text: 'name' }), h('th', { text: 'kind' }), h('th', { text: 'target' }), h('th', { text: 'tools' })));
        o.upstreams.forEach(function (u) { up.appendChild(h('tr', null, h('td', { text: u.name }), h('td', { text: u.kind }), h('td', { text: u.target }), h('td', { text: u.tools ? u.tools.join(', ') : 'offered by the server; use Check and connect' }))); });
        var errs = o.findings.filter(function (f) { return f.level === 'error'; }).length;
        var warns = o.findings.filter(function (f) { return f.level === 'warn'; }).length;
        return h('div', null,
          h('h2', { text: 'Overview' }),
          h('div', { class: 'grid' },
            h('div', { class: 'card' }, h('h3', { text: 'Gateway' }), kv([['status', gw], ['key id', o.gatewayKeyid ? short(o.gatewayKeyid) : 'not created yet'], ['mode', o.mode], ['config', o.configFile]])),
            h('div', { class: 'card' }, h('h3', { text: 'Evidence' }), kv([['receipts', String(o.receiptCount)], ['last receipt', o.lastReceiptAt], ['log', o.log.kind === 'remote' ? 'remote ' + o.log.url + (o.log.hashOnly ? ' (hashes only)' : '') : 'local ' + o.log.file], ['precommit', o.precommit.length ? o.precommit.join(', ') : 'none']])),
            h('div', { class: 'card' }, h('h3', { text: 'Who is trusted' }), kv([['principal keys', String(o.principals.length)], ['key ids', o.principals.map(short).join(', ') || 'none'], ['revoked grants', String(o.revokedCount)]])),
            h('div', { class: 'card' }, h('h3', { text: 'Config check' }), h('p', null, h('span', { class: errs ? 'bad' : 'ok', text: errs + ' error' + (errs === 1 ? '' : 's') }), ', ', h('span', { class: warns ? 'warn' : 'muted', text: warns + ' warning' + (warns === 1 ? '' : 's') })), h('button', { class: 'secondary', onclick: function () { location.hash = hashOf('Check'); } }, 'See the findings'))),
          o.keyProblems.length ? h('div', { class: 'banner bad' }, o.keyProblems.join('. ')) : null,
          h('div', { class: 'card mt' }, h('h3', { text: 'Upstreams' }), up),
          o.facts.length ? h('div', { class: 'card' }, h('h3', { text: 'Fact lookups the gateway makes itself' }), kv(o.facts.map(function (f) { return [f.name, f.tool + ' for ' + f.forTools.join(', ')]; }))) : null);
      });
    },

    Check: function () {
      var out = h('div');
      function run(connect) {
        say(connect ? 'Starting the upstreams to list their tools…' : '');
        clear(out);
        return api('POST', '/api/check', { connect: connect }).then(function (r) { say(''); out.appendChild(h('div', { class: 'card' }, findings(r.findings))); }).catch(fail);
      }
      var box = h('div', null, h('h2', { text: 'Config check' }),
        h('p', { class: 'muted', text: 'What the gateway would fail on at startup, found before it starts. Connecting starts your stdio upstreams and lists the tools every upstream offers.' }),
        h('div', { class: 'row' }, h('button', { class: 'primary', onclick: function () { run(false); } }, 'Run check'), h('button', { class: 'secondary', onclick: function () { run(true); } }, 'Run check and connect to the upstreams')), out);
      run(false);
      return Promise.resolve(box);
    },

    Policy: function () {
      return api('GET', '/api/policy').then(function (p) {
        policyDigest = p.digest;
        var area = h('textarea', { 'aria-label': 'Cedar policy', spellcheck: 'false' });
        area.value = p.text;
        dirty = false;
        var out = h('div');
        var result = h('span', { role: 'status' });
        area.addEventListener('input', function () { dirty = true; inline(result, ''); });
        function validate() {
          return api('POST', '/api/policy/validate', { text: area.value }).then(function (r) {
            clear(out);
            if (r.ok) {
              out.appendChild(h('p', { class: 'ok', text: 'The policy parses.' }));
              r.issues.forEach(function (m) { out.appendChild(h('p', { class: 'warn', text: m })); });
              out.appendChild(h('div', { class: 'card' }, h('h3', { text: 'Checked against the configured tools' }), findings(r.check)));
            } else r.errors.forEach(function (m) { out.appendChild(h('p', { class: 'bad', text: m })); });
            return r;
          });
        }
        function simulate() {
          return validate().then(function (v) {
            if (!v.ok) return;
            say('Replaying recorded calls against this policy…');
            return api('POST', '/api/policy/simulate', { text: area.value }).then(function (s) {
              say('');
              var r = s.report;
              out.appendChild(h('div', { class: 'card' }, h('h3', { text: 'Replay of recorded calls' }),
                h('p', { class: 'muted', text: 'A replay re-decides calls that already happened. A limit that no recorded call reached, and an argument value that was never sent, are not covered, so a change that widens what is allowed can show no change here.' }),
                h('p', { text: s.replayed + ' verified receipts replayed (' + s.unverified + ' skipped because they did not verify). ' + r.evaluated + ' evaluated, ' + r.unchanged + ' unchanged, ' + r.reconciliations + ' reconciliations (provider reads with no policy decision), ' + r.changeCount + ' would change.' + (r.complete ? '' : ' The replay is incomplete: ' + r.skipped.length + ' calls could not be replayed.') }),
                r.withoutFindings ? h('p', { class: 'warn', text: r.withoutFindings + ' receipt(s) had no content-check findings to read (made without the checks, made when an engine gave no verdict, or the findings are withheld and the draft does not name them): a rule that reads findings was not tested on them.' }) : null,
                r.changes.length ? (function () {
                  var t = h('table', null, h('tr', null, h('th', { text: 'receipt' }), h('th', { text: 'tool' }), h('th', { text: 'was' }), h('th', { text: 'would be' })));
                  r.changes.forEach(function (c) { t.appendChild(h('tr', null, h('td', { text: short(c.receiptId) }), h('td', { text: c.tool }), h('td', { text: c.from }), h('td', { class: c.to === 'deny' ? 'bad' : 'warn', text: c.to }))); });
                  return t;
                })() : h('p', { class: 'muted', text: 'No recorded decision would change.' })));
            });
          });
        }
        function save() {
          return validate().then(function (v) {
            if (!v.ok) return;
            var flagged = v.check.filter(function (f) { return f.level !== 'ok'; }).map(function (f) { return (f.level === 'error' ? 'Error, ' : 'Warning, ') + f.check + ': ' + f.message; });
            var issues = v.issues.concat(flagged);
            var body = ['A running gateway applies it from its next call.'].concat(issues);
            return ask('Save the policy ' + p.path + '?', body, issues.length ? 'Save anyway' : 'Save').then(function (yes) {
              if (!yes) return;
              return api('PUT', '/api/policy', { text: area.value, expectDigest: policyDigest, confirm: issues.length > 0 }).then(function (r) {
                policyDigest = r.digest;
                dirty = false;
                inline(result, 'Saved (' + short(r.digest) + '). A running gateway applies it from its next call.');
              });
            });
          });
        }
        return h('div', null, h('h2', { text: 'Policy' }),
          h('div', { class: 'banner' }, 'A running gateway applies a saved change from its next call; every save is recorded in the audit trail, and the previous version is kept.'),
          h('p', { class: 'muted' }, p.path + ' · ' + short(p.digest)),
          area, h('div', { class: 'row' },
            h('button', { class: 'secondary', onclick: function () { validate().catch(fail); } }, 'Validate'),
            h('button', { class: 'secondary', onclick: function () { simulate().catch(fail); } }, 'Replay recorded calls'),
            h('button', { class: 'primary', onclick: function () { inline(result, ''); save().catch(inlineFail(result)); } }, 'Save'), result),
          out,
          p.history.length ? h('div', { class: 'card' }, h('h3', { text: 'Earlier versions kept' }), historyTable(p.history)) : null);
      });
    },

    Grants: function () {
      var area = h('textarea', { 'aria-label': 'Grant', placeholder: 'Paste a grant (the JSON of a grant file)', spellcheck: 'false', class: 'short' });
      var out = h('div');
      var last = null;
      var note = h('span', { role: 'status' });
      function inspect() {
        return api('POST', '/api/grants/inspect', { grant: area.value }).then(function (g) {
          last = g;
          clear(out);
          out.appendChild(h('div', { class: 'card' }, h('h3', { text: 'Grant' }), kv([
            ['status', h('span', { class: g.status === 'valid' ? 'ok' : 'bad', text: g.status })],
            ['agent', g.agent], ['principal', g.principal], ['scopes', g.scopes.join(', ')], ['issued', when(g.issuedAt)], ['expires', when(g.expiresAt)],
            ['delegated from another grant', g.delegated ? 'yes' : 'no'], ['can delegate', g.canDelegate ? 'yes' : 'no'], ['digest', g.digest ? digest(g.digest) : null], ['why not valid', g.error]]),
            h('div', { class: 'row' }, g.revoked ? h('span', { class: 'pill', text: 'already revoked' }) : h('button', { class: 'danger', onclick: function () { inline(note, ''); revoke().catch(inlineFail(note)); } }, 'Revoke this grant'), note)));
        });
      }
      function revoke() {
        if (!last) return Promise.resolve();
        var who = last.agent + ' (digest ' + short(last.digest) + ')';
        return ask('Revoke the grant for ' + who + '?', ['The grant, and every grant delegated from it, is refused on its next call. This cannot be undone here.'], 'Revoke', true).then(function (yes) {
          if (!yes) return;
          return api('POST', '/api/grants/revoke', { grant: area.value }).then(function (r) { return inspect().then(list).then(function () { inline(note, 'Revoked the grant for ' + r.agent + '. The gateway refuses it, and every grant delegated from it, on its next call.'); }); });
        });
      }
      var revoked = h('div');
      function list() {
        return api('GET', '/api/revocations').then(function (r) {
          clear(revoked);
          revoked.appendChild(h('div', { class: 'card' }, h('h3', { text: 'Revoked grants (' + r.digests.length + ')' }), r.digests.length ? r.digests.reduce(function (t, d) { t.appendChild(h('tr', null, h('td', null, h('code', { text: d })))); return t; }, h('table', null, h('tr', null, h('th', { text: 'digest' })))) : h('p', { class: 'muted', text: 'None.' })));
        });
      }
      var agent = h('input', { 'aria-label': 'Agent id', placeholder: 'Agent id', spellcheck: 'false' });
      var reason = h('input', { 'aria-label': 'Reason', placeholder: 'Reason, for the record' });
      var stopNote = h('span', { role: 'status' });
      var stopped = h('div');
      function listStops() {
        return api('GET', '/api/stops').then(function (r) {
          clear(stopped);
          if (!r.stops.length) { stopped.appendChild(h('p', { class: 'muted', text: 'No agent is stopped.' })); return; }
          var t = h('table', null, h('tr', null, h('th', { text: 'stopped' }), h('th', { text: 'since' }), h('th', { text: 'by' }), h('th', { text: 'reason' }), h('th')));
          r.stops.forEach(function (s) {
            t.appendChild(h('tr', null, h('td', null, s.agent === null ? 'every agent' : h('code', { text: s.agent })), h('td', null, when(s.at)), h('td', { text: s.by }), h('td', { text: s.reason }),
              h('td', null, h('button', { class: 'secondary', onclick: function () { inline(stopNote, ''); order('resume', s.agent).catch(inlineFail(stopNote)); } }, 'Resume'))));
          });
          stopped.appendChild(t);
        });
      }
      function order(action, id) {
        if (id !== null && !id.trim()) return Promise.reject(new Error('Enter the id of the agent.'));
        if (!reason.value.trim()) return Promise.reject(new Error('Enter a reason. The record keeps it.'));
        var who = id === null ? 'every agent' : id;
        var stop = action === 'stop';
        return ask(stop ? 'Stop ' + who + '?' : 'Lift the stop of ' + who + '?', [stop ? 'The gateway refuses the next call, whatever grants or access tokens it is made with. A call already sent is not undone, and the process of the agent goes on.' : 'Its calls are decided by its grant and the policy again.'], stop ? 'Stop' : 'Resume', true).then(function (yes) {
          if (!yes) return;
          return api('POST', '/api/stops', { action: action, agent: id, reason: reason.value }).then(listStops).then(function () { reason.value = ''; inline(stopNote, (stop ? 'Stopped ' : 'Lifted the stop of ') + who + '.'); });
        });
      }
      var stops = h('div', { class: 'card' }, h('h3', { text: 'Stop an agent' }),
        h('p', { class: 'muted', text: 'The id has to be exactly the one in the receipts of the agent.' }),
        h('div', { class: 'row' }, agent, reason),
        h('div', { class: 'row' }, h('button', { class: 'danger', onclick: function () { inline(stopNote, ''); order('stop', agent.value).catch(inlineFail(stopNote)); } }, 'Stop this agent'), h('button', { class: 'danger', onclick: function () { inline(stopNote, ''); order('stop', null).catch(inlineFail(stopNote)); } }, 'Stop every agent'), stopNote),
        stopped);
      list().catch(fail);
      listStops().catch(fail);
      return Promise.resolve(h('div', null, h('h2', { text: 'Grants' }), stops,
        h('p', { class: 'muted', text: 'The gateway does not store grants: each agent presents its own. Paste one to see whether the gateway would accept it, and to revoke it. The console never holds a principal key and cannot issue a grant.' }),
        area, h('div', { class: 'row' }, h('button', { class: 'primary', onclick: function () { inspect().catch(fail); } }, 'Inspect')), out, revoked));
    },

    Receipts: function () {
      return api('GET', '/api/receipts?limit=100').then(function (r) {
        var detail = h('div');
        var filter = h('select', { 'aria-label': 'Filter by status' }, h('option', { value: '' }, 'all'), h('option', { value: 'executed' }, 'executed'), h('option', { value: 'denied' }, 'denied'), h('option', { value: 'withheld' }, 'withheld'), h('option', { value: 'failed' }, 'failed'));
        var body = h('table');
        function draw() {
          clear(body);
          body.appendChild(h('tr', null, h('th', { text: 'receipt' }), h('th', { text: 'time' }), h('th', { text: 'agent' }), h('th', { text: 'tool' }), h('th', { text: 'decision' }), h('th', { text: 'outcome' }), h('th', { text: 'verifies' })));
          r.receipts.filter(function (x) { return !filter.value || x.status === filter.value; }).forEach(function (x) {
            body.appendChild(h('tr', { class: 'click', onclick: function (ev) { open(x.id, ev.currentTarget.querySelector('button')); } },
              h('td', null, h('button', { type: 'button', class: 'link', 'data-id': x.id, title: x.id, text: short(x.id) })),
              h('td', null, when(x.timestamp)), h('td', { text: x.agent || '-' }), h('td', { text: x.tool || '-' }),
              h('td', { class: x.decision === 'deny' ? 'bad' : '', text: x.decision ? x.decision + (x.enforced ? '' : ' (not enforced)') : '-' }),
              h('td', { text: x.status ? x.status + (x.reason ? ': ' + x.reason : '') : '-' }),
              h('td', { class: x.verified ? 'ok' : 'bad', text: x.verified ? 'yes' : 'NO: ' + (x.failing || []).join(', ') })));
          });
        }
        function close(id) {
          clear(detail);
          var row = body.querySelector('button[data-id="' + id + '"]');
          (row || filter).focus();
        }
        function open(id, opener) {
          api('GET', '/api/receipts/' + encodeURIComponent(id)).then(function (d) {
            var s = d.summary || {};
            var st = d.statement || {};
            var title = h('h3', { tabindex: '-1', text: 'Receipt ' + id });
            var args = st.request && st.request.argsDigest;
            var res = st.execution && st.execution.resultDigest;
            var rows = [['tool', s.tool], ['decision', s.decision ? s.decision + (s.enforced ? '' : ' (not enforced)') : null],
              ['status', s.status ? s.status + (s.reason ? ': ' + s.reason : '') : null], ['time', when(s.timestamp)], ['agent', s.agent], ['principal', s.principal],
              ['grant', st.delegation ? 'a signed grant was presented' : 'none'], ['arguments digest', args ? digest(args) : null], ['result digest', res ? digest(res) : null],
              ['verifies', h('span', { class: s.verified ? 'ok' : 'bad', text: s.verified ? 'yes' : 'NO: ' + (s.failing || []).join(', ') })]];
            clear(detail).appendChild(h('div', { class: 'card detail' }, title, kv(rows),
              h('details', null, h('summary', { text: 'Raw JSON' }), h('pre', { text: JSON.stringify(d.statement, null, 2) })),
              h('div', { class: 'row' }, h('button', { type: 'button', class: 'secondary', onclick: function () { close(id); } }, 'Close'))));
            title.focus();
          }).catch(fail);
        }
        filter.addEventListener('change', draw);
        draw();
        return h('div', null, h('h2', { text: 'Receipts' }),
          h('p', { class: 'muted', text: r.total + ' receipts on disk, the newest ' + r.receipts.length + ' shown. Each is verified against the gateway key, the trusted principals, and the local log.' }),
          r.problems.length ? h('div', { class: 'banner bad' }, r.problems.join('. ')) : null,
          h('div', { class: 'row' }, h('label', null, 'Outcome ', filter)), h('div', { class: 'card scroll' }, body), detail);
      });
    },

    Approvals: function () {
      return api('GET', '/api/approvals').then(function (a) {
        var title = h('h2', { text: 'Approvals' });
        if (!a.configured) return h('div', null, title, h('p', { class: 'muted', text: 'Approval requests are off. With approvals.requests.dir in the gateway config, a protected call that arrives with no approval leaves a request here for a person to read and sign.' }));
        var detail = h('div');
        var pending = a.requests.filter(function (r) { return r.status === 'pending'; });
        var t = h('table', null, h('tr', null, h('th', { text: 'asked' }), h('th', { text: 'agent' }), h('th', { text: 'tool' }), h('th', { text: 'for' }), h('th', { text: 'status' }), h('th', { text: '' })));
        a.requests.forEach(function (r) {
          var st = r.status === 'pending' && r.requiredApprovers === 2 ? 'pending, ' + r.signedBy.length + ' of 2 signed' : r.status;
          t.appendChild(h('tr', null, h('td', null, when(r.createdAt)), h('td', { text: r.agent }), h('td', null, h('code', { text: r.tool })), h('td', { text: r.principal }),
            h('td', null, h('span', { class: 'pill', text: st }), r.channel ? h('span', { class: 'pill', text: (r.channel.mode === 'answer' ? 'answer in ' : 'asked in ') + ({ slack: 'Slack', jira: 'Jira', servicenow: 'ServiceNow' })[r.channel.via] }) : ''), h('td', null, h('button', { type: 'button', class: 'link', onclick: function () { open(r); } }, r.status === 'pending' ? 'Review' : 'View'))));
        });
        function open(r) {
          var head = h('h3', { tabindex: '-1', text: (r.status === 'pending' ? 'Review ' : 'Request ') + r.requestId });
          var rows = [['agent', r.agent], ['tool', h('code', { text: r.tool })], ['principal', r.principal], ['asked', when(r.createdAt)], ['refused call', h('code', { text: r.receiptId })],
            ['approvers needed', String(r.requiredApprovers)], ['signed by', r.signedBy.length ? r.signedBy.map(short).join(', ') : 'nobody yet'], ['status', r.status + (r.reason ? ': ' + r.reason : '')]];
          var card = h('div', { class: 'card detail' }, head, kv(rows), h('p', { text: 'The exact arguments. An approval covers these and nothing else: a changed value is a new request.' }),
            h('pre', { class: 'args', text: JSON.stringify(r.arguments, null, 2) }));
          if (r.status === 'pending') {
            var choices = [[300, '5 minutes'], [600, '10 minutes'], [900, '15 minutes'], [1800, '30 minutes'], [3600, '1 hour']].filter(function (c) { return c[0] <= a.maxLifetimeSeconds; });
            if (!choices.length) choices = [[a.maxLifetimeSeconds, a.maxLifetimeSeconds + ' seconds']];
            var expires = h('select', { 'aria-label': 'Valid for' });
            choices.forEach(function (c, i) { expires.appendChild(h('option', { value: String(c[0]), selected: i === Math.min(1, choices.length - 1) }, c[1])); });
            var file = h('input', { type: 'file', accept: '.key,.pem', 'aria-label': 'Approver key file' });
            var reason = h('input', { type: 'text', 'aria-label': 'Reason for denying', placeholder: 'Reason (optional)', maxlength: '1000' });
            var status = h('span', { role: 'status', class: 'inline' });
            var note = function (text, bad) { status.textContent = text; status.className = bad ? 'bad inline' : 'inline'; };
            var approve = function () {
              var f = file.files && file.files[0];
              if (!f) return note('Choose your approver key file first. It is read in this browser to sign, and never sent.', true);
              if (!window.crypto || !crypto.subtle) return note('This page cannot sign: the browser only offers signing on https or on localhost.', true);
              note('Signing…');
              var prepared;
              api('POST', '/api/approvals/prepare', { requestId: r.requestId, expiresInSeconds: Number(expires.value) })
                .then(function (p) { prepared = p; return signWith(f, p.pae); })
                .then(function (s) { return api('POST', '/api/approvals/sign', { requestId: r.requestId, payload: prepared.payload, keyid: s.keyid, sig: s.sig }); })
                .then(function (res) { file.value = ''; show('Approvals'); say(res.note); })
                .catch(function (e) { note(e.message || String(e), true); });
            };
            var deny = function () {
              ask('Deny this request?', ['The gateway will keep refusing this exact call, and tell the agent so, until the request is deleted.'], 'Deny', true).then(function (yes) {
                if (!yes) return;
                api('POST', '/api/approvals/deny', { requestId: r.requestId, reason: reason.value }).then(function (res) { show('Approvals'); say(res.note); }).catch(fail);
              });
            };
            var answered = !!r.channel && r.channel.mode === 'answer';
            card.appendChild(h('div', { class: 'card' }, h('h3', { text: answered ? 'Answered in ' + ({ slack: 'Slack', jira: 'Jira', servicenow: 'ServiceNow' })[r.channel.via] : r.signedBy.length ? 'Countersign' : 'Approve' }),
              answered ? h('p', { class: 'muted', text: 'The approvers answer in the channel, and the gateway records what it observes there. It takes no signature for this request. You can still deny it here.' }) : h('div', null,
                h('p', { class: 'muted', text: 'Your key is read by this browser to sign the call, and only the signature is sent. The key must be one of the gateway\'s trusted approver keys' + (r.signedBy.length ? ', and not the one that already signed.' : '.') }),
                h('div', { class: 'row' }, h('label', null, 'Key file ', file), h('label', null, 'Valid for ', expires),
                  h('button', { type: 'button', class: 'primary', onclick: approve }, r.signedBy.length ? 'Countersign' : 'Sign and approve'), status)),
              h('div', { class: 'row mt' }, reason, h('button', { type: 'button', class: 'secondary', onclick: deny }, 'Deny'))));
          }
          card.appendChild(h('div', { class: 'row' }, h('button', { type: 'button', class: 'secondary', onclick: function () { clear(detail); } }, 'Close')));
          clear(detail).appendChild(card);
          head.focus();
        }
        var page = h('div', null, title,
          h('p', { class: 'muted', text: pending.length + ' waiting for a person. A protected call that came with no approval waits here; once it is approved, the agent sends the same call again and it goes through once.' }),
          h('div', { class: 'card scroll' }, a.requests.length ? t : h('p', { class: 'muted', text: 'No requests yet.' })), detail);
        // a message in a channel links here by its round
        var round = roundOf(location.hash);
        if (round) {
          var found = a.requests.filter(function (r) { return r.round === round && r.status === 'pending'; })[0];
          if (found) open(found); else detail.appendChild(h('p', { class: 'bad', role: 'alert', text: 'That request is no longer waiting: it was answered, used, or has been asked again.' }));
        }
        return page;
      });
    },

    Audit: function () {
      return api('GET', '/api/audit').then(function (a) {
        var t = h('table', null, h('tr', null, h('th', { text: 'when' }), h('th', { text: 'by' }), h('th', { text: 'action' }), h('th', { text: 'detail' })));
        a.entries.forEach(function (e) {
          var rest = {}; Object.keys(e).forEach(function (k) { if (k !== 'at' && k !== 'by' && k !== 'action') rest[k] = e[k]; });
          t.appendChild(h('tr', null, h('td', null, when(e.at)), h('td', { text: e.by }), h('td', { text: ACTIONS[e.action] || e.action }), h('td', null, pairs(rest))));
        });
        return h('div', null, h('h2', { text: 'Audit trail' }), h('p', { class: 'muted', text: 'Every change made here: who, when, and what.' }), h('div', { class: 'card scroll' }, a.entries.length ? t : h('p', { class: 'muted', text: 'No changes yet.' })));
      });
    }
  };

  // "tab=" keeps the hash from ever matching an element id, so the browser does not scroll to one
  function hashOf(name) { return '#tab=' + name.toLowerCase(); }
  function tabOf(hash) { var base = hash.split('&')[0]; return tabs.filter(function (n) { return hashOf(n) === base; })[0]; }
  function roundOf(hash) { var m = /[#&]round=([0-9a-f]{64})(?:&|$)/.exec(hash); return m ? m[1] : null; }
  function show(name) {
    current = name;
    dirty = false;
    say('');
    Array.prototype.forEach.call(document.querySelectorAll('nav button'), function (b) { if (b.textContent === name) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
    clear(view).appendChild(h('p', { class: 'muted', text: 'Loading…' }));
    renderers[name]().then(function (el) { clear(view).appendChild(el); }).catch(function (e) { clear(view); fail(e); });
  }

  var nav = document.getElementById('nav');
  tabs.forEach(function (n) { nav.appendChild(h('button', { type: 'button', onclick: function () { location.hash = hashOf(n); } }, n)); });
  window.addEventListener('hashchange', function () {
    var name = tabOf(location.hash);
    if (document.getElementById('app').hidden || !name || (name === current && !(name === 'Approvals' && !dirty))) return;
    if (!dirty) return show(name);
    ask('Leave the policy editor?', ['The policy has changes that are not saved. If you leave, they are lost.'], 'Discard the changes', true).then(function (yes) {
      if (yes) show(name); else history.replaceState(null, '', hashOf(current));
    });
  });
  window.addEventListener('beforeunload', function (ev) { if (dirty) { ev.preventDefault(); ev.returnValue = ''; } });
  document.getElementById('signout').addEventListener('click', signOut);
  document.getElementById('theme').addEventListener('click', function () {
    var dark = document.documentElement.getAttribute('data-theme') === 'dark' || (!document.documentElement.getAttribute('data-theme') && window.matchMedia('(prefers-color-scheme: dark)').matches);
    var next = dark ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem(THEME, next); } catch (e) {}
  });
  document.getElementById('login-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    token = document.getElementById('token').value.trim();
    document.getElementById('token').value = '';
    api('GET', '/api/audit').then(function () {
      try { sessionStorage.setItem(KEY, token); } catch (e) {}
      document.getElementById('login').hidden = true;
      document.getElementById('app').hidden = false;
      show(tabOf(location.hash) || current);
    }).catch(function (e) { clear(document.getElementById('login-msg')).appendChild(h('p', { class: 'bad', role: 'alert', text: e.message })); });
  });
  if (token) {
    api('GET', '/api/audit').then(function () { document.getElementById('login').hidden = true; document.getElementById('app').hidden = false; show(tabOf(location.hash) || current); }).catch(function () { signOut(); });
  }
})();
`;

const sha = (s: string) => `'sha256-${createHash("sha256").update(s).digest("base64")}'`;

export const CONSOLE_CSP = `default-src 'none'; style-src ${sha(STYLE)}; script-src ${sha(SCRIPT)}; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;

export const CONSOLE_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>agent-custody console</title>
<style>${STYLE}</style>
</head>
<body>
<section id="login" class="card">
  <h2>agent-custody console</h2>
  <p class="muted">Sign in with the console's token. It is kept for this browser tab only.</p>
  <form id="login-form"><div class="row"><label for="token">Token</label><input id="token" type="password" autocomplete="off" required><button class="primary" type="submit">Sign in</button></div></form>
  <div id="login-msg"></div>
</section>
<div id="app" hidden>
  <header><h1>agent-custody console</h1><nav id="nav" aria-label="Sections"></nav><button id="theme" type="button" class="secondary">Theme</button><button id="signout" type="button" class="secondary">Sign out</button></header>
  <main><div id="msg"></div><div id="view"></div></main>
</div>
<script>${SCRIPT}</script>
</body>
</html>
`;

export { SCRIPT as CONSOLE_SCRIPT };
