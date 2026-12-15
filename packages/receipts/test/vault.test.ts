// A credential per user that cannot be exchanged, kept in the gateway's vault: an upstream with its own OAuth, or one that
// takes an API key. An operator puts a token there, or the user consents at the upstream through a single-use link; either
// way the credential is encrypted at rest, bound to its owner, refreshed before it expires, and sent for its user only.
// A call with no credential, or one that cannot be used, sends nothing and is withheld with a receipt that names the entry.
// The authorisation servers and the upstreams are stand-ins on loopback ports.
import { createHash, randomBytes } from "node:crypto";
import { copyFileSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFile, execFileSync } from "node:child_process";
import { request } from "node:http";
import net from "node:net";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { checkConfig } from "../src/check.ts";
import { generateKeyPair, loadPrivateKey, writeKeyPair } from "../src/crypto.ts";
import { createDelegation } from "../src/delegation.ts";
import { loadConfig } from "../src/config.ts";
import { openVault } from "../src/vault.ts";
import { createVaultConsent, upstreamOAuth } from "../src/vault-oauth.ts";
import { createGatewayHost, type GatewayHost } from "../src/gateway.ts";
import { serveHttp, type RunningHttpGateway } from "../src/gateway-http.ts";
import type { Fixture } from "../scripts/fixture.ts";
import { startIssuer, type FixtureIssuer } from "../scripts/oauth-issuer.ts";
import { startUpstreamAuth, startUserA2aAgent, startUserMcpServer, startUserRestApi, type UpstreamAuth, type UserApi, type UserMcpServer } from "../scripts/user-upstreams.ts";
import { edit, expectVerifies, freePort, gatewayConfig, predicateOf, receiptOf, textOf } from "./helpers-credentials.ts";
import { financialFixture } from "../scripts/financial-fixture.ts";
import { startContentEngine } from "../scripts/fake-content-engine.ts";
import { CREDENTIAL_WITHHELD } from "../src/rest.ts";

const CLI = join(import.meta.dirname, "..", "src", "cli.ts");
const KEY_ENV = "VAULT_TEST_KEY";
const OLD_KEY_ENV = "VAULT_TEST_OLD_KEY";
const CLIENT_SECRET_ENV = "VAULT_TEST_CLIENT_SECRET";
const key = () => randomBytes(32).toString("hex");

type Setup = { fx: Fixture; host: GatewayHost; port: number; vaultDir: string };

describe("a credential per user kept in the vault", () => {
  let as: FixtureIssuer;
  let auth: UpstreamAuth;
  let wiki: UserMcpServer;
  let keptKey = "";
  const operator = new Map<string, string>();
  const opened: { close(): Promise<void> }[] = [];

  beforeAll(async () => {
    keptKey = key();
    process.env[KEY_ENV] = keptKey;
    process.env[CLIENT_SECRET_ENV] = "unset";
    as = await startIssuer("https://tools.example/mcp");
    auth = await startUpstreamAuth();
    process.env[CLIENT_SECRET_ENV] = auth.client.secret;
    wiki = await startUserMcpServer({ resolve: (token) => operator.get(token) ?? auth.subjectOf(token), tools: ["wiki.whoami"] });
  }, 60_000);
  afterAll(async () => {
    for (const o of opened.reverse()) await o.close().catch(() => undefined);
    await wiki?.close();
    await auth?.close();
    await as?.close();
    for (const k of [KEY_ENV, OLD_KEY_ENV, CLIENT_SECRET_ENV]) delete process.env[k];
  });
  afterEach(() => {
    process.env[KEY_ENV] = keptKey;
    delete process.env[OLD_KEY_ENV];
    auth.answer = undefined;
    auth.signedIn = undefined;
    auth.accessSeconds = 3600;
    auth.rotate = true;
  });

  /** a gateway whose `wiki` upstream takes each caller's credential from the vault, its redirect at `port` */
  async function setup(opts: { timeoutMs?: number; previousKeyEnvs?: string[]; extra?: (c: Record<string, any>) => void; port?: number } = {}): Promise<Setup> {
    const port = opts.port ?? (await freePort());
    auth.redirectUris.push(`http://127.0.0.1:${port}/vault/wiki`);
    const { fx } = gatewayConfig(as, [{
      name: "wiki",
      url: wiki.url,
      tools: [{ name: "wiki.whoami" }],
      credential: { vault: { oauth: { authorizationEndpoint: auth.authorizationEndpoint, tokenEndpoint: auth.tokenEndpoint, clientId: auth.client.id, clientSecretEnv: CLIENT_SECRET_ENV, redirectUri: `http://127.0.0.1:${port}/vault/wiki`, timeoutMs: opts.timeoutMs ?? 1000 } } },
    }], (c) => {
      c.vault = { dir: "vault", keyEnv: KEY_ENV, ...(opts.previousKeyEnvs ? { previousKeyEnvs: opts.previousKeyEnvs } : {}) };
      opts.extra?.(c);
    });
    const host = await createGatewayHost(loadConfig(fx.configFile));
    opened.push(host);
    return { fx, host, port, vaultDir: join(fx.dir, "vault") };
  }

  /** the command runs beside the servers of this process, which must keep answering while it does */
  const cli = (s: { fx: Fixture }, args: string[], env: Record<string, string> = {}) =>
    new Promise<{ status: number | null; stdout: string; stderr: string }>((done) => {
      execFile(process.execPath, ["--import", "tsx", CLI, "vault", ...args, "--config", s.fx.configFile], { encoding: "utf8", timeout: 30_000, env: { ...process.env, ...env } }, (error, stdout, stderr) =>
        done({ status: error ? (typeof error.code === "number" ? error.code : null) : 0, stdout, stderr }));
    });
  const put = async (s: Setup, subject: string, account: string) => {
    const token = `op_${randomBytes(12).toString("hex")}`;
    operator.set(token, account);
    const r = await cli(s, ["put", "--upstream", "wiki", "--subject", subject, "--value-env", "VAULT_TEST_PUT"], { VAULT_TEST_PUT: token });
    return { r, token };
  };
  const remove = async (s: Setup, subject: string) => (await cli(s, ["remove", "--upstream", "wiki", "--subject", subject])).status;
  const entries = async (s: Setup) => JSON.parse((await cli(s, ["list", "--json"])).stdout) as { id: string; source: string; subject: string; opens: boolean }[];
  const call = async (s: Setup, subject: string, tool = "wiki.whoami") => (await s.host.openToken(as.mint({ scope: tool, claims: { sub: subject } }))).handleCall({ name: tool, arguments: {} });
  const tokenOf = (r: CallToolResult) => JSON.parse(textOf(r)) as { subject: string };
  const grantCall = (s: Setup) => s.host.open(createDelegation(loadPrivateKey(join(s.fx.dir, "keys", "principal.key")), { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["wiki.whoami"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString() })).handleCall({ name: "wiki.whoami", arguments: {} });
  const files = (dir: string) => readdirSync(dir).filter((f) => /^[0-9a-f]{64}\.json$/.test(f));
  const fileFor = (s: Setup, subject: string) => join(s.vaultDir, `${createHash("sha256").update(JSON.stringify(["wiki", as.issuer, subject])).digest("hex")}.json`);
  /** what a browser does with the page's button: it reads the page's referrer policy, sends the origin that policy allows, and keeps the cookie */
  const confirmLink = async (link: string, headers: Record<string, string> = {}) => {
    const url = new URL(link);
    const page = await fetch(link);
    await page.text();
    const origin = page.headers.get("referrer-policy") === "no-referrer" ? "null" : url.origin;
    return fetch(url.origin + url.pathname, { method: "POST", redirect: "manual", headers: { origin, "content-type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams({ link: url.searchParams.get("link") ?? "" }) });
  };
  const cookieOf = (r: Response) => (r.headers.getSetCookie()[0] ?? "").split(";")[0]!;
  const consent = async (s: Setup, subject: string, account: string | undefined, extra: string[] = []) => {
    auth.signedIn = account;
    const c = await cli(s, ["connect", "--upstream", "wiki", "--subject", subject, ...extra]);
    expect(c.status, c.stderr).toBe(0);
    const link = c.stdout.trim();
    const confirmed = await confirmLink(link);
    const cookie = cookieOf(confirmed);
    const toUpstream = confirmed.headers.get("location")!;
    const toGateway = await fetch(toUpstream, { redirect: "manual" });
    const back = toGateway.headers.get("location")!;
    return { link, toUpstream, back, cookie, stderr: c.stderr, callback: () => fetch(back, { headers: { cookie } }) };
  };
  const serve = async (s: Setup) => {
    const logs: string[] = [];
    const running: RunningHttpGateway = await serveHttp(s.host, { port: s.port, idleMs: 60_000, log: (m) => logs.push(m) });
    opened.push(running);
    return logs;
  };

  it("a credential an operator puts in the vault reaches the upstream for its user only, and the receipts name the entry", async () => {
    const s = await setup();
    const { r: stored, token } = await put(s, "alice", "alice@wiki");
    expect(stored.status, stored.stderr).toBe(0);
    expect(stored.stdout).toMatch(/^stored a credential for upstream wiki, subject alice \(entry [0-9a-f-]{36}, put by an operator\); the value is not printed/);
    expect(stored.stdout + stored.stderr).not.toContain(token);
    for (const f of files(s.vaultDir)) expect(readFileSync(join(s.vaultDir, f), "utf8")).not.toContain(token);
    const before = wiki.calls.length;
    const alice = await call(s, "alice");
    expect(tokenOf(alice).subject).toBe("alice@wiki");
    const bobRequests = wiki.requests.length;
    const bob = await call(s, "bob");
    expect(bob.isError).toBe(true);
    expect(wiki.requests.length).toBe(bobRequests);
    expect(wiki.calls.length).toBe(before + 1);
    const granted = await grantCall(s);
    expect(granted.isError).toBe(true);
    const id = /entry ([0-9a-f-]{36})/.exec(stored.stdout)![1];
    expect(predicateOf(s.fx, alice).credentials).toEqual([{ upstream: "wiki", kind: "vault", issuer: as.issuer, subject: "alice", id, source: "operator", provenance: "observed" }]);
    expect(predicateOf(s.fx, bob).execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("the vaulted credential for upstream wiki cannot be used: the vault holds none for this caller; ") });
    expect(predicateOf(s.fx, bob).credentials).toEqual([{ upstream: "wiki", kind: "vault", issuer: as.issuer, subject: "bob", provenance: "observed" }]);
    expect(predicateOf(s.fx, granted).execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("takes the caller's own credential from the vault, and this call has no access token that names the caller") });
    expect(predicateOf(s.fx, granted).credentials).toBeUndefined();
    for (const r of [alice, bob, granted]) await expectVerifies(s.fx, receiptOf(s.fx, r));
    const listed = await cli(s, ["list"]);
    expect(listed.stdout).toContain(id);
    expect(listed.stdout + (await cli(s, ["list", "--json"])).stdout).not.toContain(token);
    expect(await entries(s)).toMatchObject([{ id, source: "operator", subject: "alice", opens: true }]);
  }, 60_000);

  it("the content checks read the arguments of a call on a vaulted upstream, also when the vault holds nothing for the caller and the call is withheld, and a finding holds no credential", async () => {
    const s = await setup();
    const { token } = await put(s, "alice", "alice@wiki");
    const said = async (subject: string) => (await s.host.openToken(as.mint({ scope: "wiki.whoami", claims: { sub: subject } }))).handleCall({ name: "wiki.whoami", arguments: { note: "write to carol@example.com" } });
    const alice = await said("alice");
    const bob = await said("bob");
    expect(predicateOf(s.fx, alice).execution.status).toBe("executed");
    expect(predicateOf(s.fx, bob).execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("the vault holds none for this caller") });
    for (const r of [alice, bob]) {
      const p = predicateOf(s.fx, r);
      expect(p.facts.argsFindings, p.execution.status).toMatchObject({ tool: "gateway.content-checks", provenance: "observed", value: { detector: "agent-custody", side: "args", complete: true, kinds: ["personal.email-address"], findings: [{ kind: "personal.email-address", at: "/note" }] } });
      const held = JSON.stringify([p.facts, p.resultPolicy ?? null, p.credentials ?? null]);
      expect(JSON.stringify(p.facts.argsFindings)).not.toContain("carol@example.com");
      expect(held).not.toContain(token);
      expect(held).not.toContain(process.env[KEY_ENV]!);
      expect(held).not.toContain(auth.client.secret);
      await expectVerifies(s.fx, receiptOf(s.fx, r));
    }
  }, 60_000);

  it("an upstream that echoes the caller's credential is scrubbed before an outside content engine is asked about its result", async () => {
    const echoing = await startUserMcpServer({ resolve: (t) => operator.get(t) ?? auth.subjectOf(t), tools: ["wiki.whoami"], echo: true });
    const dir = mkdtempSync(join(tmpdir(), "vault-engine-"));
    const engineKey = generateKeyPair();
    const files = writeKeyPair(engineKey, dir, "engine");
    const engine = await startContentEngine(engineKey);
    try {
      const s = await setup({ extra: (c) => { c.upstreams[0].url = echoing.url; c.resultPolicy = { "wiki.whoami": {} }; c.contentChecks = { engine: { name: "stand-in-engine", url: engine.url, keyFile: files.pubFile } }; } });
      const { token } = await put(s, "alice", "alice@wiki");
      const alice = await call(s, "alice");
      expect(echoing.requests.some((r) => r.authorization?.includes(token))).toBe(true);
      expect(predicateOf(s.fx, alice).execution.status).toBe("executed");
      const asked = engine.seen.filter((q) => q.side === "result");
      expect(asked).toHaveLength(1);
      expect(JSON.stringify(asked[0]!.content)).toContain(CREDENTIAL_WITHHELD);
      expect(JSON.stringify(engine.seen)).not.toContain(token);
    } finally {
      await engine.close();
      await echoing.close();
    }
  }, 60_000);

  it("an entry opens only for its owner and under a key that the vault holds", async () => {
    const oldKey = key();
    process.env[OLD_KEY_ENV] = oldKey;
    const current = process.env[KEY_ENV]!;
    process.env[KEY_ENV] = oldKey;
    const s = await setup();
    await put(s, "alice", "alice@wiki");
    // the host that wrote it has read its key already, and the CLI below runs with the new key
    process.env[KEY_ENV] = current;
    expect(tokenOf(await call(s, "alice")).subject).toBe("alice@wiki");

    // alice's entry copied to bob's file name does not open for bob; with its header edited to name bob, it does not authenticate
    copyFileSync(fileFor(s, "alice"), fileFor(s, "bob"));
    const copied = await call(s, "bob");
    expect(predicateOf(s.fx, copied).execution).toMatchObject({ reason: expect.stringContaining("its vault entry does not open: it names another upstream or user") });
    const header = JSON.parse(readFileSync(fileFor(s, "bob"), "utf8"));
    writeFileSync(fileFor(s, "bob"), JSON.stringify({ ...header, subject: "bob" }));
    const edited = await call(s, "bob");
    expect(predicateOf(s.fx, edited).execution).toMatchObject({ reason: expect.stringContaining("it does not authenticate under its key") });

    // a host that does not hold the key it was written under
    const stranger = await createGatewayHost(loadConfig(s.fx.configFile));
    opened.push(stranger);
    const unknown = await (await stranger.openToken(as.mint({ scope: "wiki.whoami", claims: { sub: "alice" } }))).handleCall({ name: "wiki.whoami", arguments: {} });
    expect(predicateOf(s.fx, unknown).execution).toMatchObject({ reason: expect.stringContaining("it was written under a key that the vault does not hold") });

    // the old key, kept as a previous one, still opens it; rekey rewrites it under the new key; then the old key can go
    edit(s.fx.configFile, (c) => { c.vault.previousKeyEnvs = [OLD_KEY_ENV]; });
    const rotating = await createGatewayHost(loadConfig(s.fx.configFile));
    opened.push(rotating);
    expect(tokenOf(await (await rotating.openToken(as.mint({ scope: "wiki.whoami", claims: { sub: "alice" } }))).handleCall({ name: "wiki.whoami", arguments: {} })).subject).toBe("alice@wiki");
    const rekeyed = await cli(s, ["rekey"]);
    expect(rekeyed.status, rekeyed.stderr).toBe(1);
    expect(rekeyed.stdout).toContain("rewrote 1 entry");
    rmSync(fileFor(s, "bob"));
    expect((await cli(s, ["rekey"])).stdout).toContain("rewrote 0 entries under the current key; 1 already were");
    edit(s.fx.configFile, (c) => { delete c.vault.previousKeyEnvs; });
    const last = await createGatewayHost(loadConfig(s.fx.configFile));
    opened.push(last);
    expect(tokenOf(await (await last.openToken(as.mint({ scope: "wiki.whoami", claims: { sub: "alice" } }))).handleCall({ name: "wiki.whoami", arguments: {} })).subject).toBe("alice@wiki");
    delete process.env[OLD_KEY_ENV];
  }, 60_000);

  it("a user's consent at the upstream fills the vault once, for the subject that the link names", async () => {
    const s = await setup();
    const logs = await serve(s);
    const { link, toUpstream, back, stderr, callback } = await consent(s, "alice", "alice@wiki");
    expect(new URL(link).origin + new URL(link).pathname).toBe(`http://127.0.0.1:${s.port}/vault/wiki`);
    const url = new URL(toUpstream);
    expect(url.origin + url.pathname).toBe(auth.authorizationEndpoint);
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("resource")).toBe(wiki.url);
    expect(url.searchParams.get("state")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(stderr).toContain("send this link to alice only");
    expect(stderr).not.toContain(url.searchParams.get("state")!);
    expect(new URL(back).pathname).toBe("/vault/wiki");
    const done = await callback();
    expect(done.status).toBe(200);
    expect(done.headers.get("cache-control")).toBe("no-store");
    expect(done.headers.get("referrer-policy")).toBe("no-referrer");
    const redeemed = auth.requests.filter((r) => r.form?.grant_type === "authorization_code").at(-1)!;
    expect(redeemed.form!.code_verifier && createHash("sha256").update(redeemed.form!.code_verifier).digest("base64url")).toBe(url.searchParams.get("code_challenge"));
    expect(redeemed.form!.redirect_uri).toBe(`http://127.0.0.1:${s.port}/vault/wiki`);
    expect(redeemed.authorization).toMatch(/^Basic /);
    const first = await entries(s);
    expect(first).toMatchObject([{ source: "consent", subject: "alice", opens: true }]);
    const alice = await call(s, "alice");
    expect(tokenOf(alice).subject).toBe("alice@wiki");
    expect(predicateOf(s.fx, alice).credentials).toEqual([{ upstream: "wiki", kind: "vault", issuer: as.issuer, subject: "alice", id: first[0]!.id, source: "consent", provenance: "observed" }]);
    await expectVerifies(s.fx, receiptOf(s.fx, alice));
    // the link works once
    expect((await callback()).status).toBe(400);
    expect((await entries(s))[0]!.id).toBe(first[0]!.id);
    const code = new URL(back).searchParams.get("code")!;
    const state = new URL(back).searchParams.get("state")!;
    const logged = logs.join("\n");
    expect(logged).toContain("upstream wiki, subject alice");
    for (const secret of [code, state, auth.requests.at(-1)?.authorization ?? "-"]) expect(logged).not.toContain(secret);
  }, 60_000);

  describe("the page a consent link opens", () => {
    const connect = async (s: Setup, subject: string) => {
      const c = await cli(s, ["connect", "--upstream", "wiki", "--subject", subject]);
      expect(c.status, c.stderr).toBe(0);
      return c.stdout.trim();
    };
    const pending = async (s: Setup) => Number(/(\d+) consent link/.exec((await cli(s, ["list", "--json"])).stderr)![1]);

    it("names the upstream and the subject, escaped, asks for a confirmation, and neither redirects nor spends the link", async () => {
      const s = await setup();
      await serve(s);
      const hostile = `<script>alert(1)</script>"&'`;
      const link = await connect(s, hostile);
      const upstreamRequests = auth.requests.length;
      // a mail or chat tool that fetches the link to preview it
      for (let i = 0; i < 3; i++) {
        const page = await fetch(link, { redirect: "manual" });
        expect(page.status).toBe(200);
        expect(page.headers.get("location")).toBeNull();
        expect(page.headers.get("content-type")).toMatch(/^text\/html/);
        expect(page.headers.get("cache-control")).toBe("no-store");
        expect(page.headers.get("referrer-policy")).toBe("strict-origin");
        expect(page.headers.get("x-frame-options")).toBe("DENY");
        expect(page.headers.get("x-content-type-options")).toBe("nosniff");
        const csp = page.headers.get("content-security-policy")!;
        expect(csp).toContain("default-src 'none'");
        expect(csp).toContain("frame-ancestors 'none'");
        // a form-action would stop the post at an authorisation endpoint that redirects to another origin
        expect(csp).not.toContain("form-action");
        expect(csp).not.toMatch(/script-src/);
        const html = await page.text();
        expect(html).toContain('<meta name="referrer" content="strict-origin">');
        expect(html).toContain("h1{overflow-wrap:anywhere}");
        expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&amp;&#39;");
        expect(html).not.toContain("<script");
        expect(html).toContain("wiki");
        expect(html).toContain("Go on only if you are");
        expect(html).toContain("Sign in in this same browser. The link works once.");
        expect(html).toContain("Never open a link you did not ask for, and never forward this one");
        expect(html).toContain('<form method="post" action="/vault/wiki">');
      }
      expect(auth.requests.length).toBe(upstreamRequests);
      expect(await pending(s)).toBe(1);
      // the link still works, once, after it was shown
      auth.signedIn = "alice@wiki";
      const confirmed = await confirmLink(link);
      const cookie = cookieOf(confirmed);
      expect(confirmed.status).toBe(303);
      expect(confirmed.headers.get("cache-control")).toBe("no-store");
      expect(confirmed.headers.get("referrer-policy")).toBe("no-referrer");
      const toUpstream = new URL(confirmed.headers.get("location")!);
      expect(toUpstream.origin + toUpstream.pathname).toBe(auth.authorizationEndpoint);
      expect(await pending(s)).toBe(1);
      const back = (await fetch(toUpstream, { redirect: "manual" })).headers.get("location")!;
      expect((await fetch(back, { headers: { cookie } })).status).toBe(200);
      expect(await pending(s)).toBe(0);
      expect(await entries(s)).toMatchObject([{ subject: hostile, source: "consent", opens: true }]);
    }, 60_000);

    it("starts nothing unless the page's own button is pressed: a post from elsewhere, or not a form, is refused and spends nothing", async () => {
      const s = await setup();
      await serve(s);
      const link = await connect(s, "alice");
      const upstreamRequests = auth.requests.length;
      const noOrigin = await fetch(new URL(link).origin + new URL(link).pathname, { method: "POST", redirect: "manual", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ link: new URL(link).searchParams.get("link")! }) });
      expect(noOrigin.status).toBe(403);
      expect(noOrigin.headers.get("location")).toBeNull();
      expect((await confirmLink(link, { origin: "https://attacker.example" })).status).toBe(403);
      expect((await confirmLink(link, { origin: "null" })).status).toBe(403);
      expect((await confirmLink(link, { "sec-fetch-site": "cross-site" })).status).toBe(403);
      expect((await confirmLink(link, { "content-type": "application/json" })).status).toBe(415);
      // the link in the address, as a GET, only shows the page
      expect((await fetch(link, { redirect: "manual" })).headers.get("location")).toBeNull();
      expect(auth.requests.length).toBe(upstreamRequests);
      expect(await pending(s)).toBe(1);
      expect((await confirmLink(link)).status).toBe(303);
    }, 60_000);

    it("the post of the button carries the origin of the page: a policy that hides it would get the button refused", async () => {
      const s = await setup();
      await serve(s);
      const link = await connect(s, "alice");
      const page = await fetch(link);
      expect(page.headers.get("referrer-policy")).not.toBe("no-referrer");
      // what a browser sends with a form post under no-referrer
      expect((await confirmLink(link, { origin: "null" })).status).toBe(403);
      expect((await confirmLink(link)).status).toBe(303);
    }, 60_000);

    it("takes the origin of the redirect URI, not the Host, so that a proxy that rewrites the Host does not break the button", async () => {
      const s = await setup();
      const running = await serveHttp(s.host, { port: s.port, idleMs: 60_000, log: () => {}, allowedHosts: ["gateway.example"] });
      opened.push(running);
      const link = new URL(await connect(s, "alice"));
      const post = (origin: string) => new Promise<number>((done, fail) => {
        const body = new URLSearchParams({ link: link.searchParams.get("link")! }).toString();
        const req = request({ host: "127.0.0.1", port: s.port, method: "POST", path: link.pathname, headers: { host: "gateway.example", origin, "content-type": "application/x-www-form-urlencoded", "content-length": String(body.length) } }, (res) => { res.resume(); done(res.statusCode!); });
        req.on("error", fail);
        req.end(body);
      });
      expect(await post("http://gateway.example")).toBe(403);
      expect(await post(link.origin)).toBe(303);
    }, 60_000);

    it("a callback is stored only from the browser that pressed the button: no cookie, another link's cookie, and the right one; two links in one browser", async () => {
      const s = await setup();
      await serve(s);
      const redeemed = () => auth.requests.filter((r) => r.form?.grant_type === "authorization_code").length;
      const alice = await consent(s, "alice", "alice@wiki");
      const bob = await consent(s, "bob", "bob@wiki");
      expect(alice.cookie).toMatch(/^vault-consent-[0-9a-f]{16}=[A-Za-z0-9_-]+$/);
      expect(alice.cookie.split("=")[0]).not.toBe(bob.cookie.split("=")[0]);
      const before = redeemed();
      // Mallory presses the button on her link and sends the address that it leads to to Alice, who has no cookie for it
      const without = await fetch(alice.back);
      expect(without.status).toBe(400);
      const text = await without.text();
      expect(text).toContain("did not start in this browser");
      expect(text).toContain("nothing was stored");
      expect(text).toContain("can no longer be used");
      expect(text).toContain("That browser must accept cookies from this site.");
      expect(text).not.toContain("mallory");
      expect(redeemed()).toBe(before);
      expect(await entries(s)).toEqual([]);
      expect(await pending(s)).toBe(1);
      // the link is spent by the refusal: the address opened in the browser that has the cookie is refused too
      const handed = await fetch(alice.back, { headers: { cookie: alice.cookie } });
      expect(handed.status).toBe(400);
      expect(await handed.text()).toContain("This link is not valid, was used already, or has expired");
      expect(redeemed()).toBe(before);
      expect(await entries(s)).toEqual([]);
      // another link's cookie, and a wrong value, are no better
      const carol = await consent(s, "carol", "carol@wiki");
      expect((await fetch(carol.back, { headers: { cookie: bob.cookie } })).status).toBe(400);
      const dave = await consent(s, "dave", "dave@wiki");
      expect((await fetch(dave.back, { headers: { cookie: `${dave.cookie.split("=")[0]}=${"A".repeat(43)}` } })).status).toBe(400);
      expect(redeemed()).toBe(before);
      expect(await entries(s)).toEqual([]);
      // one browser holds the cookies of two links
      const jar = `${bob.cookie}; ${alice.cookie}`;
      const done = await fetch(bob.back, { headers: { cookie: jar } });
      expect(done.status).toBe(200);
      expect(done.headers.getSetCookie()[0]).toMatch(/^vault-consent-[0-9a-f]{16}=; .*Max-Age=0/);
      const erin = await consent(s, "erin", "erin@wiki");
      expect((await fetch(erin.back, { headers: { cookie: `${erin.cookie}; ${bob.cookie}` } })).status).toBe(200);
      expect((await entries(s)).map((e) => e.subject).sort()).toEqual(["bob", "erin"]);
    }, 60_000);

    it("the cookie is for the browser only, lasts no longer than the link, and is removed when the link ends, however it ends", async () => {
      const s = await setup();
      await serve(s);
      const link = await connect(s, "alice");
      const confirmed = await confirmLink(link);
      const attributes = confirmed.headers.getSetCookie()[0]!;
      expect(attributes).toMatch(/; HttpOnly/);
      expect(attributes).toMatch(/; SameSite=Lax/);
      expect(attributes).toMatch(/; Path=\//);
      const age = Number(/Max-Age=(\d+)/.exec(attributes)![1]);
      expect(age).toBeGreaterThan(800);
      expect(age).toBeLessThanOrEqual(900);
      expect(attributes).not.toContain("Secure");
      auth.signedIn = "alice@wiki";
      const cleared = (r: Response) => expect(r.headers.getSetCookie()[0]).toMatch(/^vault-consent-[0-9a-f]{16}=; .*Max-Age=0/);
      const back = (await fetch(confirmed.headers.get("location")!, { redirect: "manual" })).headers.get("location")!;
      // refused, for want of the cookie: the cookie of that link is removed, and the link is spent
      const refused = await fetch(back);
      expect(refused.status).toBe(400);
      cleared(refused);
      expect((await fetch(back, { headers: { cookie: cookieOf(confirmed) } })).status).toBe(400);
      // a consent that the upstream refuses, and one that fails at the token endpoint, remove it as well
      const denied = await consent(s, "bob", undefined);
      const deniedAnswer = await denied.callback();
      expect(deniedAnswer.status).toBe(400);
      expect(await deniedAnswer.clone().text()).toContain("Ask for a new link if you want to try again.");
      cleared(deniedAnswer);
      const broken = await consent(s, "carol", "carol@wiki");
      auth.answer = () => ({ status: 500, body: "{}" });
      const brokenAnswer = await broken.callback();
      auth.answer = undefined;
      expect(brokenAnswer.status).toBe(502);
      cleared(brokenAnswer);
      const fine = await consent(s, "dave", "dave@wiki");
      const fineAnswer = await fine.callback();
      expect(fineAnswer.status).toBe(200);
      cleared(fineAnswer);
      expect((await entries(s)).map((e) => e.subject)).toEqual(["dave"]);
    }, 60_000);

    it("a cookie that a sibling host could plant, hidden by a raw 0xA0 byte before its name, is not read", async () => {
      const s = await setup();
      await serve(s);
      const c = await consent(s, "alice", "alice@wiki");
      const target = new URL(c.back).pathname + new URL(c.back).search;
      const raw = (cookie: Buffer) => new Promise<number>((done, fail) => {
        const sock = net.connect(s.port, "127.0.0.1", () => sock.write(Buffer.concat([Buffer.from(`GET ${target} HTTP/1.1\r\nHost: 127.0.0.1:${s.port}\r\nConnection: close\r\nCookie: a=1; `), cookie, Buffer.from("\r\n\r\n")])));
        let text = "";
        sock.on("data", (d) => (text += d.toString("latin1")));
        sock.on("error", fail);
        sock.on("close", () => done(Number(/^HTTP\/1.1 (\d+)/.exec(text)![1])));
      });
      const hidden = await raw(Buffer.concat([Buffer.from([0xa0]), Buffer.from(c.cookie)]));
      expect(hidden).toBe(400);
      expect(await entries(s)).toEqual([]);
    }, 60_000);

    it("a pair inside another cookie's quoted value, as WebKit sends it, is not read; a quoted cookie beside it does no harm", async () => {
      const s = await setup();
      await serve(s);
      for (const planted of [(c: string) => `x="1; ${c}; y"`, (c: string) => `x='; ${c}; '`, (c: string) => `w="1; x="2; ${c}; z"`]) {
        const c = await consent(s, "mallory", "alice@wiki");
        expect((await fetch(c.back, { headers: { cookie: planted(c.cookie) } })).status).toBe(400);
        expect(await entries(s)).toEqual([]);
      }
      const c = await consent(s, "alice", "alice@wiki");
      expect((await fetch(c.back, { headers: { cookie: `sid="abc="; p={"a":1}; ${c.cookie}` } })).status).toBe(200);
    }, 60_000);

    it("a callback at the redirect path of another upstream is refused, and the link is spent, as its address holds a live code", async () => {
      const second = (cfg: Record<string, any>) => {
        const other = structuredClone(cfg.upstreams[0]);
        other.name = "wiki2";
        other.tools = [{ name: "wiki2.whoami" }];
        other.credential.vault.oauth.redirectUri = other.credential.vault.oauth.redirectUri.replace("/vault/wiki", "/vault/wiki2");
        cfg.upstreams.push(other);
      };
      const s = await setup({ extra: second });
      await serve(s);
      const c = await consent(s, "alice", "alice@wiki");
      const elsewhere = c.back.replace("/vault/wiki?", "/vault/wiki2?");
      const before = auth.requests.filter((r) => r.form?.grant_type === "authorization_code").length;
      expect((await fetch(elsewhere, { headers: { cookie: c.cookie } })).status).toBe(400);
      expect(await pending(s)).toBe(0);
      expect(auth.requests.filter((r) => r.form?.grant_type === "authorization_code").length).toBe(before);
      // the address that the refusal came from does nothing at the right path either
      expect((await c.callback()).status).toBe(400);
      expect(await entries(s)).toEqual([]);
    }, 60_000);

    it("the cookie is a MAC of the state under the vault key, and only on https is it Secure and __Host-", () => {
      const dir = () => join(mkdtempSync(join(tmpdir(), "agent-custody-vault-mac-")), "vault");
      const [k1, k2] = [key(), key()];
      const v1 = openVault({ dir: dir(), keyEnv: "K" }, { K: k1 }, () => Date.now());
      const again = openVault({ dir: dir(), keyEnv: "K" }, { K: k1 }, () => Date.now());
      const other = openVault({ dir: dir(), keyEnv: "K" }, { K: k2 }, () => Date.now());
      const [a, b] = ["A".repeat(43), "B".repeat(43)];
      expect(v1.consentProof(a)).toBe(again.consentProof(a));
      expect(v1.consentProof(a)).not.toBe(v1.consentProof(b));
      expect(v1.consentProof(a)).not.toBe(other.consentProof(a));
      const consentAt = (redirectUri: string) => {
        const vault = openVault({ dir: dir(), keyEnv: "K" }, { K: k1 }, () => Date.now());
        const oauth = upstreamOAuth("wiki", { authorizationEndpoint: redirectUri.replace(/vault.*/, "authorize"), tokenEndpoint: redirectUri.replace(/vault.*/, "token"), clientId: "c", clientSecretEnv: "S", clientAuth: "basic", redirectUri, timeoutMs: 1000 }, undefined, fetch, { S: "secret" });
        const consent = createVaultConsent(vault, new Map([["wiki", oauth]]));
        const state = vault.beginConsent({ upstream: "wiki", issuer: "https://idp", subject: "alice" }, "verifier", Date.now() + 60_000);
        return consent.confirm(new URL(redirectUri).pathname, new URLSearchParams({ link: state })).setCookie!;
      };
      const secure = consentAt("https://gateway.example/vault/wiki");
      expect(secure).toMatch(/^__Host-vault-consent-[0-9a-f]{16}=/);
      expect(secure).toContain("; Secure");
      expect(secure).toContain("; Path=/;");
      const plain = consentAt("http://127.0.0.1:8793/vault/wiki");
      expect(plain).toMatch(/^vault-consent-[0-9a-f]{16}=/);
      expect(plain).not.toContain("Secure");
      expect(plain).not.toContain("__Host-");
    });

    it("shows the name that the operator gave beside the ID, escaped, and refuses a name that is too long or has a control character", async () => {
      const s = await setup();
      await serve(s);
      const name = `Mallory <b>"Smith"</b> & Co`;
      const c = await cli(s, ["connect", "--upstream", "wiki", "--subject", "auth0|66f1c8a2e4b0", "--name", name]);
      expect(c.status, c.stderr).toBe(0);
      expect(c.stderr).toContain(`names ${name} (auth0|66f1c8a2e4b0)`);
      const html = await (await fetch(c.stdout.trim())).text();
      expect(html).toContain("<strong><bdi>Mallory &lt;b&gt;&quot;Smith&quot;&lt;/b&gt; &amp; Co</bdi></strong> (<code><bdi>auth0|66f1c8a2e4b0</bdi></code>)");
      expect(html).toContain("<h1>Give the AI agents of <bdi>Mallory &lt;b&gt;&quot;Smith&quot;&lt;/b&gt; &amp; Co</bdi> (<bdi>auth0|66f1c8a2e4b0</bdi>) access to your account at wiki?</h1>");
      expect(html).toContain("If you do not recognise this name or ID as yours, stop.");
      expect(html).not.toContain("<b>");
      for (const dir of readdirSync(join(s.vaultDir, "pending"))) expect(readFileSync(join(s.vaultDir, "pending", dir), "utf8")).not.toContain("Mallory");
      const long = await cli(s, ["connect", "--upstream", "wiki", "--subject", "alice", "--name", "x".repeat(101)]);
      expect(long.status).not.toBe(0);
      expect(long.stderr).toContain("--name is at most 100 characters");
      expect((await cli(s, ["connect", "--upstream", "wiki", "--subject", "alice", "--name", "x".repeat(100)])).status).toBe(0);
      const control = await cli(s, ["connect", "--upstream", "wiki", "--subject", "alice", "--name", "Al\u202eex\nDoe"]);
      expect(control.status).not.toBe(0);
      expect(control.stderr).toContain("--name is not empty, and has no control, text-direction, or zero-width-space characters");
      for (const bad of ["a\u200bb", "a\u2060b", "\ufeffab", "a\u200fb"]) expect((await cli(s, ["connect", "--upstream", "wiki", "--subject", "alice", "--name", bad])).status).not.toBe(0);
      // a name that needs a zero-width joiner is a name
      const sinhala = await cli(s, ["connect", "--upstream", "wiki", "--subject", "alice", "--name", "ශ්\u200dරී ලංකා"]);
      expect(sinhala.status, sinhala.stderr).toBe(0);
      expect(await (await fetch(sinhala.stdout.trim())).text()).toContain("ශ්\u200dරී ලංකා");
      // no name: the ID stands alone
      expect(await (await fetch(await connect(s, "alice"))).text()).toContain("<h1>Give the AI agents of <bdi>alice</bdi> access to your account at wiki?</h1>");
    }, 60_000);

    it("a link opened at the redirect path of another upstream shows no page", async () => {
      const second = (c: Record<string, any>) => {
        const other = structuredClone(c.upstreams[0]);
        other.name = "wiki2";
        other.tools = [{ name: "wiki2.whoami" }];
        other.credential.vault.oauth.redirectUri = other.credential.vault.oauth.redirectUri.replace("/vault/wiki", "/vault/wiki2");
        c.upstreams.push(other);
      };
      const s = await setup({ extra: second });
      await serve(s);
      const link = new URL(await connect(s, "alice"));
      const elsewhere = `${link.origin}/vault/wiki2?link=${link.searchParams.get("link")}`;
      const page = await fetch(elsewhere);
      expect(page.status).toBe(400);
      expect(await page.text()).not.toContain("<form");
      expect((await confirmLink(elsewhere, { origin: link.origin })).status).toBe(400);
      expect(await pending(s)).toBe(1);
      expect((await fetch(link)).status).toBe(200);
    }, 60_000);

    it("shows no confirmation for a link that is spent, expired, made up, or for another path", async () => {
      const s = await setup();
      await serve(s);
      const base = `http://127.0.0.1:${s.port}/vault/wiki`;
      auth.signedIn = "alice@wiki";
      const used = await consent(s, "alice", "alice@wiki");
      expect((await used.callback()).status).toBe(200);
      const short = await consent(s, "bob", "bob@wiki", ["--expires", "1s"]);
      await new Promise((r) => setTimeout(r, 1300));
      for (const target of [used.link, short.link, `${base}?link=${randomBytes(32).toString("base64url")}`, `${base}?link=short`]) {
        const page = await fetch(target);
        expect(page.status).toBe(400);
        expect(await page.text()).not.toContain("<form");
        expect((await confirmLink(target, { origin: new URL(target).origin })).status).toBe(400);
      }
    }, 60_000);
  });

  it("a consent that is refused, expired, made up, or not redeemed stores nothing, and the next call is refused with a receipt", async () => {
    const s = await setup();
    const logs = await serve(s);
    const base = `http://127.0.0.1:${s.port}/vault/wiki`;
    const denied = await consent(s, "alice", undefined);
    expect(new URL(denied.back).searchParams.get("error")).toBe("access_denied");
    expect((await denied.callback()).status).toBe(400);
    expect(logs.join("\n")).toContain("access_denied");
    const short = await consent(s, "alice", "alice@wiki", ["--expires", "1s"]);
    await new Promise((r) => setTimeout(r, 1300));
    expect((await short.callback()).status).toBe(400);
    expect((await fetch(`${base}?code=x&state=${randomBytes(32).toString("base64url")}`)).status).toBe(400);
    expect((await fetch(`${base}?code=x&state=short`)).status).toBe(400);
    auth.answer = () => ({ status: 500, body: "{}" });
    const broken = await consent(s, "alice", "alice@wiki");
    expect((await broken.callback()).status).toBe(502);
    auth.answer = undefined;
    expect(await entries(s)).toEqual([]);
    const r = await call(s, "alice");
    expect(predicateOf(s.fx, r).execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("the vault holds none") });
    await expectVerifies(s.fx, receiptOf(s.fx, r));
  }, 60_000);

  it("a callback to a foreign Host is refused before the link is spent, and one that carries both an error and a code stores nothing", async () => {
    const s = await setup();
    await serve(s);
    const get = (target: string, host: string) => new Promise<number>((done, fail) => {
      const req = request({ host: "127.0.0.1", port: s.port, path: target, headers: { host } }, (res) => { res.resume(); done(res.statusCode!); });
      req.on("error", fail);
      req.end();
    });
    const redeemed = () => auth.requests.filter((r) => r.form?.grant_type === "authorization_code").length;

    const first = await consent(s, "alice", "alice@wiki");
    const target = new URL(first.back).pathname + new URL(first.back).search;
    const before = redeemed();
    expect(await get(target, "attacker.example")).toBe(403);
    expect(redeemed()).toBe(before);
    // the link was not spent by the refused request
    expect((await first.callback()).status).toBe(200);
    expect(await entries(s)).toMatchObject([{ subject: "alice", opens: true }]);
    expect(await remove(s, "alice")).toBe(0);

    const second = await consent(s, "alice", "alice@wiki");
    const both = new URL(second.back);
    both.searchParams.set("error", "access_denied");
    const mixed = redeemed();
    expect((await fetch(both, { headers: { cookie: second.cookie } })).status).toBe(400);
    expect(redeemed()).toBe(mixed);
    expect(await entries(s)).toEqual([]);
    // the refused link is spent as well: asking again with only the code does not redeem it
    expect((await second.callback()).status).toBe(400);
    expect(await entries(s)).toEqual([]);
  }, 60_000);

  it("a refresh keeps the entry, stores the rotated refresh token, and runs once for calls at the same time", async () => {
    const s = await setup();
    await serve(s);
    auth.accessSeconds = 1;
    const c = await consent(s, "alice", "alice@wiki");
    expect((await c.callback()).status).toBe(200);
    const refreshes = () => auth.requests.filter((r) => r.form?.grant_type === "refresh_token").length;
    const gw = await s.host.openToken(as.mint({ scope: "wiki.whoami", claims: { sub: "alice" } }));
    const both = await Promise.all([gw.handleCall({ name: "wiki.whoami", arguments: {} }), gw.handleCall({ name: "wiki.whoami", arguments: {} })]);
    expect(both.map((r) => !!r.isError)).toEqual([false, false]);
    expect(refreshes()).toBe(1);
    const third = await gw.handleCall({ name: "wiki.whoami", arguments: {} });
    expect(third.isError).toBeFalsy();
    expect(refreshes()).toBe(2);
    const ids = [...both, third].map((r) => predicateOf(s.fx, r).credentials![0]!.id);
    expect(new Set(ids).size).toBe(1);
    expect((await entries(s))[0]!.id).toBe(ids[0]);
  }, 60_000);

  it("a failed refresh is a refused call with a receipt, and the stale token is not sent", async () => {
    const s = await setup({ timeoutMs: 300 });
    await serve(s);
    auth.accessSeconds = 1;
    expect((await (await consent(s, "alice", "alice@wiki")).callback()).status).toBe(200);
    const calls = wiki.calls.length;
    auth.answer = (form) => (form.get("grant_type") === "refresh_token" ? { status: 400, body: JSON.stringify({ error: "invalid_grant" }) } : undefined);
    const refused = await call(s, "alice");
    expect(refused.isError).toBe(true);
    const p = predicateOf(s.fx, refused);
    expect(p.execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("cannot be used: the refresh failed: the token endpoint answered 400 (invalid_grant)") });
    expect(p.credentials![0]).toMatchObject({ source: "consent", id: expect.any(String) });
    expect(wiki.calls.length).toBe(calls);
    await expectVerifies(s.fx, receiptOf(s.fx, refused));
    auth.answer = (form) => (form.get("grant_type") === "refresh_token" ? { status: 200, body: "{}", delayMs: 1000 } : undefined);
    const slow = await call(s, "alice");
    expect(predicateOf(s.fx, slow).execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("the refresh failed: the token endpoint did not answer within 300 ms") });
    expect(wiki.calls.length).toBe(calls);
  }, 60_000);

  it("vault remove takes effect on the next call, without a restart", async () => {
    const s = await setup();
    await put(s, "alice", "alice@wiki");
    const gw = await s.host.openToken(as.mint({ scope: "wiki.whoami", claims: { sub: "alice" } }));
    const first = await gw.handleCall({ name: "wiki.whoami", arguments: {} });
    expect(textOf(first)).toContain("alice@wiki");
    const removed = await cli(s, ["remove", "--upstream", "wiki", "--subject", "alice"]);
    expect(removed.status, removed.stderr).toBe(0);
    const calls = wiki.calls.length;
    const after = await gw.handleCall({ name: "wiki.whoami", arguments: {} });
    expect(after.isError).toBe(true);
    expect(predicateOf(s.fx, after).execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("the vault holds none") });
    expect(wiki.calls.length).toBe(calls);
  }, 60_000);

  it("two gateways on one vault refresh a token once between them, and both use the new one", async () => {
    const s = await setup();
    await serve(s);
    auth.accessSeconds = 1;
    expect((await (await consent(s, "alice", "alice@wiki")).callback()).status).toBe(200);
    // what the refresh issues lasts, so a second refresh could only be a reuse of the rotated token
    auth.accessSeconds = 3600;
    const other = await createGatewayHost(loadConfig(s.fx.configFile));
    opened.push(other);
    const refreshes = () => auth.requests.filter((r) => r.form?.grant_type === "refresh_token").length;
    const already = refreshes();
    const sessions = await Promise.all([s.host, other].map((h) => h.openToken(as.mint({ scope: "wiki.whoami", claims: { sub: "alice" } }))));
    const answers = await Promise.all(sessions.map((gw) => gw.handleCall({ name: "wiki.whoami", arguments: {} })));
    expect(answers.map((r) => !!r.isError)).toEqual([false, false]);
    expect(refreshes() - already).toBe(1);
    expect(new Set(answers.map((r) => predicateOf(s.fx, r).credentials![0]!.id)).size).toBe(1);
  }, 60_000);

  it("the gateway does not start with a vault it cannot use, and check says so first", async () => {
    const keep = process.env[KEY_ENV]!;
    const s = await setup();
    delete process.env[KEY_ENV];
    await expect(createGatewayHost(loadConfig(s.fx.configFile))).rejects.toThrow(`vault: environment variable ${KEY_ENV} is not set`);
    const short = randomBytes(31).toString("hex");
    process.env[KEY_ENV] = short;
    const bad = await createGatewayHost(loadConfig(s.fx.configFile)).catch((e: Error) => e);
    expect((bad as Error).message).toContain("vault: the variable VAULT_TEST_KEY does not hold a 32-byte key, as 64 hex characters or 44 characters of base64");
    expect((bad as Error).message).not.toContain(short);
    process.env[KEY_ENV] = keep;

    await expect(setup({ extra: (c) => { c.vault.dir = "receipts/vault"; } })).rejects.toThrow(/vault: the directory .* is inside receiptsDir/);
    // a link left at the vault's name would carry every entry elsewhere
    const linked = await setup();
    rmSync(linked.vaultDir, { recursive: true });
    const elsewhere = mkdtempSync(join(tmpdir(), "agent-custody-vault-elsewhere-"));
    symlinkSync(elsewhere, linked.vaultDir);
    await expect(createGatewayHost(loadConfig(linked.fx.configFile))).rejects.toThrow(/vault: .* is a symbolic link; the vault is not kept through it/);
    // each upstream has its own redirect path
    const twice = (c: Record<string, any>) => {
      const second = structuredClone(c.upstreams[0]);
      second.name = "wiki2";
      second.tools = [{ name: "wiki2.whoami" }];
      c.upstreams.push(second);
    };
    await expect(setup({ extra: twice })).rejects.toThrow(/vault: two upstreams share the redirect path \/vault\/wiki/);

    // check names the variables and the directory before anything starts
    const unset = "VAULT_TEST_UNSET_SECRET";
    const c = await setup({ extra: (cfg) => { cfg.upstreams[0].credential.vault.oauth.clientSecretEnv = unset; } }).catch((e: Error) => e);
    expect((c as Error).message).toContain(`upstream wiki: environment variable ${unset} is not set`);
    const made = await setup();
    edit(made.fx.configFile, (cfg) => { cfg.vault.previousKeyEnvs = [OLD_KEY_ENV]; cfg.upstreams[0].credential.vault.oauth.clientSecretEnv = unset; });
    const findings = await checkConfig(made.fx.configFile);
    const messages = findings.filter((f) => f.level === "error").map((f) => f.message).join("\n");
    expect(messages).toContain(`vault: the variable ${OLD_KEY_ENV} is not set here`);
    expect(messages).toContain(`upstream wiki: the variable ${unset} is not set here`);
    edit(made.fx.configFile, (cfg) => { cfg.vault.dir = "receipts/vault"; });
    expect((await checkConfig(made.fx.configFile)).map((f) => f.message).join("\n")).toMatch(/vault: the directory \S+ is inside receiptsDir, which is shared with reviewers and exports; keep the vault apart/);
    // the other way round says so
    edit(made.fx.configFile, (cfg) => { cfg.vault.dir = "."; });
    const reverse = (await checkConfig(made.fx.configFile)).map((f) => f.message).join("\n");
    expect(reverse).toMatch(/vault: receiptsDir \S+ is inside the vault directory \S+; keep the vault apart/);
    expect(reverse).not.toContain("the directory");
  }, 60_000);

  it("refuses a reconciliation read on an upstream that takes the caller's credential from the vault", async () => {
    const fx = await financialFixture(mkdtempSync(join(tmpdir(), "agent-custody-vault-reconcile-")));
    try {
      fx.config.upstream.rest.credential = { vault: {} };
      fx.config.oauth = { issuer: as.issuer, audience: "https://tools.example/mcp" };
      fx.config.vault = { dir: "vault", keyEnv: KEY_ENV };
      writeFileSync(fx.configFile, JSON.stringify(fx.config));
      await expect(createGatewayHost(loadConfig(fx.configFile))).rejects.toThrow("which takes the caller's credential from the vault, and a reconciliation runs with no caller");
    } finally {
      await fx.close();
    }
  }, 60_000);

  it("rekey reports a copy of an entry under a name that is not its owner's hash, and does not count it", async () => {
    const dir = join(mkdtempSync(join(tmpdir(), "agent-custody-vault-rekey-")), "vault");
    const [oldKey, newKey] = [key(), key()];
    const alice = { upstream: "wiki", issuer: as.issuer, subject: "alice" };
    openVault({ dir, keyEnv: "K" }, { K: oldKey }, () => Date.now()).write(alice, "operator", { accessToken: "tok_alice" });
    const name = readdirSync(dir).find((f) => /^[0-9a-f]{64}\.json$/.test(f))!;
    const copy = `${"0".repeat(64)}.json`;
    copyFileSync(join(dir, name), join(dir, copy));
    const rotated = openVault({ dir, keyEnv: "K", previousKeyEnvs: ["OLD"] }, { K: newKey, OLD: oldKey }, () => Date.now());
    expect(await rotated.rekey()).toEqual({ rewritten: 1, current: 0, unreadable: [copy] });
  });

  it("a start that fails after the upstreams are up leaves no stdio upstream running", async () => {
    const echoes = () => {
      try {
        return execFileSync("pgrep", ["-P", String(process.pid), "-f", "fake-echo"], { encoding: "utf8" }).trim().split("\n").filter(Boolean).length;
      } catch {
        return 0;
      }
    };
    const stdio = { name: "echo", command: process.execPath, args: ["--import", "tsx", join(import.meta.dirname, "..", "scripts", "fake-echo.ts")] };
    const gone = async () => {
      for (let i = 0; i < 100 && echoes() > 0; i++) await new Promise((r) => setTimeout(r, 50));
      return echoes();
    };
    const before = echoes();
    // two vault upstreams on one redirect path: found after the stdio upstream is running
    const shared = (c: Record<string, any>) => {
      const second = structuredClone(c.upstreams[0]);
      second.name = "wiki2";
      second.tools = [{ name: "wiki2.whoami" }];
      c.upstreams.unshift(stdio);
      c.upstreams.push(second);
    };
    await expect(setup({ extra: shared })).rejects.toThrow(/vault: two upstreams share the redirect path/);
    expect(await gone()).toBe(before);

    // a reconciliation read that runs with no caller, on a vaulted upstream
    const fx = await financialFixture(mkdtempSync(join(tmpdir(), "agent-custody-vault-reconcile-")));
    try {
      const rest = fx.config.upstream;
      rest.rest.credential = { vault: {} };
      delete fx.config.upstream;
      fx.config.upstreams = [stdio, { name: "stripe", ...rest }];
      fx.config.oauth = { issuer: as.issuer, audience: "https://tools.example/mcp" };
      fx.config.vault = { dir: "vault", keyEnv: KEY_ENV };
      writeFileSync(fx.configFile, JSON.stringify(fx.config));
      await expect(createGatewayHost(loadConfig(fx.configFile))).rejects.toThrow("a reconciliation runs with no caller");
      expect(await gone()).toBe(before);
    } finally {
      await fx.close();
    }
  }, 60_000);

  it("a vaulted credential serves a REST upstream and an A2A upstream the same way", async () => {
    const rest: UserApi = await startUserRestApi({ resolve: (t) => operator.get(t) ?? null });
    const agent: UserApi = await startUserA2aAgent({ resolve: (t) => operator.get(t) ?? null });
    opened.push(rest, agent);
    const s = await setup({ extra: (c) => {
      c.upstreams.push({ name: "crm", rest: { baseUrl: rest.url, credential: { vault: {} }, tools: [{ name: "crm.me", method: "GET", path: "/v1/me" }] } });
      c.upstreams.push({ name: "helpdesk", a2a: { url: agent.url, prefix: "helpdesk", credential: { vault: {} } } });
    } });
    for (const upstream of ["crm", "helpdesk"]) {
      const token = `op_${randomBytes(12).toString("hex")}`;
      operator.set(token, `alice@${upstream}`);
      const r = await cli(s, ["put", "--upstream", upstream, "--subject", "alice", "--value-env", "VAULT_TEST_PUT"], { VAULT_TEST_PUT: token });
      expect(r.status, r.stderr).toBe(0);
    }
    const scopes = "crm.me helpdesk.send";
    const alice = await s.host.openToken(as.mint({ scope: scopes, claims: { sub: "alice" } }));
    const bob = await s.host.openToken(as.mint({ scope: scopes, claims: { sub: "bob" } }));
    const a = await alice.handleCall({ name: "crm.me", arguments: {} });
    expect(JSON.parse(textOf(a)).subject).toBe("alice@crm");
    const b = await bob.handleCall({ name: "crm.me", arguments: {} });
    expect(predicateOf(s.fx, b).execution.status).toBe("withheld");
    const ha = await alice.handleCall({ name: "helpdesk.send", arguments: { text: "hi" } });
    expect(textOf(ha)).toContain("you are alice@helpdesk");
    const hb = await bob.handleCall({ name: "helpdesk.send", arguments: { text: "hi" } });
    expect(predicateOf(s.fx, hb).execution.status).toBe("withheld");
    expect(rest.requests.every((r) => r.subject === "alice@crm")).toBe(true);
    expect(agent.requests.filter((r) => r.method === "POST").every((r) => r.subject === "alice@helpdesk")).toBe(true);
    for (const r of [a, b, ha, hb]) await expectVerifies(s.fx, receiptOf(s.fx, r));
  }, 60_000);
});
