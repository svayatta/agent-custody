// The WordPress plugin's door is PHP (deploy/door/wordpress). Its receipts must be door receipts that `verifyBundle`
// accepts, its presets must decide as Cedar decides their policy text, and it must refuse a log answer that does not
// check. The PHP runs through deploy/door/wordpress/harness.php with canned HTTP answers, so nothing here uses the
// network or WordPress. A machine without `php` and its sodium extension skips the suite, visibly.
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalize, digestOf, dsseSign, generateKeyPair, publicKeyFromPem, sha256Hex, type Envelope } from "../src/crypto.ts";
import { fileLog } from "../src/log-sink.ts";
import { evaluate } from "../src/policy.ts";
import { TREEHEAD_TYPE, type ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";

const harness = resolve(import.meta.dirname, "..", "..", "..", "deploy", "door", "wordpress", "harness.php");
// the door signs with sodium, which WordPress supplies where PHP has none
const hasPhp = spawnSync("php", ["-r", "exit(function_exists('sodium_crypto_sign_keypair') ? 0 : 1);"]).status === 0;

// A call with `wordpress` runs a hook of the plugin file in the harness's stand-in for WordPress.
interface Call { fn: string; args: unknown[]; http?: { status: number; body: string } | { error: string }; wordpress?: Record<string, unknown> }
interface Row { status: string; decision: string; bundle: string }
type Transients = Record<string, { value: Record<string, [number, number]>; expires: number }>;
interface Answer { result?: unknown; error?: string; died?: { status: number; message: string } | null; rows?: Record<string, Row>; transients?: Transients; requests: { method: string; url: string; headers?: Record<string, string>; body?: string; timeout?: number }[] }
function php(calls: Call[]): Answer[] {
  const run = spawnSync("php", [harness], { input: JSON.stringify(calls), encoding: "utf8" });
  if (run.status !== 0) throw new Error(`php exited with ${run.status}: ${run.stderr}${run.stdout}`);
  return JSON.parse(run.stdout) as Answer[];
}
const one = <T>(fn: string, args: unknown[], http?: Call["http"]): T => {
  const [a] = php([{ fn, args, ...(http ? { http } : {}) }]);
  if (a!.error !== undefined) throw new Error(a!.error);
  return a!.result as T;
};

const headers = { "user-agent": "Mozilla/5.0 (test) é", "content-type": "application/x-www-form-urlencoded", host: "shop.example", cookie: "not recorded" };
const passed = { provider: "turnstile", outcome: "passed" };
const arrivalOf = (challenge: unknown, extra: Record<string, string> = {}) => one<Record<string, unknown>>("arrival", [{ ...headers, ...extra }, "203.0.113.7", "POST", "/wp-comments-post.php", "comment", challenge]);

describe.skipIf(!hasPhp)("the WordPress door (PHP)", () => {
  const logKey = generateKeyPair();
  const log = fileLog(join(mkdtempSync(join(tmpdir(), "door-wordpress-")), "log.jsonl"), logKey);
  const logKeys = { [logKey.keyid]: logKey.publicKey.export({ type: "spki", format: "der" }).subarray(12).toString("base64") };
  const logCfg = { url: "https://log.example/", token: "t0ken", keys: logKeys };
  // vitest runs this body also when it skips the suite
  const key = hasPhp ? one<string>("new_key", []) : "";
  const doorKey = hasPhp ? publicKeyFromPem(one<string>("public_pem", [key])) : logKey;
  const appendVia = async (envelope: Envelope) => {
    const answer = await log.append(canonicalize(envelope));
    const [a] = php([{ fn: "append", args: [envelope, logCfg], http: { status: 200, body: JSON.stringify(answer) } }]);
    return { answer, php: a! };
  };

  it("writes canonical JSON and digests as crypto.ts does", () => {
    const values = [{ b: [], a: {}, c: "é/ \u0001\"\\", d: null, e: [1, { z: true, y: "x" }], "Ünï": 1 }, "plain", 42, [], {}];
    const answers = php(values.flatMap((v) => [{ fn: "canonicalize", args: [v] }, { fn: "digest_of", args: [v] }]));
    values.forEach((v, i) => {
      expect(answers[2 * i]!.result).toBe(canonicalize(v));
      expect(answers[2 * i + 1]!.result).toBe(digestOf(v));
    });
  });

  it("names its key as the verifier does", () => {
    expect(one<string>("keyid", [key])).toBe(doorKey.keyid);
  });

  it("decides each preset as Cedar decides the preset's policy text", () => {
    const presets = one<Record<string, { policy: string; enforced: boolean }>>("presets", []);
    expect(Object.keys(presets).sort()).toEqual(["humans", "strict", "watch"]);
    const arrivals = [null, { provider: "turnstile", outcome: "absent" }, { provider: "turnstile", outcome: "failed", error: "x" }, { provider: "hcaptcha", outcome: "unavailable" }, passed].map((c) => arrivalOf(c)).flatMap((a) => ["comment", "form", "login", "register", "lostpassword"].map((route): Record<string, unknown> => ({ ...a, route })));
    const cases = Object.keys(presets).flatMap((preset) => arrivals.flatMap((arrival) => [true, false].map((loggedIn) => ({ preset, arrival, loggedIn }))));
    const answers = php(cases.map((c) => ({ fn: "evaluate", args: [c.preset, c.arrival, c.loggedIn] })));
    cases.forEach((c, i) => {
      const got = answers[i]!.result as { decision: string; reasons: string[]; errors: string[]; policyDigest: string; enforced?: boolean };
      const want = evaluate(presets[c.preset]!.policy, { agentId: "unknown", tool: "comment", context: { args: {}, facts: { arrival: c.arrival, wordpress: { loggedIn: c.loggedIn } } } });
      expect({ ...got, reasons: [...got.reasons].sort() }, `${c.preset} ${String(c.arrival.route)} ${JSON.stringify(c.arrival.challenge)} loggedIn=${c.loggedIn}`).toEqual({ ...want, reasons: [...want.reasons].sort(), ...(presets[c.preset]!.enforced ? {} : { enforced: false }) });
    });
    expect(one<{ decision: string }>("evaluate", ["no-such-preset", arrivals[4], true]).decision).toBe("deny");
  });

  it("commits an allowed comment before WordPress handles it, and its receipt verifies", async () => {
    const d = one<{ head: Record<string, unknown>; forward: boolean; denied: unknown }>("decide", [key, "humans", arrivalOf(passed), headers, false]);
    expect(d.forward).toBe(true);
    expect(d.denied).toBeNull();
    const authorization = one<Envelope>("authorization", [d.head, key]);
    const committed = await appendVia(authorization);
    expect(committed.php.error).toBeUndefined();
    // the log gets the leaf hash and the token, never the receipt
    expect(committed.php.requests).toEqual([{ method: "POST", url: "https://log.example/append", headers: { "content-type": "application/json", authorization: "Bearer t0ken" }, body: JSON.stringify({ leafHash: one<string>("leaf_hash", [authorization]) }) }]);
    const execution = one<Record<string, unknown>>("answered", [302]);
    const envelope = one<Envelope>("receipt", [d.head, execution, { envelope: authorization, ...(committed.php.result as object) }, key]);
    const logged = await appendVia(envelope);
    const result = verifyBundle({ envelope, ...(logged.php.result as { treeHead: Envelope; inclusion: never }) }, { issuerKeys: [doorKey], principalKeys: [], logKeys: [logKey] });
    expect(result.checks.filter((c) => !c.ok)).toEqual([]);
    const p = (result.statement as ReceiptStatement).predicate;
    expect(p.issuer).toMatchObject({ kind: "door", framework: "wordpress", keyid: doorKey.keyid });
    expect(p.execution).toMatchObject({ status: "executed", result: { status: 302 }, provenance: "observed" });
    expect(p.authorization).toBeDefined();
    expect(p.policy).toMatchObject({ decision: "allow", reasons: ["policy1"] });
    expect(p.request.args).toEqual({ method: "POST", path: "/wp-comments-post.php", headers: { "user-agent": headers["user-agent"], "content-type": headers["content-type"], host: "shop.example" } });
    expect(p.facts.arrival!.value).toMatchObject({ class: "unknown", remote: "203.0.113.7", route: "comment", challenge: passed });
    expect(p.facts.wordpress!.value).toEqual({ loggedIn: false });
  });

  it("refuses an arrival without the challenge, and the receipt of the refusal verifies", async () => {
    const d = one<{ head: Record<string, unknown>; forward: boolean; denied: Record<string, unknown> }>("decide", [key, "humans", arrivalOf({ provider: "turnstile", outcome: "absent" }, { "x-agent-custody-agent": "some-bot", "x-agent-custody-grant": "abc", "signature-input": "sig1=()", "x-agent-custody-passport": "abc" }), { cookie: "not recorded" }, false]);
    expect(d.forward).toBe(false);
    const envelope = one<Envelope>("receipt", [d.head, d.denied, null, key]);
    const logged = await appendVia(envelope);
    const result = verifyBundle({ envelope, ...(logged.php.result as { treeHead: Envelope; inclusion: never }) }, { issuerKeys: [doorKey], principalKeys: [], logKeys: [logKey] });
    expect(result.checks.filter((c) => !c.ok)).toEqual([]);
    const p = (result.statement as ReceiptStatement).predicate;
    expect(p.execution).toEqual({ status: "denied", reason: "no permit policy matched", provenance: "observed" });
    // what the arrival presented is a claim: this door checks no grant, signature, or passport
    expect(p.facts.arrival!.value).toMatchObject({ class: "claimed", subject: "some-bot", declared: "some-bot", grant: "invalid", signature: "unchecked", passport: { outcome: "unchecked" } });
    expect(p.agent).toEqual({ id: "some-bot", provenance: "claimed" });
    expect(p.request.args).toEqual({ method: "POST", path: "/wp-comments-post.php", headers: {} });
  });

  it("watch records a deny and lets the request go on", () => {
    const d = one<{ head: { policy: Record<string, unknown> }; forward: boolean }>("decide", [key, "watch", arrivalOf(null), headers, false]);
    expect(d.forward).toBe(true);
    expect(d.head.policy).toMatchObject({ decision: "deny", enforced: false });
    expect(one<{ forward: boolean }>("decide", [key, "strict", arrivalOf(null), headers, true]).forward).toBe(false);
  });

  it("refuses a log answer that does not check", async () => {
    const envelope = one<Envelope>("authorization", [one<{ head: unknown }>("decide", [key, "humans", arrivalOf(passed), headers, false]).head, key]);
    const good = await log.append(canonicalize(envelope));
    const head = JSON.parse(Buffer.from(good.treeHead.payload, "base64").toString()) as Record<string, unknown>;
    const stranger = generateKeyPair();
    const tenant = { ...logCfg, url: "https://log.example/t/acme/" };
    const answers = php([
      { fn: "append", args: [envelope, logCfg], http: { status: 200, body: JSON.stringify(good) } },
      { fn: "append", args: [envelope, logCfg], http: { status: 200, body: JSON.stringify({ ...good, treeHead: dsseSign(TREEHEAD_TYPE, head, stranger) }) } },
      { fn: "append", args: [envelope, logCfg], http: { status: 200, body: JSON.stringify({ ...good, inclusion: { ...good.inclusion, hashes: [...good.inclusion.hashes.slice(0, -1), sha256Hex("x")] } }) } },
      { fn: "append", args: [envelope, logCfg], http: { status: 200, body: JSON.stringify({ ...good, treeHead: dsseSign(TREEHEAD_TYPE, { ...head, treeSize: (head.treeSize as number) + 1 }, logKey) }) } },
      { fn: "append", args: [envelope, logCfg], http: { status: 200, body: JSON.stringify({ ...good, treeHead: dsseSign("text/plain", head, logKey) }) } },
      { fn: "append", args: [envelope, logCfg], http: { status: 200, body: "{}" } },
      { fn: "append", args: [envelope, logCfg], http: { status: 429, body: "monthly quota reached" } },
      { fn: "append", args: [envelope, logCfg], http: { error: "timed out" } },
      // a hosted log names its tenant in each tree head
      { fn: "append", args: [envelope, tenant], http: { status: 200, body: JSON.stringify(good) } },
      { fn: "append", args: [envelope, tenant], http: { status: 200, body: JSON.stringify({ ...good, treeHead: dsseSign(TREEHEAD_TYPE, { ...head, log: "other" }, logKey) }) } },
      { fn: "append", args: [envelope, tenant], http: { status: 200, body: JSON.stringify({ ...good, treeHead: dsseSign(TREEHEAD_TYPE, { ...head, log: "acme" }, logKey) }) } },
    ]);
    expect(good.inclusion.hashes.length).toBeGreaterThan(0);
    expect(answers[0]!.error).toBeUndefined();
    expect(answers.slice(1, 10).map((a) => a.error)).toEqual([
      expect.stringContaining("does not verify against its pinned keys"),
      expect.stringContaining("does not place this leaf"),
      expect.stringContaining("different tree sizes"),
      expect.stringContaining("does not verify against its pinned keys"),
      expect.stringContaining("malformed"),
      expect.stringContaining("429 monthly quota reached"),
      "timed out",
      expect.stringContaining("another log"),
      expect.stringContaining("another log"),
    ]);
    expect(answers[10]!.error).toBeUndefined();
    expect(answers[10]!.requests[0]!.url).toBe("https://log.example/t/acme/append");
  });

  it("reads the log's key document, and refuses a key under another keyid", () => {
    const pem = logKey.publicKey.export({ type: "spki", format: "pem" }).toString();
    expect(one("parse_log_keys", [JSON.stringify({ keys: [{ keyid: logKey.keyid, publicKeyPem: pem }] })])).toEqual(logKeys);
    const bad = php([
      { fn: "parse_log_keys", args: [JSON.stringify({ keys: [{ keyid: generateKeyPair().keyid, publicKeyPem: pem }] })] },
      { fn: "parse_log_keys", args: [JSON.stringify({ keys: [] })] },
      { fn: "parse_log_keys", args: ["<html>"] },
    ]);
    expect(bad.map((b) => b.error)).toEqual([expect.stringContaining("not the keyid"), expect.stringContaining("no keys"), expect.stringContaining("no keys")]);
  });

  it("checks a challenge token with the provider", () => {
    const turnstile = { provider: "turnstile", siteKey: "site", secret: "s3cret", hostnames: ["shop.example"] };
    const ok = (body: unknown) => ({ status: 200, body: JSON.stringify(body) });
    const answers = php([
      { fn: "check_challenge", args: [turnstile, "t0k3n"], http: ok({ success: true, hostname: "Shop.Example" }) },
      { fn: "check_challenge", args: [turnstile, "  "], http: ok({ success: true, hostname: "shop.example" }) },
      { fn: "check_challenge", args: [turnstile, "x".repeat(4097)], http: ok({ success: true, hostname: "shop.example" }) },
      { fn: "check_challenge", args: [turnstile, "t0k3n"], http: ok({ success: true, hostname: "other.example" }) },
      { fn: "check_challenge", args: [turnstile, "t0k3n"], http: ok({ success: false, "error-codes": ["timeout-or-duplicate"] }) },
      { fn: "check_challenge", args: [turnstile, "t0k3n"], http: ok({ success: false, "error-codes": ["invalid-input-secret"] }) },
      { fn: "check_challenge", args: [turnstile, "t0k3n"], http: { status: 302, body: "" } },
      { fn: "check_challenge", args: [turnstile, "t0k3n"], http: { error: "timed out" } },
      { fn: "check_challenge", args: [{ ...turnstile, provider: "hcaptcha" }, "t0k3n"], http: ok({ success: true, hostname: "shop.example" }) },
    ]);
    expect(answers.map((a) => (a.result as { outcome: string }).outcome)).toEqual(["passed", "absent", "failed", "failed", "failed", "unavailable", "unavailable", "unavailable", "passed"]);
    expect(answers[0]!.requests).toEqual([{ method: "POST", url: "https://challenges.cloudflare.com/turnstile/v0/siteverify", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "secret=s3cret&response=t0k3n" }]);
    // no token, or one that no provider would issue, costs no call
    expect(answers[1]!.requests).toEqual([]);
    expect(answers[2]!.requests).toEqual([]);
    expect(answers[8]!.requests[0]).toMatchObject({ url: "https://api.hcaptcha.com/siteverify", body: "secret=s3cret&response=t0k3n&sitekey=site" });
    // neither the secret nor the token is in what the receipt records
    expect(JSON.stringify(answers.map((a) => a.result))).not.toMatch(/s3cret|t0k3n/);
  });

  it("matches the protected forms and the extra paths", () => {
    const all = ["comment", "login", "register", "lostpassword"];
    const route = (pagenow: string, action: string, path: string, protect = all, paths: string[] = []) => ({ fn: "route", args: [pagenow, action, path, protect, paths] });
    const answers = php([
      route("wp-comments-post.php", "", "/wp-comments-post.php"),
      route("wp-login.php", "", "/wp-login.php"),
      route("wp-login.php", "register", "/wp-login.php"),
      route("wp-login.php", "lostpassword", "/wp-login.php"),
      route("wp-login.php", "retrievepassword", "/wp-login.php"),
      route("wp-login.php", "logout", "/wp-login.php"),
      // wp-login.php signs in on an action that it does not know
      route("wp-login.php", "form", "/wp-login.php"),
      route("wp-login.php", "Login", "/wp-login.php"),
      route("wp-login.php", "postpass", "/wp-login.php"),
      route("wp-login.php", "form", "/wp-login.php", ["comment"]),
      route("wp-comments-post.php", "", "/wp-comments-post.php", ["login"]),
      route("index.php", "", "/contact/"),
      route("index.php", "", "/contact/", all, ["/contact/"]),
      route("index.php", "", "/wp-json/contact-form-7/v1/x", all, ["/wp-json/contact-form-7/*"]),
      route("index.php", "", "//wp-json/%63ontact-form-7/v1/x", all, ["/wp-json/contact-form-7/*"]),
      route("index.php", "", "/wp-json/other", all, ["/wp-json/contact-form-7/*"]),
      // other spellings of a protected path, and the other ways to its form
      route("index.php", "", "/WP-JSON/Contact-Form-7/V1/x", all, ["/wp-json/contact-form-7/*"]),
      route("index.php", "", "/index.php/wp-json/contact-form-7/v1/x", all, ["/wp-json/contact-form-7/*"]),
      route("index.php", "", "/x/../wp-json/./contact-form-7/v1/x", all, ["/wp-json/contact-form-7/*"]),
      route("index.php", "", ["/", "/wp-json//contact-form-7/v1/x"] as unknown as string, all, ["/wp-json/contact-form-7/*"]),
      route("index.php", "", "/wp-json/contact-form-70/v1/x", all, ["/wp-json/contact-form-7/*"]),
      route("index.php", "", "/Contact", all, ["/contact/"]),
      route("index.php", "", "/contact/more", all, ["/contact/"]),
      route("admin-ajax.php", "", "/wp-admin/admin-ajax.php/x", all, ["/wp-admin/admin-ajax.php"]),
      { fn: "route", args: ["index.php", "", "/blog/contact/", all, ["/contact"], "/blog"] },
      { fn: "route", args: ["index.php", "", "/blog/index.php/wp-json/contact-form-7/v1/x", all, ["/wp-json/contact-form-7/*"], "/blog"] },
      { fn: "route", args: ["index.php", "", "/Blog//index.php/wp-admin/admin-ajax.php/x", all, ["/wp-admin/admin-ajax.php"], "/blog/"] },
      route("wp-trackback.php", "", "/wp-trackback.php"),
      route("wp-signup.php", "", "/wp-signup.php"),
      route("index.php", "", "/wp-json/wp/v2/comments"),
      route("index.php", "", "//WP-JSON/wp/v2/Comments/"),
      route("index.php", "", ["/", "/wp-json//wp/v2/comments"] as unknown as string),
      { fn: "route", args: ["index.php", "", "/blog/index.php/wp-json/wp/v2/comments", all, [], "/blog"] },
      { fn: "route", args: ["index.php", "", "/api/wp/v2/comments", all, [], "", "api"] },
      route("index.php", "", "/wp-json/wp/v2/comments/7"),
      route("index.php", "", "/wp-json/wp/v2/comments", ["login"]),
    ]);
    expect(answers.map((a) => a.result)).toEqual(["comment", "login", "register", "lostpassword", "lostpassword", null, "login", "login", null, null, null, null, "form", "form", "form", null, "form", "form", "form", "form", null, "form", null, "form", "form", "form", "form", "comment", "register", "comment", "comment", "comment", "comment", "comment", null, null]);
  });

  it("protects a form when either name of its script names it, and any action that can sign in", () => {
    const all = ["comment", "login", "register", "lostpassword"];
    const scripts = (names: string[], action = "", protect = all) => ({ fn: "route", args: [names, action, "/x", protect, []] });
    const answers = php([
      // WordPress reads the script's name from the path, and can read another one than the web server runs
      scripts(["index.php", "wp-login.php", "wp-login.php"]),
      scripts(["index.php", "wp-login.php"], "register"),
      scripts(["index.php", "wp-comments-post.php"]),
      scripts(["wp-login.php", "index.php"]),
      scripts(["index.php", "WP-Login.php"]),
      scripts(["index.php", "index.php"]),
      scripts(["index.php", "wp-login.php"], "", ["comment"]),
      // WordPress lists this action and has no case for it, so it signs in
      scripts(["wp-login.php"], "entered_recovery_mode"),
      scripts(["wp-login.php"], "checkemail"),
    ]);
    expect(answers.map((a) => a.result)).toEqual(["login", "register", "comment", "login", "login", null, null, "login", null]);
  });

  it("removes each index.php at the start of a path: WordPress reaches the same route with more than one", () => {
    const answers = php([
      { fn: "route", args: ["index.php", "", "/index.php/index.php/wp-json/wp/v2/comments", ["comment"], []] },
      { fn: "route", args: ["index.php", "", "/blog/index.php//INDEX.php/index.php/wp-json/x/v1/y", [], ["/wp-json/x/*"], "/blog"] },
    ]);
    expect(answers.map((a) => a.result)).toEqual(["comment", "form"]);
  });

  it("matches a REST route with a backslash or a line break at its end: WordPress reaches the route with them", () => {
    const answers = php([
      { fn: "route", args: ["index.php", "", ["/", "/wp-json//wp/v2/comments\n"], ["comment"], []] },
      { fn: "route", args: ["index.php", "", "/wp-json/wp/v2/comments%0A", ["comment"], []] },
      { fn: "route", args: ["index.php", "", "/wp-json/wp/v2/comments%0D%0A/", ["comment"], []] },
      { fn: "route", args: ["index.php", "", ["/", "/wp-json//contact-form-7/v1/x\n"], [], ["/wp-json/contact-form-7/v1/x"]] },
      // WordPress removes the slashes and backslashes at the end of `rest_route` first, then `$` matches before a line break
      { fn: "route", args: ["index.php", "", ["/", "/wp-json//wp/v2/comments\\"], ["comment"], []] },
      { fn: "route", args: ["index.php", "", "/wp-json/wp/v2/comments%5C", ["comment"], []] },
      { fn: "route", args: ["index.php", "", ["/", "/wp-json//wp/v2/comments\n\\/"], ["comment"], []] },
      { fn: "route", args: ["index.php", "", "/wp-json/wp/v2/comments%0A%5C", ["comment"], []] },
      { fn: "route", args: ["index.php", "", "/wp-json/contact-form-7/v1/x%0A%5C", [], ["/wp-json/contact-form-7/v1/x"]] },
    ]);
    expect(answers.map((a) => a.result)).toEqual(["comment", "comment", "comment", "form", "comment", "comment", "comment", "comment", "form"]);
  });

  it("finds a protected route in the parts of a REST batch request", () => {
    const all = ["comment", "login", "register", "lostpassword"];
    const batch = (paths: unknown[], protect = all, extra: string[] = []) => ({ fn: "batch_route", args: [paths.map((path) => ({ method: "POST", path })), protect, extra] });
    const answers = php([
      batch(["/wp/v2/posts"]),
      batch(["/wp/v2/posts", "/wp/v2/comments"]),
      // the spellings of a part's path that WordPress reads as the route
      batch(["/WP/v2/Comments?post=1"]),
      batch(["/wp/v2/comments#x"]),
      batch(["https://other.example/wp/v2/comments"]),
      batch(["/contact-form-7/v1/contact-forms/5/feedback"], all, ["/wp-json/contact-form-7/*"]),
      batch(["/wp/v2/comments"], ["login"]),
      batch([7, null]),
      { fn: "batch_route", args: ["not a list", all, []] },
    ]);
    expect(answers.map((a) => a.result)).toEqual([null, "comment", "comment", "comment", "comment", "form", null, null, null]);
  });

  describe("in WordPress", () => {
    const site = { log_url: "https://log.example/", log_keys: logKeys, preset: "humans" };
    const comment = { REQUEST_METHOD: "POST", REQUEST_URI: "/wp-comments-post.php", REMOTE_ADDR: "203.0.113.7" };
    const wordpress = (state: Record<string, unknown> = {}, settings: Record<string, unknown> = {}) => ({ options: { agent_custody_door: { ...site, ...settings }, agent_custody_door_key: key }, server: comment, pagenow: "wp-comments-post.php", ...state });
    const receiptIn = (a: Answer) => /Receipt: (\S+)$/.exec(a.died!.message)![1]!;

    it("names a receipt in its answer only when it stored the receipt", () => {
      const [full, room] = php([
        { fn: "init", args: [], wordpress: wordpress({ filters: { agent_custody_door_max_pending: 0 } }) },
        { fn: "init", args: [], wordpress: wordpress() },
      ]);
      // the queue is full: the door refuses, stores no receipt, and names none
      expect(full!.died).toEqual({ status: 403, message: "This form does not accept this request." });
      expect(full!.rows).toEqual([]);
      expect(room!.died!.status).toBe(403);
      expect(room!.rows).toEqual({ [receiptIn(room!)]: expect.objectContaining({ status: "pending", decision: "deny" }) });
    });

    it("sets aside a queued receipt that cannot go to the log, and sends the receipts after it", async () => {
      const d = one<{ head: Record<string, unknown>; denied: unknown }>("decide", [key, "humans", arrivalOf(null), headers, false]);
      const envelope = one<Envelope>("receipt", [d.head, d.denied, null, key]);
      const answer = await log.append(canonicalize(envelope));
      const row = (bundle: string) => ({ created: "2026-12-01 00:00:00", route: "comment", class: "unknown", decision: "deny", status: "pending", bundle });
      const rows = {
        bad: { receipt_id: "bad", ...row("{") },
        odd: { receipt_id: "odd", ...row(JSON.stringify({ envelope: "x" })) },
        empty: { receipt_id: "empty", ...row(JSON.stringify({ envelope: {} })) },
        unsigned: { receipt_id: "unsigned", ...row(JSON.stringify({ envelope: { ...envelope, signatures: [] } })) },
        good: { receipt_id: "good", ...row(JSON.stringify({ envelope })) },
      };
      const [down, up] = php([
        { fn: "agent_custody_door_flush", args: [], wordpress: wordpress({ rows }), http: { error: "timed out" } },
        { fn: "agent_custody_door_flush", args: [], wordpress: wordpress({ rows }), http: { status: 200, body: JSON.stringify(answer) } },
      ]);
      const statuses = (a: Answer) => Object.fromEntries(Object.entries(a.rows!).map(([id, r]) => [id, r.status]));
      // while the log is down, a receipt that can go waits for the next run
      expect(statuses(down!)).toEqual({ bad: "failed", odd: "failed", empty: "failed", unsigned: "failed", good: "pending" });
      expect(statuses(up!)).toEqual({ bad: "failed", odd: "failed", empty: "failed", unsigned: "failed", good: "logged" });
      expect(up!.requests).toEqual([{ method: "POST", url: "https://log.example/append", timeout: 5 }]);
    });

    it("asks the provider at most a set number of times a minute for one address, with a short timeout", () => {
      const challenge = { site_key: "site", secret: "s3cret", hostnames: "shop.example" };
      const refused = { status: 200, body: JSON.stringify({ success: false, "error-codes": ["invalid-input-response"] }) };
      const from = (address: string): Call => ({ fn: "init", args: [], http: refused, wordpress: wordpress({ server: { ...comment, REMOTE_ADDR: address }, post: { "cf-turnstile-response": "t0k3n" }, filters: { agent_custody_door_challenge_limit: 2 } }, challenge) });
      // an IPv6 /64 counts as one address, and an IPv4-mapped address stays whole
      const addresses = ["203.0.113.7", "203.0.113.7", "203.0.113.7", "198.51.100.1", "2001:db8::1", "2001:db8::1", "2001:db8::2", "2001:db8:0:1::1", "::ffff:198.51.100.2", "::ffff:198.51.100.3"];
      const answers = php(addresses.map(from));
      expect(answers.map((a) => a.requests.length)).toEqual([1, 1, 0, 1, 1, 1, 0, 1, 1, 1]);
      expect(answers[0]!.requests).toEqual([{ method: "POST", url: "https://challenges.cloudflare.com/turnstile/v0/siteverify", timeout: 3 }]);
      // past the limit, the challenge is unavailable, and the door refuses
      expect(answers.map((a) => a.died?.status)).toEqual(addresses.map(() => 403));
      const envelope = (JSON.parse(answers[2]!.rows![receiptIn(answers[2]!)]!.bundle) as { envelope: Envelope }).envelope;
      const statement = JSON.parse(Buffer.from(envelope.payload, "base64").toString()) as ReceiptStatement;
      expect(statement.predicate.facts.arrival!.value).toMatchObject({ challenge: { provider: "turnstile", outcome: "unavailable", error: expect.stringContaining("the provider was not asked") } });
    });

    it("keeps the challenge counts of a set number of addresses in one transient, for a minute", () => {
      const challenge = { site_key: "site", secret: "s3cret", hostnames: "shop.example" };
      const refused = { status: 200, body: JSON.stringify({ success: false, "error-codes": ["invalid-input-response"] }) };
      const filters = { agent_custody_door_challenge_limit: 1, agent_custody_door_challenge_addresses: 2 };
      const from = (address: string, transients?: Transients): Call => ({ fn: "init", args: [], http: refused, wordpress: wordpress({ server: { ...comment, REMOTE_ADDR: address }, post: { "cf-turnstile-response": "t0k3n" }, filters, ...(transients ? { transients } : {}) }, challenge) });
      const answers = php(["203.0.113.7", "203.0.113.7", "198.51.100.1", "198.51.100.2", "203.0.113.7"].map((a) => from(a)));
      // a third address makes the door forget the first, so the first starts its count again
      expect(answers.map((a) => a.requests.length)).toEqual([1, 0, 1, 1, 1]);
      const counts = answers[4]!.transients!;
      expect(Object.keys(counts)).toEqual(["acd_challenge_counts"]);
      expect(Object.keys(counts.acd_challenge_counts!.value)).toHaveLength(2);
      const now = Date.now() / 1000;
      expect(counts.acd_challenge_counts!.expires).toBeGreaterThan(now);
      expect(counts.acd_challenge_counts!.expires).toBeLessThanOrEqual(now + 61);
      // a minute after the first check of an address, its count starts again
      const value = counts.acd_challenge_counts!.value;
      const older: Transients = { acd_challenge_counts: { ...counts.acd_challenge_counts!, value: Object.fromEntries(Object.entries(value).map(([k, [start, n]]) => [k, [start - 60, n] as [number, number]])) } };
      const [same, later] = php([from("203.0.113.7", counts), from("203.0.113.7", older)]);
      expect([same!.requests.length, later!.requests.length]).toEqual([0, 1]);
    });

    it("turns off the XML-RPC methods that make a comment or sign in, in each preset, for each form that the door protects", () => {
      const methods = { "wp.newComment": "this:wp_newComment", "pingback.ping": "this:pingback_ping", "wp.getPosts": "this:wp_getPosts" };
      const xmlrpc = (settings: Record<string, unknown> = {}): Call[] => [
        { fn: "xmlrpc_methods", args: [methods], wordpress: wordpress({}, settings) },
        { fn: "xmlrpc_enabled", args: [true], wordpress: wordpress({}, settings) },
      ];
      const answers = php([...xmlrpc(), ...xmlrpc({ preset: "watch" }), ...xmlrpc({ protect: ["register"] }), ...xmlrpc({ log_url: "" })]);
      const off = [{ "wp.getPosts": "this:wp_getPosts" }, false];
      expect(answers.map((a) => a.result)).toEqual([...off, ...off, methods, true, methods, true]);
      // a filter of another plugin at the usual priority does not turn XML-RPC on again; the owner's filter after the door's does
      const [other, owner] = php([
        { fn: "xmlrpc_enabled", args: [true], wordpress: wordpress({ add_filter: [["xmlrpc_enabled", "__return_true", 10]] }) },
        { fn: "xmlrpc_enabled", args: [true], wordpress: wordpress({ add_filter: [["xmlrpc_enabled", "__return_true", 1001]] }) },
      ]);
      expect([other!.result, owner!.result]).toEqual([false, true]);
    });

    it("refuses each trackback while it protects comments, in each preset", () => {
      // WordPress finds a trackback at the address of a post after `init`, so the door's own check does not see it
      const trackback = (settings: Record<string, unknown> = {}): Call => ({ fn: "pre_trackback_post", args: [1, "https://other.example/", "UTF-8", "Ping", "x", "Other"], wordpress: wordpress({ server: { ...comment, REQUEST_URI: "/?p=1&tb=1" }, pagenow: "index.php" }, settings) });
      const answers = php([trackback(), trackback({ preset: "watch" }), trackback({ protect: ["login"] }), trackback({ log_url: "" })]);
      expect(answers.map((a) => a.died)).toEqual([{ status: 403, message: "This site takes no trackbacks." }, { status: 403, message: "This site takes no trackbacks." }, null, null]);
    });

    it("refuses a REST batch request with a part on a protected route", () => {
      const handler = (method: string) => ({ callback: ["server", method] });
      const parts = [{ method: "POST", path: "/wp/v2/posts" }, { method: "POST", path: "/wp/v2/comments" }];
      const answers = php([
        { fn: "rest_request_before_callbacks", args: [null, handler("serve_batch_request_v1"), { requests: parts }], wordpress: wordpress() },
        { fn: "rest_request_before_callbacks", args: [null, handler("serve_batch_request_v1"), { requests: parts.slice(0, 1) }], wordpress: wordpress() },
        { fn: "rest_request_before_callbacks", args: [null, handler("create_item"), { requests: parts }], wordpress: wordpress() },
        { fn: "rest_request_before_callbacks", args: [null, handler("serve_batch_request_v1"), { requests: parts }], wordpress: wordpress({}, { log_url: "" }) },
      ]);
      expect(answers.map((a) => a.result)).toEqual([{ code: "agent_custody_door_batch", message: expect.stringContaining("not in a batch") }, null, null, null]);
    });
  });
});
