// Approvals through the enterprise IdP by OpenID CIBA, against a fixture CIBA server on loopback: the gateway holds the
// call, asks the configured approver, takes the IdP's signed ID token as the approval, and uses it once.
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { APPROVAL_META_KEY, approvalActionDigest, createApproval } from "../src/approval.ts";
import { checkConfig } from "../src/check.ts";
import { bindingMessage, verifyIdpToken, type IdpKey } from "../src/approval-idp.ts";
import { GatewayConfigSchema, loadConfig, type GatewayConfig } from "../src/config.ts";
import { generateKeyPair, loadPrivateKey, loadPublicKey, writeKeyPair, type Envelope } from "../src/crypto.ts";
import { createGatewayHost, RECEIPT_META_KEY, type Gateway, type GatewayHost } from "../src/gateway.ts";
import { fileLog, type LogSink } from "../src/log-sink.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { formatReport, verifyBundle, type VerifyOptions } from "../src/verify.ts";
import { startAuthzen } from "../scripts/fake-authzen.ts";
import { startIssuer, type FixtureIssuer } from "../scripts/oauth-issuer.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";

const CLIENT_ID = "gateway-client";
const SECRET_ENV = "AGENT_CUSTODY_TEST_CIBA_SECRET";
const APPROVER = "alice@example.com";
const args = () => ({ amount: 2500, currency: "GBP", beneficiary: "cust_123", customer_id: "cust_123" });
const action = (a: Record<string, unknown> = args()) => approvalActionDigest({ principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: a });

const idpKeyPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
const strangerKey = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
const jwk = { ...(idpKeyPair.publicKey.export({ format: "jwk" }) as Record<string, string>), kid: "fixture-1", use: "sig", alg: "RS256" } as IdpKey;

function mint(claims: Record<string, unknown>, key: KeyObject = idpKeyPair.privateKey): string {
  const h = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "fixture-1" })).toString("base64url");
  const p = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${h}.${p}.${sign("sha256", Buffer.from(`${h}.${p}`), key).toString("base64url")}`;
}

/** An answer the fixture IdP sends as it is, or never. */
type Raw = { status: number; body: string } | "hang";
/** What the fixture IdP does: how the approver answers, and what goes into the ID token. */
interface Behaviour {
  answer: "approve" | "deny" | "expire" | "pending" | "slow_down";
  /** copy the requested authorization_details into the ID token, as an IdP that supports them in ID tokens does */
  echoDetails: boolean;
  /** change the claims, or the key, of the token it mints for the request `authReqId` */
  claims?: (claims: Record<string, unknown>, authReqId: string) => Record<string, unknown>;
  key?: KeyObject;
  /** answer with this token instead of minting one */
  token?: string;
  /** answer the backchannel request, the token request, or the key set request with this */
  backchannel?: Raw;
  tokenAnswer?: Raw;
  jwks?: Raw;
}
let behaviour: Behaviour;
let asked: URLSearchParams[] = [];
let tokens: string[] = [];
let polls = 0;
let idpServer: Server;
let idpUrl: string;

let upstream: Server;
let upstreamUrl: string;
let refunds = 0;
const hosts: GatewayHost[] = [];

beforeAll(async () => {
  process.env[SECRET_ENV] = "fixture-secret";
  const basic = `Basic ${Buffer.from(`${CLIENT_ID}:fixture-secret`).toString("base64")}`;
  const requests = new Map<string, URLSearchParams>();
  idpServer = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => body += chunk);
    req.on("end", () => {
      const json = (status: number, value: unknown) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(value)); };
      const raw = (answer: Raw | undefined) => {
        if (answer && answer !== "hang") { res.writeHead(answer.status, { "content-type": "application/json" }); res.end(answer.body); }
        return answer !== undefined;
      };
      if (req.method === "GET" && req.url === "/jwks") {
        if (!raw(behaviour.jwks)) json(200, { keys: [jwk] });
        return;
      }
      if (req.headers.authorization !== basic) return json(401, { error: "invalid_client" });
      const form = new URLSearchParams(body);
      if (req.url === "/bc-authorize") {
        asked.push(form);
        if (raw(behaviour.backchannel)) return;
        const id = `req-${asked.length}`;
        requests.set(id, form);
        return json(200, { auth_req_id: id, expires_in: 60, interval: 1 });
      }
      if (req.url === "/token" && form.get("grant_type") === "urn:openid:params:grant-type:ciba") {
        polls++;
        if (raw(behaviour.tokenAnswer)) return;
        const id = form.get("auth_req_id") ?? "";
        const request = requests.get(id);
        if (!request) return json(400, { error: "invalid_grant" });
        if (behaviour.answer !== "approve") return json(400, { error: { deny: "access_denied", expire: "expired_token", pending: "authorization_pending", slow_down: "slow_down" }[behaviour.answer] });
        const details = request.has("authorization_details") ? JSON.parse(request.get("authorization_details")!) : undefined;
        const now = Math.floor(Date.now() / 1000);
        const claims = { iss: idpUrl, sub: "approver-sub-1", aud: CLIENT_ID, iat: now, exp: now + 300, ...(behaviour.echoDetails && details ? { authorization_details: details } : {}) };
        const token = behaviour.token ?? mint(behaviour.claims ? behaviour.claims(claims, id) : claims, behaviour.key);
        tokens.push(token);
        // the granted details also come back beside the token, unsigned
        return json(200, { access_token: "fixture-access-token", token_type: "Bearer", expires_in: 300, id_token: token, ...(details ? { authorization_details: details } : {}) });
      }
      json(400, { error: "invalid_request" });
    });
  });
  upstream = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      if (req.method === "POST") refunds++;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(req.method === "GET" ? { id: "cust_123", verified: true } : { refund_id: "re_approved" }));
    });
  });
  for (const s of [idpServer, upstream]) await new Promise<void>((resolve, reject) => { s.once("error", reject); s.listen(0, "127.0.0.1", resolve); });
  idpUrl = `http://127.0.0.1:${(idpServer.address() as { port: number }).port}`;
  upstreamUrl = `http://127.0.0.1:${(upstream.address() as { port: number }).port}`;
});
afterEach(async () => {
  for (const host of hosts.splice(0)) await host.close();
  asked = [];
  tokens = [];
  polls = 0;
  refunds = 0;
});
afterAll(async () => {
  delete process.env[SECRET_ENV];
  for (const s of [idpServer, upstream]) {
    s.closeAllConnections();
    await new Promise<void>((resolve) => s.close(() => resolve()));
  }
});

const idpSettings = (binding: "authorization_details" | "binding_message" = "authorization_details") => ({ issuer: idpUrl, backchannelEndpoint: `${idpUrl}/bc-authorize`, tokenEndpoint: `${idpUrl}/token`, jwksUri: `${idpUrl}/jwks`, clientId: CLIENT_ID, clientSecretEnv: SECRET_ENV, binding, holdSeconds: 10 });

async function fixture(o: { binding?: "authorization_details" | "binding_message"; approver?: string; subject?: string; precommit?: boolean; policy?: string; wrapLog?: (inner: LogSink) => LogSink; change?: (raw: Record<string, any>, dir: string) => void } = {}) {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-idp-approval-")));
  const raw = JSON.parse(readFileSync(fx.configFile, "utf8"));
  raw.upstream = { rest: { baseUrl: upstreamUrl, tools: [{ name: "customer.lookup", path: "/customer/{customer_id}" }, { name: "stripe.refund", method: "POST", path: "/refund" }] } };
  raw.approvals = { usedDir: "used-approvals", idp: idpSettings(o.binding), tools: [{ tool: "stripe.refund", idp: { approver: o.approver ?? APPROVER, ...(o.subject ? { subject: o.subject } : {}) } }] };
  if (o.precommit) raw.precommit = ["stripe.refund"];
  o.change?.(raw, fx.dir);
  writeFileSync(fx.configFile, JSON.stringify(raw));
  writeFileSync(join(fx.dir, "policy.cedar"), o.policy ?? "permit(principal, action, resource);");
  const cfg: GatewayConfig = loadConfig(fx.configFile);
  const log = o.wrapLog?.(fileLog(fx.logFile, loadPrivateKey(join(fx.dir, "keys", "gateway.key"))));
  const host = await createGatewayHost(cfg, log ? { log } : {});
  hosts.push(host);
  const gw = host.open(JSON.parse(readFileSync(cfg.grantFile!, "utf8")) as Envelope);
  return { fx, gw };
}

const bundleOf = (fx: Fixture, result: Awaited<ReturnType<Gateway["handleCall"]>>) => JSON.parse(readFileSync(join(fx.receiptsDir, `${String(result._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
const predicateOf = (b: ReceiptBundle) => (JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
const keysOf = (fx: Fixture, idp?: VerifyOptions["idp"]): VerifyOptions => ({ issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], ...(idp ? { idp } : {}) });
/** The fixture IdP, trusted by its issuer and key set, with the gateway's client pinned. */
const trusted = (keys: IdpKey[] = [jwk]) => ({ issuer: idpUrl, keys, clientId: CLIENT_ID });
async function until(done: () => boolean) {
  for (let i = 0; i < 250 && !done(); i++) await new Promise((resolve) => setTimeout(resolve, 20));
}
const text = (result: Awaited<ReturnType<Gateway["handleCall"]>>) => (result.content as { text: string }[])[0]?.text ?? "";
const refund = (gw: Gateway, a: Record<string, unknown> = args()) => gw.handleCall({ name: "stripe.refund", arguments: a });

describe("approvals through the enterprise IdP (OpenID CIBA)", () => {
  it("holds a protected call, asks the configured approver with the action digest, and forwards it once when the IdP's signed token approves", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { fx, gw } = await fixture({ precommit: true });
    const result = await refund(gw);
    expect(result.isError, text(result)).toBeFalsy();
    expect(refunds).toBe(1);
    // the gateway asked the approver from the config, with the digest of the exact action in authorization_details
    expect(asked).toHaveLength(1);
    expect(asked[0]!.get("login_hint")).toBe(APPROVER);
    expect(asked[0]!.get("scope")).toBe("openid");
    expect(JSON.parse(asked[0]!.get("authorization_details")!)).toEqual([expect.objectContaining({ type: "agent_custody_action", actionDigest: action(), tool: "stripe.refund", amount: 2500, currency: "GBP" })]);
    expect(asked[0]!.has("binding_message")).toBe(false);

    const bundle = bundleOf(fx, result);
    const p = predicateOf(bundle);
    expect(p.execution.status).toBe("executed");
    expect(p.approval).toMatchObject({ status: "approved", approverKeyids: [], requiredApprovers: 1, idp: { attestedBy: "idp-key", issuer: idpUrl, clientId: CLIENT_ID, approver: APPROVER, binding: "authorization_details", actionDigest: action(), token: tokens[0] } });
    expect(p.approval!.consumedAt).toBeDefined();
    // the access token is a credential: no receipt or authorization keeps it
    expect(readFileSync(join(fx.receiptsDir, `${p.receiptId}.json`), "utf8")).not.toContain("fixture-access-token");
    expect(readFileSync(fx.logFile, "utf8")).not.toContain("fixture-access-token");

    // a verifier with the IdP's keys accepts the approval and labels it as attested by the IdP's key
    const r = verifyBundle(bundle, keysOf(fx, trusted()));
    expect(r.checks.filter((c) => !c.ok)).toEqual([]);
    expect(r.checks.find((c) => c.name === "approval signature (IdP key)")?.detail).toMatch(/^attested by the IdP's key fixture-1 at .*, not by the approver's own key; approver-sub-1 approved$/);
    expect(r.checks.find((c) => c.name === "approval payload binding")?.detail).toMatch(/^the IdP's token carries the action digest/);
    expect(r.checks.find((c) => c.name === "authorization approval was valid")?.ok).toBe(true);
    expect(formatReport(r)).toMatch(/approval +observed +approved; through the IdP .*, attested by the IdP's key, not the approver's own; alice@example.com was asked; the IdP's token carries the action digest/);
  });

  it("does not verify the approval of a forwarded call without the trusted IdP's keys, or with its keys trusted for another issuer or client", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { fx, gw } = await fixture({ precommit: true });
    const bundle = bundleOf(fx, await refund(gw));
    const r = verifyBundle(bundle, keysOf(fx));
    expect(r.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(["approval signature (IdP key)", "authorization approval was valid"]);
    expect(r.checks.find((c) => c.name === "approval signature (IdP key)")?.detail).toMatch(/give its issuer and public keys \(--idp-issuer, --idp-keys\)/);
    // nor with another IdP's keys
    const other = { ...(generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "jwk" }) as Record<string, string>), kid: "fixture-1" } as IdpKey;
    expect(verifyBundle(bundle, keysOf(fx, trusted([other]))).checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(["approval signature (IdP key)", "authorization approval was valid"]);
    // An IdP that shares its keys across tenants signs every tenant's tokens with them: the keys are trusted for one
    // issuer only, and the receipt's client must be the pinned one.
    for (const [pin, detail] of [[{ issuer: `${idpUrl}/another-tenant` }, "the approval names another IdP than the trusted one"], [{ clientId: "another-client" }, "the approval names another client than the trusted one"]] as const) {
      const pinned = verifyBundle(bundle, keysOf(fx, { ...trusted(), ...pin }));
      expect(pinned.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(["approval signature (IdP key)", "authorization approval was valid"]);
      expect(pinned.checks.find((c) => c.name === "approval signature (IdP key)")?.detail).toBe(detail);
    }
    // without a client pinned, the receipt's client is the token's audience
    expect(verifyBundle(bundle, keysOf(fx, { issuer: idpUrl, keys: [jwk] })).ok).toBe(true);
  });

  it("uses the IdP's token once: a token answered again for a second call is refused before it is forwarded", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { fx, gw } = await fixture();
    const first = await refund(gw);
    expect(first.isError, text(first)).toBeFalsy();
    behaviour = { answer: "approve", echoDetails: true, token: tokens[0]! };
    const second = await refund(gw);
    expect(second.isError).toBe(true);
    expect(text(second)).toMatch(/approval could not be consumed: approval [0-9a-f]{64} has already been used/);
    expect(refunds).toBe(1);
    const p = predicateOf(bundleOf(fx, second));
    expect(p.execution.status).toBe("withheld");
    expect(p.approval?.status).toBe("denied");
    // a refusal is an authentic record and verifies without the IdP's keys
    expect(verifyBundle(bundleOf(fx, second), keysOf(fx)).ok).toBe(true);
  });

  for (const [answer, reason] of [["deny", "the approver refused the request at the IdP"], ["expire", "the request expired at the IdP before the approver answered"]] as const) {
    it(`a request the IdP answers ${answer === "deny" ? "access_denied" : "expired_token"} is a denial receipt`, async () => {
      behaviour = { answer, echoDetails: true };
      const { fx, gw } = await fixture();
      const result = await refund(gw);
      expect(result.isError).toBe(true);
      expect(text(result)).toContain(`Denied by policy: approval rejected: ${reason}`);
      expect(refunds).toBe(0);
      const bundle = bundleOf(fx, result);
      const p = predicateOf(bundle);
      expect(p.execution.status).toBe("denied");
      expect(p.approval).toMatchObject({ status: "denied", reason, idp: { attestedBy: "idp-key", approver: APPROVER, actionDigest: action() } });
      expect(p.approval!.idp!.token).toBeUndefined();
      expect(verifyBundle(bundle, keysOf(fx)).ok).toBe(true);
    });
  }

  it("a request the approver does not answer within holdSeconds is a denial receipt", async () => {
    behaviour = { answer: "pending", echoDetails: true };
    const { fx, gw } = await fixture({ change: (raw) => { raw.approvals.idp.holdSeconds = 3; } });
    const result = await refund(gw);
    expect(text(result)).toContain("approval rejected: the approver did not answer within 3 seconds");
    expect(asked[0]!.get("requested_expiry")).toBe("3");
    expect(predicateOf(bundleOf(fx, result)).execution.status).toBe("denied");
    expect(refunds).toBe(0);
  });

  it("with binding_message, the approver reads a short summary and a digest prefix, and no verifier counts the unprovable binding as checked", async () => {
    behaviour = { answer: "approve", echoDetails: false };
    const { fx, gw } = await fixture({ binding: "binding_message" });
    const result = await refund(gw);
    expect(result.isError, text(result)).toBeFalsy();
    expect(asked[0]!.get("binding_message")).toBe(`stripe.refund 25.00 GBP to cust_123 #${action().slice(0, 8)}`);
    expect(asked[0]!.has("authorization_details")).toBe(false);
    // the receipt keeps the full digest
    expect(predicateOf(bundleOf(fx, result)).approval!.idp).toMatchObject({ binding: "binding_message", actionDigest: action() });
    const r = verifyBundle(bundleOf(fx, result), keysOf(fx, trusted()));
    expect(r.ok).toBe(true);
    expect(r.checks.find((c) => c.name === "approval payload binding")).toBeUndefined();
    expect(r.checks.find((c) => c.name === "approval payload binding not checked")?.detail).toBe("under binding_message the IdP's token does not carry the action digest, so it cannot prove what was approved; only the gateway's record names this call's action");
    expect(formatReport(r)).toContain("cannot prove what was approved");
  });

  it("keeps binding_message within 64 characters of letters, digits, spaces, and +-_.,: with the digest prefix last", () => {
    const binding = (a: Record<string, unknown>) => ({ principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: a });
    const prefix = (a: Record<string, unknown>) => approvalActionDigest(binding(a)).slice(0, 8);
    expect(bindingMessage(binding({ amount: 1500, currency: "JPY" }))).toBe(`stripe.refund 1500 JPY #${prefix({ amount: 1500, currency: "JPY" })}`);
    expect(bindingMessage(binding({ amount: 1500, currency: "KWD" }))).toMatch(/^stripe\.refund 1\.500 KWD #/);
    expect(bindingMessage(binding({ amount: 5, currency: "GBP" }))).toMatch(/^stripe\.refund 0\.05 GBP #/);
    expect(bindingMessage(binding({ customer_id: "c" }))).toMatch(/^stripe\.refund #[0-9a-f]{8}$/);
    // a beneficiary cannot forge the prefix, break out of the character set, or push the prefix out
    const odd = { amount: 2500, currency: "GBP", beneficiary: `Zoë <b> #00000000\n${"x".repeat(80)}` };
    const message = bindingMessage(binding(odd));
    expect(message.length).toBe(64);
    expect(message).toMatch(/^stripe\.refund 25\.00 GBP to Zo_ _b_ _00000000_x+ #[0-9a-f]{8}$/);
    expect(message.endsWith(` #${prefix(odd)}`)).toBe(true);
  });

  it("refuses an IdP answer whose token names another action, is signed by another key, or names another audience", async () => {
    const cases: [Partial<Behaviour>, string][] = [
      [{ claims: (c) => ({ ...c, authorization_details: [{ type: "agent_custody_action", actionDigest: "0".repeat(64) }] }) }, "the IdP's token names another action"],
      [{ key: strangerKey }, "no key of the IdP verifies the token"],
      [{ claims: (c) => ({ ...c, aud: "another-client" }) }, "the IdP token's audience is not the gateway's client"],
      [{ claims: (c) => ({ ...c, sub: "user_456" }) }, "the approver is the caller"],
    ];
    for (const [change, reason] of cases) {
      behaviour = { answer: "approve", echoDetails: true, ...change };
      const { fx, gw } = await fixture();
      const result = await refund(gw);
      expect(text(result), reason).toContain(`approval rejected: ${reason}`);
      expect(predicateOf(bundleOf(fx, result)).execution.status).toBe("denied");
    }
    expect(refunds).toBe(0);
  });

  it("under authorization_details, refuses a token whose signed claims do not carry the digest, whatever the unsigned answer beside it says", async () => {
    behaviour = { answer: "approve", echoDetails: false };
    const { fx, gw } = await fixture();
    const result = await refund(gw);
    expect(text(result)).toContain("approval rejected: the IdP's token does not carry the action digest in its signed claims; for an IdP that does not sign authorization_details, use binding_message");
    expect(predicateOf(bundleOf(fx, result)).execution.status).toBe("denied");
    expect(refunds).toBe(0);
  });

  it("never asks the caller: an approver who is the call's agent or principal is refused before the IdP is asked", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    for (const approver of ["support-agent", "USER_456"]) {
      const { gw } = await fixture({ approver });
      const result = await refund(gw);
      expect(text(result)).toContain("approval rejected: the approver is the caller");
    }
    expect(asked).toHaveLength(0);
    expect(refunds).toBe(0);
  });

  it("takes no approval from the agent under an IdP rule: a signed approval sent in _meta is ignored, and the IdP's refusal stands", async () => {
    behaviour = { answer: "deny", echoDetails: true };
    const human = generateKeyPair();
    const { fx, gw } = await fixture({ change: (raw, dir) => {
      writeKeyPair(human, join(dir, "keys"), "human");
      raw.approvals.trustedKeys = ["keys/human.pub"];
      raw.approvals.tools.push({ tool: "other.tool" });
    } });
    const envelope = createApproval(human, { principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: args(), expiresAt: new Date(Date.now() + 600_000).toISOString() });
    const result = await gw.handleCall({ name: "stripe.refund", arguments: args(), _meta: { [APPROVAL_META_KEY]: envelope } });
    expect(text(result)).toContain("approval rejected: the approver refused the request at the IdP");
    expect(refunds).toBe(0);
    const bundle = bundleOf(fx, result);
    expect(predicateOf(bundle).approval!.envelope).toBeUndefined();
    expect(verifyBundle(bundle, keysOf(fx)).ok).toBe(true);
  });

  it("agent-custody verify trusts the IdP's keys for the issuer it is given, and needs that issuer", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { fx, gw } = await fixture();
    const result = await refund(gw);
    writeFileSync(join(fx.dir, "jwks.json"), JSON.stringify({ keys: [jwk] }));
    const verify = (...flags: string[]) => spawnSync(process.execPath, ["--import", "tsx", join(import.meta.dirname, "../src/cli.ts"), "verify", join(fx.receiptsDir, `${String(result._meta?.[RECEIPT_META_KEY])}.json`), "--issuer-key", fx.gatewayPub, "--principal-key", fx.principalPub, "--idp-keys", join(fx.dir, "jwks.json"), ...flags], { encoding: "utf8", timeout: 30_000 });
    const trustedRun = verify("--idp-issuer", idpUrl, "--idp-client", CLIENT_ID);
    expect(trustedRun.status, trustedRun.stderr).toBe(0);
    expect(trustedRun.stdout).toMatch(/PASS +approval signature \(IdP key\)/);
    const otherTenant = verify("--idp-issuer", `${idpUrl}/another-tenant`);
    expect(otherTenant.status).toBe(1);
    expect(otherTenant.stdout).toContain("the approval names another IdP than the trusted one");
    const noIssuer = verify();
    expect(noIssuer.status).not.toBe(0);
    expect(noIssuer.stderr).toContain("verify --idp-keys needs --idp-issuer");
  }, 60_000);

  it("lists a tool that needs the approver when the policy could allow it, and a listing asks nobody", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { gw } = await fixture({ policy: 'permit(principal, action == Action::"stripe.refund", resource) when { context.args.amount <= 100000 };' });
    expect((await gw.listTools()).map((t) => t.name)).toEqual(["stripe.refund"]);
    expect(asked).toHaveLength(0);
  });

  it("asks nobody about a call the policy denies", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { fx, gw } = await fixture({ policy: "forbid(principal, action, resource);" });
    const result = await refund(gw);
    expect(result.isError).toBe(true);
    expect(asked).toHaveLength(0);
    const bundle = bundleOf(fx, result);
    expect(predicateOf(bundle).policy?.decision).toBe("deny");
    expect(predicateOf(bundle).approval).toMatchObject({ status: "denied", reason: "the approver was not asked: the call is denied" });
    expect(verifyBundle(bundle, keysOf(fx)).ok).toBe(true);
  });

  it("under an AuthZEN service, asks the approver only after the service allows: its signed allow stands beside the IdP's approval, and an approver's refusal is the gateway's own deny", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const service = generateKeyPair();
    const svc = await startAuthzen({ key: service });
    try {
      const { fx, gw } = await fixture({ change: (raw, dir) => { delete raw.policyFile; raw.authzen = { url: svc.url, keyFile: writeKeyPair(service, join(dir, "keys"), "authzen").pubFile }; } });
      svc.refuse = { "support-agent": "deny" };
      const refused = await refund(gw);
      expect(refused.isError).toBe(true);
      expect(svc.seen).toHaveLength(1);
      expect(asked).toHaveLength(0);
      const denied = predicateOf(bundleOf(fx, refused));
      expect(denied.policy).toMatchObject({ decision: "deny", reasons: ["authzen"], provenance: "attested" });
      expect(denied.approval).toMatchObject({ status: "denied", reason: "the approver was not asked: the call is denied" });

      svc.refuse = {};
      const result = await refund(gw);
      expect(result.isError, text(result)).toBeFalsy();
      expect(svc.seen).toHaveLength(2);
      expect(asked).toHaveLength(1);
      const bundle = bundleOf(fx, result);
      const p = predicateOf(bundle);
      expect(p.policy).toMatchObject({ decision: "allow", provenance: "attested" });
      expect(p.approval).toMatchObject({ status: "approved", idp: { approver: APPROVER } });
      const r = verifyBundle(bundle, { ...keysOf(fx, trusted()), policyKeys: [service] });
      expect(r.checks.filter((c) => !c.ok)).toEqual([]);
      expect(r.checks.find((c) => c.name === "policy signature (policy key)")?.ok).toBe(true);

      // an approver who refuses turns the service's allow into the gateway's own deny, which claims no signature
      behaviour = { answer: "deny", echoDetails: true };
      const rejected = await refund(gw);
      expect(rejected.isError).toBe(true);
      const rb = bundleOf(fx, rejected);
      expect(predicateOf(rb).policy).toMatchObject({ decision: "deny", errors: [expect.stringMatching(/^approval rejected: /)], provenance: "observed" });
      expect(predicateOf(rb).policy).not.toHaveProperty("authzen");
      expect(verifyBundle(rb, { ...keysOf(fx, trusted()), policyKeys: [service] }).checks.filter((c) => !c.ok)).toEqual([]);
    } finally {
      await svc.close();
    }
  });

  it("asks nobody about a call over a rate limit, so an agent calling in a loop cannot flood the approver with requests", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { fx, gw } = await fixture({ change: (raw) => { raw.rateLimits = { agent: { minute: 1 } }; } });
    expect((await refund(gw)).isError).toBeFalsy();
    const over = await refund(gw);
    expect(over.isError).toBe(true);
    expect(asked).toHaveLength(1);
    expect(refunds).toBe(1);
    const p = predicateOf(bundleOf(fx, over));
    expect(p.policy?.errors).toEqual([expect.stringMatching(/^rate limit rateLimits\.agent\.minute is 1: /)]);
    expect(p.approval).toMatchObject({ status: "denied", reason: "the approver was not asked: the call is denied" });
  });

  it("keeps the IdP's approval in clear beside a decision on the result that withholds the result, and both verify", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { fx, gw } = await fixture({
      change: (raw) => { raw.resultPolicy = { "stripe.refund": {} }; },
      policy: `permit(principal, action, resource);\nforbid(principal, action == Action::"stripe.refund", resource) when { context has result && context.result.value has refund_id };\n`,
    });
    const result = await refund(gw);
    expect(result.isError).toBe(true);
    expect(text(result)).not.toContain("re_approved");
    expect(refunds).toBe(1);
    const bundle = bundleOf(fx, result);
    const p = predicateOf(bundle);
    expect(p.approval).toMatchObject({ status: "approved", idp: { attestedBy: "idp-key", token: tokens[0] } });
    expect(p.resultPolicy).toMatchObject({ decision: "deny", outcome: "withheld" });
    const r = verifyBundle(bundle, keysOf(fx, trusted()));
    expect(r.checks.filter((c) => !c.ok)).toEqual([]);
    expect(r.checks.map((c) => c.name)).toEqual(expect.arrayContaining(["approval signature (IdP key)", "approval payload binding", "result kept from the agent is withheld"]));
  });

  it("holds at most maxPending calls at once: past it, a call is refused at once, and the IdP is not asked", async () => {
    behaviour = { answer: "pending", echoDetails: true };
    const { gw } = await fixture({ change: (raw) => { raw.approvals.idp.holdSeconds = 2; raw.approvals.idp.maxPending = 2; } });
    const results = await Promise.all([refund(gw), refund(gw), refund(gw)]);
    const capped = results.filter((r) => text(r).includes("calls are already held"));
    expect(capped).toHaveLength(1);
    expect(text(capped[0]!)).toContain("approval rejected: the IdP was not asked: 2 calls are already held for its answer, as many as approvals.idp.maxPending allows");
    expect(asked).toHaveLength(2);
    // a held call that ends frees its place
    expect(text(await refund(gw))).toContain("approval rejected: the approver did not answer within 2 seconds");
    expect(asked).toHaveLength(3);
    expect(refunds).toBe(0);
  });

  it("with a subject in the rule, only a token for that subject approves, and the receipt names it", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { fx, gw } = await fixture({ subject: "approver-sub-1" });
    const result = await refund(gw);
    expect(result.isError, text(result)).toBeFalsy();
    const bundle = bundleOf(fx, result);
    expect(predicateOf(bundle).approval!.idp!.subject).toBe("approver-sub-1");
    expect(verifyBundle(bundle, keysOf(fx, trusted())).ok).toBe(true);
    const other = await fixture({ subject: "approver-sub-2" });
    expect(text(await refund(other.gw))).toContain("approval rejected: the IdP's token names another subject than the rule's");
    expect(refunds).toBe(1);
  });

  it("takes a token only for this request: its auth_req_id claim, when it has one, is this request's, and it was issued after the request", async () => {
    const claim = "urn:openid:params:jwt:claim:auth_req_id";
    behaviour = { answer: "approve", echoDetails: true, claims: (c, id) => ({ ...c, [claim]: id }) };
    expect((await refund((await fixture()).gw)).isError).toBeFalsy();
    const cases: [Behaviour["claims"], string][] = [
      [(c) => ({ ...c, [claim]: "req-999" }), "the IdP's token answers another request"],
      [(c) => ({ ...c, iat: (c.iat as number) - 120 }), "the IdP's token was issued before the approver was asked"],
    ];
    for (const [claims, reason] of cases) {
      behaviour = { answer: "approve", echoDetails: true, claims };
      expect(text(await refund((await fixture()).gw)), reason).toContain(`approval rejected: ${reason}`);
    }
    expect(refunds).toBe(1);
  });

  it("refuses a token that has expired, or is not yet valid, when the approver answers", async () => {
    const cases: [Behaviour["claims"], string][] = [
      [(c) => ({ ...c, iat: (c.iat as number) - 30, exp: (c.iat as number) - 1 }), "approval has expired"],
      [(c) => ({ ...c, iat: (c.iat as number) + 120, exp: (c.iat as number) + 300 }), "approval is not yet valid"],
    ];
    for (const [claims, reason] of cases) {
      behaviour = { answer: "approve", echoDetails: true, claims };
      const { fx, gw } = await fixture();
      const result = await refund(gw);
      expect(text(result), reason).toContain(`approval rejected: ${reason}`);
      expect(predicateOf(bundleOf(fx, result)).execution.status).toBe("denied");
    }
    expect(refunds).toBe(0);
  });

  it("withholds a call whose token expires between the answer and the forward", async () => {
    let exp = 0;
    behaviour = { answer: "approve", echoDetails: true, claims: (c) => ({ ...c, exp: exp = (c.iat as number) + 120 }) };
    let moved = false;
    const { fx, gw } = await fixture({ precommit: true, wrapLog: (inner) => ({ ...inner, async append(leaf) {
      const result = await inner.append(leaf);
      // the clock passes the token's expiry while the log takes the authorization; the test does not wait for it
      if (!moved) { moved = true; vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(exp * 1000 + 1000); }
      return result;
    } }) });
    try {
      const result = await refund(gw);
      expect(text(result)).toContain("approval rejected before the call was forwarded: approval has expired");
      expect(refunds).toBe(0);
      expect(predicateOf(bundleOf(fx, result)).execution.status).toBe("withheld");
    } finally {
      vi.useRealTimers();
    }
  });

  it("ends a held call when the gateway closes, without forwarding it", async () => {
    behaviour = { answer: "pending", echoDetails: true };
    const { gw } = await fixture({ change: (raw) => { raw.approvals.idp.holdSeconds = 30; } });
    const held = refund(gw).then((r) => text(r), (e: unknown) => String(e));
    await until(() => asked.length === 1);
    const started = Date.now();
    await hosts.pop()!.close();
    expect(await held).toContain("the gateway is closing");
    expect(Date.now() - started).toBeLessThan(5000);
    expect(refunds).toBe(0);
  });

  it("waits five seconds longer after slow_down", async () => {
    behaviour = { answer: "slow_down", echoDetails: true };
    const { gw } = await fixture({ change: (raw) => { raw.approvals.idp.holdSeconds = 5; } });
    expect(text(await refund(gw))).toContain("approval rejected: the approver did not answer within 5 seconds");
    // one poll after a second, then the next would come six seconds later, past the hold
    expect(polls).toBe(1);
  });

  it("refuses in the gateway's own words when the IdP cannot be reached, answers HTTP 500, or sends a body that is not JSON or is too large", async () => {
    const gone = createServer();
    await new Promise<void>((resolve) => gone.listen(0, "127.0.0.1", resolve));
    const port = (gone.address() as { port: number }).port;
    await new Promise<void>((resolve) => gone.close(() => resolve()));
    const cases: [Partial<Behaviour>, ((raw: Record<string, any>) => void) | undefined, string][] = [
      [{}, (raw) => { raw.approvals.idp.backchannelEndpoint = `http://127.0.0.1:${port}/bc-authorize`; }, "the IdP could not be reached"],
      [{ backchannel: { status: 500, body: "oops" } }, undefined, "the IdP refused the request: HTTP 500"],
      [{ tokenAnswer: { status: 500, body: "oops" } }, undefined, "the IdP answered HTTP 500"],
      [{ tokenAnswer: { status: 400, body: JSON.stringify({ error: "oops <b>", error_description: "oops" }) } }, undefined, "the IdP answered HTTP 400"],
      [{ tokenAnswer: { status: 200, body: "oops" } }, undefined, "the IdP's answer is not a JSON object"],
      [{ jwks: { status: 200, body: "oops" } }, undefined, "the IdP's key set is not a JWKS"],
      [{ tokenAnswer: { status: 200, body: JSON.stringify({ id_token: "oops".repeat(70_000) }) } }, undefined, "the IdP's answer is larger than 256 KiB"],
    ];
    for (const [change, config, reason] of cases) {
      behaviour = { answer: "approve", echoDetails: true, ...change };
      const { fx, gw } = await fixture({ change: config });
      const result = await refund(gw);
      expect(text(result), reason).toContain(`approval rejected: ${reason}`);
      // no text the IdP sent reaches the receipt
      expect(readFileSync(join(fx.receiptsDir, `${String(result._meta?.[RECEIPT_META_KEY])}.json`), "utf8"), reason).not.toContain("oops");
    }
    expect(refunds).toBe(0);
  });

  it("ends every request to the IdP within holdSeconds, the key set's included", async () => {
    for (const change of [{ backchannel: "hang" }, { jwks: "hang" }] as Partial<Behaviour>[]) {
      behaviour = { answer: "approve", echoDetails: true, ...change };
      const { gw } = await fixture({ change: (raw) => { raw.approvals.idp.holdSeconds = 2; } });
      const started = Date.now();
      const result = await refund(gw);
      expect(text(result)).toContain("approval rejected: the IdP did not answer in time");
      expect(Date.now() - started).toBeLessThan(8000);
    }
  }, 30_000);

  it("does not start without the client secret in its environment variable", async () => {
    await expect(fixture({ change: (raw) => { raw.approvals.idp.clientSecretEnv = "AGENT_CUSTODY_TEST_CIBA_UNSET"; } })).rejects.toThrow("approvals.idp: environment variable AGENT_CUSTODY_TEST_CIBA_UNSET is not set");
  });

  it("checks a token's signature, issuer, audience, subject, and times; only RS256 and ES256 keys of a safe size are used", () => {
    const now = Math.floor(Date.now() / 1000);
    const claims = { iss: "https://idp.example", sub: "s", aud: CLIENT_ID, iat: now, exp: now + 60 };
    const expect_ = { issuer: "https://idp.example", clientId: CLIENT_ID };
    expect(verifyIdpToken(mint(claims), [jwk], expect_)).toMatchObject({ ok: true, kid: "fixture-1" });
    expect(verifyIdpToken(mint({ ...claims, iss: "https://other.example" }), [jwk], expect_)).toEqual({ ok: false, error: "the IdP token names another issuer" });
    expect(verifyIdpToken(mint({ ...claims, aud: [CLIENT_ID, "x"] }), [jwk], expect_)).toEqual({ ok: false, error: "the IdP token has several audiences, and its azp is not the gateway's client" });
    expect(verifyIdpToken(mint({ ...claims, sub: "" }), [jwk], expect_)).toEqual({ ok: false, error: "the IdP token has no subject" });
    expect(verifyIdpToken(mint({ ...claims, exp: now - 1 }), [jwk], expect_)).toEqual({ ok: false, error: "the IdP token has no valid iat and exp" });
    // an exponent of 3, or a key for another algorithm, is never used
    expect(verifyIdpToken(mint(claims), [{ ...jwk, e: "Aw" }], expect_).ok).toBe(false);
    expect(verifyIdpToken(mint(claims), [{ ...jwk, alg: "PS256" }], expect_).ok).toBe(false);
    const small = { ...(generateKeyPairSync("rsa", { modulusLength: 1024 }).publicKey.export({ format: "jwk" }) as Record<string, string>), kid: "fixture-1" } as IdpKey;
    expect(verifyIdpToken(mint(claims), [small], expect_).ok).toBe(false);
    // the modulus is measured in bits: 256 bytes can hold a modulus of fewer than 2048 bits
    const k2047 = generateKeyPairSync("rsa", { modulusLength: 2047 });
    const jwk2047 = { ...(k2047.publicKey.export({ format: "jwk" }) as Record<string, string>), kid: "fixture-1" } as IdpKey;
    expect(Buffer.from(jwk2047.n as string, "base64url")).toHaveLength(256);
    expect(verifyIdpToken(mint(claims, k2047.privateKey), [jwk2047], expect_).ok).toBe(false);
    // a key whose key_ops do not allow verify is never used
    expect(verifyIdpToken(mint(claims), [{ ...jwk, key_ops: ["encrypt"] }], expect_).ok).toBe(false);
    expect(verifyIdpToken(mint(claims), [{ ...jwk, key_ops: "verify" }], expect_).ok).toBe(false);
    expect(verifyIdpToken(mint(claims), [{ ...jwk, key_ops: ["verify"] }], expect_).ok).toBe(true);
    // "none", HS256, and a header with crit are refused
    const [, p, s] = mint(claims).split(".");
    for (const header of [{ alg: "none" }, { alg: "HS256", kid: "fixture-1" }, { alg: "RS256", kid: "fixture-1", crit: ["exp"] }]) {
      expect(verifyIdpToken(`${Buffer.from(JSON.stringify(header)).toString("base64url")}.${p}.${s}`, [jwk], expect_).ok).toBe(false);
    }
    // ES256 over P-256
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const ecJwk = { ...(ec.publicKey.export({ format: "jwk" }) as Record<string, string>), kid: "ec-1" } as IdpKey;
    const h = Buffer.from(JSON.stringify({ alg: "ES256", kid: "ec-1" })).toString("base64url");
    const body = Buffer.from(JSON.stringify(claims)).toString("base64url");
    const es = `${h}.${body}.${sign("sha256", Buffer.from(`${h}.${body}`), { key: ec.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
    expect(verifyIdpToken(es, [ecJwk], expect_)).toMatchObject({ ok: true, kid: "ec-1" });
    expect(verifyIdpToken(es, [{ ...ecJwk, crv: "P-384" }], expect_).ok).toBe(false);
  });
});

describe("approvals through the IdP for a session opened with an access token", () => {
  // The session's principal and agent are oauth:<sub> and oauth:<client_id>. An IdP that also issues the access tokens
  // knows the same person by the same sub, so an approver or an IdP subject equal to what those names carry is the caller.
  const AUDIENCE = "https://tools.example/mcp";
  let as: FixtureIssuer;
  beforeAll(async () => { as = await startIssuer(AUDIENCE); });
  afterAll(() => as.close());
  const tokenSession = async (sub: string) => {
    const { fx } = await fixture({ precommit: true, change: (raw) => { raw.oauth = { issuer: as.issuer, audience: AUDIENCE }; } });
    const gw = await hosts.at(-1)!.openToken(as.mint({ scope: "stripe.refund customer.lookup", claims: { sub } }));
    return { fx, gw, call: () => gw.handleCall({ name: "stripe.refund", arguments: args() }) };
  };

  it("never asks the session's own subject: an approver who is the access token's sub is refused before the IdP is asked", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    for (const sub of [APPROVER, APPROVER.toUpperCase()]) {
      const { fx, call } = await tokenSession(sub);
      const result = await call();
      expect(text(result)).toContain("approval rejected: the approver is the caller");
      expect(predicateOf(bundleOf(fx, result)).principal.id).toBe(`oauth:${sub}`);
    }
    expect(asked).toHaveLength(0);
    expect(refunds).toBe(0);
  });

  it("takes no approval whose IdP subject is the access token's sub, and the refusal verifies", async () => {
    behaviour = { answer: "approve", echoDetails: true, claims: (c) => ({ ...c, sub: "user_456" }) };
    const { fx, call } = await tokenSession("user_456");
    const result = await call();
    expect(asked).toHaveLength(1);
    expect(text(result)).toContain("approval rejected: the approver is the caller");
    expect(refunds).toBe(0);
    const bundle = bundleOf(fx, result);
    expect(predicateOf(bundle).approval).toMatchObject({ status: "denied", idp: { approver: APPROVER } });
    expect(verifyBundle(bundle, keysOf(fx, trusted())).ok).toBe(true);
  });

  it("forwards a token session's call that another person approved, and its receipt verifies", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { fx, call } = await tokenSession("user_456");
    const result = await call();
    expect(result.isError, text(result)).toBeFalsy();
    expect(refunds).toBe(1);
    const bundle = bundleOf(fx, result);
    expect(predicateOf(bundle)).toMatchObject({ principal: { id: "oauth:user_456" }, agent: { id: "oauth:support-agent" }, approval: { status: "approved", idp: { approver: APPROVER } } });
    expect(verifyBundle(bundle, keysOf(fx, trusted())).checks.filter((c) => !c.ok)).toEqual([]);
  });

  it("with the caller's credential by exchange for the upstream, asks the approver before the call's own exchange: only the fact lookup exchanges first", async () => {
    const EXCHANGE_ENV = "AGENT_CUSTODY_TEST_EXCHANGE_SECRET";
    const PAYMENTS = "https://payments.example/api";
    const exchanger = await startIssuer(AUDIENCE, { client: { id: "gateway-exchange", secret: "exchange-fixture-secret" } });
    process.env[EXCHANGE_ENV] = "exchange-fixture-secret";
    // no exchanged token is kept, so the lookup and the call each exchange
    exchanger.exchangeSeconds = null;
    try {
      let atApproval: number | undefined;
      behaviour = { answer: "approve", echoDetails: true, claims: (c) => { atApproval = exchanger.exchanges.length; return c; } };
      const { fx } = await fixture({ precommit: true, change: (raw) => {
        raw.oauth = { issuer: exchanger.issuer, audience: AUDIENCE };
        raw.upstream.rest.credential = { exchange: { audience: PAYMENTS, clientId: "gateway-exchange", clientSecretEnv: EXCHANGE_ENV } };
      } });
      const gw = await hosts.at(-1)!.openToken(exchanger.mint({ scope: "stripe.refund customer.lookup" }));
      const result = await gw.handleCall({ name: "stripe.refund", arguments: args() });
      expect(result.isError, text(result)).toBeFalsy();
      expect(refunds).toBe(1);
      // the fact lookup exchanged before the policy and the approver; the call's own exchange came after the approval
      expect(atApproval).toBe(1);
      expect(exchanger.exchanges).toHaveLength(2);
      const bundle = bundleOf(fx, result);
      expect(predicateOf(bundle)).toMatchObject({ approval: { status: "approved", idp: { approver: APPROVER } }, credentials: [{ upstream: "upstream", audience: PAYMENTS, subject: "user_456", provenance: "observed" }] });
      expect(verifyBundle(bundle, keysOf(fx, trusted())).checks.filter((c) => !c.ok)).toEqual([]);

      // the approver says no: the lookup has exchanged, and the call's own exchange never happens
      behaviour = { answer: "deny", echoDetails: true };
      const denied = await gw.handleCall({ name: "stripe.refund", arguments: args() });
      expect(denied.isError).toBe(true);
      expect(exchanger.exchanges).toHaveLength(3);
      expect(refunds).toBe(1);
      const d = predicateOf(bundleOf(fx, denied));
      expect(d.approval).toMatchObject({ status: "denied" });
      expect(d.execution.status).toBe("denied");
      expect(d.credentials?.map((c) => c.upstream)).toEqual(["upstream"]);
    } finally {
      delete process.env[EXCHANGE_ENV];
      await exchanger.close();
    }
  });
});

describe("the config of approvals through the IdP", () => {
  const base = () => ({ identity: { keyFile: "k" }, upstream: { command: "x" }, trustedPrincipalKeys: ["p"], policyFile: "p.cedar", receiptsDir: "r", logFile: "l" });
  const idp = () => ({ issuer: "https://idp.example", backchannelEndpoint: "https://idp.example/bc", tokenEndpoint: "https://idp.example/token", jwksUri: "https://idp.example/jwks", clientId: CLIENT_ID, clientSecretEnv: SECRET_ENV, binding: "authorization_details" });
  const problems = (cfg: unknown) => { const r = GatewayConfigSchema.safeParse(cfg); return r.success ? [] : r.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`); };

  it("needs no approver keys when every rule asks through the IdP", () => {
    expect(problems({ ...base(), approvals: { usedDir: "u", idp: idp(), tools: [{ tool: "stripe.refund", idp: { approver: APPROVER } }] } })).toEqual([]);
    expect(problems({ ...base(), approvals: { usedDir: "u", idp: idp(), tools: [{ tool: "stripe.refund" }] } })).toEqual(["approvals.trustedKeys: trustedKeys needs a key for a tool rule that takes signed approvals"]);
  });

  it("refuses a rule through the IdP without approvals.idp, with two approvers, or beside a capture rule that withholds", () => {
    expect(problems({ ...base(), approvals: { usedDir: "u", tools: [{ tool: "stripe.refund", idp: { approver: APPROVER } }] } })).toEqual(["approvals.idp: a tool rule with idp needs approvals.idp"]);
    expect(problems({ ...base(), approvals: { usedDir: "u", idp: idp(), tools: [{ tool: "stripe.refund", minApprovers: 2, idp: { approver: APPROVER } }] } })).toEqual(["approvals.tools: an approval through the IdP has one approver: minApprovers is 1"]);
    const withheld = "approvals: a tool under an approval through the IdP takes no capture rule that withholds: the IdP's token carries the action's digest";
    for (const [tool, capture] of [["stripe.refund", { "stripe.refund": { args: { mode: "digest" } } }], ["stripe.refund", { "*": { result: { mode: "encrypted" } } }], ["*", { "other.tool": { args: { mode: "digest" } } }]] as const) {
      expect(problems({ ...base(), capture, approvals: { usedDir: "u", idp: idp(), tools: [{ tool, idp: { approver: APPROVER } }] } })).toEqual([withheld]);
    }
    expect(problems({ ...base(), capture: { "stripe.refund": { args: { mode: "clear" } } }, approvals: { usedDir: "u", idp: idp(), tools: [{ tool: "stripe.refund", idp: { approver: APPROVER } }] } })).toEqual([]);
  });

  it("agent-custody check says when the client secret's variable is not set where the gateway runs", async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-idp-check-")));
    const raw = JSON.parse(readFileSync(fx.configFile, "utf8"));
    raw.approvals = { usedDir: "used-approvals", idp: { ...idp(), clientSecretEnv: "AGENT_CUSTODY_TEST_CIBA_UNSET" }, tools: [{ tool: "stripe.refund", idp: { approver: APPROVER } }] };
    writeFileSync(fx.configFile, JSON.stringify(raw));
    const findings = await checkConfig(fx.configFile);
    expect(findings).toContainEqual({ level: "error", check: "environment", message: "approvals.idp: the variable AGENT_CUSTODY_TEST_CIBA_UNSET is not set here, and a gateway does not start without it" });
  });

  it("sends the client secret over https only, or to localhost, and never takes it from the config file", () => {
    expect(problems({ ...base(), approvals: { usedDir: "u", idp: { ...idp(), tokenEndpoint: "http://idp.example/token" }, tools: [{ tool: "stripe.refund", idp: { approver: APPROVER } }] } })).toEqual(["approvals.idp.tokenEndpoint: an IdP URL is https, or http to localhost"]);
    expect(problems({ ...base(), approvals: { usedDir: "u", idp: { ...idp(), clientSecret: "s" }, tools: [{ tool: "stripe.refund", idp: { approver: APPROVER } }] } })).toEqual(["approvals.idp: unknown key \"clientSecret\""]);
  });
});
