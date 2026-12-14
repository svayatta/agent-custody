// Approvals through the enterprise IdP by OpenID CIBA, against a fixture CIBA server on loopback: the gateway holds the
// call, asks the configured approver, takes the IdP's signed ID token as the approval, and uses it once.
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { APPROVAL_META_KEY, approvalActionDigest, createApproval } from "../src/approval.ts";
import { checkConfig } from "../src/check.ts";
import { verifyIdpToken, type IdpKey } from "../src/approval-idp.ts";
import { GatewayConfigSchema, loadConfig, type GatewayConfig } from "../src/config.ts";
import { generateKeyPair, loadPublicKey, writeKeyPair, type Envelope } from "../src/crypto.ts";
import { createGatewayHost, RECEIPT_META_KEY, type Gateway, type GatewayHost } from "../src/gateway.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { formatReport, verifyBundle, type VerifyOptions } from "../src/verify.ts";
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

/** What the fixture IdP does: how the approver answers, and what goes into the ID token. */
interface Behaviour {
  answer: "approve" | "deny" | "expire" | "pending";
  /** copy the requested authorization_details into the ID token, as an IdP that supports them in ID tokens does */
  echoDetails: boolean;
  /** change the claims, or the key, of the token it mints */
  claims?: (claims: Record<string, unknown>) => Record<string, unknown>;
  key?: KeyObject;
  /** answer with this token instead of minting one */
  token?: string;
  /** answer with these authorization_details instead of the ones asked for */
  responseDetails?: unknown;
}
let behaviour: Behaviour;
let asked: URLSearchParams[] = [];
let tokens: string[] = [];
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
      if (req.method === "GET" && req.url === "/jwks") return json(200, { keys: [jwk] });
      if (req.headers.authorization !== basic) return json(401, { error: "invalid_client" });
      const form = new URLSearchParams(body);
      if (req.url === "/bc-authorize") {
        asked.push(form);
        const id = `req-${asked.length}`;
        requests.set(id, form);
        return json(200, { auth_req_id: id, expires_in: 60, interval: 1 });
      }
      if (req.url === "/token" && form.get("grant_type") === "urn:openid:params:grant-type:ciba") {
        const request = requests.get(form.get("auth_req_id") ?? "");
        if (!request) return json(400, { error: "invalid_grant" });
        if (behaviour.answer !== "approve") return json(400, { error: { deny: "access_denied", expire: "expired_token", pending: "authorization_pending" }[behaviour.answer] });
        const details = request.has("authorization_details") ? JSON.parse(request.get("authorization_details")!) : undefined;
        const now = Math.floor(Date.now() / 1000);
        const claims = { iss: idpUrl, sub: "approver-sub-1", aud: CLIENT_ID, iat: now, exp: now + 300, ...(behaviour.echoDetails && details ? { authorization_details: details } : {}) };
        const token = behaviour.token ?? mint(behaviour.claims ? behaviour.claims(claims) : claims, behaviour.key);
        tokens.push(token);
        const granted = behaviour.responseDetails ?? details;
        return json(200, { access_token: "fixture-access-token", token_type: "Bearer", expires_in: 300, id_token: token, ...(granted ? { authorization_details: granted } : {}) });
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
  refunds = 0;
});
afterAll(async () => {
  delete process.env[SECRET_ENV];
  for (const s of [idpServer, upstream]) await new Promise<void>((resolve) => s.close(() => resolve()));
});

const idpSettings = (binding: "authorization_details" | "binding_message" = "authorization_details") => ({ issuer: idpUrl, backchannelEndpoint: `${idpUrl}/bc-authorize`, tokenEndpoint: `${idpUrl}/token`, jwksUri: `${idpUrl}/jwks`, clientId: CLIENT_ID, clientSecretEnv: SECRET_ENV, binding, holdSeconds: 10 });

async function fixture(o: { binding?: "authorization_details" | "binding_message"; approver?: string; precommit?: boolean; change?: (raw: Record<string, any>, dir: string) => void } = {}) {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-idp-approval-")));
  const raw = JSON.parse(readFileSync(fx.configFile, "utf8"));
  raw.upstream = { rest: { baseUrl: upstreamUrl, tools: [{ name: "customer.lookup", path: "/customer/{customer_id}" }, { name: "stripe.refund", method: "POST", path: "/refund" }] } };
  raw.approvals = { usedDir: "used-approvals", idp: idpSettings(o.binding), tools: [{ tool: "stripe.refund", idp: { approver: o.approver ?? APPROVER } }] };
  if (o.precommit) raw.precommit = ["stripe.refund"];
  o.change?.(raw, fx.dir);
  writeFileSync(fx.configFile, JSON.stringify(raw));
  writeFileSync(join(fx.dir, "policy.cedar"), "permit(principal, action, resource);");
  const cfg: GatewayConfig = loadConfig(fx.configFile);
  const host = await createGatewayHost(cfg);
  hosts.push(host);
  const gw = host.open(JSON.parse(readFileSync(cfg.grantFile!, "utf8")) as Envelope);
  return { fx, gw };
}

const bundleOf = (fx: Fixture, result: Awaited<ReturnType<Gateway["handleCall"]>>) => JSON.parse(readFileSync(join(fx.receiptsDir, `${String(result._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
const predicateOf = (b: ReceiptBundle) => (JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
const keysOf = (fx: Fixture, idpKeys?: IdpKey[]): VerifyOptions => ({ issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], ...(idpKeys ? { idpKeys } : {}) });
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
    const r = verifyBundle(bundle, keysOf(fx, [jwk]));
    expect(r.checks.filter((c) => !c.ok)).toEqual([]);
    expect(r.checks.find((c) => c.name === "approval signature (IdP key)")?.detail).toMatch(/^attested by the IdP's key fixture-1 at .*, not by the approver's own key; approver-sub-1 approved$/);
    expect(r.checks.find((c) => c.name === "approval payload binding")?.detail).toMatch(/^the IdP's token carries the action digest/);
    expect(r.checks.find((c) => c.name === "authorization approval was valid")?.ok).toBe(true);
    expect(formatReport(r)).toMatch(/approval +observed +approved; through the IdP .*, attested by the IdP's key, not the approver's own; alice@example.com was asked; the IdP's token carries the action digest/);
  });

  it("without the IdP's keys, the approval of a forwarded call does not verify", async () => {
    behaviour = { answer: "approve", echoDetails: true };
    const { fx, gw } = await fixture({ precommit: true });
    const bundle = bundleOf(fx, await refund(gw));
    const r = verifyBundle(bundle, keysOf(fx));
    expect(r.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(["approval signature (IdP key)", "authorization approval was valid"]);
    expect(r.checks.find((c) => c.name === "approval signature (IdP key)")?.detail).toMatch(/give the IdP's public keys \(--idp-keys\)/);
    // nor with another IdP's keys
    const other = { ...(generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "jwk" }) as Record<string, string>), kid: "fixture-1" } as IdpKey;
    expect(verifyBundle(bundle, keysOf(fx, [other])).checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(["approval signature (IdP key)", "authorization approval was valid"]);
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

  it("with binding_message, the digest goes in the message, and the verifier says that a token without it cannot prove what was approved", async () => {
    behaviour = { answer: "approve", echoDetails: false };
    const { fx, gw } = await fixture({ binding: "binding_message" });
    const result = await refund(gw);
    expect(result.isError, text(result)).toBeFalsy();
    expect(asked[0]!.get("binding_message")).toBe(action());
    expect(asked[0]!.has("authorization_details")).toBe(false);
    const r = verifyBundle(bundleOf(fx, result), keysOf(fx, [jwk]));
    expect(r.ok).toBe(true);
    expect(r.checks.find((c) => c.name === "approval payload binding")?.detail).toBe("the IdP's token does not carry the action digest, so it cannot prove what was approved; only the gateway's record ties it to this call");
    expect(formatReport(r)).toContain("cannot prove what was approved");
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

  it("refuses an IdP answer whose granted authorization_details are not the ones it asked for", async () => {
    behaviour = { answer: "approve", echoDetails: false, responseDetails: [{ type: "agent_custody_action", actionDigest: action({ ...args(), amount: 9900 }) }] };
    const { fx, gw } = await fixture();
    const result = await refund(gw);
    expect(text(result)).toContain("approval rejected: the IdP's answer does not carry the action digest it was asked about");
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
