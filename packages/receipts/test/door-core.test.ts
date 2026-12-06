// The door's decision runs wherever it is given a key, a policy, a revocation list, secrets, and an issuer. A Worker has
// no files: if the core read one, the edge door could not exist, and if its I/O changed what is decided, a receipt from
// the edge would not mean what a receipt from the Node door means. So these tests drive the core from memory alone.
import { sign as edSign } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { DoorConfigSchema, type DoorConfig } from "../src/config.ts";
import { generateKeyPair, publicKeyToPem, type KeyPair } from "../src/crypto.ts";
import { createDelegation, delegateFrom } from "../src/delegation.ts";
import { didKeyOf } from "../src/did-key.ts";
import { ARRIVAL_FACT, createDoorCoreWith, createRateTracker, relayedAnswer, relayToOrigin, type Arrival, type DoorIO, type DoorRequest, type OriginTarget } from "../src/door-core.ts";
import { grantHeader } from "../src/grant-header.ts";
import { createIssuer } from "../src/issue.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";

const POLICY = `permit(principal, action == Action::"catalogue", resource);
permit(principal, action == Action::"refund", resource) when { context.facts.arrival.class == "verified" };`;

function setup(over: Partial<DoorIO> = {}, cfgOver: Record<string, unknown> = {}) {
  const dir = mkdtempSync(join(tmpdir(), "door-core-"));
  const key = generateKeyPair();
  const principal = generateKeyPair();
  // the file fields are never read by the core: only nodeDoorIO reads them
  const cfg: DoorConfig = DoorConfigSchema.parse({ identity: { keyFile: "unread" }, policyFile: "unread", receiptsDir: join(dir, "receipts"), logFile: join(dir, "log.jsonl"), routes: [{ name: "catalogue", path: "/products/*", methods: ["GET"] }, { name: "refund", path: "/refunds", methods: ["POST"] }], ...cfgOver });
  const reached: string[] = [];
  const origin: typeof fetch = async (input) => { reached.push(String(input)); return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } }); };
  const io: DoorIO = {
    key,
    trustedPrincipalKeys: [principal],
    readPolicy: () => ({ text: POLICY, key: "v1" }),
    policySource: "the test's policy",
    revoked: () => null,
    secret: () => undefined,
    issuer: (capture) => createIssuer(key, cfg.receiptsDir, cfg.logFile!, { capture }),
    fetch: origin,
    timers: false,
    ...over,
  };
  return { cfg, io, key, principal, reached, origin, dir };
}

const request = (method: string, url: string, headers: Record<string, string> = {}): DoorRequest => ({ method, url, headers: { host: "shop.example", ...headers }, socket: { remoteAddress: "203.0.113.9" } });
const target: OriginTarget = { url: new URL("https://origin.example"), headers: {}, timeoutMs: 5000, proto: "https" };
const grantFor = (principal: KeyPair, scopes: string[]) => grantHeader(createDelegation(principal, { version: "0.1", principal: "shop-owner", agent: "buyer-bot", scopes, issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString() }));
const statementOf = (b: ReceiptBundle) => JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement;

async function arrive(s: ReturnType<typeof setup>, req: DoorRequest, body = "") {
  const core = createDoorCoreWith(s.cfg, s.io, "test");
  const d = await core.decide(req, crypto.randomUUID(), async () => ({ body: Buffer.from(body) }));
  const relayed = await relayToOrigin(core, s.cfg, d, req, target, s.origin);
  const recorded = await core.record(d, relayed.execution);
  const answer = relayedAnswer(core, s.cfg, d, relayed, recorded!.logPending);
  core.close();
  return { d, answer, arrival: d.arrival };
}

describe("the door core over a DoorIO", () => {
  it("refuses an unknown arrival on a protected route without reaching the origin, and allows a verified one whose receipt verifies", async () => {
    const s = setup();
    const refused = await arrive(s, request("POST", "/refunds", { "content-type": "application/json" }), '{"order":"o-1"}');
    expect(refused.answer.status).toBe(403);
    expect(refused.arrival.class).toBe("unknown");
    expect(s.reached).toEqual([]);

    const allowed = await arrive(s, request("POST", "/refunds", { "content-type": "application/json", "x-agent-custody-grant": grantFor(s.principal, ["refund"]) }), '{"order":"o-1"}');
    expect(allowed.answer.status).toBe(200);
    expect(allowed.arrival).toMatchObject({ class: "verified", subject: "buyer-bot", grant: "verified" });
    expect(s.reached).toEqual(["https://origin.example/refunds"]);
    const bundle = JSON.parse(readFileSync(join(s.cfg.receiptsDir, `${allowed.d.receiptId}.json`), "utf8")) as ReceiptBundle;
    const result = verifyBundle(bundle, { issuerKeys: [s.key], principalKeys: [s.principal], logFile: s.cfg.logFile! });
    expect(result.ok).toBe(true);
    expect(statementOf(bundle).predicate).toMatchObject({ issuer: { kind: "door", framework: "test" }, principal: { id: "shop-owner", provenance: "attested" }, execution: { status: "executed" } });
    // a request that can change something was committed to the log before it went on
    expect(statementOf(bundle).predicate.authorization).toBeDefined();
  });

  it("takes the revocation verdict from the IO: a grant it revokes is claimed, and its route refused", async () => {
    const s = setup({ revoked: () => "the grant has been revoked" });
    const { answer, arrival } = await arrive(s, request("POST", "/refunds", { "x-agent-custody-grant": grantFor(s.principal, ["refund"]) }));
    expect(arrival).toMatchObject({ class: "claimed", grant: "revoked", grantError: "the grant has been revoked" } satisfies Partial<Arrival>);
    expect(answer.status).toBe(403);
    expect(s.reached).toEqual([]);
  });

  it("re-reads the policy through the IO: a new key takes effect, and a text that does not parse leaves the policy in force", async () => {
    let policy = { text: POLICY, key: "v1" };
    const s = setup({ readPolicy: () => policy });
    const core = createDoorCoreWith(s.cfg, s.io, "test");
    const before = core.policyDigest();
    policy = { text: `forbid(principal, action, resource);\npermit(principal, action == Action::"catalogue", resource);`, key: "v2" };
    const changed = core.policyDigest();
    expect(changed).not.toBe(before);
    policy = { text: "permit(principal, action", key: "v3" };
    expect(core.policyDigest()).toBe(changed);
    core.close();
  });

  it("names the policy by its source when it does not parse at start", () => {
    const s = setup({ readPolicy: () => ({ text: "permit(", key: "v1" }), policySource: "the DOOR_POLICY variable" });
    expect(() => createDoorCoreWith(s.cfg, s.io, "test")).toThrow(/policy the DOOR_POLICY variable does not parse/);
  });

  it("reads the secrets the config names from the IO, and refuses a config whose secret is missing", () => {
    const cfgOver = { challenge: { provider: "turnstile", siteKey: "0x4AAA", secretEnv: "TURNSTILE_SECRET", hostnames: ["shop.example"] } };
    const missing = setup({}, cfgOver);
    expect(() => createDoorCoreWith(missing.cfg, missing.io, "test")).toThrow(/TURNSTILE_SECRET is not set/);
    const asked: string[] = [];
    const given = setup({ secret: (name) => (asked.push(name), "the-secret") }, cfgOver);
    createDoorCoreWith(given.cfg, given.io, "test").close();
    expect(asked).toContain("TURNSTILE_SECRET");
  });

  it("records the arrival fact exactly as the Node door does, under the same name", async () => {
    const s = setup();
    const { d } = await arrive(s, request("GET", "/products/42"));
    expect(d.head.facts[ARRIVAL_FACT]?.value).toMatchObject({ class: "unknown", route: "catalogue", path: "/products/42", remote: "203.0.113.9" });
  });
});

describe("a policy that reads the body", () => {
  // a refund above the limit is forbidden: a rule that holds only when the policy is given the body
  const BODY_POLICY = `permit(principal, action == Action::"refund", resource);
forbid(principal, action == Action::"refund", resource) when { context.args has body && context.args.body.amount > 5000 };`;
  const json = { "content-type": "application/json" };
  const refund = (amount: number, padding = 0) => JSON.stringify({ order: "o-1", amount, note: "x".repeat(padding) });

  it("refuses a JSON body that the policy is not given, too large or not JSON, rather than deciding as if there were no body", async () => {
    const s = setup({ readPolicy: () => ({ text: BODY_POLICY, key: "v1" }) });
    expect((await arrive(s, request("POST", "/refunds", json), refund(9000))).answer.status).toBe(403);
    const large = await arrive(s, request("POST", "/refunds", json), refund(9000, 70 * 1024));
    expect(large.answer.status).toBe(413);
    expect(large.d.refused?.execution).toMatchObject({ status: "withheld", reason: expect.stringMatching(/the policy reads the body, and the body is larger than 65536 bytes/) });
    const broken = await arrive(s, request("POST", "/refunds", json), `${refund(9000)}}`);
    expect(broken.answer.status).toBe(403);
    expect(broken.d.refused?.execution).toMatchObject({ status: "withheld", reason: expect.stringMatching(/does not parse/) });
    expect(s.reached).toEqual([]);
    // a body the policy reads in full is decided on it, and a request with no body is decided as before
    expect((await arrive(s, request("POST", "/refunds", json), refund(500))).answer.status).toBe(200);
    expect((await arrive(s, request("POST", "/refunds"))).answer.status).toBe(200);
  });

  it("refuses a body that is not application/json, whose JSON the origin could still read", async () => {
    const s = setup({ readPolicy: () => ({ text: BODY_POLICY, key: "v1" }) });
    for (const type of [{}, { "content-type": "text/plain" }, { "content-type": "application/x-www-form-urlencoded" }, { "content-type": "application/merge-patch+json" }] as Record<string, string>[]) {
      const r = await arrive(s, request("POST", "/refunds", type), refund(9000));
      expect(r.answer.status).toBe(403);
      expect(r.d.refused?.execution).toMatchObject({ status: "withheld", reason: expect.stringMatching(/only an application\/json body/) });
    }
    expect(s.reached).toEqual([]);
    // a route whose rules do not name `body` takes any body
    const other = setup({ readPolicy: () => ({ text: `${BODY_POLICY}\npermit(principal, action == Action::"form", resource);`, key: "v1" }) }, { routes: [{ name: "form", path: "/form", methods: ["POST"] }] });
    expect((await arrive(other, request("POST", "/form", { "content-type": "text/plain" }), refund(9000))).answer.status).toBe(200);
  });

  it("in authz mode refuses every request to the route whatever its method and Content-Type, since the door never sees the body", async () => {
    const s = setup({ readPolicy: () => ({ text: BODY_POLICY, key: "v1" }) }, { routes: [{ name: "refund", path: "/refunds", methods: ["GET", "POST"] }] });
    const core = createDoorCoreWith(s.cfg, s.io, "test");
    try {
      for (const type of [json, {}, { "content-type": "text/plain" }, { "content-type": "application/x-www-form-urlencoded" }, { "content-type": "application/merge-patch+json" }] as Record<string, string>[]) {
        for (const method of ["POST", "GET"]) {
          const d = await core.decide(request(method, "/refunds", type), crypto.randomUUID(), null);
          expect(d.refused).toMatchObject({ status: 403, execution: { status: "withheld", reason: expect.stringMatching(/in authz mode the door does not see the body/) } });
        }
      }
    } finally {
      core.close();
    }
  });

  it("in observe mode records the request it would refuse, and says so", async () => {
    const s = setup({ readPolicy: () => ({ text: BODY_POLICY, key: "v1" }) }, { mode: "observe" });
    const said: string[] = [];
    const spy = vi.spyOn(console, "error").mockImplementation((line: string) => void said.push(line));
    try {
      expect((await arrive(s, request("POST", "/refunds", { "content-type": "text/plain" }), refund(9000))).answer.status).toBe(200);
    } finally {
      spy.mockRestore();
    }
    expect(said).toEqual([expect.stringMatching(/^agent-custody door \(observe mode\): the policy reads the body, and the door gives the policy only an application\/json body; not enforced, receipt /)]);
  });

  it("leaves a JSON body alone when the policy does not read the body, also when a comment names it", async () => {
    const text = `// the door sees the request line and headers, never the body: rules on the body belong at the origin
permit(principal, action == Action::"refund", resource);`;
    const s = setup({ readPolicy: () => ({ text, key: "v1" }) });
    expect((await arrive(s, request("POST", "/refunds", json), refund(9000, 70 * 1024))).answer.status).toBe(200);
    const core = createDoorCoreWith(s.cfg, s.io, "test");
    const d = await core.decide(request("POST", "/refunds", json), crypto.randomUUID(), null);
    core.close();
    expect(d.refused).toBeUndefined();
  });

  it("finds the body when the policy reads it by index", async () => {
    const text = `permit(principal, action == Action::"refund", resource) unless { context.args has "body" && context.args["body"].amount > 5000 };`;
    const s = setup({ readPolicy: () => ({ text, key: "v1" }) });
    expect((await arrive(s, request("POST", "/refunds", json), refund(9000, 70 * 1024))).answer.status).toBe(413);
  });
});

describe("the headers the door consumes", () => {
  it("are each door credential and a grant in Authorization in any form, never the site's own Authorization", () => {
    const s = setup({ secret: () => "the-secret" }, { challenge: { provider: "turnstile", siteKey: "0x4AAA", secretEnv: "TURNSTILE_SECRET", hostnames: ["shop.example"], header: "x-shop-challenge" }, behaviour: {} });
    const core = createDoorCoreWith(s.cfg, s.io, "test");
    const grant = grantFor(s.principal, ["refund"]);
    const expired = grantHeader(createDelegation(s.principal, { version: "0.1", principal: "shop-owner", agent: "buyer-bot", scopes: ["refund"], issuedAt: new Date(Date.now() - 7200_000).toISOString(), expiresAt: new Date(Date.now() - 3600_000).toISOString() }));
    const consumed = (headers: Record<string, string>) => {
      const req = request("GET", "/products/1", headers);
      return Object.keys(req.headers).filter((name) => core.consumed(name, req, {} as Arrival)).sort();
    };
    try {
      expect(consumed({ "x-agent-custody-grant": grant, "x-agent-custody-agent": "buyer-bot", "x-agent-custody-passport": "e30", "x-shop-challenge": "token", "x-agent-custody-form": "{}", authorization: `Bearer ${expired}` }))
        .toEqual(["authorization", "x-agent-custody-agent", "x-agent-custody-form", "x-agent-custody-grant", "x-agent-custody-passport", "x-shop-challenge"]);
      for (const authorization of [`bearer ${grant}`, `BEARER ${grant}`, `Bearer  ${grant}`, `Bearer\t${grant}`]) {
        expect(consumed({ "x-agent-custody-grant": grant, authorization })).toEqual(["authorization", "x-agent-custody-grant"]);
      }
      // a grant in a second Authorization line: Node keeps every line in headersDistinct, and fetch joins them
      const both = request("GET", "/products/1", { "x-agent-custody-grant": grant, authorization: "Bearer the-site-session" });
      both.headersDistinct = { authorization: ["Bearer the-site-session", `Bearer ${grant}`] };
      expect(core.consumed("authorization", both, {} as Arrival)).toBe(true);
      expect(consumed({ "x-agent-custody-grant": grant, authorization: `Bearer the-site-session, Bearer ${grant}` })).toEqual(["authorization", "x-agent-custody-grant"]);
      // the site's own credential goes on, and so does the stock challenge header name when the door reads another
      expect(consumed({ authorization: "Bearer the-site-session", "x-agent-custody-challenge": "token" })).toEqual([]);
    } finally {
      core.close();
    }
  });
});

describe("a delegated grant at the door", () => {
  const window = () => ({ issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString() });
  const rootGrant = (principal: KeyPair, agent: string, agentKey?: KeyPair) => createDelegation(principal, { version: "0.1", principal: "shop-owner", agent, scopes: ["refund"], ...window(), ...(agentKey ? { agentKey: publicKeyToPem(agentKey.publicKey) } : {}) });
  const refund = (s: ReturnType<typeof setup>, grant: Parameters<typeof grantHeader>[0]) => arrive(s, request("POST", "/refunds", { "content-type": "application/json", "x-agent-custody-grant": grantHeader(grant) }), '{"order":"o-1"}');
  const POLICY_BY_AGENT = `permit(principal == Agent::"finance-agent", action == Action::"refund", resource);
permit(principal, action == Action::"refund", resource) when { context has grant && context.grant.chain == ["lead-agent", "helper-agent"] };`;

  it("decides the policy for every agent in the chain, and gives the chain to the policy", async () => {
    const s = setup({ readPolicy: () => ({ text: POLICY_BY_AGENT, key: "v1" }) });
    const intern = generateKeyPair();
    expect((await refund(s, rootGrant(s.principal, "finance-agent"))).answer.status).toBe(200);
    const refused = await refund(s, delegateFrom(rootGrant(s.principal, "intern-agent", intern), intern, { agent: "finance-agent", scopes: ["refund"] }));
    expect(refused.answer.status).toBe(403);
    expect(refused.arrival).toMatchObject({ class: "verified", subject: "finance-agent", grant: "verified" });
    expect(refused.d.head.policy).toMatchObject({ decision: "deny", errors: ['the policy does not allow agent "intern-agent", which is above "finance-agent" in the delegation chain'] });
    expect(s.reached).toHaveLength(1);
    const lead = generateKeyPair();
    expect((await refund(s, delegateFrom(rootGrant(s.principal, "lead-agent", lead), lead, { agent: "helper-agent", scopes: ["refund"] }))).answer.status).toBe(200);
  });

  it("is on the admission lists, and under the rate count, of the agent that the principal's grant names", async () => {
    const lists = JSON.stringify({ lists: { partners: [{ agent: "partner-agent" }], blocked: [{ agent: "intern-agent" }] } });
    const s = setup({ readAdmission: () => ({ text: lists, key: "v1" }), admissionSource: "the test's lists" });
    const core = createDoorCoreWith(s.cfg, s.io, "test");
    const intern = generateKeyPair();
    const parent = rootGrant(s.principal, "intern-agent", intern);
    const arrivalOf = async (grant: Parameters<typeof grantHeader>[0]) => (await core.decide(request("POST", "/refunds", { "x-agent-custody-grant": grantHeader(grant) }), crypto.randomUUID(), async () => ({ body: Buffer.alloc(0) }))).arrival;
    try {
      expect((await arrivalOf(rootGrant(s.principal, "partner-agent"))).admission?.lists).toEqual(["partners"]);
      const first = await arrivalOf(delegateFrom(parent, intern, { agent: "partner-agent", scopes: ["refund"] }));
      expect(first).toMatchObject({ class: "verified", subject: "partner-agent", admission: { lists: ["blocked"] }, rate: { by: "agent", minute: 1 } });
      // a second sub-agent of the same agent, under another id, adds to the same count
      expect((await arrivalOf(delegateFrom(parent, intern, { agent: "another-agent", scopes: ["refund"] }))).rate).toMatchObject({ by: "agent", minute: 2 });
    } finally {
      core.close();
    }
  });

  it("that names its agent by a did:key is verified on a request that the key signed, and is then on the lists that name the did:key", async () => {
    const agent = generateKeyPair();
    const did = didKeyOf(agent.publicKey);
    const lists = JSON.stringify({ lists: { blocked: [{ agent: did }], partners: [{ agent: "lead-agent" }] } });
    const s = setup({ readAdmission: () => ({ text: lists, key: "v1" }), admissionSource: "the test's lists" }, { webBotAuth: { agents: [], authorities: ["shop.example"] } });
    const core = createDoorCoreWith(s.cfg, s.io, "test");
    const signed = (grant: Parameters<typeof grantHeader>[0]) => {
      const created = Math.floor(Date.now() / 1000);
      const inner = `("@authority");created=${created};expires=${created + 60};keyid="${did}";alg="ed25519";nonce="${crypto.randomUUID()}";tag="web-bot-auth"`;
      const sig = edSign(null, Buffer.from(`"@authority": shop.example\n"@signature-params": ${inner}`), agent.privateKey).toString("base64");
      return request("POST", "/refunds", { "x-agent-custody-grant": grantHeader(grant), "signature-input": `sig1=${inner}`, signature: `sig1=:${sig}:` });
    };
    const arrivalOf = async (grant: Parameters<typeof grantHeader>[0]) => (await core.decide(signed(grant), crypto.randomUUID(), async () => ({ body: Buffer.alloc(0) }))).arrival;
    const lead = generateKeyPair();
    try {
      expect(await arrivalOf(rootGrant(s.principal, did))).toMatchObject({ class: "verified", subject: did, admission: { lists: ["blocked"] } });
      expect(await arrivalOf(delegateFrom(rootGrant(s.principal, "lead-agent", lead), lead, { agent: did, scopes: ["refund"] }))).toMatchObject({ class: "verified", subject: did, grant: "verified", signature: "verified", admission: { lists: ["blocked", "partners"] } });
    } finally {
      core.close();
    }
  });

  it("that names its agent by a did:key is invalid on a request that the key did not sign", async () => {
    const s = setup();
    const lead = generateKeyPair();
    const did = didKeyOf(generateKeyPair().publicKey);
    const refused = await refund(s, delegateFrom(rootGrant(s.principal, "lead-agent", lead), lead, { agent: did, scopes: ["refund"] }));
    expect(refused.answer.status).toBe(403);
    expect(refused.arrival).toMatchObject({ class: "claimed", subject: did, grant: "invalid", grantError: "the grant is delegated and names its agent by a did:key, and the request is not signed by that key" });
    // the principal's own grant for a did:key stays bearer-grade
    expect((await refund(s, rootGrant(s.principal, did))).arrival).toMatchObject({ class: "verified", subject: did });
  });
});

describe("the rate tracker without a timer", () => {
  it("forgets a source whose last arrival is over a minute old, from the next arrival, with no timer running", () => {
    let now = 0;
    const rates = createRateTracker(() => now, { sweepTimer: false });
    rates.hit("a");
    rates.hit("b");
    expect(rates.size()).toBe(2);
    now = 61_000;
    expect(rates.hit("a")).toEqual({ burst: 1, minute: 1 });
    // b had no arrival in the last minute, so the sweep that ran from a's arrival dropped it
    expect(rates.size()).toBe(1);
    rates.close();
  });
});
