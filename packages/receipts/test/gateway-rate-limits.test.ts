// With `rateLimits`, the gateway counts each agent's calls and each tool's calls over 10 and 60 seconds, gives the counts
// to the policy as context.rate, and refuses a call that would take a count past a limit, in every mode, before it can
// reach an upstream. A looping agent then cannot use up an API's quota, and a refused call takes no share of a limit, so
// it cannot use up the other agents' share of a tool either.
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtempSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { isCommitment } from "../src/capture.ts";
import { GatewayConfigSchema, loadConfig } from "../src/config.ts";
import { generateKeyPair, loadPrivateKey, loadPublicKey, publicKeyToPem, writeKeyPair, type Envelope } from "../src/crypto.ts";
import { createDelegation, delegateFrom, grantDigest, type Delegation } from "../src/delegation.ts";
import { createRateTracker, RATE_BURST_MS, RATE_MINUTE_MS } from "../src/door-core.ts";
import { createGatewayHost, RECEIPT_META_KEY, revokeGrant, type Gateway, type GatewayHost, type GatewayOptions } from "../src/gateway.ts";
import { grantHeader, serveHttp } from "../src/gateway-http.ts";
import { policyDigest } from "../src/policy.ts";
import type { ReceiptBundle, ReceiptPredicate, ReceiptStatement } from "../src/receipt.ts";
import { simulatePolicy } from "../src/simulate.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture, POLICY, type Fixture } from "../scripts/fixture.ts";
import { startIssuer } from "../scripts/oauth-issuer.ts";

/** A stand-in for an API with a quota: it answers every request and counts it, so a test sees what reached it. */
function quotaApi(): Promise<{ server: Server; url: string; hits: string[] }> {
  const hits: string[] = [];
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      hits.push(`${req.method} ${req.url}`);
      const customer = /^\/v1\/customers\/([^/?]+)/.exec(req.url!);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(customer ? { id: decodeURIComponent(customer[1]!), verified: true } : { refund_id: "re_1", status: "succeeded" }));
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, hits })));
}

interface RateGateway {
  fx: Fixture;
  api: { server: Server; url: string; hits: string[] };
  host: GatewayHost;
  grant: Envelope;
  /** the verified receipt of a call */
  receipt(result: CallToolResult): ReceiptPredicate;
  close(): Promise<void>;
}

/** The gateway fixture's keys, grant, policy, and refund fact, in front of the stand-in API as a REST upstream. */
async function rateGateway(edit: (cfg: Record<string, any>) => void, policy = POLICY, options: GatewayOptions = {}): Promise<RateGateway> {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "rate-limits-")));
  writeKeyPair(generateKeyPair(), join(fx.dir, "keys"), "human");
  writeFileSync(join(fx.dir, "policy.cedar"), policy);
  const api = await quotaApi();
  const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
  cfg.upstream = { rest: { baseUrl: api.url, tools: [
    { name: "customer.lookup", method: "GET", path: "/v1/customers/{customer_id}" },
    { name: "stripe.refund", method: "POST", path: "/v1/refunds" },
  ] } };
  edit(cfg);
  writeFileSync(fx.configFile, JSON.stringify(cfg));
  let host: GatewayHost;
  try {
    host = await createGatewayHost(loadConfig(fx.configFile), options);
  } catch (e) {
    api.server.close();
    throw e;
  }
  const keys = { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], logFile: fx.logFile };
  return {
    fx, api, host,
    grant: JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")) as Envelope,
    receipt(result) {
      const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${String(result._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
      const v = verifyBundle(bundle, keys);
      expect(v.ok, v.checks.filter((c) => !c.ok).map((c) => c.name).join(", ")).toBe(true);
      return (JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
    },
    async close() {
      await host.close();
      api.server.close();
    },
  };
}

/** A grant from the fixture's principal for another agent, with the same scopes. */
const grantFor = (fx: Fixture, agent: string, more: Partial<Delegation> = {}) => createDelegation(loadPrivateKey(join(fx.dir, "keys", "principal.key")), {
  version: "0.1", principal: "user_456", agent, scopes: ["customer.lookup", "stripe.refund"],
  issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString(), ...more,
});
const lookup = { name: "customer.lookup", arguments: { customer_id: "cust_123" } };
const refund = (amount: number) => ({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount } });
const text = (r: CallToolResult) => (r.content[0] as { text: string }).text;
const quietly = async <T>(fn: () => Promise<T>): Promise<T> => {
  const error = console.error;
  console.error = () => {};
  try {
    return await fn();
  } finally {
    console.error = error;
  }
};
/** replaces the policy file by rename, as an editor does */
const writePolicy = (fx: Fixture, policy: string) => {
  const path = join(fx.dir, "policy.cedar");
  writeFileSync(`${path}.tmp`, policy);
  renameSync(`${path}.tmp`, path);
};

describe("gateway rate limits", () => {
  it("an agent that calls a tool in a loop is refused after its limit, the refused calls reach no upstream, and the receipt names the limit", async () => {
    const g = await rateGateway((cfg) => { cfg.rateLimits = { agent: { minute: 3 } }; });
    const running = await serveHttp(g.host, { port: 0, log: () => {} });
    const clients: Client[] = [];
    const connect = async () => {
      const client = new Client({ name: "looping-agent", version: "0" });
      clients.push(client);
      await client.connect(new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: `Bearer ${grantHeader(g.grant)}` } } }));
      return client;
    };
    try {
      const agent = await connect();
      const results: CallToolResult[] = [];
      for (let i = 0; i < 5; i++) results.push(await agent.callTool(refund(100)) as CallToolResult);
      expect(results.map((r) => !!r.isError)).toEqual([false, false, false, true, true]);
      // each refund let through made two requests, the gateway's own customer lookup for the policy and the refund
      expect(g.api.hits).toHaveLength(6);
      expect(results.slice(0, 3).map((r) => g.receipt(r).rate!.agent.minute)).toEqual([1, 2, 3]);

      const limit = 'rate limit rateLimits.agent.minute is 3: 3 calls by agent "support-agent" in the last 60 seconds';
      expect(text(results[3]!)).toContain(limit);
      const refused = g.receipt(results[3]!);
      expect(refused.policy).toMatchObject({ decision: "deny", reasons: [], errors: [limit] });
      expect(refused.policy!.enforced).toBeUndefined();
      expect(refused.execution).toMatchObject({ status: "denied", reason: limit });
      expect(refused.facts).toEqual({});
      // the counts this call would have made: a refused call is not counted, so the next one is refused at 4 again
      expect(refused.rate).toEqual({ agent: { burst: expect.any(Number), minute: 4, day: 4 }, tool: { burst: expect.any(Number), minute: 4, day: 4 }, provenance: "observed" });
      expect(g.receipt(results[4]!).rate!.agent.minute).toBe(4);

      // a new session under the same grant is the same agent, with the same count
      const again = await connect();
      const reconnected = await again.callTool(refund(100)) as CallToolResult;
      expect(text(reconnected)).toContain(limit);
      expect(g.api.hits).toHaveLength(6);
    } finally {
      for (const c of clients) await c.close().catch(() => {});
      await running.close();
      await g.close();
    }
  });

  it("a Cedar rule on context.rate decides, and a policy reload keeps the counts", async () => {
    const g = await rateGateway((cfg) => { cfg.rateLimits = {}; });
    const session = g.host.open(g.grant);
    try {
      for (let i = 1; i <= 3; i++) {
        const p = g.receipt(await session.handleCall(lookup));
        expect(p.policy!.decision).toBe("allow");
        expect(p.rate).toMatchObject({ agent: { minute: i }, tool: { minute: i }, provenance: "observed" });
      }
      const paced = `${POLICY}\nforbid(principal, action == Action::"customer.lookup", resource)\nwhen { context.rate.agent.minute > 4 };\n`;
      writePolicy(g.fx, paced);
      const fourth = g.receipt(await quietly(() => session.handleCall(lookup)));
      expect(fourth.policy).toMatchObject({ decision: "allow", policyDigest: policyDigest(paced) });
      expect(fourth.rate!.agent.minute).toBe(4);

      const fifth = await session.handleCall(lookup);
      expect(fifth.isError).toBe(true);
      const denied = g.receipt(fifth);
      expect(denied.policy).toMatchObject({ decision: "deny", reasons: ["policy2"], errors: [], policyDigest: policyDigest(paced) });
      expect(denied.rate).toMatchObject({ agent: { minute: 5 }, tool: { minute: 5 } });
      expect(g.api.hits).toHaveLength(4);
    } finally {
      await g.close();
    }
  });

  it("the tool list takes context.rate as unknown, as each call has counts: a rule on them hides no tool, and a listing is not counted", async () => {
    const paced = `${POLICY}\nforbid(principal, action == Action::"customer.lookup", resource)\nwhen { context.rate.agent.minute > 4 };\n`;
    const g = await rateGateway((cfg) => { cfg.rateLimits = {}; }, paced);
    const session = g.host.open(g.grant);
    try {
      for (let i = 0; i < 3; i++) expect((await session.listTools()).map((t) => t.name).sort()).toEqual(["customer.lookup", "stripe.refund"]);
      expect(g.receipt(await session.handleCall(lookup)).rate).toMatchObject({ agent: { minute: 1 }, tool: { minute: 1 } });
    } finally {
      await g.close();
    }
    // without rateLimits a call has no counts, so the rule fails to evaluate and denies every call
    const uncounted = await rateGateway(() => {}, paced);
    const other = uncounted.host.open(uncounted.grant);
    try {
      expect((await other.listTools()).map((t) => t.name)).toEqual(["stripe.refund"]);
      expect((await quietly(() => other.handleCall(lookup))).isError).toBe(true);
    } finally {
      await uncounted.close();
    }
  });

  it("an agent refused at its own limit takes no share of a tool's limit, so one looping agent does not lock the others out of the tool", async () => {
    const g = await rateGateway((cfg) => { cfg.rateLimits = { agent: { minute: 2 }, tools: { "customer.lookup": { minute: 3 } } }; });
    const looping = g.host.open(g.grant);
    const other = g.host.open(grantFor(g.fx, "report-agent"));
    try {
      const loop: CallToolResult[] = [];
      for (let i = 0; i < 5; i++) loop.push(await looping.handleCall(lookup));
      expect(loop.map((r) => !!r.isError)).toEqual([false, false, true, true, true]);
      expect(text(loop[2]!)).toContain('rate limit rateLimits.agent.minute is 2: 2 calls by agent "support-agent" in the last 60 seconds');

      const first = await other.handleCall(lookup);
      expect(first.isError).toBeFalsy();
      expect(g.receipt(first).rate).toMatchObject({ agent: { minute: 1 }, tool: { minute: 3 } });
      const second = g.receipt(await other.handleCall(lookup));
      expect(second.policy!.errors).toEqual(['rate limit rateLimits.tools["customer.lookup"].minute is 3: 3 calls to tool "customer.lookup" in the last 60 seconds']);
      expect(g.api.hits).toHaveLength(3);
    } finally {
      await g.close();
    }
  });

  it("a limit holds in observe mode, where the policy is not enforced, and \"*\" limits each tool on its own count", async () => {
    const g = await rateGateway((cfg) => { cfg.mode = "observe"; cfg.rateLimits = { tools: { "*": { burst: 1 } } }; }, "forbid(principal, action, resource);\n");
    const session: Gateway = g.host.open(g.grant);
    try {
      const observed = await session.handleCall(lookup);
      expect(observed.isError).toBeFalsy();
      expect(g.receipt(observed).policy).toMatchObject({ decision: "deny", enforced: false });

      const refused = g.receipt(await session.handleCall(lookup));
      expect(refused.policy!.errors).toEqual(['rate limit rateLimits.tools["*"].burst is 1: 1 call to tool "customer.lookup" in the last 10 seconds']);
      expect(refused.policy!.enforced).toBeUndefined();
      expect(refused.execution.status).toBe("denied");

      // another tool has its own count; the refund and its customer lookup reach the API
      expect((await session.handleCall(refund(100))).isError).toBeFalsy();
      expect(g.api.hits).toEqual(["GET /v1/customers/cust_123", "GET /v1/customers/cust_123", "POST /v1/refunds"]);
    } finally {
      await g.close();
    }
  });

  it("a call over a limit opens no approval request", async () => {
    const g = await rateGateway((cfg) => {
      cfg.rateLimits = { agent: { minute: 1 } };
      cfg.approvals = { trustedKeys: ["keys/human.pub"], usedDir: "approvals-used", requests: { dir: "approval-requests" }, tools: [{ tool: "stripe.refund" }] };
    });
    const session = g.host.open(g.grant);
    try {
      expect(text(await session.handleCall(refund(100)))).toMatch(/approval required: request [0-9a-f]{64} is waiting for an approver/);
      expect(text(await session.handleCall(refund(200)))).toContain("rate limit rateLimits.agent.minute is 1");
      expect(readdirSync(join(g.fx.dir, "approval-requests"))).toHaveLength(1);
      expect(g.api.hits).toEqual([]);
    } finally {
      await g.close();
    }
  });

  it("a delegated grant counts as its first agent, the only one the principal's signature names", async () => {
    const g = await rateGateway((cfg) => { cfg.rateLimits = { agent: { minute: 2 } }; });
    const planner = generateKeyPair();
    const root = grantFor(g.fx, "support-agent", { agentKey: publicKeyToPem(planner.publicKey) });
    // the agent below names itself, so a new name for each call would otherwise be a new count
    const sub = (agent: string) => g.host.open(delegateFrom(root, planner, { agent, scopes: ["customer.lookup"] }));
    try {
      const first = g.receipt(await sub("sub-agent-1").handleCall(lookup));
      expect(first.agent.id).toBe("sub-agent-1");
      expect(first.rate!.agent.minute).toBe(1);
      expect(g.receipt(await g.host.open(root).handleCall(lookup)).rate!.agent.minute).toBe(2);
      const refused = g.receipt(await sub("sub-agent-2").handleCall(lookup));
      expect(refused.policy!.errors).toEqual(['rate limit rateLimits.agent.minute is 2: 2 calls by agent "support-agent" in the last 60 seconds']);
      expect(g.api.hits).toHaveLength(2);
    } finally {
      await g.close();
    }
  });

  it("a session opened with an access token counts as oauth:<client_id>: the client's users share one count, apart from a grant's agent of the same name", async () => {
    const audience = "https://tools.example/mcp";
    const as = await startIssuer(audience);
    const g = await rateGateway((cfg) => { cfg.rateLimits = { agent: { minute: 2 } }; cfg.oauth = { issuer: as.issuer, audience }; });
    const tokenFor = (sub: string) => g.host.openToken(as.mint({ scope: "customer.lookup", claims: { sub } }));
    try {
      const alice = await tokenFor("user_456");
      const bob = await tokenFor("user_789");
      expect(g.receipt(await alice.handleCall(lookup)).rate).toMatchObject({ agent: { minute: 1 }, provenance: "observed" });
      const second = g.receipt(await bob.handleCall(lookup));
      expect([second.agent.id, second.principal.id, second.rate!.agent.minute]).toEqual(["oauth:support-agent", "oauth:user_789", 2]);
      // a grant cannot name an oauth: agent, so the grant's support-agent is another count
      expect(g.receipt(await g.host.open(g.grant).handleCall(lookup)).rate!.agent.minute).toBe(1);
      const refused = await alice.handleCall(lookup);
      expect(refused.isError).toBe(true);
      expect(g.receipt(refused).policy!.errors).toEqual(['rate limit rateLimits.agent.minute is 2: 2 calls by agent "oauth:support-agent" in the last 60 seconds']);
      expect(g.api.hits).toHaveLength(3);
    } finally {
      await g.close();
      await as.close();
    }
  });

  it("a Cedar rule reads a token session's counts as context.rate, beside context.token", async () => {
    const audience = "https://tools.example/mcp";
    const as = await startIssuer(audience);
    const paced = `${POLICY}\nforbid(principal, action == Action::"customer.lookup", resource)\nwhen { context has token && context.rate.agent.minute > 1 };\n`;
    const g = await rateGateway((cfg) => { cfg.rateLimits = {}; cfg.oauth = { issuer: as.issuer, audience }; }, paced);
    try {
      const session = await g.host.openToken(as.mint({ scope: "customer.lookup" }));
      expect(g.receipt(await session.handleCall(lookup)).policy!.decision).toBe("allow");
      const second = await session.handleCall(lookup);
      expect(second.isError).toBe(true);
      expect(g.receipt(second)).toMatchObject({ policy: { decision: "deny", errors: [] }, rate: { agent: { minute: 2 } } });
      // the rule names the token, so a grant's calls go on
      const grantSession = g.host.open(g.grant);
      for (let i = 0; i < 2; i++) expect(g.receipt(await grantSession.handleCall(lookup)).policy!.decision).toBe("allow");
      expect(g.api.hits).toHaveLength(3);
    } finally {
      await g.close();
      await as.close();
    }
  });

  it("a call outside the grant's scopes, or under a grant that has expired or was revoked, is not counted", async () => {
    const g = await rateGateway((cfg) => {
      cfg.rateLimits = {};
      cfg.revokedGrants = "revoked.json";
      cfg.upstream.rest.tools.push({ name: "stripe.payout", method: "POST", path: "/v1/payouts" });
    }, POLICY, { now: () => 0 }); // the counts' clock stands still, so only a refusal could change them
    const expiring = g.host.open(grantFor(g.fx, "support-agent", { expiresAt: new Date(Date.now() + 60_000).toISOString() }));
    const revoked = grantFor(g.fx, "support-agent", { expiresAt: new Date(Date.now() + 1800_000).toISOString() });
    const session = g.host.open(revoked);
    try {
      expect(g.receipt(await session.handleCall(lookup)).rate).toMatchObject({ agent: { minute: 1 }, tool: { minute: 1 } });
      // an upstream offers it; the grant does not name it
      const outside = g.receipt(await session.handleCall({ name: "stripe.payout", arguments: { amount: 100 } }));
      expect(outside.policy!.errors).toEqual(['tool "stripe.payout" is not in the delegation scopes']);
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(Date.parse(expiring.delegation.expiresAt) + 1000);
      const late = await expiring.handleCall(lookup);
      vi.useRealTimers();
      revokeGrant(join(g.fx.dir, "revoked.json"), grantDigest(revoked));
      const after = await session.handleCall(lookup);
      for (const [refused, why] of [[outside, "is not in the delegation scopes"], [g.receipt(late), "delegation grant has expired"], [g.receipt(after), "delegation grant has been revoked"]] as const) {
        expect(JSON.stringify(refused.policy!.errors)).toContain(why);
        expect(refused.rate).toBeUndefined();
      }
      // the three refusals left the counts where the first call put them
      const next = g.receipt(await g.host.open(g.grant).handleCall(lookup));
      expect(next.rate).toMatchObject({ agent: { burst: 2, minute: 2, day: 2 }, tool: { burst: 2, minute: 2, day: 2 } });
    } finally {
      vi.useRealTimers();
      await g.close();
    }
  });

  it("the counts leave each window as it slides: 10 seconds, 60 seconds, and a day counted by the minute", async () => {
    // a monotonic clock in milliseconds that the test moves; the first calls fall 30 seconds into a minute
    let t = 5 * RATE_MINUTE_MS + 30_000;
    const g = await rateGateway((cfg) => { cfg.rateLimits = { agent: { burst: 2, minute: 3, day: 4 } }; }, POLICY, { now: () => t });
    const session = g.host.open(g.grant);
    const call = async () => g.receipt(await session.handleCall(lookup));
    const limit = (w: string, most: number, last: string) => [`rate limit rateLimits.agent.${w} is ${most}: ${most} calls by agent "support-agent" in the last ${last}`];
    try {
      expect((await call()).rate!.agent).toEqual({ burst: 1, minute: 1, day: 1 });
      expect((await call()).rate!.agent).toEqual({ burst: 2, minute: 2, day: 2 });
      expect((await call()).policy!.errors).toEqual(limit("burst", 2, "10 seconds"));
      t += RATE_BURST_MS;
      expect((await call()).rate!.agent).toEqual({ burst: 1, minute: 3, day: 3 });
      t += RATE_BURST_MS;
      expect((await call()).policy!.errors).toEqual(limit("minute", 3, "60 seconds"));
      t += RATE_MINUTE_MS;
      expect((await call()).rate!.agent).toEqual({ burst: 1, minute: 1, day: 4 });
      t += RATE_MINUTE_MS;
      expect((await call()).policy!.errors).toEqual(limit("day", 4, "24 hours"));
      // the three calls counted in minute 5 stay for a whole day after that minute ends, and not a millisecond longer
      t = (5 + 1 + 24 * 60) * RATE_MINUTE_MS - 1;
      expect((await call()).policy!.errors).toEqual(limit("day", 4, "24 hours"));
      t += 1;
      expect((await call()).rate!.agent).toEqual({ burst: 1, minute: 1, day: 2 });
      expect(g.api.hits).toHaveLength(5);
    } finally {
      await g.close();
    }
  });

  it("a limit on a tool no upstream offers stops the gateway at start, and a limit names a window", async () => {
    await expect(rateGateway((cfg) => { cfg.rateLimits = { tools: { "customer.lookups": { minute: 5 } } }; })).rejects.toThrow('rateLimits.tools names "customer.lookups", which no upstream offers');
    const base = { identity: { keyFile: "k" }, upstream: { command: "x" }, trustedPrincipalKeys: ["p"], policyFile: "policy.cedar", receiptsDir: "r", logFile: "l" };
    const parse = (rateLimits: unknown) => GatewayConfigSchema.safeParse({ ...base, rateLimits });
    expect(parse({ agent: { minute: 60 }, tools: { "*": { burst: 10 } } }).success).toBe(true);
    expect(parse({}).success).toBe(true);
    expect(parse({ agent: {} }).error?.issues[0]?.message).toBe("a rate limit names at least one of burst, minute, and day");
    expect(parse({ tools: { "stripe.refund": { day: 1000 } } }).success).toBe(true);
    expect(parse({ agent: { minute: 0 } }).success).toBe(false);
    expect(parse({ agent: { hour: 5 } }).success).toBe(false);
  });

  it("policy simulate replays a rule on context.rate with the counts each receipt recorded, and skips a call the limit refused", async () => {
    const g = await rateGateway((cfg) => { cfg.rateLimits = { agent: { minute: 3 } }; });
    const session = g.host.open(g.grant);
    try {
      const receipts: ReceiptPredicate[] = [];
      for (let i = 0; i < 4; i++) receipts.push(g.receipt(await session.handleCall(lookup)));
      const paced = `${POLICY}\nforbid(principal, action == Action::"customer.lookup", resource)\nwhen { context.rate.agent.minute > 1 };\n`;
      const report = simulatePolicy(paced, receipts);
      expect(report.evaluated).toBe(3);
      expect(report.unchanged).toBe(1);
      expect(report.changes.map((c) => c.receiptId).sort()).toEqual([receipts[1]!.receiptId, receipts[2]!.receiptId].sort());
      expect(report.skipped).toEqual([{ receiptId: receipts[3]!.receiptId, tool: "customer.lookup", reason: expect.stringMatching(/^non-policy gate: rate limit rateLimits\.agent\.minute is 3/) }]);
      // counts that are not whole numbers would make the rule fail, and the replay report a deny the gateway never made
      const malformed = { ...receipts[1]!, rate: { ...receipts[1]!.rate!, agent: { ...receipts[1]!.rate!.agent, minute: "2" } } } as unknown as ReceiptPredicate;
      expect(simulatePolicy(paced, [malformed]).skipped).toEqual([{ receiptId: malformed.receiptId, tool: "customer.lookup", reason: "malformed receipt: the recorded rate counts are malformed" }]);
    } finally {
      await g.close();
    }
  });

  it("under a private capture rule the counts are withheld, and policy simulate does not replay without them", async () => {
    const g = await rateGateway((cfg) => {
      cfg.rateLimits = {};
      cfg.capture = { "customer.lookup": { args: { mode: "digest", clear: ["customer_id"] } } };
    });
    const session = g.host.open(g.grant);
    try {
      const p = g.receipt(await session.handleCall(lookup));
      expect(isCommitment(p.rate)).toBe(true);
      expect(p.capture!.withheld).toContainEqual(["rate"]);
      expect(p.request.args).toEqual({ customer_id: "cust_123" });
      const paced = `${POLICY}\nforbid(principal, action == Action::"customer.lookup", resource)\nwhen { context.rate.agent.minute > 0 };\n`;
      expect(simulatePolicy(paced, [p]).skipped).toEqual([{ receiptId: p.receiptId, tool: "customer.lookup", reason: "required policy inputs are withheld: facts.argsFindings.value.$rest, rate" }]);
    } finally {
      await g.close();
    }
  });
});

describe("the rate tracker's count", () => {
  it("gives the arrivals in each window now and records none", () => {
    let t = 1_000;
    const tracker = createRateTracker(() => t, { sweepTimer: false });
    tracker.hit("a");
    tracker.hit("a");
    expect(tracker.count("a")).toEqual({ burst: 2, minute: 2 });
    expect(tracker.count("a")).toEqual({ burst: 2, minute: 2 });
    expect(tracker.count("b")).toEqual({ burst: 0, minute: 0 });
    expect(tracker.size()).toBe(1);
    t += RATE_BURST_MS;
    expect(tracker.count("a")).toEqual({ burst: 0, minute: 2 });
    expect(tracker.hit("a")).toEqual({ burst: 1, minute: 3 });
    t += RATE_MINUTE_MS;
    expect(tracker.count("a")).toEqual({ burst: 0, minute: 0 });
    expect(tracker.hit("a")).toEqual({ burst: 1, minute: 1 });
  });
});
