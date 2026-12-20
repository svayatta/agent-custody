// An operator who sees an agent misbehave has one command. It has to reach everything the agent holds: each grant, each
// access token, and the agents it delegated to. It has to work without having been set up, refuse rather than guess when
// its file is damaged, and leave a record of each refused call and of who gave the order.
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { checkConfig } from "../src/check.ts";
import { loadConfig } from "../src/config.ts";
import { serveConsole } from "../src/console.ts";
import { generateKeyPair, loadPrivateKey, loadPublicKey, publicKeyToPem, type Envelope } from "../src/crypto.ts";
import { createDelegation, delegateFrom } from "../src/delegation.ts";
import { createGatewayHost, RECEIPT_META_KEY, type GatewayHost } from "../src/gateway.ts";
import { grantHeader, serveHttp } from "../src/gateway-http.ts";
import type { ReceiptBundle } from "../src/receipt.ts";
import { simulatePolicy } from "../src/simulate.ts";
import { readStops, resumeAgent, stopAgent, stopsFile } from "../src/stops.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";
import { startIssuer, type FixtureIssuer } from "../scripts/oauth-issuer.ts";
import { decode } from "./helpers.ts";

const AUDIENCE = "https://tools.example/mcp";
const by = "test";
const reason = "refunds to one account";
let as: FixtureIssuer;
const hosts: GatewayHost[] = [];
beforeAll(async () => { as = await startIssuer(AUDIENCE); });
afterAll(async () => {
  for (const h of hosts) await h.close();
  await as.close();
});

async function setup(edit: (cfg: Record<string, any>) => void = () => {}) {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "stops-")));
  const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
  cfg.oauth = { issuer: as.issuer, audience: AUDIENCE, clockSkewSeconds: 0 };
  edit(cfg);
  writeFileSync(fx.configFile, JSON.stringify(cfg));
  const host = await createGatewayHost(loadConfig(fx.configFile));
  hosts.push(host);
  return { fx, host, file: stopsFile(fx.receiptsDir) };
}
const grantFor = (fx: Fixture, agent: string, more: Record<string, unknown> = {}): Envelope =>
  createDelegation(loadPrivateKey(join(fx.dir, "keys", "principal.key")), { version: "0.1", principal: "user_456", agent, scopes: ["customer.lookup", "stripe.refund"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString(), ...more });
const LOOKUP = { name: "customer.lookup", arguments: { customer_id: "cust_123" } };
const textOf = (r: CallToolResult) => (r.content as { text: string }[])[0]!.text;
const receiptOf = (fx: Fixture, r: CallToolResult) => {
  const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${String(r._meta![RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
  return { p: decode(bundle).predicate, ok: verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], upstreamKeys: [loadPublicKey(fx.upstreamPub)], logFile: fx.logFile }).ok };
};

describe("a stopped agent", () => {
  it("is refused on the next call of every grant it holds, and the calls of other agents go on", async () => {
    const { fx, host, file } = await setup();
    const first = host.open(grantFor(fx, "agent-a"));
    const second = host.open(grantFor(fx, "agent-a", { scopes: ["customer.lookup"] }));
    const other = host.open(grantFor(fx, "agent-b"));
    expect((await first.handleCall(LOOKUP)).isError).toBeFalsy();

    const { record } = stopAgent(file, { agent: "agent-a", reason, by });
    for (const s of [first, second, host.open(grantFor(fx, "agent-a"))]) {
      const r = await s.handleCall(LOOKUP);
      expect(textOf(r)).toContain(`agent "agent-a" was stopped by an operator (stop ${record.id})`);
      const { p, ok } = receiptOf(fx, r);
      expect(ok).toBe(true);
      expect(p.execution.status).toBe("denied");
      // the reason is the operator's: the agent and whoever reads the receipt get the stop's id
      expect(JSON.stringify(p) + textOf(r)).not.toContain(reason);
      // no policy text could have allowed it, so a replay must not claim that one would
      expect(simulatePolicy("permit(principal, action, resource);", [p])).toMatchObject({ evaluated: 0, skipped: [{ reason: expect.stringContaining("non-policy gate") }] });
      await expect(s.listTools()).rejects.toThrow(/was stopped by an operator/);
    }
    expect((await other.handleCall(LOOKUP)).isError).toBeFalsy();

    resumeAgent(file, { agent: "agent-a", reason: "a false alarm", by });
    expect((await first.handleCall(LOOKUP)).isError).toBeFalsy();
  });

  it("is refused with an access token too, which no revocation of a grant reaches", async () => {
    const { fx, host, file } = await setup();
    const s = await host.openToken(as.mint({ scope: "customer.lookup" }));
    expect((await s.handleCall(LOOKUP)).isError).toBeFalsy();
    stopAgent(file, { agent: s.agentId, reason, by });
    const r = await s.handleCall(LOOKUP);
    expect(textOf(r)).toContain('agent "oauth:support-agent" was stopped');
    expect(receiptOf(fx, r).ok).toBe(true);
  });

  it("cannot go on through an agent it delegated to, and an agent below can be stopped without the one above", async () => {
    const { fx, host, file } = await setup();
    const key = generateKeyPair();
    const root = grantFor(fx, "agent-a", { agentKey: publicKeyToPem(key.publicKey) });
    const above = host.open(root);
    const below = host.open(delegateFrom(root, key, { agent: "agent-sub", scopes: ["customer.lookup"] }));
    stopAgent(file, { agent: "agent-a", reason, by });
    expect(textOf(await below.handleCall(LOOKUP))).toContain('agent "agent-a" was stopped');
    resumeAgent(file, { agent: "agent-a", reason, by });
    stopAgent(file, { agent: "agent-sub", reason, by });
    expect((await below.handleCall(LOOKUP)).isError).toBe(true);
    expect((await above.handleCall(LOOKUP)).isError).toBeFalsy();
  });

  it("is refused in observe mode, which suspends the policy and nothing else", async () => {
    const { fx, host, file } = await setup((c) => { c.mode = "observe"; });
    stopAgent(file, { agent: "agent-a", reason, by });
    const { p, ok } = receiptOf(fx, await host.open(grantFor(fx, "agent-a")).handleCall(LOOKUP));
    expect([p.execution.status, p.policy!.enforced, ok]).toEqual(["denied", undefined, true]);
  });

  it("has a call withheld that was under way when the stop came, before it is forwarded", async () => {
    const { fx, host, file } = await setup();
    // the call has passed its first check and waits for its fact lookup when the operator stops the agent
    const held = host.open(grantFor(fx, "agent-a")).handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 100 } });
    stopAgent(file, { agent: "agent-a", reason, by });
    const { p, ok } = receiptOf(fx, await held);
    expect(p.policy!.decision).toBe("allow");
    expect(p.execution).toMatchObject({ status: "withheld", reason: expect.stringMatching(/^the agent "agent-a" was stopped by an operator \(stop .+\) before the call was forwarded$/) });
    expect(ok).toBe(true);
  });

  it("keeps its HTTP session, so that each call it tries has a receipt and a resume needs no new session", async () => {
    const { fx, host, file } = await setup();
    const running = await serveHttp(host, { port: 0, idleMs: 60_000, log: () => {} });
    const client = new Client({ name: "agent", version: "0" });
    try {
      await client.connect(new StreamableHTTPClientTransport(new URL(running.url), { requestInit: { headers: { authorization: `Bearer ${grantHeader(grantFor(fx, "agent-a"))}` } } }));
      stopAgent(file, { agent: "agent-a", reason, by });
      for (let i = 0; i < 2; i++) expect(receiptOf(fx, (await client.callTool(LOOKUP)) as CallToolResult).p.execution.status).toBe("denied");
      resumeAgent(file, { agent: "agent-a", reason, by });
      expect((await client.callTool(LOOKUP)).isError).toBeFalsy();
    } finally {
      await client.close();
      await running.close();
    }
  });
});

describe("the stop file", () => {
  it("stops every agent, and lifting that leaves a single agent's stop in force", async () => {
    const { fx, host, file } = await setup();
    const [a, b] = ["agent-a", "agent-b"].map((id) => host.open(grantFor(fx, id)));
    stopAgent(file, { agent: "agent-a", reason, by });
    stopAgent(file, { agent: null, reason, by });
    for (const s of [a!, b!]) expect(textOf(await s.handleCall(LOOKUP))).toContain("gateway was stopped by an operator");
    resumeAgent(file, { agent: null, reason, by });
    expect((await b!.handleCall(LOOKUP)).isError).toBeFalsy();
    expect((await a!.handleCall(LOOKUP)).isError).toBe(true);
  });

  it("stops everybody when it cannot be read, since the stop it holds may be this agent's", async () => {
    const { fx, host, file } = await setup();
    const s = host.open(grantFor(fx, "agent-a"));
    const said = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      for (const damaged of ["{", "null\n", '{"action":"stop","id":"x"}\n', '{"action":"halt","id":"x","agent":"agent-a"}\n']) {
        writeFileSync(file, damaged);
        const r = await s.handleCall(LOOKUP);
        expect(textOf(r), damaged).toContain("gateway cannot read its stop file");
        expect(receiptOf(fx, r).ok).toBe(true);
      }
      expect((await checkConfig(fx.configFile)).find((f) => f.check === "stops")).toMatchObject({ level: "error" });
    } finally {
      said.mockRestore();
    }
  });

  it("keeps who, when, and why of each stop and resume, and a second stop adds nothing", async () => {
    const file = stopsFile(mkdtempSync(join(tmpdir(), "stops-")));
    const { record } = stopAgent(file, { agent: "agent-a", reason, by: "alex" });
    expect(stopAgent(file, { agent: "agent-a", reason: "again", by: "sam" })).toEqual({ record, already: true });
    resumeAgent(file, { agent: "agent-a", reason: "fixed", by: "sam" });
    const lines = readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines).toMatchObject([{ action: "stop", agent: "agent-a", reason, by: "alex" }, { action: "resume", id: record.id, agent: "agent-a", reason: "fixed", by: "sam" }]);
    for (const l of lines) expect(new Date(l.at).toISOString()).toBe(l.at);
    expect(readStops(file)).toEqual([]);
    expect(() => resumeAgent(file, { agent: "agent-a", reason, by })).toThrow(/there is no stop of agent "agent-a" to lift/);
  });

  it("loses no stop when many processes stop agents at the same time", async () => {
    const file = stopsFile(mkdtempSync(join(tmpdir(), "stops-")));
    const module = resolve(import.meta.dirname, "../src/stops.ts");
    const startAt = Date.now() + 1500;
    await Promise.all(Array.from({ length: 6 }, (_, w) => new Promise<void>((done, fail) => {
      const script = `import { stopAgent } from ${JSON.stringify(module)}; await new Promise((r) => setTimeout(r, ${startAt} - Date.now())); for (let i = 0; i < 20; i++) stopAgent(${JSON.stringify(file)}, { agent: "w${w}-" + i, reason: "r", by: "t" });`;
      spawn(process.execPath, ["--input-type=module", "-e", script], { stdio: ["ignore", "ignore", "inherit"] }).on("exit", (code) => (code === 0 ? done() : fail(new Error(`exit ${code}`))));
    })));
    expect(readStops(file)).toHaveLength(120);
  }, 60_000);
});

describe("the commands and the console", () => {
  it("stop and resume work on a config that never mentions them, and say what is left in force", async () => {
    const { fx, host, file } = await setup();
    const cli = (...args: string[]) => {
      const r = spawnSync(process.execPath, [resolve(import.meta.dirname, "../src/cli.ts"), ...args, "--config", fx.configFile], { encoding: "utf8" });
      return { status: r.status, out: r.stdout, err: r.stderr };
    };
    const s = host.open(grantFor(fx, "agent-a"));
    for (const bad of [["stop"], ["stop", "--agent", "agent-a"], ["stop", "--agent", "agent-a", "--all", "--reason", "x"], ["stop", "--agent", "", "--reason", "x"], ["resume", "--agent", "agent-a", "--reason", "x"]]) expect(cli(...bad).status, bad.join(" ")).not.toBe(0);
    expect(existsSync(file)).toBe(false);

    expect(cli("stop", "--agent", "agent-a", "--reason", reason)).toMatchObject({ status: 0, out: expect.stringContaining('agent "agent-a" is stopped') });
    expect((await s.handleCall(LOOKUP)).isError).toBe(true);
    cli("stop", "--all", "--reason", "all of them");
    expect(cli("stop", "--list").out.trim().split("\n")).toHaveLength(2);
    expect((await checkConfig(fx.configFile)).filter((f) => f.check === "stops").map((f) => f.level)).toEqual(["warn", "warn"]);
    expect(cli("resume", "--all", "--reason", "over").out).toContain('stopped: "agent-a"');
    expect(cli("resume", "--agent", "agent-a", "--reason", "over").out).toContain("no agent is stopped");
    expect((await s.handleCall(LOOKUP)).isError).toBeFalsy();
  });

  it("the console stops, lists, and resumes, behind its token, and its audit trail says so", async () => {
    const { fx, host } = await setup();
    const con = await serveConsole({ configFile: fx.configFile, token: "console-token-for-the-test", port: 0, log: () => {} });
    const call = async (path: string, body?: unknown, token = "console-token-for-the-test") => {
      const r = await fetch(new URL(path, con.url), { method: body ? "POST" : "GET", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, ...(body ? { body: JSON.stringify(body) } : {}) });
      return { status: r.status, body: (await r.json()) as any };
    };
    try {
      const s = host.open(grantFor(fx, "agent-a"));
      expect((await call("/api/stops", { action: "stop", agent: "agent-a", reason }, "wrong")).status).toBe(401);
      for (const bad of [{ action: "stop", reason }, { action: "stop", agent: " ", reason }, { action: "stop", agent: "agent-a", reason: "" }, { action: "pause", agent: "agent-a", reason }]) expect((await call("/api/stops", bad)).status, JSON.stringify(bad)).toBe(400);
      expect((await call("/api/stops", { action: "resume", agent: "agent-a", reason })).status).toBe(409);
      expect((await s.handleCall(LOOKUP)).isError).toBeFalsy();

      expect((await call("/api/stops", { action: "stop", agent: "agent-a", reason })).status).toBe(200);
      expect((await call("/api/stops")).body.stops).toMatchObject([{ agent: "agent-a", reason, by: expect.stringMatching(/^console@/) }]);
      expect((await s.handleCall(LOOKUP)).isError).toBe(true);
      expect((await call("/api/stops", { action: "resume", agent: "agent-a", reason: "over" })).status).toBe(200);
      expect((await s.handleCall(LOOKUP)).isError).toBeFalsy();
      const actions = (await call("/api/audit")).body.entries.map((e: { action: string }) => e.action);
      expect(actions).toEqual(expect.arrayContaining(["agent.stop", "agent.resume"]));
    } finally {
      await con.close();
    }
  });
});
