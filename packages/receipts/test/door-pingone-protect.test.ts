// The PingOne Protect adapter in the door's partner slot. Protect's judgement is worth recording only as Protect gave
// it and bound to the arrival it judged: so a recorded evaluation becomes the verdict the adapter signs for this receipt
// and route, the policy decides on it, and the receipt carries it as attested, which the TypeScript, browser, and Python
// verifiers accept with the adapter's key and refuse without it (the Python side is in packages/python). Protect is
// told the address, the user agent, and the route, nothing else from the door's question. Anything short of a level
// and a score from Protect (an error, a refused token, a redirect, silence, an unknown level, no score) is no verdict,
// so the door refuses the arrival rather than allow it. Protect is a loopback stand-in with a recorded answer; nothing
// here calls Ping.
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { loadDoorConfig } from "../src/config.ts";
import { generateKeyPair, loadPublicKey, writeKeyPair, type KeyPair } from "../src/crypto.ts";
import { ARRIVAL_FACT, RECEIPT_HEADER, createDoorHost, serveDoor, type Arrival } from "../src/door.ts";
import { PARTNER_FACT, type PartnerQuestion } from "../src/door-partner.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildDoorFixture, startOrigin, type Origin } from "../scripts/door-fixture.ts";
import { protectHosts, startProtectAdapter, verdictOf, type ProtectAdapter } from "../scripts/pingone-protect.ts";
import { HIGH_RESULT, RECORDED_EVALUATION, startProtectStandIn, type ProtectStandIn } from "../scripts/pingone-protect-standin.ts";
import { publicKeyFromPem as webKey, verifyBundle as webVerify } from "../../../site/verifier/verify-web.ts";

const CLI = resolve(import.meta.dirname, "..", "src", "cli.ts");
const ADAPTER = resolve(import.meta.dirname, "..", "scripts", "pingone-protect.ts");
const PARTNER_CHECK = "fact partner signature (upstream key)";
/** The arrival the recording was made for: a browser on the API from 203.0.113.7, which the proxy in front of the door names. */
const BROWSER = { "user-agent": RECORDED_EVALUATION.event.browser.userAgent, "x-forwarded-for": RECORDED_EVALUATION.event.ip };
const POLICY = `permit(principal, action == Action::"catalogue", resource);
permit(principal, action == Action::"api", resource) when { context.facts has partner && context.facts.partner.verdict == "LOW" };
`;

let origin: Origin;
let stand: ProtectStandIn;
let engineKey: KeyPair;
let adapter: ProtectAdapter;
const closing: { close(): Promise<void> }[] = [];
beforeAll(async () => {
  origin = await startOrigin();
  stand = await startProtectStandIn();
  engineKey = generateKeyPair();
  adapter = await startProtectAdapter(engineKey, { environmentId: stand.environmentId, clientId: stand.clientId, clientSecret: stand.clientSecret, hosts: { api: stand.url, auth: stand.url } });
});
afterAll(async () => {
  for (const c of closing.reverse()) await c.close();
  await adapter.close();
  await stand.close();
  await origin.close();
});

const decode = (b: ReceiptBundle) => JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement;
const failing = (r: { checks: { name: string; ok: boolean }[] }) => r.checks.filter((c) => !c.ok).map((c) => c.name);

/** A door in front of the origin, behind a proxy, that asks the adapter about every arrival on `routes`. */
async function door(routes = ["api"]) {
  const fx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-pingone-")), origin.url, { trustProxy: true, partner: { engine: "pingone-protect", url: adapter.url, keyFile: "keys/engine.pub", routes } });
  const enginePub = writeKeyPair(engineKey, join(fx.dir, "keys"), "engine").pubFile;
  writeFileSync(join(fx.dir, "policy.cedar"), POLICY);
  const host = await createDoorHost(loadDoorConfig(fx.configFile));
  const running = await serveDoor(host, { port: 0, log: () => {} });
  closing.push({ close: async () => { await running.close(); await host.close(); } });
  const call = async (path: string, headers: Record<string, string> = BROWSER) => {
    const res = await fetch(`${running.url}${path}`, { headers });
    await res.arrayBuffer();
    const file = join(fx.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`);
    const bundle = JSON.parse(readFileSync(file, "utf8")) as ReceiptBundle;
    const st = decode(bundle);
    return { status: res.status, file, bundle, st, arrival: st.predicate.facts[ARRIVAL_FACT]!.value as Arrival };
  };
  return { fx, enginePub, call };
}

/** Asks the adapter as the door does, and gives its status and answer. */
async function ask(a: ProtectAdapter, question: Partial<PartnerQuestion> = {}) {
  const q: PartnerQuestion = { receiptId: randomUUID(), route: "api", method: "GET", path: "/api/orders", remote: "203.0.113.7", class: "unknown", headers: { "user-agent": "Mozilla/5.0 (Macintosh)" }, ...question };
  const res = await fetch(a.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(q) });
  return { status: res.status, answer: (await res.json()) as { verdict?: unknown; error?: string } };
}

describe("a recorded PingOne Protect evaluation as the door's partner verdict", () => {
  it("becomes a verdict signed for this receipt and route, read by the policy, carried as attested, and accepted by the CLI and browser verifiers with --upstream-key", async () => {
    const d = await door();
    const asked = stand.evaluations.length;
    const low = await d.call("/api/orders");
    expect(low.status).toBe(200);
    expect(low.arrival.partner).toEqual({ engine: "pingone-protect", outcome: "verified" });
    const fact = low.st.predicate.facts[PARTNER_FACT]!;
    expect(fact).toMatchObject({ tool: "door.partner", provenance: "attested" });
    expect(fact.value).toEqual({ engine: "pingone-protect", verdict: "LOW", score: 0 });

    // Protect was asked once, about this arrival, with exactly the event the recording echoes: no path, method, class,
    // receipt id, or other header leaves the adapter
    const { completionStatus: _, ...event } = RECORDED_EVALUATION.event;
    expect(stand.evaluations.slice(asked)).toEqual([{ event }]);

    const keys = { issuerKeys: [loadPublicKey(d.fx.doorPub)], principalKeys: [], logFile: d.fx.logFile };
    const ts = verifyBundle(low.bundle, { ...keys, upstreamKeys: [loadPublicKey(d.enginePub)] });
    expect(failing(ts)).toEqual([]);
    expect(ts.checks.find((c) => c.name === PARTNER_CHECK)).toMatchObject({ ok: true });

    // the CLI, with the adapter's key as an upstream key and without it
    const cli = (...extra: string[]) => spawnSync(process.execPath, [CLI, "verify", low.file, "--issuer-key", d.fx.doorPub, "--log", d.fx.logFile, ...extra], { encoding: "utf8", timeout: 60_000 });
    const withKey = cli("--upstream-key", d.enginePub);
    expect(withKey.status, withKey.stdout + withKey.stderr).toBe(0);
    expect(withKey.stdout).toContain(`PASS  ${PARTNER_CHECK}`);
    const withoutKey = cli();
    expect(withoutKey.status).toBe(1);
    expect(withoutKey.stdout).toContain(`FAIL  ${PARTNER_CHECK}`);

    // the browser verifier, the same way
    const pem = (file: string) => webKey(readFileSync(file, "utf8"));
    const logLeaves = readFileSync(d.fx.logFile, "utf8").trim().split("\n").map((l) => JSON.parse(l) as string);
    const web = { issuerKeys: [await pem(d.fx.doorPub)], principalKeys: [], logLeaves };
    const browser = await webVerify(low.bundle, { ...web, upstreamKeys: [await pem(d.enginePub)] });
    expect(failing(browser)).toEqual([]);
    expect(browser.checks.find((c) => c.name === PARTNER_CHECK)).toMatchObject({ ok: true });
    expect(failing(await webVerify(low.bundle, web))).toEqual([PARTNER_CHECK]);
  });

  it("carries Protect's HIGH, signed just the same, and the policy refuses the arrival on it", async () => {
    const d = await door();
    stand.result = HIGH_RESULT;
    try {
      const high = await d.call("/api/orders");
      expect(high.status).toBe(403);
      expect(high.st.predicate.facts[PARTNER_FACT]!.value).toEqual({ engine: "pingone-protect", verdict: "HIGH", score: 80 });
      expect(failing(verifyBundle(high.bundle, { issuerKeys: [loadPublicKey(d.fx.doorPub)], principalKeys: [], upstreamKeys: [loadPublicKey(d.enginePub)], logFile: d.fx.logFile }))).toEqual([]);
    } finally {
      stand.result = RECORDED_EVALUATION.result;
    }
  });

  it("is no verdict when Protect fails, so the door refuses the arrival with 503 and relays nothing, even where the policy alone would allow it", async () => {
    const d = await door(["*"]);
    stand.failWith = 500;
    try {
      const seen = origin.seen.length;
      // the catalogue's rule needs no verdict, so only partner.onFailure (deny, the default) can refuse it
      const r = await d.call("/catalogue/shoes");
      expect(r.status).toBe(503);
      expect(r.st.predicate.execution).toMatchObject({ status: "withheld" });
      expect(r.arrival.partner).toEqual({ engine: "pingone-protect", outcome: "unavailable", error: "the engine answered 502" });
      expect(r.st.predicate.facts[PARTNER_FACT]).toBeUndefined();
      expect(origin.seen.length).toBe(seen);
      expect(await ask(adapter)).toEqual({ status: 502, answer: { error: "Protect answered 500" } });
    } finally {
      delete stand.failWith;
    }
  });
});

describe("the adapter gives no verdict without a level and a score from Protect", () => {
  it("for an unknown level, no score, refused credentials, a Protect that does not answer in time, or one that redirects", async () => {
    const odd: [Record<string, unknown>, string][] = [
      [{ level: "SEVERE", score: 10, source: "AGGREGATED_SCORES", type: "VALUE" }, "the result's level is not LOW, MEDIUM, or HIGH"],
      [{ level: "LOW", source: "AGGREGATED_SCORES", type: "VALUE" }, "the result's score is not a number from 0 to 1000"],
    ];
    for (const [result, error] of odd) {
      stand.result = result;
      try {
        expect(await ask(adapter)).toEqual({ status: 502, answer: { error } });
      } finally {
        stand.result = RECORDED_EVALUATION.result;
      }
    }

    const wrongSecret = await startProtectAdapter(engineKey, { environmentId: stand.environmentId, clientId: stand.clientId, clientSecret: "not-the-secret", hosts: { api: stand.url, auth: stand.url } });
    try {
      expect(await ask(wrongSecret)).toEqual({ status: 502, answer: { error: "no evaluation from Protect: the token endpoint answered 401" } });
    } finally {
      await wrongSecret.close();
    }

    // one host that never answers, and one that sends every request on to the stand-in: the secret and the token must
    // not follow a redirect to another host, from the token endpoint or from the evaluation endpoint
    const elsewhere = createServer((req, res) => {
      if (req.url?.startsWith("/silent")) return;
      res.writeHead(307, { location: `${stand.url}${req.url!.slice("/moved".length)}` }).end();
    });
    await new Promise<void>((r) => elsewhere.listen(0, "127.0.0.1", r));
    const at = `http://127.0.0.1:${(elsewhere.address() as AddressInfo).port}`;
    const silent = await startProtectAdapter(engineKey, { environmentId: stand.environmentId, clientId: stand.clientId, clientSecret: stand.clientSecret, hosts: { api: `${at}/silent`, auth: `${at}/silent` }, timeoutMs: 200 });
    const moved = await startProtectAdapter(engineKey, { environmentId: stand.environmentId, clientId: stand.clientId, clientSecret: stand.clientSecret, hosts: { api: `${at}/moved`, auth: `${at}/moved` } });
    const evaluationMoved = await startProtectAdapter(engineKey, { environmentId: stand.environmentId, clientId: stand.clientId, clientSecret: stand.clientSecret, hosts: { api: `${at}/moved`, auth: stand.url } });
    try {
      const timedOut = await ask(silent);
      expect(timedOut.status).toBe(502);
      expect(timedOut.answer.error).toMatch(/^no evaluation from Protect: .*timeout/i);
      const tokens = stand.tokens;
      expect(await ask(moved)).toEqual({ status: 502, answer: { error: "no evaluation from Protect: the token endpoint answered 307" } });
      expect(stand.tokens).toBe(tokens);
      // a token from the stand-in, and then an evaluation endpoint that redirects: the token goes no further
      const evaluations = stand.evaluations.length;
      expect(await ask(evaluationMoved)).toEqual({ status: 502, answer: { error: "Protect answered 307" } });
      expect(stand.tokens).toBe(tokens + 1);
      expect(stand.evaluations.length).toBe(evaluations);
    } finally {
      await silent.close();
      await moved.close();
      await evaluationMoved.close();
      elsewhere.closeAllConnections();
      await new Promise<void>((r) => elsewhere.close(() => r()));
    }
  });

  it("reuses its token, and drops it when Protect refuses it, so the next arrival gets a new one", async () => {
    const a = await startProtectAdapter(engineKey, { environmentId: stand.environmentId, clientId: stand.clientId, clientSecret: stand.clientSecret, hosts: { api: stand.url, auth: stand.url } });
    try {
      const tokens = stand.tokens;
      expect((await ask(a)).status).toBe(200);
      expect((await ask(a)).status).toBe(200);
      expect(stand.tokens).toBe(tokens + 1);
      stand.revokeTokens();
      expect(await ask(a)).toEqual({ status: 502, answer: { error: "Protect answered 401" } });
      expect((await ask(a)).status).toBe(200);
      expect(stand.tokens).toBe(tokens + 2);
    } finally {
      await a.close();
    }
  });
});

describe("verdictOf", () => {
  it("maps Protect's documented results to the verdict: the level as Ping writes it, the score rounded up to a whole number", () => {
    expect(verdictOf("p", RECORDED_EVALUATION)).toEqual({ engine: "p", verdict: "LOW", score: 0 });
    // the example of Ping's "Reviewing risk evaluations": a recommended action is not carried
    expect(verdictOf("p", { result: { level: "HIGH", score: 80.0, source: "AGGREGATED_SCORES", recommendedAction: "BOT_MITIGATION", type: "VALUE" } })).toEqual({ engine: "p", verdict: "HIGH", score: 80 });
    // a score-based policy's thresholds run to 1000, and the example policy of Ping's risk policies reference calls 900 to 1000 HIGH
    expect(verdictOf("p", { result: { level: "HIGH", score: 1000 } })).toEqual({ engine: "p", verdict: "HIGH", score: 1000 });
    // Cedar has no floats; rounded up, a score never reads as less risky than Protect gave it
    expect(verdictOf("p", { result: { level: "MEDIUM", score: 754.2 } })).toEqual({ engine: "p", verdict: "MEDIUM", score: 755 });
  });

  it("refuses an evaluation that has no result or no known level", () => {
    for (const evaluation of [null, [], {}, { result: "LOW" }, { result: { score: 0 } }, { result: { level: "low", score: 0 } }, { result: { level: "SEVERE", score: 0 } }]) {
      expect(verdictOf("p", evaluation), JSON.stringify(evaluation)).toMatch(/^the (evaluation has no result|result's level is not LOW, MEDIUM, or HIGH)$/);
    }
  });

  it("refuses a level without a score from 0 to 1000: none, null, a string, a negative, past 1000, or not finite", () => {
    for (const score of [undefined, null, "0", -1, 1000.5, 1e300, NaN, Infinity]) {
      expect(verdictOf("p", { result: { level: "HIGH", score } }), String(score)).toBe("the result's score is not a number from 0 to 1000");
    }
  });
});

describe("the adapter's command", () => {
  it("names Ping's hosts by region and refuses a region Ping does not have", () => {
    expect(protectHosts("eu")).toEqual({ api: "https://api.pingone.eu", auth: "https://auth.pingone.eu" });
    expect(protectHosts("com.au")).toEqual({ api: "https://api.pingone.com.au", auth: "https://auth.pingone.com.au" });
    expect(() => protectHosts("us")).toThrow(/unknown PingOne region us/);
  });

  it("reads at most 64 KiB of a question, and asks Protect nothing about a larger one", async () => {
    const evaluations = stand.evaluations.length;
    expect(await ask(adapter, { path: `/api/${"a".repeat(70_000)}` })).toEqual({ status: 413, answer: { error: "the question is larger than 65536 bytes" } });
    expect(stand.evaluations.length).toBe(evaluations);
  });

  it("does not start on a port that is not one", () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-pingone-cli-"));
    const { keyFile } = writeKeyPair(generateKeyPair(), dir, "engine");
    const env = { ...process.env, PINGONE_CLIENT_ID: randomUUID(), PINGONE_CLIENT_SECRET: randomUUID() };
    for (const port of ["70000", "0", "8790.5", "http"]) {
      const r = spawnSync(process.execPath, [ADAPTER, "--key", keyFile, "--environment", "e", "--port", port], { encoding: "utf8", env, timeout: 30_000 });
      expect(r.status, port).toBe(2);
      expect(r.stderr).toContain(`--port must be a whole number from 1 to 65535, not ${port}`);
    }
  });

  it("takes the worker application's credentials from the environment only, and does not start without them", () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-pingone-cli-"));
    const { keyFile } = writeKeyPair(generateKeyPair(), dir, "engine");
    const env = { ...process.env, PINGONE_CLIENT_ID: "", PINGONE_CLIENT_SECRET: "" };
    const r = spawnSync(process.execPath, [ADAPTER, "--key", keyFile, "--environment", "e", "--client-id", "x", "--client-secret", "y"], { encoding: "utf8", env, timeout: 30_000 });
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("usage: PINGONE_CLIENT_ID=<id> PINGONE_CLIENT_SECRET=<secret> node scripts/pingone-protect.ts");
  });
});
