// A log outage after an ordinary call must not lose the receipt or tell the agent that the call failed: the signed
// receipt waits in the outbox and is appended when the log is back.
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { checkConfig } from "../src/check.ts";
import { loadConfig } from "../src/config.ts";
import { dsseSign, dsseVerify, generateKeyPair, loadPrivateKey, loadPublicKey, type Envelope } from "../src/crypto.ts";
import { createGatewayHost, LOG_PENDING_META_KEY, RECEIPT_META_KEY } from "../src/gateway.ts";
import { serveHttp } from "../src/gateway-http.ts";
import { fileLog, httpLog, serveLog, type LogSink } from "../src/log-sink.ts";
import { pathKey } from "../src/capture.ts";
import { RECEIPT_TYPE, type ReceiptBundle, type ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { financialFixture } from "../scripts/financial-fixture.ts";
import { buildFixture } from "../scripts/fixture.ts";
import { OPERATION_META_KEY } from "../src/operations.ts";
import { takeLock } from "../src/lock.ts";

const REFUND = { name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } };
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const decodeEnvelope = (env: Envelope) => JSON.parse(Buffer.from(env.payload, "base64").toString()) as ReceiptStatement;

/** A gateway whose log can be taken down, that counts the leaves the log took. */
async function outage(prefix: string, edit?: (config: Record<string, any>) => void) {
  const dir = mkdtempSync(join(tmpdir(), `agent-custody-outbox-${prefix}-`));
  const f = buildFixture(dir);
  if (edit) {
    const raw = JSON.parse(readFileSync(f.configFile, "utf8"));
    edit(raw);
    writeFileSync(f.configFile, JSON.stringify(raw));
  }
  const inner = fileLog(f.logFile, loadPrivateKey(join(dir, "keys", "gateway.key")));
  // `sink` is the log behind the outage, the local file log unless a test puts another in its place
  const state = { down: true, delayMs: 0, appended: [] as string[], sink: inner as LogSink };
  const log: LogSink = {
    kind: inner.kind,
    where: inner.where,
    async append(leaf) {
      if (state.down) throw new Error("log unreachable");
      if (state.delayMs) await sleep(state.delayMs);
      const entry = await state.sink.append(leaf);
      state.appended.push(decodeEnvelope(JSON.parse(leaf) as Envelope).predicate.receiptId);
      return entry;
    },
  };
  const cfg = loadConfig(f.configFile);
  const open = async (more: { autoFlush?: boolean } = {}) => createGatewayHost(cfg, { log, ...more });
  const host = await open();
  const gw = host.open(JSON.parse(readFileSync(cfg.grantFile!, "utf8")) as Envelope);
  const outbox = join(f.receiptsDir, "outbox");
  const pendingCall = async () => String((await gw.handleCall(REFUND))._meta?.[RECEIPT_META_KEY]);
  return { f, cfg, state, host, gw, open, outbox, pendingCall, keys: { issuerKeys: [loadPublicKey(f.gatewayPub)], principalKeys: [loadPublicKey(f.principalPub)], logFile: f.logFile } };
}

describe("the receipt outbox", () => {
  it("keeps the receipt of a call made while the log is down, returns the real result, and appends it later", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-outbox-"));
    const f = buildFixture(dir);
    const inner = fileLog(f.logFile, loadPrivateKey(join(dir, "keys", "gateway.key")));
    let down = false;
    const log: LogSink = { kind: inner.kind, where: inner.where, append: (leaf) => down ? Promise.reject(new Error("log unreachable")) : inner.append(leaf) };
    const cfg = loadConfig(f.configFile);
    const host = await createGatewayHost(cfg, { log });
    const gw = host.open(JSON.parse(readFileSync(cfg.grantFile!, "utf8")) as Envelope);
    try {
      down = true;
      const res = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
      expect(res.isError).toBeFalsy();
      expect(res._meta?.[LOG_PENDING_META_KEY]).toBe(true);
      const id = String(res._meta?.[RECEIPT_META_KEY]);
      expect(existsSync(join(f.receiptsDir, `${id}.json`))).toBe(false);
      expect(existsSync(join(f.receiptsDir, "outbox", `${id}.json`))).toBe(true);
      expect(host.pendingReceipts()).toBe(1);
      expect(await host.flushOutbox()).toEqual({ sent: 0, pending: 1, setAside: 0, foreign: 0, error: "log unreachable" });
      // the same signed receipt under another name is not appended under that name
      writeFileSync(join(f.receiptsDir, "outbox", "forged.json"), readFileSync(join(f.receiptsDir, "outbox", `${id}.json`)));

      down = false;
      expect(await host.flushOutbox()).toEqual({ sent: 1, pending: 0, setAside: 1, foreign: 0 });
      expect(readdirSync(join(f.receiptsDir, "outbox"))).toEqual(["forged.json.bad"]);
      expect(existsSync(join(f.receiptsDir, "forged.json"))).toBe(false);
      const bundle = JSON.parse(readFileSync(join(f.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle;
      const st = JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement;
      expect(st.predicate.execution.status).toBe("executed");
      const r = verifyBundle(bundle, { issuerKeys: [loadPublicKey(f.gatewayPub)], principalKeys: [loadPublicKey(f.principalPub)], logFile: f.logFile });
      expect(r.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([]);
    } finally {
      await host.close();
    }
  });

  it("a precommit tool is still withheld while the log is down, and its receipt waits in the outbox", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-outbox-pre-"));
    const f = buildFixture(dir);
    const raw = JSON.parse(readFileSync(f.configFile, "utf8"));
    raw.precommit = ["stripe.refund"];
    writeFileSync(f.configFile, JSON.stringify(raw));
    const log: LogSink = { kind: "file", where: f.logFile, append: () => Promise.reject(new Error("log unreachable")) };
    const cfg = loadConfig(f.configFile);
    const host = await createGatewayHost(cfg, { log });
    const gw = host.open(JSON.parse(readFileSync(cfg.grantFile!, "utf8")) as Envelope);
    try {
      const res = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
      expect(res.isError).toBe(true);
      expect((res.content[0] as { text: string }).text).toMatch(/^Not executed: the log did not commit the authorization/);
      expect(res._meta?.[LOG_PENDING_META_KEY]).toBe(true);
      expect(host.pendingReceipts()).toBe(1);
    } finally {
      await host.close();
    }
  });

  it("requirePrecommit refuses a remote log with an empty precommit", () => {
    const f = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-outbox-strict-")));
    const raw = JSON.parse(readFileSync(f.configFile, "utf8"));
    delete raw.logFile;
    raw.log = { url: "http://127.0.0.1:9/" };
    raw.requirePrecommit = true;
    writeFileSync(f.configFile, JSON.stringify(raw));
    expect(() => loadConfig(f.configFile)).toThrow(/requirePrecommit is set and precommit is empty/);
    raw.precommit = ["*"];
    raw.log.keys = [f.gatewayPub];
    writeFileSync(f.configFile, JSON.stringify(raw));
    expect(loadConfig(f.configFile).requirePrecommit).toBe(true);
  });
});

describe("the outbox flush", () => {
  it("appends in the order of the calls, not in the order of the random receipt ids", async () => {
    const o = await outage("order");
    try {
      const ids: string[] = [];
      for (let i = 0; i < 6; i++) {
        ids.push(await o.pendingCall());
        await sleep(5);
      }
      o.state.down = false;
      expect(await o.host.flushOutbox()).toMatchObject({ sent: 6, pending: 0 });
      expect(o.state.appended).toEqual(ids);
    } finally {
      await o.host.close();
    }
  });

  it("sets aside a receipt the log refuses for good, with the log's answer, and appends the receipts behind it", async () => {
    // Calls made while the log was down wait in the outbox. The log comes back and refuses the oldest, which is over
    // its body limit, every time. Until now the flush stopped there, so no receipt behind it ever reached the log.
    const o = await outage("refused");
    const logKey = generateKeyPair();
    const token = randomUUID();
    const operatorLog = join(o.f.dir, "operator.jsonl");
    let server = await serveLog(operatorLog, logKey, { port: 0, maxBodyBytes: 16_384, tokens: [token] });
    const tried: string[] = [];
    const remote = (url: string): LogSink => {
      const sink = httpLog(url, { token, keys: [logKey] });
      return { ...sink, append: (leaf) => (tried.push(decodeEnvelope(JSON.parse(leaf) as Envelope).predicate.receiptId), sink.append(leaf)) };
    };
    o.state.sink = remote(server.url);
    const verifiesInLog = (id: string) => verifyBundle(JSON.parse(readFileSync(join(o.f.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle, { issuerKeys: o.keys.issuerKeys, principalKeys: o.keys.principalKeys, logKeys: [logKey] }).ok;
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const big = String((await o.gw.handleCall({ name: "stripe.refund", arguments: { customer_id: `cust_${"x".repeat(20_000)}`, amount: 2500 } }))._meta?.[RECEIPT_META_KEY]);
      const small: string[] = [];
      for (let i = 0; i < 5; i++) {
        await sleep(5);
        small.push(await o.pendingCall());
      }
      o.state.down = false;
      error.mockClear();

      const first = await o.host.flushOutbox();
      expect(first).toMatchObject({ sent: 5, pending: 0, setAside: 0, foreign: 0 });
      expect(first.error).toBeUndefined();
      expect(first.refused).toEqual([{ receiptId: big, error: expect.stringMatching(/refused the append: 413 .*larger than 16384 bytes/) }]);
      expect(o.state.appended).toEqual(small);
      for (const id of small) expect(verifiesInLog(id)).toBe(true);
      // kept whole beside the outbox with the log's answer, signed by this gateway, and not in the log
      expect(readdirSync(o.outbox)).toEqual([`${big}.json.refused`]);
      const kept = JSON.parse(readFileSync(join(o.outbox, `${big}.json.refused`), "utf8")) as { envelope: Envelope; refused: { at: string; status: number; error: string } };
      expect(kept.refused).toMatchObject({ status: 413, error: first.refused![0]!.error });
      expect(Number.isNaN(Date.parse(kept.refused.at))).toBe(false);
      expect(dsseVerify(kept.envelope, [loadPublicKey(o.f.gatewayPub)]).ok).toBe(true);
      expect(decodeEnvelope(kept.envelope).predicate.receiptId).toBe(big);
      expect(existsSync(join(o.f.receiptsDir, `${big}.json`))).toBe(false);
      // reported once by receipt id on stderr, and counted in the status output
      expect(error.mock.calls.flat().filter((line) => String(line).includes(big))).toEqual([expect.stringMatching(new RegExp(`receipt ${big} is not in the log: .*413.*outbox/${big}\\.json\\.refused`))]);
      expect([o.host.pendingReceipts(), o.host.refusedReceipts()]).toEqual([0, 1]);
      const http = await serveHttp(o.host, { port: 0, log: () => {} });
      try {
        expect(await (await fetch(new URL("/health", http.url))).json()).toEqual({ ok: true, sessions: 0, keyid: o.host.keyid, pendingReceipts: 0, refusedReceipts: 1 });
      } finally {
        await http.close();
      }

      // it is not sent again, and not reported again
      error.mockClear();
      expect(await o.host.flushOutbox()).toEqual({ sent: 0, pending: 0, setAside: 0, foreign: 0 });
      expect(tried.filter((id) => id === big)).toHaveLength(1);
      expect(error).not.toHaveBeenCalled();

      // the operator removes the cause (here the log's limit) and puts the entry back: the next flush appends it
      await server.close();
      server = await serveLog(operatorLog, logKey, { port: 0, maxBodyBytes: 1_048_576, tokens: [token] });
      o.state.sink = remote(server.url);
      renameSync(join(o.outbox, `${big}.json.refused`), join(o.outbox, `${big}.json`));
      expect(await o.host.flushOutbox()).toEqual({ sent: 1, pending: 0, setAside: 0, foreign: 0 });
      expect(verifiesInLog(big)).toBe(true);
      expect(readdirSync(o.outbox)).toEqual([]);
      expect(o.host.refusedReceipts()).toBe(0);
    } finally {
      error.mockRestore();
      await o.host.close();
      await server.close();
    }
  });

  it("stops at a refusal of the client, not of the receipt: a wrong token sets nothing aside, and the outbox empties once it is right", async () => {
    // a 401 is about the token, so every receipt would get it: setting each one aside would only empty the outbox
    const o = await outage("unauthorized");
    const logKey = generateKeyPair();
    const token = randomUUID();
    const server = await serveLog(join(o.f.dir, "operator.jsonl"), logKey, { port: 0, tokens: [token] });
    o.state.sink = httpLog(server.url, { token: randomUUID(), keys: [logKey] });
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const ids = [await o.pendingCall(), await o.pendingCall()];
      o.state.down = false;
      const refused = await o.host.flushOutbox();
      expect(refused).toMatchObject({ sent: 0, pending: 2, setAside: 0, foreign: 0, error: expect.stringMatching(/refused the append: 401/) });
      expect(refused.refused).toBeUndefined();
      expect(readdirSync(o.outbox).sort()).toEqual(ids.map((id) => `${id}.json`).sort());
      expect(o.host.refusedReceipts()).toBe(0);
      o.state.sink = httpLog(server.url, { token, keys: [logKey] });
      expect(await o.host.flushOutbox()).toEqual({ sent: 2, pending: 0, setAside: 0, foreign: 0 });
    } finally {
      error.mockRestore();
      await o.host.close();
      await server.close();
    }
  });

  it("does not store an undefined original for a financial operation whose receipt the log refuses, and keeps no outbox entry for it", async () => {
    const fx = await financialFixture(mkdtempSync(join(tmpdir(), "agent-custody-outbox-fin-")));
    const inner = fileLog(fx.logFile, loadPrivateKey(join(fx.dir, "keys", "gateway.key")));
    // the authorization is committed, the receipt is not
    const log: LogSink = { ...inner, async append(leaf) {
      if (!decodeEnvelope(JSON.parse(leaf) as Envelope).predicateType.includes("authorization")) throw new Error("receipt refused");
      return inner.append(leaf);
    } };
    const host = await createGatewayHost(loadConfig(fx.configFile), { log });
    try {
      const params = { name: "stripe.refund", arguments: { amount: 60, currency: "GBP" }, _meta: { [OPERATION_META_KEY]: "11111111-1111-4111-8111-111111111111" } };
      await expect(host.open(JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")) as Envelope).handleCall(params)).rejects.toThrow(/receipt refused/);
      expect(host.pendingReceipts()).toBe(0);
      expect(existsSync(join(fx.receiptsDir, "outbox"))).toBe(false);
    } finally {
      await host.close();
      await fx.close();
    }
  });

  it("does not append an entry that another key signed, and does not call it forged", async () => {
    const o = await outage("foreign");
    try {
      const id = await o.pendingCall();
      const own = JSON.parse(readFileSync(join(o.outbox, `${id}.json`), "utf8")) as { envelope: Envelope };
      const statement = decodeEnvelope(own.envelope);
      writeFileSync(join(o.outbox, `${id}.json`), JSON.stringify({ envelope: dsseSign(RECEIPT_TYPE, statement, generateKeyPair()) }));
      o.state.down = false;
      const error = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        expect(await o.host.flushOutbox()).toEqual({ sent: 0, pending: 1, setAside: 0, foreign: 1 });
        expect(error.mock.calls.flat().join("\n")).toMatch(/signed by a key other than/);
        expect(error.mock.calls.flat().join("\n")).not.toMatch(/forged/);
      } finally {
        error.mockRestore();
      }
      expect(readdirSync(o.outbox)).toEqual([`${id}.json`]);
      expect(o.state.appended).toEqual([]);
    } finally {
      await o.host.close();
    }
  });

  it("sets aside an entry that carries this key's id but a signature that does not verify", async () => {
    const o = await outage("tampered");
    try {
      const id = await o.pendingCall();
      const file = join(o.outbox, `${id}.json`);
      const entry = JSON.parse(readFileSync(file, "utf8")) as { envelope: Envelope };
      entry.envelope.payload = Buffer.from(JSON.stringify({ ...decodeEnvelope(entry.envelope), extra: 1 })).toString("base64");
      writeFileSync(file, JSON.stringify(entry));
      o.state.down = false;
      expect(await o.host.flushOutbox()).toEqual({ sent: 0, pending: 0, setAside: 1, foreign: 0 });
      expect(readdirSync(o.outbox)).toEqual([`${id}.json.bad`]);
      expect(o.state.appended).toEqual([]);
    } finally {
      await o.host.close();
    }
  });

  it("removes an entry whose bundle exists without appending it again", async () => {
    const o = await outage("bundle");
    try {
      const id = await o.pendingCall();
      writeFileSync(join(o.f.receiptsDir, `${id}.json`), "{}");
      o.state.down = false;
      expect(await o.host.flushOutbox()).toEqual({ sent: 1, pending: 0, setAside: 0, foreign: 0 });
      expect(o.state.appended).toEqual([]);
      expect(readdirSync(o.outbox)).toEqual([]);
    } finally {
      await o.host.close();
    }
  });

  it("keeps the salts of a receipt that waits in the outbox, so a flushed receipt can still be disclosed", async () => {
    const o = await outage("salts", (c) => { c.capture = { "*": { args: { mode: "digest", clear: ["amount"] } } }; });
    try {
      const id = await o.pendingCall();
      o.state.down = false;
      expect(await o.host.flushOutbox()).toMatchObject({ sent: 1, pending: 0 });
      const bundle = JSON.parse(readFileSync(join(o.f.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle;
      const { salts } = JSON.parse(readFileSync(join(o.f.receiptsDir, "salts", `${id}.json`), "utf8")) as { salts: Record<string, string> };
      const at = pathKey(["request", "args", "$rest"]);
      expect(salts[at]).toBeTruthy();
      const disclose = (value: unknown) => ({ receiptId: id, request: { args: { $rest: { $custody: "disclosed", salt: salts[at], value } } } });
      expect(verifyBundle(bundle, { ...o.keys, disclosed: disclose({ customer_id: "cust_123" }) }).ok).toBe(true);
      expect(verifyBundle(bundle, { ...o.keys, disclosed: disclose({ customer_id: "cust_999" }) }).ok).toBe(false);
    } finally {
      await o.host.close();
    }
  });

  it("does not append the leaf again after a failure that follows the append, and says so on stderr", async () => {
    const o = await outage("post-append");
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const id = await o.pendingCall();
      o.state.down = false;
      // a directory at the temporary name makes the bundle write fail after the log took the leaf
      mkdirSync(join(o.f.receiptsDir, `${id}.json.tmp`));
      const first = await o.host.flushOutbox();
      expect(first).toMatchObject({ sent: 0, pending: 1 });
      expect(first.error).toMatch(/EISDIR|directory/);
      expect(error.mock.calls.flat().join("\n")).toMatch(/EISDIR|directory/);
      expect(await o.host.flushOutbox()).toMatchObject({ sent: 0, pending: 1 });
      expect(o.state.appended).toEqual([id]);
      // a restarted gateway reads the recorded answer from the entry
      await o.host.close();
      const again = await o.open();
      rmSync(join(o.f.receiptsDir, `${id}.json.tmp`), { recursive: true });
      expect(await again.flushOutbox()).toEqual({ sent: 1, pending: 0, setAside: 0, foreign: 0 });
      await again.close();
      expect(o.state.appended).toEqual([id]);
      const r = verifyBundle(JSON.parse(readFileSync(join(o.f.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle, o.keys);
      expect(r.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual([]);
    } finally {
      error.mockRestore();
      await o.host.close();
    }
  });

  it("two gateways on one receipts directory append a receipt once", async () => {
    const o = await outage("two");
    const other = await o.open();
    try {
      const ids = [await o.pendingCall(), await o.pendingCall()];
      o.state.down = false;
      o.state.delayMs = 30;
      const results = await Promise.all([o.host.flushOutbox(), other.flushOutbox()]);
      expect(results.reduce((n, r) => n + r.sent, 0)).toBe(2);
      expect([...o.state.appended].sort()).toEqual([...ids].sort());
      expect(readdirSync(o.outbox)).toEqual([]);
    } finally {
      await other.close();
      await o.host.close();
    }
  });

  it("does nothing while another process holds the lock, and breaks a lock whose owner is gone", async () => {
    const o = await outage("lock");
    try {
      const id = await o.pendingCall();
      o.state.down = false;
      const lock = join(o.outbox, ".lock");
      takeLock(lock, 60_000);
      expect(await o.host.flushOutbox()).toEqual({ sent: 0, pending: 1, setAside: 0, foreign: 0 });
      expect(o.state.appended).toEqual([]);
      const gone = spawnSync(process.execPath, ["-e", "0"]).pid!;
      writeFileSync(lock, JSON.stringify({ ...JSON.parse(readFileSync(lock, "utf8")), pid: gone }));
      expect(await o.host.flushOutbox()).toMatchObject({ sent: 1, pending: 0 });
      expect(o.state.appended).toEqual([id]);
      expect(existsSync(lock)).toBe(false);
    } finally {
      await o.host.close();
    }
  });

  it("flushes at start only when the host serves, and close waits for the flush that runs", async () => {
    const quiet = await outage("quiet");
    const id = await quiet.pendingCall();
    quiet.state.down = false;
    await quiet.host.close();
    const idle = await quiet.open();
    await idle.close();
    expect(existsSync(join(quiet.outbox, `${id}.json`))).toBe(true);
    expect(quiet.state.appended).toEqual([]);
    quiet.state.delayMs = 50;
    const serving = await quiet.open({ autoFlush: true });
    await serving.close();
    expect(quiet.state.appended).toEqual([id]);
    expect(existsSync(join(quiet.f.receiptsDir, `${id}.json`))).toBe(true);
    expect(readdirSync(quiet.outbox)).toEqual([]);
  });

  it("check --connect with a scratch key leaves the outbox and the log as they are", async () => {
    const o = await outage("check");
    const id = await o.pendingCall();
    await o.host.close();
    o.state.down = false;
    rmSync(join(o.f.dir, "keys", "gateway.key"));
    const before = existsSync(o.f.logFile) ? readFileSync(o.f.logFile, "utf8") : "";
    const r = await checkConfig(o.f.configFile, { connect: true });
    expect(r.find((x) => x.check === "upstreams")?.level).toBe("ok");
    expect(readdirSync(o.outbox)).toEqual([`${id}.json`]);
    expect(existsSync(o.f.logFile) ? readFileSync(o.f.logFile, "utf8") : "").toBe(before);
  });
});
