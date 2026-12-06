// A log's signature on a head says: every head I signed before is a prefix of this one. So the server proves a head
// against the last head it signed before it signs, and that last head has to outlive the process. A restart, a
// second process, or a restore of the wrong file must not let the log sign a history that its earlier signatures
// contradict: a customer's receipt carries those signatures. Each test here stops the server, changes what is under
// it, starts a new server on the same storage, and tries a place where the server signs: an append, GET /head, and
// the checkpoint publisher.
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { testDb, type TestDb } from "./pg.ts";
import { dirCheckpoints, type CheckpointStore } from "../src/checkpoints.ts";
import { dsseVerify, generateKeyPair, type Envelope, type KeyPair } from "../src/crypto.ts";
import { leafHash, verifyConsistency } from "../src/log.ts";
import { CheckpointPublisher, fileResolver, serveLog, type LogResolver } from "../src/log-sink.ts";
import { fileBackend, PostgresLog } from "../src/log-store.ts";
import type { TreeHead } from "../src/receipt.ts";
import { localSigner } from "../src/signer.ts";

const headOf = (env: Envelope) => JSON.parse(Buffer.from(env.payload, "base64").toString()) as TreeHead;

/** One process's view of a log: a server, and the two requests that make it sign. */
async function started(source: string | LogResolver, key: KeyPair, checkpoints?: CheckpointStore) {
  const server = await serveLog(source, key, { port: 0, logId: "one-history", ...(checkpoints ? { checkpoints } : {}) });
  const answer = async (r: Response) => ({ status: r.status, body: (await r.json()) as { treeHead?: Envelope } });
  return {
    append: async (leaf: string) => answer(await fetch(new URL("append", server.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ leafHash: leafHash(leaf).toString("hex") }) })),
    head: async () => answer(await fetch(new URL("head", server.url))),
    consistency: async (from: number, to: number) => ((await (await fetch(new URL(`consistency?old=${from}&new=${to}`, server.url))).json()) as { hashes: string[] }).hashes,
    stop: () => server.close(),
  };
}

/** A file log of these leaves, written to `file` in place of what was there: the restore of a wrong copy. */
async function restoreOther(dir: string, file: string, leaves: string[]): Promise<void> {
  const other = join(dir, `other-${leaves.join("-")}.jsonl`);
  const log = fileBackend(other);
  for (const leaf of leaves) await log.appendHash(leafHash(leaf).toString("hex"));
  writeFileSync(file, readFileSync(other));
}

let alarms: MockInstance<typeof console.error>;
const alarmLines = () => alarms.mock.calls.flat().filter((line) => String(line).includes("ALARM"));
beforeEach(() => {
  alarms = vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  alarms.mockRestore();
});

describe("a file log that is restarted", () => {
  const fresh = () => {
    const dir = mkdtempSync(join(tmpdir(), "one-history-"));
    return { dir, file: join(dir, "log.jsonl"), key: generateKeyPair() };
  };

  it("signs on when the file is the history it signed, and refuses an append's head when the file came back empty", async () => {
    const { file, key } = fresh();
    const first = await started(file, key);
    expect((await first.append("a")).status).toBe(200);
    const b = await first.append("b");
    expect(b.status).toBe(200);
    await first.stop();

    // a restart alone: the next head extends the one that the first process signed
    const second = await started(file, key);
    const c = await second.append("c");
    expect(c.status).toBe(200);
    expect(dsseVerify(c.body.treeHead!, [key]).ok).toBe(true);
    expect(verifyConsistency(2, headOf(b.body.treeHead!).rootHash, 3, headOf(c.body.treeHead!).rootHash, await second.consistency(2, 3))).toBe(true);
    expect((await second.head()).status).toBe(200);
    expect(alarmLines()).toEqual([]);
    await second.stop();

    // a bad restore: the file is empty, and the new process has signed nothing itself
    writeFileSync(file, "");
    const third = await started(file, key);
    const d = await third.append("d");
    expect(d.status).toBe(500);
    expect(d.body.treeHead).toBeUndefined();
    expect(alarmLines().join("\n")).toMatch(/ALARM: the head at size 1 and the head signed at size 3 are not one history \(log one-history\); the new head was not signed/);
    await third.stop();
  });

  it("signs no head of another history for GET /head, and publishes no checkpoint of it", async () => {
    const { dir, file, key } = fresh();
    const store = dirCheckpoints(join(dir, "checkpoints"));
    const warned: string[] = [];
    const publish = () => new CheckpointPublisher(fileResolver(file, { logId: "one-history" }), localSigner(key), store, 300_000, (m) => warned.push(m)).publishOnce();
    const first = await started(file, key, store);
    await first.append("a");
    await first.append("b");
    expect((await publish()).map((c) => c.treeSize)).toEqual([2]);
    await first.stop();

    // as many leaves as before, and not the same leaves: no size gives it away
    await restoreOther(dir, file, ["x", "y"]);
    const second = await started(file, key, store);
    const polled = await second.head();
    expect(polled.status).toBe(500);
    expect(polled.body.treeHead).toBeUndefined();
    // a third leaf makes the log larger than the last checkpoint, which is when the publisher signs
    await restoreOther(dir, file, ["x", "y", "z"]);
    expect(await publish()).toEqual([]);
    expect((await store.latest("default"))!.treeSize).toBe(2);
    expect(warned.join("\n")).toMatch(/checkpoint for default failed: the head at size 3 and the head signed at size 2 are not one history/);
    expect(alarmLines()).toHaveLength(2);
    await second.stop();
  });

  it("with no record of its own, as after an upgrade, starts from the latest stored checkpoint", async () => {
    const { dir, file, key } = fresh();
    const store = dirCheckpoints(join(dir, "checkpoints"));
    const record = `${file}.signed-head`;
    const first = await started(file, key, store);
    for (const leaf of ["a", "b", "c"]) await first.append(leaf);
    await new CheckpointPublisher(fileResolver(file, { logId: "one-history" }), localSigner(key), store).publishOnce();
    await first.stop();

    // an older release kept no record. The next head extends the checkpoint: it is signed, and the record is there
    rmSync(record);
    const second = await started(file, key, store);
    const d = await second.append("d");
    expect(d.status).toBe(200);
    expect(JSON.parse(readFileSync(record, "utf8"))).toEqual({ treeSize: 4, rootHash: headOf(d.body.treeHead!).rootHash });
    await second.stop();

    // no record again, and a file that is not the history of the checkpoint
    rmSync(record);
    await restoreOther(dir, file, ["x"]);
    const third = await started(file, key, store);
    for (const refused of [await third.head(), await third.append("y")]) {
      expect(refused.status).toBe(500);
      expect(refused.body.treeHead).toBeUndefined();
    }
    expect(alarmLines().join("\n")).toMatch(/the head at size 1 and the head signed at size 3 are not one history/);
    expect(alarmLines().join("\n")).toMatch(/the head at size 2 and the head signed at size 3 are not one history/);
    await third.stop();
  });

  it("keeps the larger head in its record, and signs nothing while the record cannot be read", async () => {
    const { file, key } = fresh();
    const log = fileBackend(file);
    expect(await log.lastSigned()).toBeNull();
    await log.recordSigned({ treeSize: 5, rootHash: "aa".repeat(32) });
    // a head that a slower request signs later is smaller: it must not become what the next head is proven against
    await log.recordSigned({ treeSize: 3, rootHash: "bb".repeat(32) });
    expect(await log.lastSigned()).toEqual({ treeSize: 5, rootHash: "aa".repeat(32) });

    // a record that does not read is not "no record": the server would sign with nothing to prove against
    writeFileSync(`${file}.signed-head`, "{}");
    const server = await started(file, key);
    const refused = await server.append("a");
    expect(refused.status).toBe(500);
    expect(refused.body.treeHead).toBeUndefined();
    // the answer does not say why; the operator's log does
    expect(alarms.mock.calls.flat().join("\n")).toContain(`${file}.signed-head does not hold a tree size and a root hash`);
    await server.stop();
  });

  it("writes its record under the log's lock: a smaller head that another process is about to write does not replace a larger one", async () => {
    const { file } = fresh();
    const log = fileBackend(file);
    const record = `${file}.signed-head`;
    // Another process in the middle of recording: it holds the log's lock, has read the record, and writes its head after a pause.
    const other = `import { renameSync, writeFileSync } from "node:fs"; import { logLocked } from ${JSON.stringify(pathToFileURL(join(import.meta.dirname, "..", "src", "log.ts")).href)};
      logLocked(${JSON.stringify(file)}, () => {
        process.stdout.write("held");
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 400);
        writeFileSync(${JSON.stringify(`${record}.tmp`)}, JSON.stringify({ treeSize: 5, rootHash: "bb".repeat(32) }));
        renameSync(${JSON.stringify(`${record}.tmp`)}, ${JSON.stringify(record)});
      });`;
    const child = spawn(process.execPath, ["--input-type=module", "-e", other], { stdio: ["ignore", "pipe", "ignore"] });
    const ended = new Promise<number | null>((done) => child.once("close", done));
    await Promise.race([new Promise((held) => child.stdout.once("data", held)), ended.then((code) => Promise.reject(new Error(`the other process ended with code ${code} before it held the lock`)))]);
    await log.recordSigned({ treeSize: 9, rootHash: "aa".repeat(32) });
    expect(await ended).toBe(0);
    expect(await log.lastSigned()).toEqual({ treeSize: 9, rootHash: "aa".repeat(32) });
  }, 30_000);
});

describe("a Postgres log served by two processes", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await testDb();
    await db.query("SELECT 1");
  }, 60_000);
  afterAll(async () => {
    await db.close();
  });

  it("has one record for the tenant: the second process refuses a head that does not extend what the first signed", async () => {
    const key = generateKeyPair();
    const process = (log: PostgresLog) => started({ resolve: async () => ({ backend: log, logId: "one-history", authorize: async () => true }), tenants: async () => [null] }, key);
    const [one, two] = [new PostgresLog(db, "shared"), new PostgresLog(db, "shared")];
    const first = await process(one);
    await first.append("a");
    const b = await first.append("b");
    expect(b.status).toBe(200);
    expect(await two.lastSigned()).toEqual({ treeSize: 2, rootHash: headOf(b.body.treeHead!).rootHash });

    // the tenant's rows are gone, as after the restore of a dump that does not hold them
    await db.query("DELETE FROM log_nodes WHERE tenant_id = 'shared'");
    await db.query("DELETE FROM log_leaves WHERE tenant_id = 'shared'");
    const second = await process(two);
    const forked = await second.append("x");
    expect(forked.status).toBe(500);
    expect(forked.body.treeHead).toBeUndefined();
    expect(alarmLines().join("\n")).toMatch(/the head at size 1 and the head signed at size 2 are not one history/);

    // two processes that record at once leave the larger head
    await two.recordSigned({ treeSize: 1, rootHash: "00".repeat(32) });
    expect((await one.lastSigned())!.treeSize).toBe(2);
    await first.stop();
    await second.stop();
  }, 30_000);
});
