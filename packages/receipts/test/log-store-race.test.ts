// A transparency log has one job: every head it signs is a prefix of every later head. An append must therefore be
// answered from the tree the table holds, whatever else the process is doing at that moment. A customer's receipt
// carries the answer, and a root the table never held makes the log look as if it had signed two histories.
// The database here is PGlite, the real engine, or the server that TEST_DATABASE_URL names (test/pg.ts). The test changes one thing only: when an answer is delivered. A reader's
// answer and one COMMIT's answer are held back and delivered late, as a slow query and a busy connection deliver them.
// The last test is the server's own guard: whatever a backend answers, the server signs one history.
import { AsyncLocalStorage } from "node:async_hooks";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { testDb, type TestDb } from "./pg.ts";
import { dsseVerify, generateKeyPair, type Envelope } from "../src/crypto.ts";
import { consistencyProof, leafHash, rootOf, verifyConsistency, verifyInclusion } from "../src/log.ts";
import { serveLog, type LogResolver } from "../src/log-sink.ts";
import { fileBackend, PostgresLog, type AppendResult, type LogBackend, type PostgresLike } from "../src/log-store.ts";

let db: TestDb;
beforeAll(async () => {
  db = await testDb();
  await db.query("SELECT 1");
}, 60_000);
afterAll(async () => {
  await db.close();
});

type Held = "reader" | "commit";

/**
 * PGlite behind a client that can hold an answer back. Every statement runs at once and in order; only its answer
 * waits. The client is a pool, as the hosted log's is: a reader and an append are on different connections, so one
 * does not wait for the other's answer.
 */
function gated() {
  const who = new AsyncLocalStorage<"reader">();
  const waiting: Record<Held, (() => void)[]> = { reader: [], commit: [] };
  const seen: Record<Held, () => void> = { reader: () => {}, commit: () => {} };
  let readerStatements = 0;
  let readerFrom = Infinity;
  let commits = 0;
  const query: PostgresLike["query"] = async (text, values) => {
    const result = await db.query(text, values);
    const kind: Held | null = who.getStore() === "reader" && ++readerStatements >= readerFrom ? "reader" : text === "COMMIT" && commits-- > 0 ? "commit" : null;
    if (kind) {
      await new Promise<void>((deliver) => {
        waiting[kind].push(deliver);
        seen[kind]();
      });
    }
    return result;
  };
  const client: PostgresLike = { query, connect: async () => ({ query, release() {} }) };
  return {
    client,
    /** Runs `fn` as the reader: the answers to its statements are held back, beginning with the nth. */
    reader<T>(from: number, fn: () => Promise<T>): Promise<T> {
      readerFrom = from;
      return who.run("reader", fn);
    },
    holdNextCommit() {
      commits = 1;
    },
    /** Resolves when an answer of this kind is being held. */
    held: (kind: Held) => new Promise<void>((r) => (waiting[kind].length ? r() : (seen[kind] = r))),
    deliver(kind: Held) {
      for (const d of waiting[kind].splice(0)) d();
    },
  };
}

/** The table's own leaves for a tenant, in order: what every answer is measured against. */
async function tableLeaves(tenant: string): Promise<Buffer[]> {
  const rows = (await db.query("SELECT leaf_hash FROM log_leaves WHERE tenant_id = $1 ORDER BY seq", [tenant])).rows as { leaf_hash: Uint8Array }[];
  return rows.map((r) => Buffer.from(r.leaf_hash));
}

function expectFromTable(answer: AppendResult, leaf: string, leaves: Buffer[]) {
  expect(leaves[answer.leafIndex]?.toString("hex"), `the leaf is at the index the answer names (${answer.leafIndex})`).toBe(leafHash(leaf).toString("hex"));
  expect(answer.rootHash, `the answer's root is the table's root at size ${answer.treeSize}`).toBe(rootOf(leaves, answer.treeSize));
  expect(verifyInclusion(leafHash(leaf), answer, answer.rootHash)).toBe(true);
}

describe("PostgresLog while a reader's answer is on its way", () => {
  it("answers two appends from the table's tree when a slow read of an older state arrives between them", async () => {
    const g = gated();
    const log = new PostgresLog(g.client, "race");
    for (const leaf of ["a", "b", "c", "d"]) await log.append(leaf);
    // another process appends: the table has moved on without this instance
    await new PostgresLog(g.client, "race").append("e");

    // a reader finds that out, and the answer to what it asks next is slow
    const reading = g.reader(2, () => log.size());
    await Promise.race([reading, g.held("reader")]);
    const x1 = await log.append("x1");
    g.holdNextCommit();
    const second = log.append("x2");
    await g.held("commit");
    // the slow answer describes the table as it was before x1, and it arrives before x2's commit is acknowledged
    g.deliver("reader");
    await reading;
    g.deliver("commit");
    const x2 = await second;

    const leaves = await tableLeaves("race");
    expect(leaves).toHaveLength(7);
    expectFromTable(x1, "x1", leaves);
    expectFromTable(x2, "x2", leaves);
    // the two heads are one history: the later extends the earlier
    expect([x1.treeSize, x2.treeSize]).toEqual([6, 7]);
    expect(verifyConsistency(x1.treeSize, x1.rootHash, x2.treeSize, x2.rootHash, consistencyProof(leaves, x1.treeSize, x2.treeSize))).toBe(true);
    expect(await log.root()).toBe(rootOf(leaves));
  });

  it("answers an append from the table's tree when a reader re-reads the table before the append's commit is acknowledged", async () => {
    const g = gated();
    const log = new PostgresLog(g.client, "race-count");
    for (const leaf of ["a", "b", "c"]) await log.append(leaf);
    await new PostgresLog(g.client, "race-count").append("d");

    // every answer to the reader is slow, beginning with the first
    const reading = g.reader(1, () => log.size());
    await Promise.race([reading, g.held("reader")]);
    const x1 = await log.append("x1");
    g.holdNextCommit();
    const second = log.append("x2");
    await g.held("commit");
    // the reader now reads a table that holds x2, while the append that wrote x2 has not heard of its commit
    const drain = setInterval(() => g.deliver("reader"), 1);
    await reading;
    clearInterval(drain);
    g.deliver("commit");
    const x2 = await second;

    const leaves = await tableLeaves("race-count");
    expect(leaves).toHaveLength(6);
    expectFromTable(x1, "x1", leaves);
    expectFromTable(x2, "x2", leaves);
    expect(await log.size()).toBe(6);
  });
});

describe("the log server before it signs an append's head", () => {
  it("refuses a head that is not one history with the last head it signed, signs nothing for it, and tells the operator", async () => {
    const dir = mkdtempSync(join(tmpdir(), "one-history-"));
    const real = fileBackend(join(dir, "log.jsonl"));
    const elsewhere = fileBackend(join(dir, "elsewhere.jsonl"));
    // a backend with the fault this guards against: one append is answered from a tree the log does not hold
    let appends = 0;
    const backend: LogBackend = { ...real, appendHash: (hex) => (++appends === 2 ? elsewhere.appendHash(hex) : real.appendHash(hex)) };
    const resolver: LogResolver = { resolve: async () => ({ backend, logId: "one-history", authorize: async () => true }), tenants: async () => [null] };
    const key = generateKeyPair();
    const server = await serveLog(resolver, key, { port: 0 });
    const alarms = vi.spyOn(console, "error").mockImplementation(() => {});
    const append = async (leaf: string) => {
      const r = await fetch(new URL("append", server.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ leafHash: leafHash(leaf).toString("hex") }) });
      return { status: r.status, body: (await r.json()) as { treeHead?: Envelope; inclusion?: { treeSize: number }; error?: string } };
    };
    try {
      const first = await append("one");
      expect(first.status).toBe(200);
      // the answer names size 1 again, with another root: a client would take it, since its proof matches its own root
      const forked = await append("two");
      expect(forked.status).toBe(500);
      expect(forked.body.treeHead).toBeUndefined();
      expect(alarms.mock.calls.flat().join("\n")).toMatch(/ALARM: the head at size 1 and the head signed at size 1 are not one history \(log one-history\)/);
      // the log goes on: a head that extends the last signed one is signed
      const next = await append("three");
      expect(next.status).toBe(200);
      expect(next.body.inclusion!.treeSize).toBe(2);
      expect(dsseVerify(next.body.treeHead!, [key]).ok).toBe(true);
    } finally {
      alarms.mockRestore();
      await server.close();
    }
  });
});
