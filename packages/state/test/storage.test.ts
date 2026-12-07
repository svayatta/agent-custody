// The ledger must behave identically on JSONL, SQLite and Postgres. The whole ledger suite runs against all three;
// this file adds what differs: durability, in-place forget with no value left in the file, a second
// process seeing appends, and export back to the auditable JSONL.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { Ledger } from "../src/ledger.ts";
import { PGlite } from "@electric-sql/pglite";
import { testDb } from "../../receipts/test/pg.ts";
import { JsonlStore, PostgresStore, SqliteStore, openStore } from "../src/storage.ts";

const dir = () => mkdtempSync(join(tmpdir(), "storage-"));

describe("storage backends", () => {
  it("openStore picks SQLite by extension and JSONL otherwise", async () => {
    const d = dir();
    expect(openStore(join(d, "a.jsonl")).kind).toBe("jsonl");
    expect(openStore(join(d, "b.sqlite")).kind).toBe("sqlite");
    expect(openStore(join(d, "c.db")).kind).toBe("sqlite");
  });

  for (const [name, ext] of [["jsonl", "ledger.jsonl"], ["sqlite", "ledger.sqlite"]] as const) {
    describe(name, () => {
      it("survives reopening with the same beliefs and the same history", async () => {
        const f = join(dir(), ext);
        const l = new Ledger(f);
        const a = await l.assert({ subject: "s", predicate: "p", value: 1, space: "org", actor: "x" });
        await l.assert({ subject: "s", predicate: "p", value: 2, space: "org", actor: "y", supersedes: a.fact.factId });
        await l.hold({ factId: a.fact.factId, actor: "legal", reason: "r" });
        await l.close();
        const again = new Ledger(f);
        expect(await again.count()).toBe(3);
        expect((await again.asOf()).map((x) => x.value)).toEqual([2]);
        expect((await again.history(a.fact.factId)).map((e) => e.kind)).toEqual(["assert", "assert", "hold"]);
        expect(await again.held(a.fact.factId)).toBe(true);
        await again.close();
      });

      it("forget leaves no copy of the value in the file, and the export carries the tombstone", async () => {
        const f = join(dir(), ext);
        const l = new Ledger(f);
        const secret = await l.assert({ subject: "p:1", predicate: "ssn", value: "SSN-987-65-4321", space: "org", actor: "x" });
        await l.assert({ subject: "p:1", predicate: "plan", value: "pro", space: "org", actor: "x" });
        await l.forget({ factId: secret.fact.factId, actor: "dpo", reason: "request", keepDigest: true });
        await l.close();
        const bytes = readFileSync(f, "latin1");
        expect(bytes).not.toContain("SSN-987-65-4321");
        expect(bytes).toContain("pro");
        const again = new Ledger(f);
        expect((await again.facts()).find((x) => x.factId === secret.fact.factId)?.forgotten?.digestKind).toBe("sha256");
        expect((await again.export()).map((e) => e.kind)).toEqual(["assert", "assert", "forget"]);
        await again.close();
      });
    });
  }

  it("sqlite: a second process appending is seen on reopen, and the write-ahead log holds no forgotten value", async () => {
    const f = join(dir(), "shared.sqlite");
    const l = new Ledger(f);
    const a = await l.assert({ subject: "s", predicate: "p", value: "visible", space: "org", actor: "x" });
    const other = spawnSync(process.execPath, ["-e", `
      import("${join(import.meta.dirname, "..", "src", "index.ts")}").then(async ({ Ledger }) => {
        const l = new Ledger(${JSON.stringify(f)});
        await l.assert({ subject: "t", predicate: "q", value: "from-another-process", space: "org", actor: "y" });
        await l.close();
      });`], { encoding: "utf8", timeout: 30_000 });
    expect(other.status, other.stderr).toBe(0);
    await l.close();
    const again = new Ledger(f);
    expect(await again.count()).toBe(2);
    await again.forget({ factId: a.fact.factId, actor: "dpo", reason: "r" });
    await again.close();
    for (const suffix of ["", "-wal"]) {
      try {
        expect(readFileSync(f + suffix, "latin1")).not.toContain("visible");
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      }
    }
  });

  // A second server can start on the ledger while the first holds the write lock inside a step. The open takes the
  // planner's statistics when the ledger has none, as every new or still empty ledger has none, and that needs the
  // lock. The statistics can wait for the next open, but the server must start.
  it("sqlite: a ledger without statistics opens while another connection holds the write lock, and the next open takes them", async () => {
    const f = join(dir(), "opening.sqlite");
    const l = new Ledger(f);
    await l.assert({ subject: "s", predicate: "p", value: 1, space: "org", actor: "x" });
    await l.close();
    const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as { DatabaseSync: new (p: string) => { exec(sql: string): void; prepare(sql: string): { all(): unknown[] }; close(): void } };
    const other = new DatabaseSync(f);
    other.exec("DELETE FROM sqlite_stat1");
    other.exec("BEGIN IMMEDIATE");
    let store: SqliteStore;
    try {
      store = new SqliteStore(f);
      expect(await store.count()).toBe(1);
    } finally {
      other.exec("ROLLBACK");
      other.close();
    }
    // Opened before either store closes, so the statistics come from this open and not from a close.
    const next = new SqliteStore(f);
    const check = new DatabaseSync(f);
    expect(check.prepare("SELECT tbl FROM sqlite_stat1 WHERE tbl = 'events'").all()).not.toEqual([]);
    check.close();
    await next.close();
    await store.close();
  });

  it("sqlite: a forget whose checkpoint another connection blocks fails, and compact completes it later", async () => {
    const f = join(dir(), "busy.sqlite");
    const l = new Ledger(f);
    const a = await l.assert({ subject: "s", predicate: "p", value: "still-in-the-log", space: "org", actor: "x" });
    const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as { DatabaseSync: new (p: string) => { exec(sql: string): void; prepare(sql: string): { get(): unknown }; close(): void } };
    const reader = new DatabaseSync(f);
    reader.exec("BEGIN");
    reader.prepare("SELECT COUNT(*) FROM events").get();
    await expect(l.forget({ factId: a.fact.factId, actor: "dpo", reason: "r" })).rejects.toThrow(/checkpoint did not complete/);
    expect((await l.get(a.fact.factId))?.forgotten).toBeDefined();
    await expect(l.compact()).rejects.toThrow(/checkpoint did not complete/);
    reader.exec("COMMIT");
    reader.close();
    await l.compact();
    await l.close();
    for (const suffix of ["", "-wal"]) {
      try {
        expect(readFileSync(f + suffix, "latin1")).not.toContain("still-in-the-log");
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      }
    }
  });

  // A process closes its ledger when its writes have committed, and another process may be writing at that moment.
  // The close refreshes the statistics, which takes the write lock. The refresh can wait for a later close, but the
  // close must let go of the database and must not fail a caller whose writes are in.
  it("sqlite: close lets go of the database, and does not fail, while another connection holds the write lock", async () => {
    const f = join(dir(), "closing.sqlite");
    const store = new SqliteStore(f);
    await new Ledger(store).assert({ subject: "s", predicate: "p", value: 1, space: "org", actor: "x" });
    const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as { DatabaseSync: new (p: string) => { exec(sql: string): void; prepare(sql: string): { all(): unknown[] }; close(): void } };
    const other = new DatabaseSync(f);
    // The table has grown since its statistics were taken, so the close has statistics to refresh.
    expect(other.prepare("PRAGMA optimize(-1)").all()).not.toEqual([]);
    other.exec("BEGIN IMMEDIATE");
    try {
      await store.close();
      await expect(store.count()).rejects.toThrow(/not open/);
    } finally {
      other.exec("ROLLBACK");
      other.close();
    }
  });

  it("export writes the auditable JSONL from a SQLite ledger, and a JSONL ledger reads it back identically", async () => {
    const d = dir();
    const l = new Ledger(join(d, "ledger.sqlite"));
    await l.assert({ subject: "s", predicate: "p", value: { nested: [1, 2] }, space: "org", actor: "x" });
    await l.close();
    const r = spawnSync(process.execPath, [join(import.meta.dirname, "..", "src", "cli.ts"), "export", "--ledger", join(d, "ledger.sqlite"), "--out", join(d, "out.jsonl")], { encoding: "utf8", timeout: 30_000 });
    expect(r.status, r.stderr).toBe(0);
    const back = new Ledger(join(d, "out.jsonl"));
    expect(await back.export()).toEqual(await new Ledger(join(d, "ledger.sqlite")).export());
  });

  it("the stores can be passed directly", async () => {
    const d = dir();
    expect(new Ledger(new JsonlStore(join(d, "x.log"))).location).toMatch(/x\.log$/);
    expect(new Ledger(new SqliteStore(join(d, "y.sqlite"))).location).toMatch(/y\.sqlite$/);
  });
});

describe("sqlite: a ledger written before the query columns existed", () => {
  it("gets the columns filled from its JSON on open, and answers the indexed queries", async () => {
    const f = join(dir(), "old.sqlite");
    const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as { DatabaseSync: new (p: string) => { exec(sql: string): void; prepare(sql: string): { run(...a: unknown[]): unknown; all(): unknown[] }; close(): void } };
    const db = new DatabaseSync(f);
    db.exec("CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, tx_time TEXT NOT NULL, fact_id TEXT NOT NULL, json TEXT NOT NULL)");
    const assert = { eventId: "e1", kind: "assert", txTime: "2026-09-01T00:00:00.000Z", fact: { factId: "f1", subject: "acct:1", predicate: "plan", value: "pro", space: "org", actor: "x", source: { receiptId: null }, provenance: "attested", validFrom: "2026-09-01T00:00:00.000Z", validTo: null, confidence: null }, supersedes: null };
    const replacement = { ...assert, eventId: "e2", txTime: "2026-09-02T00:00:00.000Z", fact: { ...assert.fact, factId: "f2", value: "enterprise", validFrom: "2026-09-02T00:00:00.000Z" }, supersedes: "f1" };
    for (const e of [assert, replacement]) db.prepare("INSERT INTO events (event_id, kind, tx_time, fact_id, json) VALUES (?, ?, ?, ?, ?)").run(e.eventId, e.kind, e.txTime, e.fact.factId, JSON.stringify(e));
    db.close();
    const l = new Ledger(f);
    expect((await l.asOf({ subject: "acct:1", predicate: "plan" })).map((x) => x.value)).toEqual(["enterprise"]);
    expect((await l.asOf({ validAt: "2026-09-01T12:00:00.000Z" })).map((x) => x.value)).toEqual(["pro"]);
    expect((await l.history("f1")).map((e) => e.eventId)).toEqual(["e1", "e2"]);
    expect(await l.spaces()).toEqual(["org"]);
    await l.close();
    const check = new DatabaseSync(f);
    expect(check.prepare("SELECT space, subject, predicate, supersedes FROM events ORDER BY seq").all()).toEqual([{ space: "org", subject: "acct:1", predicate: "plan", supersedes: null }, { space: "org", subject: "acct:1", predicate: "plan", supersedes: "f1" }]);
    check.close();
  });

  // The migration adds four columns and fills them from the JSON. An open can stop part-way: a crash, a row that the
  // fill cannot read, or another process that takes the write lock between two statements. Unless the migration is
  // one transaction, that leaves a ledger that no later open repairs: one where every open fails, or one whose old
  // facts are missing from every indexed query while the store opens without a word.
  type Db = { exec(sql: string): void; prepare(sql: string): { run(...a: unknown[]): unknown; all(): unknown[] }; close(): void };
  const { DatabaseSync: Sqlite } = createRequire(import.meta.url)("node:sqlite") as { DatabaseSync: { new (p: string): Db; prototype: Db } };
  const OLD_COLUMNS = ["seq", "event_id", "kind", "tx_time", "fact_id", "json"];
  const old = (): string => {
    const f = join(dir(), "old.sqlite");
    const db = new Sqlite(f);
    // The file as 0.1.8 and 0.1.9 left it: in WAL mode, with two indexes. Otherwise a held write lock stops the open
    // before the migration, or hides a migration that the open skipped.
    db.exec("PRAGMA journal_mode = WAL");
    db.exec("CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, tx_time TEXT NOT NULL, fact_id TEXT NOT NULL, json TEXT NOT NULL)");
    db.exec("CREATE INDEX events_fact ON events(fact_id); CREATE INDEX events_tx ON events(tx_time)");
    const assert ={ eventId: "e1", kind: "assert", txTime: "2026-09-01T00:00:00.000Z", fact: { factId: "f1", subject: "acct:1", predicate: "plan", value: "pro", space: "org", actor: "x", source: { receiptId: null }, provenance: "attested", validFrom: "2026-09-01T00:00:00.000Z", validTo: null, confidence: null }, supersedes: null };
    const replacement = { ...assert, eventId: "e2", txTime: "2026-09-02T00:00:00.000Z", fact: { ...assert.fact, factId: "f2", value: "enterprise", validFrom: "2026-09-02T00:00:00.000Z" }, supersedes: "f1" };
    for (const e of [assert, replacement]) db.prepare("INSERT INTO events (event_id, kind, tx_time, fact_id, json) VALUES (?, ?, ?, ?, ?)").run(e.eventId, e.kind, e.txTime, e.fact.factId, JSON.stringify(e));
    db.close();
    return f;
  };
  const columnsOf = (f: string): string[] => {
    const db = new Sqlite(f);
    const names = (db.prepare("PRAGMA table_info(events)").all() as { name: string }[]).map((c) => c.name);
    db.close();
    return names;
  };
  /** Each indexed query finds the old facts: by subject and predicate, by time, by what a fact supersedes, by space. */
  const answers = async (l: Ledger): Promise<void> => {
    expect((await l.asOf({ subject: "acct:1", predicate: "plan" })).map((x) => x.value)).toEqual(["enterprise"]);
    expect((await l.asOf({ validAt: "2026-09-01T12:00:00.000Z" })).map((x) => x.value)).toEqual(["pro"]);
    expect((await l.history("f1")).map((e) => e.eventId)).toEqual(["e1", "e2"]);
    expect(await l.spaces()).toEqual(["org"]);
    await l.close();
  };

  const stops: [string, RegExp, (f: string) => () => void][] = [
    ["a row that the fill cannot read", /malformed JSON/, (f) => {
      const db = new Sqlite(f);
      db.exec(`INSERT INTO events (event_id, kind, tx_time, fact_id, json) VALUES ('bad', 'assert', '2026-09-03T00:00:00.000Z', 'f3', '{')`);
      return () => {
        db.exec("DELETE FROM events WHERE event_id = 'bad'");
        db.close();
      };
    }],
    // A lock held from the start stops the open before it changes anything; the store cannot work without the columns.
    ["another connection that holds the write lock", /database is locked/, (f) => {
      const db = new Sqlite(f);
      db.exec("BEGIN IMMEDIATE");
      return () => {
        db.exec("ROLLBACK");
        db.close();
      };
    }],
  ];
  for (const [what, error, stop] of stops) {
    it(`an open stopped by ${what} throws, leaves the ledger as it was, and the next open migrates it`, async () => {
      const f = old();
      const resume = stop(f);
      expect(() => new SqliteStore(f)).toThrow(error);
      expect(columnsOf(f)).toEqual(OLD_COLUMNS);
      resume();
      await answers(new Ledger(f));
    });
  }

  it("an open that another open overtakes, after it looked at the columns and before it migrates, opens the ledger", async () => {
    // Two servers that start at once on an old ledger: the second migrates it between the first one's look at the
    // columns and its transaction. The first must see that under the lock, and not add a column twice.
    const f = old();
    const prepare = Sqlite.prototype.prepare;
    let overtaken = false;
    const spy = vi.spyOn(Sqlite.prototype, "prepare").mockImplementation(function (this: Db, sql: string) {
      const statement = prepare.call(this, sql);
      if (overtaken || sql !== "PRAGMA table_info(events)") return statement;
      overtaken = true;
      const look = statement.all();
      void new SqliteStore(f).close();
      return Object.assign(statement, { all: () => look });
    });
    let store: SqliteStore;
    try {
      store = new SqliteStore(f);
    } finally {
      spy.mockRestore();
    }
    expect(overtaken).toBe(true);
    await answers(new Ledger(store));
  });
});

describe("postgres", () => {
  it("one table is one ledger for every server that opens it: a write through one store is read through another", async () => {
    const db = await testDb();
    const writer = new Ledger(new PostgresStore(db, { table: "shared" }));
    const reader = new Ledger(new PostgresStore(db, { table: "shared" }));
    const a = await writer.assert({ subject: "s", predicate: "p", value: "from-writer", space: "org", actor: "x" });
    expect((await reader.asOf()).map((f) => f.value)).toEqual(["from-writer"]);
    await reader.hold({ factId: a.fact.factId, actor: "legal", reason: "matter" });
    await expect(writer.forget({ factId: a.fact.factId, actor: "dpo", reason: "r" })).rejects.toThrow(/legal hold/);
    expect(await writer.count()).toBe(2);
    await db.close();
  });

  it("spaces() lists the distinct spaces, sorted, and none on an empty ledger", async () => {
    const db = await testDb();
    const store = new PostgresStore(db, { table: "spaces" });
    expect(await store.spaces()).toEqual([]);
    const l = new Ledger(store);
    await l.assert({ subject: "s", predicate: "p", value: 1, space: "team:x", actor: "x" });
    await l.assert({ subject: "s", predicate: "p", value: 2, space: "org", actor: "x" });
    await l.assert({ subject: "t", predicate: "q", value: 3, space: "team:x", actor: "x" });
    expect(await store.spaces()).toEqual(["org", "team:x"]);
    expect(await l.spaces()).toEqual(["org", "team:x"]);
    await db.close();
  });

  it("forget leaves no copy of the value in the database files once the table is vacuumed", async () => {
    const dataDir = join(dir(), "pgdata");
    const db = new PGlite(dataDir);
    const l = new Ledger(new PostgresStore(db, { table: "custody" }));
    const secret = await l.assert({ subject: "p:1", predicate: "ssn", value: "SSN-987-65-4321", space: "org", actor: "x" });
    await l.assert({ subject: "p:1", predicate: "plan", value: "pro", space: "org", actor: "x" });
    await l.forget({ factId: secret.fact.factId, actor: "dpo", reason: "request", keepDigest: true });
    expect((await l.facts()).find((x) => x.factId === secret.fact.factId)?.forgotten?.digestKind).toBe("sha256");
    expect((await l.export()).map((e) => e.kind)).toEqual(["assert", "assert", "forget"]);
    await db.query("CHECKPOINT");
    await db.close();
    const hits = (await findInFiles(dataDir, "SSN-987-65-4321")).filter((p) => !p.includes("pg_wal"));
    expect(hits).toEqual([]);
    expect((await findInFiles(dataDir, "pro")).some((p) => p.includes("base"))).toBe(true);
  });

  it("without vacuum the old row image stays in the table file, which is what the option documents", async () => {
    const dataDir = join(dir(), "pgdata-novacuum");
    const db = new PGlite(dataDir);
    const l = new Ledger(new PostgresStore(db, { table: "custody", vacuum: false }));
    const secret = await l.assert({ subject: "p:1", predicate: "ssn", value: "SSN-111-22-3333", space: "org", actor: "x" });
    await l.forget({ factId: secret.fact.factId, actor: "dpo", reason: "request" });
    await db.query("CHECKPOINT");
    await db.close();
    expect((await findInFiles(dataDir, "SSN-111-22-3333")).some((p) => p.includes("base"))).toBe(true);
  });

  it("refuses a table name that is not a plain identifier", () => {
    expect(() => new PostgresStore(new PGlite(), { table: "events; DROP TABLE events" })).toThrow(/plain identifier/);
  });

  it("a postgres:// URL opens a store whose location names the host and table but never the password, or says to install pg", async () => {
    // Bun installs the optional pg peer here; a consumer without it gets the message instead of a resolution error.
    let store: ReturnType<typeof openStore>;
    try {
      store = openStore("postgres://user:hunter2@db.example.com:5432/custody?table=custody.events&vacuum=false&sslmode=require");
    } catch (e) {
      expect(String(e)).toMatch(/npm install pg/);
      return;
    }
    expect(store.kind).toBe("postgres");
    expect(store.location).toBe("postgres://user@db.example.com:5432/custody table custody.events");
    expect(store.location).not.toContain("hunter2");
    await store.close(); // the pool was never connected; ending it must not try to
  });
});

/** Files under a directory whose bytes contain the needle. */
async function findInFiles(root: string, needle: string): Promise<string[]> {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, entry.name);
      if (entry.isDirectory()) walk(p);
      else if (entry.isFile() && readFileSync(p, "latin1").includes(needle)) out.push(p);
    }
  };
  walk(root);
  return out;
}
