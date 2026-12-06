// Two memory servers on one ledger store are two processes, and so are a server and a scheduled sweep. Every rule of
// the ledger is a check followed by an append, so a rule holds only when no other writer changes the fact between the
// two. Each test starts a write somewhere else, lets it make its checks, and stops it before its first change to the
// store. Then this process starts the write that must lose, and the first write goes on. Without a lock that both
// writers hold, the second write does not wait, and both are recorded.
//
// JSONL and SQLite run the other write in a process of its own. Postgres runs in two forms: PGlite, which has one
// session, with two Ledger objects on one store; and a server in Docker with a process of its own, when a Docker
// daemon is there. Without one that form says so and skips.
import { execSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, statSync, truncateSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { PGlite } from "@electric-sql/pglite";
import { Ledger, type AssertEvent, type LedgerEvent } from "../src/ledger.ts";
import { PostgresStore, type EventStore } from "../src/storage.ts";

type Call = "assert" | "confirm" | "forget" | "repair";

/** A write somewhere else that has made its checks and waits before its first change to the store. */
interface Started {
  /** Lets the write go on. Resolves to "recorded", or to "refused: " and the ledger's message. */
  finish(): Promise<string>;
}

interface Opened {
  /** the ledger of this process */
  here: Ledger;
  /** starts a write on the same events somewhere else, and resolves when it waits before its first change or was refused */
  elsewhere(call: Call, input: object): Promise<Started>;
  /** a new reader of the same events, which holds nothing that this process read before */
  reader(): Ledger;
}

const children = new Set<ChildProcess>();
const ledgers = new Set<Ledger>();
const keep = (ledger: Ledger) => (ledgers.add(ledger), ledger);
afterEach(async () => {
  for (const child of children) child.kill();
  children.clear();
  for (const ledger of ledgers) await ledger.close().catch(() => {});
  ledgers.clear();
});

/** The other write in a process of its own, which opens the same location. */
function otherProcess(location: string) {
  return async (call: Call, input: object): Promise<Started> => {
    const child = spawn(process.execPath, [join(import.meta.dirname, "other-process.ts"), location, call, JSON.stringify(input)], { stdio: ["pipe", "pipe", "pipe"] });
    children.add(child);
    let out = "";
    let err = "";
    child.stderr.on("data", (d) => (err += d));
    child.stdin.on("error", () => {});
    const stopped = new Promise<void>((done) => child.stdout.on("data", (d) => (out += d).includes("stopped\n") && done()));
    const ended = new Promise<string>((done) => child.once("close", (code) => done(code === 0 ? out.trim().split("\n").pop()! : `the other process failed: ${err}`)));
    await Promise.race([stopped, ended]);
    return { finish: () => (child.stdin.end("\n"), ended) };
  };
}

/** The other write on a second Ledger over the same store object. */
function otherLedger(store: EventStore) {
  return async (call: Call, input: object): Promise<Started> => {
    let stop = () => {};
    let go = () => {};
    const stopped = new Promise<void>((done) => (stop = done));
    const released = new Promise<void>((done) => (go = done));
    const wait = () => (stop(), released);
    const ledger = new Ledger(
      new Proxy(store, {
        get: (t, k) => (k === "append" ? async (e: LedgerEvent) => (await wait(), t.append(e)) : k === "replaceAssert" ? async (e: AssertEvent) => (await wait(), t.replaceAssert(e)) : Reflect.get(t, k)),
      }),
    );
    const ended = (ledger[call] as (i: unknown) => Promise<unknown>)(input).then(
      () => "recorded",
      (e: Error) => `refused: ${e.message}`,
    );
    await Promise.race([stopped, ended]);
    return { finish: () => (go(), ended) };
  };
}

/** Time for a write that nothing holds back to finish. A write that waits for the other writer is still waiting after it. */
const unheld = (write: Promise<unknown>) =>
  Promise.race([
    write.then(
      () => {},
      () => {},
    ),
    new Promise<void>((done) => setTimeout(done, 200)),
  ]);

const dockerUp = (() => {
  try {
    return spawnSync("docker", ["info"], { encoding: "utf8", timeout: 10_000 }).status === 0;
  } catch {
    return false;
  }
})();

let pg: PGlite | null = null;
let container = "";
let server = "";
let tables = 0;

beforeAll(async () => {
  if (!dockerUp) return;
  container = `agent-custody-ledger-${process.pid}`;
  execSync(`docker run -d --rm --name ${container} -e POSTGRES_PASSWORD=pw -p 127.0.0.1:0:5432 pgvector/pgvector:pg16`, { stdio: "ignore", timeout: 120_000 });
  const port = execSync(`docker port ${container} 5432/tcp`, { encoding: "utf8" }).trim().split(":").pop();
  server = `postgres://postgres:pw@127.0.0.1:${port}/postgres`;
  // pg is an optional peer with no bundled types; loaded the way the CLI loads it
  const { Pool } = createRequire(import.meta.url)("pg") as { Pool: new (o: { connectionString: string }) => { query(text: string): Promise<unknown>; end(): Promise<void> } };
  const pool = new Pool({ connectionString: server });
  for (let i = 0; i < 60; i++) {
    try {
      await pool.query("SELECT 1");
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  await pool.end();
}, 180_000);

afterAll(async () => {
  await pg?.close();
  if (container) spawnSync("docker", ["rm", "-f", container], { stdio: "ignore" });
});

/** One ledger here and the other write in a process of its own, both opened from one location. */
const at = (location: string): Opened => ({ here: keep(new Ledger(location)), elsewhere: otherProcess(location), reader: () => keep(new Ledger(location)) });
const file = (name: string) => join(mkdtempSync(join(tmpdir(), "state-processes-")), name);

const backends: [string, () => Opened][] = [
  ["jsonl, in two processes", () => at(file("ledger.jsonl"))],
  ["sqlite, in two processes", () => at(file("ledger.sqlite"))],
  [
    "postgres, on two ledgers over one store",
    () => {
      const store = new PostgresStore((pg ??= new PGlite()), { table: `shared_${++tables}` });
      return { here: new Ledger(store), elsewhere: otherLedger(store), reader: () => new Ledger(store) };
    },
  ],
  ...(dockerUp ? [["postgres in Docker, in two processes", () => at(`${server}?table=shared_${++tables}`)] as [string, () => Opened]] : []),
];

describe.each(backends)("two writers on one ledger: %s", (_name, open) => {
  const fact = { subject: "acct:42", predicate: "credit_limit", space: "org", actor: "agent:billing" };

  // A legal hold is a promise that the value will still be there. The erasure made its check, "no hold stands",
  // before legal asked. A hold that is granted now would stand on a value that the other writer then removes.
  it("refuses a hold on a fact whose erasure another writer has begun", async () => {
    const { here, elsewhere } = open();
    const invoice = (await here.assert({ ...fact, predicate: "invoice", value: "the disputed invoice" })).fact.factId;
    const erasure = await elsewhere("forget", { factId: invoice, actor: "retention-job", reason: "retention" });
    const hold = here.hold({ factId: invoice, actor: "legal", reason: "litigation" });
    await unheld(hold);
    expect(await erasure.finish()).toBe("recorded");
    await expect(hold).rejects.toThrow(/already forgotten/);
    expect((await here.history(invoice)).map((e) => e.kind)).toEqual(["assert", "forget"]);
    expect(await here.held(invoice)).toBe(false);
  });

  // A confirmation says that an attested party vouches for the fact as it stands. A retraction that is recorded
  // between the confirmation's check and its append leaves a history in which the fact is confirmed after it was
  // withdrawn. So the retraction waits, and is recorded second.
  it("records a retraction after the confirmation that another writer has begun, never inside it", async () => {
    const { here, elsewhere } = open();
    const claim = (await here.assert({ ...fact, value: 5000 })).fact.factId;
    const confirmation = await elsewhere("confirm", { factId: claim, actor: "support-agent" });
    const retraction = here.retract({ factId: claim, actor: "agent:billing", reason: "wrong account" });
    await unheld(retraction);
    expect(await confirmation.finish()).toBe("recorded");
    await retraction;
    expect((await here.history(claim)).map((e) => e.kind)).toEqual(["assert", "confirm", "retract"]);
  });

  // A claimed-only retraction takes back a fact that nobody vouches for, and leaves an attested or confirmed fact
  // alone. A confirmation that another writer has begun makes the fact confirmed, so the retraction must see it and
  // refuse. Recorded inside the confirmation, it withdraws a fact that an attested party vouches for.
  it("refuses a claimed-only retraction of a fact whose confirmation another writer has begun", async () => {
    const { here, elsewhere } = open();
    const claim = (await here.assert({ ...fact, value: 5000 })).fact.factId;
    const confirmation = await elsewhere("confirm", { factId: claim, actor: "support-agent" });
    const retraction = here.retract({ factId: claim, actor: "agent:billing", reason: "wrong account", claimedOnly: true });
    await unheld(retraction);
    expect(await confirmation.finish()).toBe("recorded");
    await expect(retraction).rejects.toThrow(/attested or confirmed/);
    expect((await here.history(claim)).map((e) => e.kind)).toEqual(["assert", "confirm"]);
  });

  // "What is the credit limit" has one answer. Both replacements name the same fact, so the second must see the
  // first. Recorded together, both are believed.
  it("keeps one replacement of a fact that two writers supersede together", async () => {
    const { here, elsewhere } = open();
    const first = (await here.assert({ ...fact, value: 1000, provenance: "attested" })).fact.factId;
    const theirs = await elsewhere("assert", { ...fact, value: 2000, provenance: "attested", supersedes: first });
    const ours = here.assert({ ...fact, value: 3000, provenance: "attested", supersedes: first });
    await unheld(ours);
    expect(await theirs.finish()).toBe("recorded");
    await expect(ours).rejects.toThrow(/already superseded/);
    expect((await here.asOf()).map((f) => f.value)).toEqual([2000]);
  });

  // The memory server writes the stores first and the ledger second, and a repair removes a store entry that the
  // ledger has no fact for. The first record of a fact id wins. With both recorded, the ledger believes a fact whose
  // entry the repair then removes from the store.
  it("refuses the assert of a fact id whose repair another writer has begun", async () => {
    const { here, elsewhere } = open();
    const repair = await elsewhere("repair", { factId: "fact-1", store: "vec", externalId: "row-1", actor: "ops", reason: "no fact in the ledger" });
    const write = here.assert({ ...fact, factId: "fact-1", value: 1000 });
    await unheld(write);
    expect(await repair.finish()).toBe("recorded");
    await expect(write).rejects.toThrow(/claimed by a repair/);
    expect(await here.asOf()).toEqual([]);
  });

  // An erasure is certified to the person who asked for it. A process that read the ledger before the erasure must
  // not go on answering with the value.
  it("stops serving a value that another writer erased", async () => {
    const { here, elsewhere } = open();
    const secret = (await here.assert({ ...fact, predicate: "ssn", value: "SSN-987-65-4321" })).fact.factId;
    expect((await here.asOf()).map((f) => f.value)).toEqual(["SSN-987-65-4321"]);
    expect(await (await elsewhere("forget", { factId: secret, actor: "dpo", reason: "erasure request" })).finish()).toBe("recorded");
    expect(await here.asOf()).toEqual([]);
    expect((await here.get(secret))?.value).toBeNull();
  });

  // This process read the ledger before the other writer erased the value, and then erases another fact. Its write
  // must start from the store as it is now: a write from the earlier copy puts the erased value back in the store
  // and removes the record of its erasure.
  it("keeps a value erased by another writer when this process erases another fact afterwards", async () => {
    const { here, elsewhere, reader } = open();
    const secret = (await here.assert({ ...fact, predicate: "ssn", value: "SSN-987-65-4321" })).fact.factId;
    const note = (await here.assert({ ...fact, predicate: "note", value: "called on Monday" })).fact.factId;
    expect(await (await elsewhere("forget", { factId: secret, actor: "dpo", reason: "erasure request" })).finish()).toBe("recorded");
    await here.forget({ factId: note, actor: "dpo", reason: "erasure request" });
    const after = reader();
    expect(JSON.stringify(await after.export())).not.toContain("SSN-987-65-4321");
    expect((await after.history(secret)).map((e) => e.kind)).toEqual(["assert", "forget"]);
  });
});

describe("the last line of a JSONL ledger", () => {
  // A reader takes no lock, so it can read while another process is in the middle of its line. That line is not an
  // event yet, and the reader must not fail on it. A writer holds the lock, so such a line is one that a writer left
  // cut: an event appended after it would join it on one line, and neither would read again.
  it("reads the events before a line that is cut short, and refuses to write after it", async () => {
    const location = file("ledger.jsonl");
    const ledger = keep(new Ledger(location));
    await ledger.assert({ subject: "acct:42", predicate: "credit_limit", space: "org", actor: "agent:billing", value: 5000 });
    appendFileSync(location, '{"eventId":"e2","kind":"assert","txTime":"2026-');
    expect((await keep(new Ledger(location)).asOf()).map((f) => f.value)).toEqual([5000]);
    await expect(ledger.assert({ subject: "acct:42", predicate: "note", space: "org", actor: "agent:billing", value: "x" })).rejects.toThrow(/cut short/);
    expect(readFileSync(location, "utf8").endsWith('"txTime":"2026-')).toBe(true);
  });

  // A line cut just before its newline, or completed by hand, is a whole event with no newline after it. The next
  // event appended straight after it joins it on one line, and from then on no reader opens the file.
  it("puts the next event on a line of its own after a last event with no newline", async () => {
    const location = file("ledger.jsonl");
    await keep(new Ledger(location)).assert({ subject: "acct:42", predicate: "credit_limit", space: "org", actor: "agent:billing", value: 5000 });
    truncateSync(location, statSync(location).size - 1);
    await keep(new Ledger(location)).assert({ subject: "acct:42", predicate: "note", space: "org", actor: "agent:billing", value: "called on Monday" });
    expect((await keep(new Ledger(location)).asOf()).map((f) => f.value)).toEqual([5000, "called on Monday"]);
    expect(readFileSync(location, "utf8").split("\n")).toHaveLength(3);
  });
});

describe.skipIf(dockerUp)("two writers on one ledger: postgres in Docker, in two processes", () => {
  it("is skipped here because no Docker daemon is available to run a Postgres server", () => {
    console.warn("the two-process Postgres ledger tests are skipped: no Docker daemon");
  });
});
