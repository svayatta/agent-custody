// One lock design for the files that many processes write: the local log, its prune, and the outbox.
import { spawn, spawnSync } from "node:child_process";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { breakLock, ownProcessSpace, takeLock, withLock } from "../src/lock.ts";
import { leafHash, MerkleLog, rootOf } from "../src/log.ts";
import { pruneLog } from "../src/retention.ts";

const dir = () => mkdtempSync(join(tmpdir(), "mlock-"));
const cli = join(import.meta.dirname, "..", "src", "cli.ts");
// an owner on this host, on this kernel, and in this PID namespace, unless the test says otherwise
const ownerBody = (o: object) => JSON.stringify({ token: "other", host: hostname(), ...ownProcessSpace(), ...o });
const deadPid = () => {
  const child = spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" });
  return Number(child.stdout);
};

describe("the lock", () => {
  it("is held by one caller at a time, and a release removes only the lock of its own call", () => {
    const lock = join(dir(), "x.lock");
    const first = takeLock(lock, 60_000)!;
    expect(takeLock(lock, 60_000)).toBeUndefined();
    first();
    expect(existsSync(lock)).toBe(false);

    const stalled = takeLock(lock, 60_000)!;
    writeFileSync(lock, ownerBody({ pid: deadPid(), token: "gone" }));
    const next = takeLock(lock, 60_000)!;
    expect(next).toBeTypeOf("function");
    stalled();
    expect(existsSync(lock)).toBe(true);
    next();
    expect(existsSync(lock)).toBe(false);
  });

  it("breaks the lock of a process on this host that is gone, and never the lock of a live one", () => {
    const lock = join(dir(), "x.lock");
    writeFileSync(lock, ownerBody({ pid: deadPid() }));
    expect(takeLock(lock, 60_000)).toBeTypeOf("function");

    writeFileSync(lock, ownerBody({ pid: process.pid }));
    expect(takeLock(lock, 60_000)).toBeUndefined();
    const old = new Date(Date.now() - 120_000);
    utimesSync(lock, old, old);
    expect(takeLock(lock, 60_000)).toBeUndefined();
  });

  it("loses no acknowledged leaf when many processes append at the same time", async () => {
    const file = join(dir(), "log.jsonl");
    const logModule = join(import.meta.dirname, "..", "src", "log.ts");
    const writer = (w: number) =>
      new Promise<string>((done, fail) => {
        const script = `import { MerkleLog } from ${JSON.stringify(logModule)}; const log = new MerkleLog(${JSON.stringify(file)}); const out = []; for (let k = 0; k < 50; k++) out.push([log.append("w${w}-" + k).leafIndex, "w${w}-" + k]); process.stdout.write(JSON.stringify(out));`;
        const child = spawn(process.execPath, ["--input-type=module", "-e", script], { stdio: ["ignore", "pipe", "inherit"] });
        let out = "";
        child.stdout.on("data", (d) => (out += d));
        child.on("exit", (code) => (code === 0 ? done(out) : fail(new Error(`writer ${w} exited ${code}`))));
      });
    const acks = (await Promise.all(Array.from({ length: 20 }, (_, w) => writer(w)))).flatMap((o) => JSON.parse(o) as [number, string][]);
    const lines = readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l) as string);
    expect(acks).toHaveLength(1000);
    expect(lines).toHaveLength(1000);
    for (const [index, leaf] of acks) expect(lines[index]).toBe(leaf);
    expect(existsSync(`${file}.torn`)).toBe(false);
  }, 60_000);

  // The containers of one pod share a hostname, and each can have a PID namespace of its own. There the owner's pid
  // names no process, or another one, so the pid cannot say that the owner is gone. Taken at once, a live lock lets two
  // writers into one step: a hold recorded inside a forget, a leaf written over another.
  it("leaves the lock of an owner in another PID namespace on this host until it is stale", () => {
    const lock = join(dir(), "x.lock");
    writeFileSync(lock, ownerBody({ pid: deadPid(), pidns: "pid:[1]" }));
    expect(takeLock(lock, 60_000)).toBeUndefined();
    const old = new Date(Date.now() - 120_000);
    utimesSync(lock, old, old);
    expect(takeLock(lock, 60_000)).toBeTypeOf("function");
  });

  // An earlier version recorded no kernel and no namespace, so its owner may be in another container. Where /proc
  // does not exist, no owner records them, and the pid decides as before.
  it.skipIf(!ownProcessSpace().pidns)("leaves the lock of an earlier version, which names no PID namespace, until it is stale", () => {
    const lock = join(dir(), "x.lock");
    writeFileSync(lock, JSON.stringify({ token: "other", host: hostname(), pid: deadPid() }));
    expect(takeLock(lock, 60_000)).toBeUndefined();
    const old = new Date(Date.now() - 120_000);
    utimesSync(lock, old, old);
    expect(takeLock(lock, 60_000)).toBeTypeOf("function");
  });

  it("does not take the lock file of another host as dead, and leaves a lock file with no owner for a minute", () => {
    const lock = join(dir(), "x.lock");
    writeFileSync(lock, ownerBody({ pid: deadPid(), host: "another-host.example" }));
    expect(takeLock(lock, 60_000)).toBeUndefined();
    writeFileSync(lock, "");
    expect(takeLock(lock, 60_000)).toBeUndefined();
    const old = new Date(Date.now() - 120_000);
    utimesSync(lock, old, old);
    expect(takeLock(lock, 60_000)).toBeTypeOf("function");
  });
});

describe("the local log", () => {
  it("appends at once past the lock of a process that is gone", () => {
    const file = join(dir(), "log.jsonl");
    const log = new MerkleLog(file);
    log.append("x");
    writeFileSync(`${file}.lock`, ownerBody({ pid: deadPid() }));
    expect(log.append("y").leafIndex).toBe(1);
    expect(existsSync(`${file}.lock`)).toBe(false);
  });

  it("cuts a last line with no newline into <file>.torn, and the next append works", () => {
    const file = join(dir(), "log.jsonl");
    const log = new MerkleLog(file);
    log.append("one");
    log.append("two");
    appendFileSync(file, '"thr');
    // a reader sees the two whole leaves and does not parse the partial line
    expect(new MerkleLog(file).size).toBe(2);
    const proof = log.append("three");
    expect(proof.leafIndex).toBe(2);
    expect(readFileSync(`${file}.torn`, "utf8")).toBe('"thr');
    expect(readFileSync(file, "utf8").split("\n")).toEqual([JSON.stringify("one"), JSON.stringify("two"), JSON.stringify("three"), ""]);
    expect(new MerkleLog(file).root()).toBe(rootOf(["one", "two", "three"].map(leafHash)));
    // another handle that never saw the partial line gets the same result
    const other = new MerkleLog(file);
    appendFileSync(file, "42");
    expect(other.append("four").leafIndex).toBe(3);
    expect(readFileSync(`${file}.torn`, "utf8")).toBe('"thr42');
  });

  it("keeps a partial line that is valid JSON out of the log too", () => {
    const file = join(dir(), "log.jsonl");
    const log = new MerkleLog(file);
    log.append("one");
    appendFileSync(file, JSON.stringify("never acknowledged"));
    expect(log.append("two").leafIndex).toBe(1);
    expect(readFileSync(`${file}.torn`, "utf8")).toBe(JSON.stringify("never acknowledged"));
  });
});

// A log keeps one descriptor open for its appends. Each test fails if a leaf goes to a file the path no longer names,
// or lands anywhere but after the last whole line: the leaf would be acknowledged with a proof that no copy of the log backs.
describe("the descriptor a log keeps open for its appends", () => {
  const lines = (file: string) => readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as string);

  it("follows a prune, which renames a new file into place: the next leaf goes into the file the path names", () => {
    const file = join(dir(), "log.jsonl");
    const log = new MerkleLog(file);
    log.append("one");
    log.append("two");
    const before = statSync(file).ino;
    pruneLog(file, "2000-01-01T00:00:00Z");
    expect(statSync(file).ino).not.toBe(before);
    const proof = log.append("three");
    expect(lines(file)).toEqual(["one", "two", "three"]);
    expect([proof.leafIndex, proof.treeSize]).toEqual([2, 3]);
    expect(proof.rootHash).toBe(MerkleLog.rootFromFile(file, 3));
  });

  it("creates the file again when it was removed, and starts the tree again from it", () => {
    const file = join(dir(), "log.jsonl");
    const log = new MerkleLog(file);
    log.append("one");
    rmSync(file);
    const proof = log.append("two");
    expect(lines(file)).toEqual(["two"]);
    expect(proof.rootHash).toBe(rootOf([leafHash("two")]));
    expect(log.append("three").rootHash).toBe(MerkleLog.rootFromFile(file, 2));
  });

  it("writes after the last whole line when another handle appended and a writer died mid-line since its own last write", () => {
    const file = join(dir(), "log.jsonl");
    const a = new MerkleLog(file);
    const b = new MerkleLog(file);
    a.append("one");
    b.append("two");
    appendFileSync(file, '"thr');
    expect(a.append("three").leafIndex).toBe(2);
    expect(readFileSync(`${file}.torn`, "utf8")).toBe('"thr');
    expect(lines(file)).toEqual(["one", "two", "three"]);
    expect(b.append("four").rootHash).toBe(rootOf(["one", "two", "three", "four"].map(leafHash)));
  });

  it("opens the file again after close, so a closed log is still a log", () => {
    const file = join(dir(), "log.jsonl");
    const log = new MerkleLog(file);
    log.append("one");
    log.close();
    log.close();
    expect(log.append("two").leafIndex).toBe(1);
    expect(lines(file)).toEqual(["one", "two"]);
  });
});

describe("prune", () => {
  it("waits for the log lock, so a leaf that is appended during the prune is not lost", async () => {
    const d = dir();
    const file = join(d, "log.jsonl");
    new MerkleLog(file).append("one");
    const release = takeLock(`${file}.lock`, 60_000)!;
    const inode = statSync(file).ino;
    const child = spawn(process.execPath, [cli, "prune", "--log", file, "--before", "2000-01-01T00:00:00Z"], { stdio: "ignore" });
    const done = new Promise<number | null>((resolve) => child.on("close", resolve));
    // the prune rewrites the file through a rename: the inode changes only if it ran without the lock
    const until = Date.now() + 3000;
    while (Date.now() < until && statSync(file).ino === inode) await new Promise((r) => setTimeout(r, 50));
    expect(statSync(file).ino).toBe(inode);
    appendFileSync(file, JSON.stringify("two") + "\n");
    release();
    expect(await done).toBe(0);
    expect(readFileSync(file, "utf8").trim().split("\n")).toEqual([JSON.stringify("one"), JSON.stringify("two")]);
  }, 30_000);
});

// Contention, timeouts, and the races between judging a lock stale and breaking it.
describe("lock contention and break races", () => {
  it("withLock waits out waitMs under a live holder, then throws its message; free, it runs the work", () => {
    const lock = join(dir(), "x.lock");
    const release = takeLock(lock, 60_000)!;
    const started = Date.now();
    expect(() => withLock(lock, { staleMs: 60_000, waitMs: 200 }, () => "ran")).toThrow(/is held by another process/);
    expect(Date.now() - started).toBeGreaterThanOrEqual(100);
    release();
    expect(withLock(lock, { staleMs: 60_000, waitMs: 200 }, () => "ran")).toBe("ran");
    expect(existsSync(lock)).toBe(false);
  });

  it("a lock path under a regular file rethrows the filesystem error instead of waiting", () => {
    const d = dir();
    writeFileSync(join(d, "not-a-dir"), "hi");
    const lock = join(d, "not-a-dir", "x.lock");
    expect(() => takeLock(lock, 60_000)).toThrow(/ENOTDIR/);
    expect(() => withLock(lock, { staleMs: 60_000, waitMs: 50 }, () => {})).toThrow(/ENOTDIR/);
  });

  it("a held .break makes the caller back off, and the lock and the breaker both survive", () => {
    const lock = join(dir(), "x.lock");
    writeFileSync(lock, ownerBody({ pid: deadPid() }));
    writeFileSync(`${lock}.break`, "held by another breaker");
    expect(takeLock(lock, 60_000)).toBeUndefined();
    expect(readFileSync(lock, "utf8")).toContain('"other"');
    expect(existsSync(`${lock}.break`)).toBe(true);
  });

  it("a stale .break is cleared and the stale lock is then broken", () => {
    const lock = join(dir(), "x.lock");
    writeFileSync(lock, ownerBody({ pid: deadPid() }));
    writeFileSync(`${lock}.break`, "leftover breaker");
    const old = new Date(Date.now() - 120_000);
    utimesSync(`${lock}.break`, old, old);
    const release = takeLock(lock, 60_000);
    expect(release).toBeTypeOf("function");
    expect(existsSync(`${lock}.break`)).toBe(false);
    release!();
    expect(existsSync(lock)).toBe(false);
  });

  it("breakLock never takes a live lock judged stale under another owner", () => {
    const d = dir();
    const lock = join(d, "x.lock");
    // Record a stale owner's judgement, then put a live owner's file at the
    // lock path: breakLock with the old judgement must leave it alone. This
    // fails without the inode/token check and passes with it, every time.
    // (The old swap test could not make the interleaving deterministic: the
    // breaker kept seeing the same stale owner it had just judged.)
    writeFileSync(lock, ownerBody({ pid: deadPid(), token: "stale-0" }));
    const judged = { token: "stale-0", ino: statSync(lock).ino };
    const live = ownerBody({ pid: process.pid, token: "live-0" });
    writeFileSync(join(d, "live.json"), live);
    renameSync(join(d, "live.json"), lock);
    breakLock(lock, judged);
    expect(readFileSync(lock, "utf8")).toBe(live);
    expect(existsSync(`${lock}.break`)).toBe(false);
  });
});
