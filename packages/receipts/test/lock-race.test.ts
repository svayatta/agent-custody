// A stale lock is broken under `<lock>.break`. These tests put the work of another process at a set point in a
// break, through hooks in `node:fs`: when the breaker takes `<lock>.break`, and just after it reads the lock.
import { existsSync, mkdtempSync, readFileSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";

const hook = vi.hoisted(() => ({
  onBreak: undefined as (() => void) | undefined,
  onRead: undefined as ((path: string) => void) | undefined,
}));
vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const openSync = ((path: unknown, ...rest: unknown[]) => {
    if (typeof path === "string" && path.endsWith(".break") && hook.onBreak) {
      const run = hook.onBreak;
      hook.onBreak = undefined;
      run();
    }
    return (fs.openSync as (...a: unknown[]) => unknown)(path, ...rest);
  }) as typeof fs.openSync;
  const readFileSync = ((path: unknown, ...rest: unknown[]) => {
    const text = (fs.readFileSync as (...a: unknown[]) => unknown)(path, ...rest);
    hook.onRead?.(String(path));
    return text;
  }) as typeof fs.readFileSync;
  return { ...fs, default: { ...fs, openSync, readFileSync }, openSync, readFileSync };
});

const { takeLock } = await import("../src/lock.ts");

afterEach(() => {
  hook.onBreak = undefined;
  hook.onRead = undefined;
});

/** A lock file that nobody touched for two minutes. */
const oldLock = (body: string) => {
  const lock = join(mkdtempSync(join(tmpdir(), "lock-race-")), "x.lock");
  writeFileSync(lock, body);
  const old = new Date(Date.now() - 120_000);
  utimesSync(lock, old, old);
  return lock;
};

it("a lock that two processes judged stale is taken by one of them only", () => {
  // The first process breaks the lock and takes a new one after the second judged it. The new lock is at the same
  // inode (inode numbers are reused) and is not written yet, so it matches the old judgment in every field but its age.
  const lock = oldLock("");
  const ino = statSync(lock).ino;
  hook.onBreak = () => {
    const now = new Date();
    utimesSync(lock, now, now);
  };
  expect(takeLock(lock, 60_000)).toBeUndefined();
  expect(statSync(lock).ino).toBe(ino);
  expect(readFileSync(lock, "utf8")).toBe("");
});

it("a breaker that lost <lock>.break while it was stopped removes neither the new lock nor the new <lock>.break", () => {
  // While the breaker is stopped after its judgment, another process takes `.break` from it, breaks the lock and
  // takes a new one, in the same file.
  const lock = oldLock(JSON.stringify({ token: "old", pid: 1, host: "elsewhere" }));
  hook.onBreak = () => {
    hook.onRead = (path) => {
      if (path !== lock) return;
      hook.onRead = undefined;
      writeFileSync(lock, JSON.stringify({ token: "new", pid: 1, host: "elsewhere" }));
      writeFileSync(`${lock}.break`, "other");
    };
  };
  expect(takeLock(lock, 60_000)).toBeUndefined();
  expect(JSON.parse(readFileSync(lock, "utf8"))).toMatchObject({ token: "new" });
  expect(readFileSync(`${lock}.break`, "utf8")).toBe("other");
});

it("a lock that cannot be read for a reason other than its absence is not broken: the error goes to the caller", () => {
  const lock = oldLock("");
  hook.onRead = (path) => {
    if (path === lock) throw Object.assign(new Error(`EACCES: permission denied, open '${lock}'`), { code: "EACCES" });
  };
  expect(() => takeLock(lock, 60_000)).toThrow(/EACCES/);
  hook.onRead = undefined;
  expect(existsSync(lock)).toBe(true);
  expect(existsSync(`${lock}.break`)).toBe(false);
});
