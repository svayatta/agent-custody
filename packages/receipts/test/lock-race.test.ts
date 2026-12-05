// Two processes can judge one lock stale at the same time. The first breaks it and takes a new lock; the second must
// not break that new lock on its old judgment. The test puts the first process's work at the moment the second
// takes `<lock>.break`, after its judgment. The new lock is at the same inode (inode numbers are reused) and is not
// written yet, so it matches the old judgment in every field but its age.
import { mkdtempSync, readFileSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";

const hook = vi.hoisted(() => ({ onBreak: undefined as (() => void) | undefined }));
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
  return { ...fs, default: { ...fs, openSync }, openSync };
});

const { takeLock } = await import("../src/lock.ts");

it("a lock that two processes judged stale is taken by one of them only", () => {
  const lock = join(mkdtempSync(join(tmpdir(), "lock-race-")), "x.lock");
  // a lock file with no owner that nobody touched for two minutes is stale
  writeFileSync(lock, "");
  const old = new Date(Date.now() - 120_000);
  utimesSync(lock, old, old);
  const ino = statSync(lock).ino;
  hook.onBreak = () => {
    const now = new Date();
    utimesSync(lock, now, now);
  };
  expect(takeLock(lock, 60_000)).toBeUndefined();
  expect(statSync(lock).ino).toBe(ino);
  expect(readFileSync(lock, "utf8")).toBe("");
});
