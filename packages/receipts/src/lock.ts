// One lock file design for the files that many processes write: the outbox, the local receipt log, the witness state,
// and the revocation list.
import { randomUUID } from "node:crypto";
import { closeSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { ownerState, ownProcessStamp } from "./operations.ts";

/** A lock file that holds no readable owner is a lock that is being written. After this age it is a leftover. */
const UNREADABLE_STALE_MS = 60_000;
const pause = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

interface LockOwner { token: string; pid: number; start?: string; host: string }

function readOwner(lockFile: string): LockOwner | undefined {
  try {
    const o = JSON.parse(readFileSync(lockFile, "utf8")) as Partial<LockOwner> | null;
    return o && typeof o.token === "string" && typeof o.pid === "number" && typeof o.host === "string" ? (o as LockOwner) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A lock is stale when its owner is gone: on this host, no process has its PID, the process is a zombie, its start
 * time shows another process, or the PID is not valid. A live owner on this host, shown by its start time, keeps its
 * lock for as long as it runs, so a holder that is slow, or a laptop that sleeps, never loses it. `staleMs` applies
 * only to an owner whose state this host cannot see: an owner on another host, or one whose start time cannot be
 * compared. Such a lock is stale when nobody has touched it for `staleMs`. A file with no readable owner is stale
 * after a minute.
 */
function judge(lockFile: string, staleMs: number): "held" | "gone" | "stale" {
  try {
    const age = Date.now() - statSync(lockFile).mtimeMs;
    const owner = readOwner(lockFile);
    if (!owner) return age > UNREADABLE_STALE_MS ? "stale" : "held";
    const state = owner.host === hostname() ? ownerState(owner.pid, owner.start) : "unknown";
    if (state === "unknown") return age > staleMs ? "stale" : "held";
    return state === "alive" ? "held" : "stale";
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return "gone";
    throw e;
  }
}

/**
 * Runs `fn` while this process holds `<lock>.break`, and returns true; returns false when another process holds it.
 * A break, and the release of a lock that a process could judge stale, run under it, so no removal comes between the
 * check of another and its removal.
 */
function asBreaker(lockFile: string, fn: () => void): boolean {
  const breaker = `${lockFile}.break`;
  try {
    closeSync(openSync(breaker, "wx", 0o600));
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    try {
      // A holder keeps it for a few calls; one this old stopped while it held it. ponytail: two processes that remove
      // such a file at the same moment can then both hold `.break`; that needs a holder that stopped inside those calls.
      if (Date.now() - statSync(breaker).mtimeMs > UNREADABLE_STALE_MS) rmSync(breaker, { force: true });
    } catch {}
    return false;
  }
  try {
    fn();
  } finally {
    rmSync(breaker, { force: true });
  }
  return true;
}

/**
 * Removes the lock if it is stale. The judgment is made again under `<lock>.break`: a judgment from before that can
 * be old, because another process may have broken the same lock and taken a new one since.
 */
export function breakLock(lockFile: string, staleMs: number): void {
  asBreaker(lockFile, () => {
    if (judge(lockFile, staleMs) === "stale") rmSync(lockFile, { force: true });
  });
}

/**
 * Takes the lock with an exclusive create, and returns its release. The release removes the file only when it still
 * holds this call's token, and for a lock that another process could judge stale it checks and removes under
 * `<lock>.break`, so a holder whose lock was broken never removes the lock of the next holder. Returns undefined when a live holder has the lock. A lock file that is gone
 * between the create and the judgment is no reason to break anything: the caller tries the create again.
 */
export function takeLock(lockFile: string, staleMs: number): (() => void) | undefined {
  const token = randomUUID();
  const body = JSON.stringify({ token, pid: process.pid, start: ownProcessStamp(), host: hostname() });
  const mine = () => readOwner(lockFile)?.token === token;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const fd = openSync(lockFile, "wx", 0o600);
      try {
        writeFileSync(fd, body);
      } finally {
        closeSync(fd);
      }
      return () => {
        // While its owner runs, a lock is stale to nobody before `staleMs`. A younger lock stays this holder's from the
        // check to the removal, so its release skips `.break`; half of `staleMs` leaves room for the clock of another host.
        const age = Date.now() - (statSync(lockFile, { throwIfNoEntry: false })?.mtimeMs ?? 0);
        if (age < staleMs / 2 && mine()) return rmSync(lockFile, { force: true });
        while (mine() && !asBreaker(lockFile, () => { if (mine()) rmSync(lockFile, { force: true }); })) pause(2 + Math.random() * 8);
      };
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    }
    const j = judge(lockFile, staleMs);
    if (j === "held") return undefined;
    if (j === "stale") breakLock(lockFile, staleMs);
  }
  return undefined;
}

/** Runs `fn` under the lock. Waits up to `waitMs` for a live holder, then throws. */
export function withLock<T>(lockFile: string, opts: { staleMs: number; waitMs: number }, fn: () => T): T {
  const deadline = Date.now() + opts.waitMs;
  for (;;) {
    const release = takeLock(lockFile, opts.staleMs);
    if (release) {
      try {
        return fn();
      } finally {
        release();
      }
    }
    if (Date.now() > deadline) throw new Error(`${lockFile} is held by another process, so the file is not written. Remove the lock file if no agent-custody process runs.`);
    pause(2 + Math.random() * 8);
  }
}
