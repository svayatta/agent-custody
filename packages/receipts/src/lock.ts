// One lock file design for the files that many processes write: the outbox, the local receipt log, the witness state,
// and the revocation list.
import { randomUUID } from "node:crypto";
import { closeSync, openSync, readFileSync, readlinkSync, rmSync, statSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { ownerState, ownProcessStamp } from "./operations.ts";

/** A lock file that holds no readable owner is a lock that is being written. After this age it is a leftover. */
const UNREADABLE_STALE_MS = 60_000;
const pause = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

interface LockOwner { token: string; pid: number; start?: string; host: string; pidSpace?: string }

let space: string | null | undefined;
/**
 * On Linux, the PID namespace and the boot of this process. Two containers can have one host name and not see each
 * other's PIDs, and after a reboot a PID and its start time can come again. Undefined where there is no /proc.
 */
function pidSpace(): string | undefined {
  if (space === undefined) {
    try {
      space = `${readlinkSync("/proc/self/ns/pid")} ${readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim()}`;
    } catch {
      space = null;
    }
  }
  return space ?? undefined;
}

/** The owner record, or undefined when the file is gone or does not hold one. Any other read error throws. */
function readOwner(lockFile: string): LockOwner | undefined {
  let text: string;
  try {
    text = readFileSync(lockFile, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw e;
  }
  try {
    const o = JSON.parse(text) as Partial<LockOwner> | null;
    return o && typeof o.token === "string" && typeof o.pid === "number" && typeof o.host === "string" ? (o as LockOwner) : undefined;
  } catch {
    return undefined;
  }
}

/** A stale lock, by the inode and the owner token that were judged. */
type Stale = { ino: number; token: string | undefined };

/**
 * A lock is stale when its owner is gone: in this PID space (this host and, on Linux, the same PID namespace and
 * boot), no process has its PID, the process is a zombie, its start time shows another process, or the PID is not
 * valid. A live owner in this PID space that recorded its start time keeps its lock for as long as it runs, also when
 * its start time cannot be read at the moment. `staleMs` applies only to an owner whose state this process cannot
 * see: an owner in another PID space, or one that recorded no start time. Such a lock is stale when nobody has touched
 * it for `staleMs`. A file with no readable owner is stale after a minute.
 */
function judge(lockFile: string, staleMs: number): "held" | "gone" | Stale {
  try {
    const st = statSync(lockFile);
    const age = Date.now() - st.mtimeMs;
    const owner = readOwner(lockFile);
    const stale = { ino: st.ino, token: owner?.token };
    if (!owner) return age > UNREADABLE_STALE_MS ? stale : "held";
    const local = owner.host === hostname() && owner.pidSpace === pidSpace();
    const state = local ? ownerState(owner.pid, owner.start) : "unknown";
    if (state === "alive" || (state === "unknown" && local && owner.start !== undefined)) return "held";
    return state === "gone" || age > staleMs ? stale : "held";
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
  const token = randomUUID();
  try {
    const fd = openSync(breaker, "wx", 0o600);
    try {
      writeFileSync(fd, token);
    } finally {
      closeSync(fd);
    }
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    try {
      // A holder keeps it for a few calls; one this old stopped while it held it. ponytail: a holder that stops for
      // over a minute between its last check of the lock and the removal can remove the lock of the next holder.
      if (Date.now() - statSync(breaker).mtimeMs > UNREADABLE_STALE_MS) rmSync(breaker, { force: true });
    } catch {}
    return false;
  }
  try {
    fn();
  } finally {
    let held: string | undefined;
    try {
      held = readFileSync(breaker, "utf8");
    } catch {}
    if (held === token) rmSync(breaker, { force: true });
  }
  return true;
}

/**
 * Removes the lock if it is stale. The judgment is made again under `<lock>.break`: a judgment from before that can
 * be old, because another process may have broken the same lock and taken a new one since. Just before the removal,
 * the inode and the token must still be the judged ones, for a breaker that stopped long enough to lose `.break`.
 */
export function breakLock(lockFile: string, staleMs: number): void {
  asBreaker(lockFile, () => {
    const j = judge(lockFile, staleMs);
    if (typeof j !== "object") return;
    if (statSync(lockFile, { throwIfNoEntry: false })?.ino === j.ino && readOwner(lockFile)?.token === j.token) rmSync(lockFile, { force: true });
  });
}

/**
 * Takes the lock with an exclusive create, and returns its release. The release removes the file only when it still
 * holds this call's token, and for a lock that another process could judge stale it checks and removes under
 * `<lock>.break`, so a holder whose lock was broken never removes the lock of the next holder. Returns undefined when
 * a live holder has the lock. A lock file that is gone between the create and the judgment is no reason to break
 * anything: the caller tries the create again.
 */
export function takeLock(lockFile: string, staleMs: number): (() => void) | undefined {
  const token = randomUUID();
  const body = JSON.stringify({ token, pid: process.pid, start: ownProcessStamp(), host: hostname(), pidSpace: pidSpace() });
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
    if (j !== "gone") breakLock(lockFile, staleMs);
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
