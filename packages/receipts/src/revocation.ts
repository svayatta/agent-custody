// Revoked grants: digests of grant envelopes (`grantDigest` in delegation.ts), in a JSON array the operator edits or
// `agent-custody revoke` appends to. The gateway and the door read the same file the same way: re-read whenever it
// changes, so revocation takes effect on the next call or arrival without a restart or a key rotation.
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { withLock } from "./lock.ts";

// The work under the lock takes milliseconds, so a wait or a stale age of ten seconds is ample.
export const locked = <T>(path: string, fn: () => T): T => withLock(`${path}.lock`, { staleMs: 10_000, waitMs: 10_000 }, fn);

/** Writes the text to a new file, synchronized to the disk, and renames it into place, so a reader never sees half of it. */
export function replaceFile(path: string, text: string): void {
  const tmp = `${path}.${process.pid}.tmp`;
  try {
    const fd = openSync(tmp, "w");
    try {
      writeFileSync(fd, text);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, path);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
  const dir = openSync(dirname(path), "r");
  try {
    fsyncSync(dir);
  } finally {
    closeSync(dir);
  }
}

const replaceList = (path: string, digests: unknown[]): void => replaceFile(path, JSON.stringify(digests, null, 2) + "\n");

function readList(path: string): unknown[] {
  if (!existsSync(path)) return [];
  const list = JSON.parse(readFileSync(path, "utf8")) as unknown;
  if (!Array.isArray(list)) throw new Error(`${path}: expected a JSON array of grant digests`);
  return list;
}

/**
 * Replaces the whole list in the revocation file with `digests`, under `<path>.lock`, the lock that `revokeGrant`
 * holds. A digest that is in the file and not in `digests` is no longer revoked. To revoke one grant, use `revokeGrant`.
 */
export function writeRevokedGrants(path: string, digests: string[]): void {
  locked(path, () => replaceList(path, digests));
}

/**
 * Adds a digest to the revocation file. The read, the change, and the replace run under `<path>.lock`, so a
 * revocation at the same time in another process is not lost. When it returns, the file lists the digest.
 */
export function revokeGrant(path: string, digest: string): { already: boolean; count: number } {
  return locked(path, () => {
    const list = readList(path);
    if (list.includes(digest)) return { already: true, count: list.length };
    replaceList(path, [...list, digest]);
    return { already: false, count: list.length + 1 };
  });
}

export interface RevocationList {
  /** re-reads the file if it changed; throws when it exists and cannot be read as a JSON array */
  reload(): void;
  /** true when any of `digests` is revoked, as of the last reload */
  has(digests: string[]): boolean;
  /** adds a digest, with `revokeGrant` when there is a file */
  add(digest: string): void;
  /** reloads and returns every revoked digest */
  list(): string[];
}

/** The revocation list in `path`; with no path, a list held in memory only. A missing file is an empty list. */
export function createRevocationList(path: string | undefined): RevocationList {
  const revoked = new Set<string>();
  let seen = "";
  const reload = () => {
    if (!path) return;
    if (!existsSync(path)) {
      if (seen !== "absent") { revoked.clear(); seen = "absent"; }
      return;
    }
    // inode as well as mtime: `revoke` replaces the file by rename, so two writes in one mtime tick are still seen
    const st = statSync(path);
    const m = `${st.ino}:${st.mtimeMs}:${st.size}`;
    if (m === seen) return;
    const list = readList(path);
    revoked.clear();
    for (const d of list) if (typeof d === "string") revoked.add(d);
    seen = m;
  };
  return {
    reload,
    has: (digests) => digests.some((d) => revoked.has(d)),
    add(digest) {
      if (path) revokeGrant(path, digest);
      revoked.add(digest);
    },
    list() {
      reload();
      return [...revoked];
    },
  };
}
