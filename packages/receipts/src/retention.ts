// Retention on the receipt log. A receipt's request arguments and results hold values, and the log is append-only and
// hashed, so values cannot simply be deleted. Pruning replaces a leaf's content in the log file with its leaf hash:
// the Merkle tree, every root, and every inclusion and consistency proof for the remaining leaves are unchanged, while
// the pruned receipt's content is gone from the log and its bundle file is removed. A verifier holding a pruned
// receipt's bundle can still prove inclusion; nobody holding only the log can recover what the receipt said.
import { appendFileSync, closeSync, existsSync, fstatSync, fsyncSync, openSync, readFileSync, readSync, renameSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { z } from "zod";
import type { Envelope } from "./crypto.ts";
import { leafHash, logLocked } from "./log.ts";
import { eachLine, LINE_CHUNK_BYTES } from "./log-lines.ts";

/** where the issuer keeps the salts behind a receipt's commitments, under the receipts directory; private, pruned with the receipt */
export const SALTS_DIR = "salts";
/** a receipt id as the issuer mints it; anything else never becomes part of a path */
export const RECEIPT_ID = /^[A-Za-z0-9-]{1,64}$/;
/** the salts file of a receipt, or of the authorization committed before it, or a throw when the id (which may come from a bundle or a log line) is not one */
export function saltsFileFor(receiptsDir: string, receiptId: string, authorization = false): string {
  if (!RECEIPT_ID.test(receiptId)) throw new Error(`receipt id ${JSON.stringify(receiptId)} is not a valid id`);
  return join(receiptsDir, SALTS_DIR, `${receiptId}${authorization ? ".authorization" : ""}.json`);
}

export interface PruneResult {
  pruned: { leafIndex: number; receiptId: string | null; timestamp: string | null }[];
  kept: number;
  bundlesRemoved: number;
  /** leaves kept whole because their stored time is not an ISO time with an offset; each needs a look by the operator */
  invalidTime: { leafIndex: number; receiptId: string | null }[];
}

function receiptOf(leaf: string): { receiptId: string | null; timestamp: unknown } {
  try {
    const env = JSON.parse(leaf) as Envelope;
    const st = JSON.parse(Buffer.from(env.payload, "base64").toString()) as { predicate?: { receiptId?: unknown; timestamp?: unknown } };
    const id = st.predicate?.receiptId;
    return { receiptId: typeof id === "string" ? id : null, timestamp: st.predicate?.timestamp ?? null };
  } catch {
    return { receiptId: null, timestamp: null };
  }
}

const IsoTime = z.iso.datetime({ offset: true });
/** The instant of an ISO time with an offset, or NaN. Other text has no single instant: `Date.parse` reads a time without an offset as local time. */
const instantOf = (time: unknown): number => (IsoTime.safeParse(time).success ? Date.parse(time as string) : NaN);

function syncDir(dir: string): void {
  const fd = openSync(dir, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/** Replaces a file by a whole copy, which `write` writes, that is on disk before the name points at it, and then synchronizes the directory. */
function replaceFile(file: string, write: (fd: number) => void): void {
  const tmp = `${file}.tmp`;
  const fd = openSync(tmp, "w");
  try {
    write(fd);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, file);
  syncDir(dirname(file));
}

/**
 * Prunes every leaf whose receipt time is before the cutoff, compared as instants. The leaves of one receipt id (the
 * authorization of a call and its receipt) stay together: all are kept while one of them is at or after the cutoff,
 * has no time, or has a time that is not an ISO time with an offset. A leaf with such a time is reported in
 * `invalidTime`. Leaves already pruned, and leaves that are not receipts, are left as they are. A cutoff that is not
 * an ISO time with an offset stops the prune before it changes anything.
 *
 * With `receiptsDir`, the prune also deletes the bundle file, the salts file, and the authorization file of each
 * pruned receipt id, and only of an id that no whole leaf has. It writes those ids to `<log>.prune-pending`, rewrites
 * the log, deletes the files, and then removes the pending file. A prune that finds a pending file adds its ids to its own
 * deletes, so a prune that stopped part way loses no delete. The log, the pending file, and their directories are
 * synchronized. It holds the log lock, so a receipt that a hook appends during the prune is not lost. The log is read
 * twice, a line at a time, and the new file is written a batch of lines at a time, so the log is never one string.
 */
export function pruneLog(logFile: string, before: string, receiptsDir?: string): PruneResult {
  return logLocked(logFile, () => pruneLocked(logFile, before, receiptsDir));
}

/** A whole line of the log that is a leaf with content, with the receipt id and the instant it carries; null for a pruned leaf or a leaf appended by hash. */
function leafOf(line: string): { leaf: string; receiptId: string | null; timestamp: unknown; at: number | null } | null {
  const parsed = JSON.parse(line) as string | { pruned: string };
  if (typeof parsed !== "string") return null;
  const { receiptId, timestamp } = receiptOf(parsed);
  return { leaf: parsed, receiptId, timestamp, at: timestamp === null ? null : instantOf(timestamp) };
}

function pruneLocked(logFile: string, before: string, receiptsDir?: string): PruneResult {
  const cutoff = instantOf(before);
  if (Number.isNaN(cutoff)) throw new Error("prune: the cutoff is not an ISO time with an offset; nothing is pruned");
  const result: PruneResult = { pruned: [], kept: 0, bundlesRemoved: 0, invalidTime: [] };
  /** receipt ids with a leaf that stays whole for its own time: every leaf of such an id is kept */
  const held = new Set<string>();
  /** receipt ids with a leaf before the cutoff: their files go, unless the id is held */
  const early = new Set<string>();
  const pendingFile = `${logFile}.prune-pending`;
  // what an earlier prune did not finish; an id from a file never becomes part of a path unless the issuer could have minted it
  const ids = new Set<string>(receiptsDir && existsSync(pendingFile) ? (JSON.parse(readFileSync(pendingFile, "utf8")) as unknown[]).filter((id): id is string => typeof id === "string" && RECEIPT_ID.test(id)) : []);
  let torn: Buffer | null = null;
  const fd = openSync(logFile, "r");
  try {
    const size = fstatSync(fd).size;
    let i = 0;
    const whole = eachLine(fd, 0, size, (line) => {
      if (!line.trim()) return;
      const l = leafOf(line);
      if (l) {
        if (l.at !== null && Number.isNaN(l.at)) result.invalidTime.push({ leafIndex: i, receiptId: l.receiptId });
        if (l.receiptId) (l.at === null || !(l.at < cutoff) ? held : early).add(l.receiptId);
      }
      i++;
    });
    if (whole < size) {
      torn = Buffer.alloc(size - whole);
      torn = torn.subarray(0, readSync(fd, torn, 0, torn.length, whole));
    }
    for (const id of early) if (RECEIPT_ID.test(id)) ids.add(id);
    // a file goes only when no whole leaf has its receipt id
    for (const id of held) ids.delete(id);
    if (receiptsDir && ids.size) replaceFile(pendingFile, (out) => writeFileSync(out, JSON.stringify([...ids])));
    replaceFile(logFile, (out) => {
      let batch: string[] = [];
      let batched = 0;
      const put = (line: string) => {
        batch.push(line, "\n");
        batched += line.length + 1;
        if (batched < LINE_CHUNK_BYTES) return;
        writeFileSync(out, batch.join(""));
        batch = [];
        batched = 0;
      };
      let j = 0;
      eachLine(fd, 0, whole, (line) => {
        if (!line.trim()) return;
        const l = leafOf(line);
        if (l && l.at !== null && l.at < cutoff && !(l.receiptId && held.has(l.receiptId))) {
          result.pruned.push({ leafIndex: j, receiptId: l.receiptId, timestamp: l.timestamp as string });
          put(JSON.stringify({ pruned: leafHash(l.leaf).toString("hex") }));
        } else {
          if (l) result.kept++;
          put(line);
        }
        j++;
      });
      writeFileSync(out, batch.join(""));
    });
  } finally {
    closeSync(fd);
  }
  // the remains of a writer that died in its write: kept apart, as an append keeps them
  if (torn?.length) appendFileSync(`${logFile}.torn`, torn, { mode: 0o600 });
  if (!receiptsDir) return result;
  // The log is rewritten: the files go now. A file that cannot be removed does not stop the others. The error names
  // it, and the pending file stays, so the next prune tries again.
  const left: string[] = [];
  for (const id of ids) {
    // the bundle, the salts, and the authorization committed before the call, which carries the same call, with its salts
    [join(receiptsDir, `${id}.json`), saltsFileFor(receiptsDir, id), join(receiptsDir, `${id}.authorization.json`), saltsFileFor(receiptsDir, id, true)].forEach((file, n) => {
      try {
        if (!existsSync(file)) return;
        unlinkSync(file);
        if (n === 0) result.bundlesRemoved++;
      } catch {
        left.push(file);
      }
    });
  }
  if (left.length) throw new Error(`prune: the log is pruned, but these files could not be removed: ${left.join(", ")}. Remove what stops the delete, then run prune again.`);
  if (ids.size) for (const dir of [receiptsDir, join(receiptsDir, SALTS_DIR)]) if (existsSync(dir)) syncDir(dir);
  rmSync(pendingFile, { force: true });
  return result;
}
