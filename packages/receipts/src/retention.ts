// Retention on the receipt log. A receipt's request arguments and results hold values, and the log is append-only and
// hashed, so values cannot simply be deleted. Pruning replaces a leaf's content in the log file with its leaf hash:
// the Merkle tree, every root, and every inclusion and consistency proof for the remaining leaves are unchanged, while
// the pruned receipt's content is gone from the log and its bundle file is removed. A verifier holding a pruned
// receipt's bundle can still prove inclusion; nobody holding only the log can recover what the receipt said.
import { appendFileSync, closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { z } from "zod";
import type { Envelope } from "./crypto.ts";
import { leafHash, logLocked } from "./log.ts";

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

/** Replaces a file by a whole copy that is on disk before the name points at it, and then synchronizes the directory. */
function replaceFile(file: string, text: string): void {
  const tmp = `${file}.tmp`;
  const fd = openSync(tmp, "w");
  try {
    writeFileSync(fd, text);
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
 * synchronized. It holds the log lock, so a receipt that a hook appends during the prune is not lost.
 */
export function pruneLog(logFile: string, before: string, receiptsDir?: string): PruneResult {
  return logLocked(logFile, () => pruneLocked(logFile, before, receiptsDir));
}

function pruneLocked(logFile: string, before: string, receiptsDir?: string): PruneResult {
  const cutoff = instantOf(before);
  if (Number.isNaN(cutoff)) throw new Error("prune: the cutoff is not an ISO time with an offset; nothing is pruned");
  const all = readFileSync(logFile, "utf8");
  const whole = all.lastIndexOf("\n") + 1;
  const torn = all.slice(whole);
  const result: PruneResult = { pruned: [], kept: 0, bundlesRemoved: 0, invalidTime: [] };
  /** receipt ids with a leaf that stays whole for its own time: every leaf of such an id is kept */
  const held = new Set<string>();
  const leaves = all.slice(0, whole).split("\n").filter((l) => l.trim()).map((line, i) => {
    const parsed = JSON.parse(line) as string | { pruned: string };
    if (typeof parsed !== "string") return { line };
    const { receiptId, timestamp } = receiptOf(parsed);
    const at = timestamp === null ? null : instantOf(timestamp);
    if (at !== null && Number.isNaN(at)) result.invalidTime.push({ leafIndex: i, receiptId });
    if (receiptId && (at === null || !(at < cutoff))) held.add(receiptId);
    return { line, leaf: parsed, receiptId, timestamp, at };
  });
  const pendingFile = `${logFile}.prune-pending`;
  // what an earlier prune did not finish; an id from a file never becomes part of a path unless the issuer could have minted it
  const ids = new Set<string>(receiptsDir && existsSync(pendingFile) ? (JSON.parse(readFileSync(pendingFile, "utf8")) as unknown[]).filter((id): id is string => typeof id === "string" && RECEIPT_ID.test(id)) : []);
  const out = leaves.map((l, i) => {
    if (l.leaf === undefined) return l.line;
    if (l.at === null || !(l.at < cutoff) || (l.receiptId && held.has(l.receiptId))) {
      result.kept++;
      return l.line;
    }
    result.pruned.push({ leafIndex: i, receiptId: l.receiptId, timestamp: l.timestamp as string });
    if (l.receiptId && RECEIPT_ID.test(l.receiptId)) ids.add(l.receiptId);
    return JSON.stringify({ pruned: leafHash(l.leaf).toString("hex") });
  });
  // a file goes only when no whole leaf has its receipt id
  for (const id of held) ids.delete(id);
  if (receiptsDir && ids.size) replaceFile(pendingFile, JSON.stringify([...ids]));
  replaceFile(logFile, out.join("\n") + "\n");
  // the remains of a writer that died in its write: kept apart, as an append keeps them
  if (torn) appendFileSync(`${logFile}.torn`, torn, { mode: 0o600 });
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
