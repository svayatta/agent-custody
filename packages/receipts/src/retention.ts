// Retention on the receipt log. A receipt's request arguments and results hold values, and the log is append-only and
// hashed, so values cannot simply be deleted. Pruning replaces a leaf's content in the log file with its leaf hash:
// the Merkle tree, every root, and every inclusion and consistency proof for the remaining leaves are unchanged, while
// the pruned receipt's content is gone from the log and its bundle file is removed. A verifier holding a pruned
// receipt's bundle can still prove inclusion; nobody holding only the log can recover what the receipt said.
import { appendFileSync, existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import type { Envelope } from "./crypto.ts";
import { leafHash, logLocked } from "./log.ts";

/** where the issuer keeps the salts behind a receipt's commitments, under the receipts directory; private, pruned with the receipt */
export const SALTS_DIR = "salts";
/** a receipt id as the issuer mints it; anything else never becomes part of a path */
export const RECEIPT_ID = /^[A-Za-z0-9-]{1,64}$/;
/** the salts file of a receipt, or a throw when the id (which may come from a bundle or a log line) is not one */
export function saltsFileFor(receiptsDir: string, receiptId: string): string {
  if (!RECEIPT_ID.test(receiptId)) throw new Error(`receipt id ${JSON.stringify(receiptId)} is not a valid id`);
  return join(receiptsDir, SALTS_DIR, `${receiptId}.json`);
}

export interface PruneResult {
  pruned: { leafIndex: number; receiptId: string | null; timestamp: string | null }[];
  kept: number;
  bundlesRemoved: number;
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
/** The instant of an ISO time with an offset. Other text has no single instant: `Date.parse` reads a time without an offset as local time. */
function instantOf(time: unknown, what: string): number {
  const at = IsoTime.safeParse(time).success ? Date.parse(time as string) : NaN;
  if (Number.isNaN(at)) throw new Error(`prune: ${what} is not an ISO time with an offset; nothing is pruned`);
  return at;
}

/**
 * Prunes every leaf whose receipt time is before the cutoff, compared as instants. The leaves of one receipt id (the
 * authorization of a call and its receipt) stay together: all are kept while one of them is at or after the cutoff.
 * Leaves already pruned, and leaves that are not receipts, are left as they are. A cutoff or a stored time that is
 * not an ISO time with an offset stops the prune before it changes anything. Rewrites the log file in place, and
 * only then deletes the pruned receipts' bundle files, the salts the issuer kept for them, and their authorization
 * files, so a file goes only when the log no longer holds its leaf. It holds the log lock, so a receipt that a hook
 * appends during the prune is not lost.
 */
export function pruneLog(logFile: string, before: string, receiptsDir?: string): PruneResult {
  return logLocked(logFile, () => pruneLocked(logFile, before, receiptsDir));
}

function pruneLocked(logFile: string, before: string, receiptsDir?: string): PruneResult {
  const cutoff = instantOf(before, "the cutoff");
  const all = readFileSync(logFile, "utf8");
  const whole = all.lastIndexOf("\n") + 1;
  const torn = all.slice(whole);
  const result: PruneResult = { pruned: [], kept: 0, bundlesRemoved: 0 };
  /** receipt ids with a leaf at or after the cutoff: every leaf of such an id is kept */
  const recent = new Set<string>();
  const leaves = all.slice(0, whole).split("\n").filter((l) => l.trim()).map((line, i) => {
    const parsed = JSON.parse(line) as string | { pruned: string };
    if (typeof parsed !== "string") return { line };
    const { receiptId, timestamp } = receiptOf(parsed);
    if (timestamp === null) return { line, whole: true };
    const at = instantOf(timestamp, `the time of leaf ${i}`);
    if (at >= cutoff && receiptId) recent.add(receiptId);
    return { line, whole: true, leaf: parsed, receiptId, timestamp: timestamp as string, at };
  });
  const ids = new Set<string>();
  const out = leaves.map((l, i) => {
    if (l.leaf === undefined || l.at >= cutoff || (l.receiptId && recent.has(l.receiptId))) {
      if (l.whole) result.kept++;
      return l.line;
    }
    result.pruned.push({ leafIndex: i, receiptId: l.receiptId, timestamp: l.timestamp });
    // the id comes from a log line: it never becomes part of a path unless it is one the issuer could have minted
    if (l.receiptId && RECEIPT_ID.test(l.receiptId)) ids.add(l.receiptId);
    return JSON.stringify({ pruned: leafHash(l.leaf).toString("hex") });
  });
  // the remains of a writer that died in its write: kept apart, as an append keeps them
  if (torn) appendFileSync(`${logFile}.torn`, torn, { mode: 0o600 });
  const tmp = `${logFile}.tmp`;
  writeFileSync(tmp, out.join("\n") + "\n");
  renameSync(tmp, logFile);
  if (!receiptsDir) return result;
  // The log is rewritten: the files of the pruned receipts go now. A file that cannot be removed does not stop the
  // others, and the error names it, because a second prune cannot find it from a leaf that is only a hash.
  const left: string[] = [];
  for (const id of ids) {
    // the bundle, the salts, and the authorization committed before the call, which carries the same call
    [join(receiptsDir, `${id}.json`), saltsFileFor(receiptsDir, id), join(receiptsDir, `${id}.authorization.json`)].forEach((file, n) => {
      try {
        if (!existsSync(file)) return;
        unlinkSync(file);
        if (n === 0) result.bundlesRemoved++;
      } catch {
        left.push(file);
      }
    });
  }
  if (left.length) throw new Error(`prune: the log is pruned, but these files could not be removed; remove them: ${left.join(", ")}`);
  return result;
}
