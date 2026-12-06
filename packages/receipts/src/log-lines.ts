// Reads a JSONL log file one line at a time. A log grows without bound, and Node cannot make a string longer than
// about 512 MiB, so whatever reads a log (opening it, pruning it, importing it) never turns the whole file into one
// string: only one line at a time is a string.
import { readSync } from "node:fs";

/** how much of the file is read at a time */
export const LINE_CHUNK_BYTES = 64 * 1024;

/**
 * Calls `each` with every whole line in bytes `from` to `to` of the file open at `fd`, in order and without its
 * newline, and returns the offset just after the last newline. Bytes after it are a line still being written, or the
 * remains of a writer that died in its write, and are not passed. A line is decoded only once all of its bytes are
 * read, so a character that a chunk boundary splits is decoded whole.
 */
export function eachLine(fd: number, from: number, to: number, each: (line: string) => void, chunkBytes = LINE_CHUNK_BYTES): number {
  const chunk = Buffer.allocUnsafe(chunkBytes);
  /** the start of a line that runs past the end of a chunk, copied out of the chunk that is read over next */
  let carried: Buffer[] = [];
  let pos = from;
  let end = from;
  while (pos < to) {
    const n = readSync(fd, chunk, 0, Math.min(chunkBytes, to - pos), pos);
    if (n === 0) break;
    const view = chunk.subarray(0, n);
    let start = 0;
    for (let nl = view.indexOf(0x0a); nl !== -1; nl = view.indexOf(0x0a, start)) {
      const piece = view.subarray(start, nl);
      each((carried.length ? Buffer.concat([...carried, piece]) : piece).toString("utf8"));
      carried = [];
      start = nl + 1;
      end = pos + start;
    }
    if (start < n) carried.push(Buffer.from(view.subarray(start)));
    pos += n;
  }
  return end;
}
