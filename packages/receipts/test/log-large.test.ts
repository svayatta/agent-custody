// Node cannot make a string longer than about 512 MiB, and a log file grows without bound. A file log that read itself
// into one string stopped opening past that size, and so did everything that opens it: the gateway, the log server,
// `verify` with a log file, `prune`, which exists to shrink the log, and `log-admin import`, the way out to Postgres.
// A real 512 MiB file is too slow for a test, so these tests make the largest string 16 KiB, as if the runtime's limit
// were that small, and give each reader a log of more than a mebibyte.
import { mkdtempSync, openSync, closeSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";

const strings = vi.hoisted(() => ({
  /** the largest string the runtime can make, while a test lowers it */
  largest: Number.POSITIVE_INFINITY,
  tooLong: (largest: number) => Object.assign(new Error(`Cannot create a string longer than ${largest} characters`), { code: "ERR_STRING_TOO_LONG" }),
}));

vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  // with an encoding, readFileSync returns the whole file as one string
  const readFileSync = ((path: number | string, options?: BufferEncoding | { encoding?: BufferEncoding | null }) => {
    const encoding = typeof options === "string" ? options : options?.encoding;
    if (encoding && (typeof path === "number" ? fs.fstatSync(path) : fs.statSync(path)).size > strings.largest) throw strings.tooLong(strings.largest);
    return fs.readFileSync(path, options as BufferEncoding);
  }) as typeof fs.readFileSync;
  return { ...fs, default: { ...fs, readFileSync }, readFileSync };
});

const { eachLine } = await import("../src/log-lines.ts");
const { leafHash, MerkleLog, rootOf, verifyConsistency, verifyInclusion } = await import("../src/log.ts");
const { fileBackend, importLogFile } = await import("../src/log-store.ts");
const { pruneLog } = await import("../src/retention.ts");
type LogBackend = import("../src/log-store.ts").LogBackend;

const LARGEST = 16 * 1024;

/** Runs `fn` as if no string could be longer than 16 KiB: a buffer turned into a longer string, or a whole file read as one, throws as Node does past its own limit. */
async function withSmallStrings<T>(fn: () => T | Promise<T>): Promise<T> {
  const toString = Buffer.prototype.toString;
  Buffer.prototype.toString = function (this: Buffer, ...args: [BufferEncoding?, number?, number?]) {
    const from = Math.max(0, args[1] ?? 0);
    const to = Math.min(this.length, args[2] ?? this.length);
    if (to - from > LARGEST) throw strings.tooLong(LARGEST);
    return toString.apply(this, args);
  } as typeof toString;
  strings.largest = LARGEST;
  try {
    return await fn();
  } finally {
    Buffer.prototype.toString = toString;
    strings.largest = Number.POSITIVE_INFINITY;
  }
}

/** A log file of these lines, and the leaf hashes it holds. */
function logOf(lines: string[], tail = ""): { file: string; hashes: Buffer[] } {
  const file = join(mkdtempSync(join(tmpdir(), "large-log-")), "log.jsonl");
  writeFileSync(file, lines.map((l) => `${l}\n`).join("") + tail);
  const hashes = lines.filter((l) => l.trim()).map((l) => {
    const parsed = JSON.parse(l) as string | { hash?: string; pruned?: string };
    return typeof parsed === "string" ? leafHash(parsed) : Buffer.from((parsed.hash ?? parsed.pruned)!, "hex");
  });
  return { file, hashes };
}

/** 800 leaves of about 1,700 bytes, the size of a small receipt, with characters of two, three, and four bytes, and some appended by hash or pruned: more than a mebibyte. */
function mixedLines(): string[] {
  return Array.from({ length: 800 }, (_, i) => {
    if (i % 10 === 3) return JSON.stringify({ hash: leafHash(`by hash ${i}`).toString("hex") });
    if (i % 10 === 7) return JSON.stringify({ pruned: leafHash(`pruned ${i}`).toString("hex") });
    return JSON.stringify(`leaf ${i} é € 😀 ${"x".repeat(1650 + (i % 13))}`);
  });
}

describe("a log larger than the largest string", () => {
  it("the reader puts every line together, whatever the chunk size, and leaves out a torn tail", () => {
    const lines = [JSON.stringify("é € 😀"), "", JSON.stringify({ hash: "ab".repeat(32) }), JSON.stringify("x".repeat(100)), JSON.stringify("ü")];
    const { file } = logOf(lines, `"a torn write, no newl`);
    const whole = Buffer.byteLength(lines.map((l) => `${l}\n`).join(""));
    const second = Buffer.byteLength(`${lines[0]}\n`);
    const fd = openSync(file, "r");
    try {
      const size = whole + Buffer.byteLength(`"a torn write, no newl`);
      for (const chunk of [1, 2, 3, 4, 5, 7, 11, 16, 64, 1024]) {
        const got: string[] = [];
        expect(eachLine(fd, 0, size, (l) => got.push(l), chunk), `chunk ${chunk}`).toBe(whole);
        expect(got, `chunk ${chunk}`).toEqual(lines);
        const rest: string[] = [];
        expect(eachLine(fd, second, size, (l) => rest.push(l), chunk), `chunk ${chunk} from the second line`).toBe(whole);
        expect(rest, `chunk ${chunk} from the second line`).toEqual(lines.slice(1));
      }
    } finally {
      closeSync(fd);
    }
  });

  it("opens, answers for its root, proofs, and leaves, and takes an append, as a gateway, the log server, and verify do", async () => {
    const { file, hashes } = logOf(mixedLines());
    expect(readFileSync(file).length).toBeGreaterThan(1024 * 1024);
    const got = await withSmallStrings(async () => {
      const log = new MerkleLog(file);
      const size = log.size;
      const root = log.root();
      const appended = log.append(JSON.stringify("one more"));
      const served = fileBackend(file);
      return { size, root, appended, consistency: log.consistencyProof(size), leaves: log.leafHashes(0, 3), fromFile: MerkleLog.rootFromFile(file, size), servedRoot: await served.root(), servedSize: await served.size() };
    });
    expect(got.size).toBe(800);
    expect(got.root).toBe(rootOf(hashes));
    expect(got.leaves).toEqual(hashes.slice(0, 3).map((h) => h.toString("hex")));
    expect(got.fromFile).toBe(got.root);
    expect(verifyInclusion(leafHash(JSON.stringify("one more")), got.appended, got.appended.rootHash)).toBe(true);
    expect(verifyConsistency(800, got.root, 801, got.appended.rootHash, got.consistency)).toBe(true);
    expect([got.servedSize, got.servedRoot]).toEqual([801, got.appended.rootHash]);
  });

  it("prune rewrites it a line at a time: every root stays, the old leaves keep only their hash, and a torn tail is kept apart", async () => {
    const lines = Array.from({ length: 700 }, (_, i) => {
      const timestamp = new Date(Date.UTC(2026, 0, 1) + i * 60_000).toISOString();
      return JSON.stringify(JSON.stringify({ payload: Buffer.from(JSON.stringify({ predicate: { receiptId: `r-${i}`, timestamp } })).toString("base64"), note: "€".repeat(500) }));
    });
    const { file, hashes } = logOf(lines, `"torn`);
    expect(readFileSync(file).length).toBeGreaterThan(1024 * 1024);
    const cutoff = new Date(Date.UTC(2026, 0, 1) + 400 * 60_000).toISOString();
    const r = await withSmallStrings(() => pruneLog(file, cutoff));
    expect([r.pruned.length, r.kept, r.invalidTime]).toEqual([400, 300, []]);
    expect(r.pruned[399]).toEqual({ leafIndex: 399, receiptId: "r-399", timestamp: new Date(Date.UTC(2026, 0, 1) + 399 * 60_000).toISOString() });
    const after = readFileSync(file, "utf8").split("\n");
    expect(after.length).toBe(701);
    expect(JSON.parse(after[0]!)).toEqual({ pruned: hashes[0]!.toString("hex") });
    expect(after[400]).toBe(lines[400]);
    expect(after[700]).toBe("");
    expect(readFileSync(`${file}.torn`, "utf8")).toBe(`"torn`);
    expect(new MerkleLog(file).root()).toBe(rootOf(hashes));
  });

  it("log-admin import brings it over as hashes, with the same root", async () => {
    const { file, hashes } = logOf(mixedLines());
    const into: string[] = [];
    const backend = { size: async () => into.length, appendHash: async (hex: string) => void into.push(hex) } as unknown as LogBackend;
    expect(await withSmallStrings(() => importLogFile(file, backend))).toEqual({ added: 800, total: 800 });
    expect(rootOf(into.map((h) => Buffer.from(h, "hex")))).toBe(rootOf(hashes));
  });
});
