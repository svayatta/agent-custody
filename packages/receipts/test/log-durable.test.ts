// A tree head is the log's signed word that it holds these leaves. If the machine loses power after a head is handed
// out, the log that comes back must still hold every leaf the head covers, or its next leaf takes an index that the
// head covers with other content: two histories under one key, which a customer's receipt or a witness can show.
// A killed process cannot show this, because the kernel keeps what it wrote; a power loss keeps only what reached the
// disk. So the test keeps a model of the disk, the bytes of each file up to its last fsync and a new name only once
// its directory is synchronized, and checks, at the moment each head is handed out (the file sink) or signed (the log
// server), that the log rebuilt from what the disk holds proves the head.
import { appendFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it, vi } from "vitest";

const disk = vi.hoisted(() => ({
  /** the path behind each open descriptor */
  fds: new Map<number, string>(),
  /** the size of each file at its last fsync */
  synced: new Map<string, number>(),
  /** files and directories made since their directory was last synchronized */
  unnamed: new Set<string>(),
  /** a file whose next fsync fails, as a failing disk's does */
  failSync: null as string | null,
}));

vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const { dirname: parent, resolve } = await import("node:path");
  const openSync = ((path: string, flags: string, mode?: number) => {
    const at = resolve(String(path));
    const existed = fs.existsSync(at);
    const fd = fs.openSync(path, flags, mode);
    disk.fds.set(fd, at);
    if (!existed) disk.unnamed.add(at);
    return fd;
  }) as typeof fs.openSync;
  const closeSync = (fd: number) => {
    disk.fds.delete(fd);
    fs.closeSync(fd);
  };
  const mkdirSync = ((path: string, options?: { recursive?: boolean }) => {
    const made = fs.mkdirSync(path, options);
    if (typeof made === "string") for (let d = resolve(path); ; d = parent(d)) {
      disk.unnamed.add(d);
      if (d === resolve(made)) break;
    }
    return made;
  }) as typeof fs.mkdirSync;
  const fsyncSync = (fd: number) => {
    const at = disk.fds.get(fd);
    if (at !== undefined && at === disk.failSync) {
      disk.failSync = null;
      throw Object.assign(new Error(`EIO: i/o error, fsync`), { code: "EIO" });
    }
    fs.fsyncSync(fd);
    if (at === undefined) return;
    const st = fs.fstatSync(fd);
    if (st.isDirectory()) {
      for (const name of disk.unnamed) if (parent(name) === at) disk.unnamed.delete(name);
    } else {
      disk.synced.set(at, st.size);
    }
  };
  return { ...fs, default: { ...fs, openSync, closeSync, mkdirSync, fsyncSync }, openSync, closeSync, mkdirSync, fsyncSync };
});

const { generateKeyPair } = await import("../src/crypto.ts");
const { leafHash, MerkleLog } = await import("../src/log.ts");
const { fileLog, serveLog } = await import("../src/log-sink.ts");
const { localSigner } = await import("../src/signer.ts");

type Head = { treeSize: number; rootHash: string };
const headOf = (env: { payload: string }) => JSON.parse(Buffer.from(env.payload, "base64").toString()) as Head;

/** What a power loss would leave of `file`: nothing unless its name and its directories' names are on the disk, else its bytes up to its last fsync. */
function afterPowerLoss(file: string): Buffer {
  for (let d = file; d !== dirname(d); d = dirname(d)) if (disk.unnamed.has(d)) return Buffer.alloc(0);
  return readFileSync(file).subarray(0, disk.synced.get(file) ?? 0);
}

/** True when the log that comes back after a power loss now holds every leaf of the head, with the same root. */
function provedAfterPowerLoss(file: string, head: Head): boolean {
  const copy = join(mkdtempSync(join(tmpdir(), "after-power-loss-")), "log.jsonl");
  writeFileSync(copy, afterPowerLoss(file));
  const back = new MerkleLog(copy);
  return back.size >= head.treeSize && back.root(head.treeSize) === head.rootHash;
}

describe("a tree head is signed only over leaves on the disk", () => {
  it("the file log hands out a head only when a power loss would leave every leaf it covers, in a directory it made", async () => {
    const file = join(mkdtempSync(join(tmpdir(), "durable-log-")), "new", "log.jsonl");
    const sink = fileLog(file, generateKeyPair());
    const proven: boolean[] = [];
    for (const leaf of ["first", "second", "third"]) proven.push(provedAfterPowerLoss(file, headOf((await sink.append(leaf)).treeHead)));
    expect(proven).toEqual([true, true, true]);
  });

  it("the log server signs a head only over leaves on the disk, a line that a writer died before syncing included", async () => {
    const file = join(mkdtempSync(join(tmpdir(), "durable-server-")), "log.jsonl");
    const local = localSigner(generateKeyPair());
    const signed: { treeSize: number; proven: boolean }[] = [];
    const signer = { keyid: local.keyid, keys: () => local.keys(), sign: (type: string, payload: unknown) => {
      const head = payload as Head;
      signed.push({ treeSize: head.treeSize, proven: provedAfterPowerLoss(file, head) });
      return local.sign(type, payload);
    } };
    const append = async (url: string, leaf: string) => (await fetch(new URL("append", url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ leafHash: leafHash(leaf).toString("hex") }) })).status;
    const first = await serveLog(file, signer, { port: 0 });
    expect([await append(first.url, "a"), await append(first.url, "b")]).toEqual([200, 200]);
    await first.close();
    // a writer that wrote a whole line and lost power before its fsync: the line is in the page cache only
    appendFileSync(file, `${JSON.stringify({ hash: leafHash("written, never synced").toString("hex") })}\n`);
    const second = await serveLog(file, signer, { port: 0 });
    expect((await fetch(new URL("head", second.url))).status).toBe(200);
    expect(await append(second.url, "c")).toBe(200);
    await second.close();
    expect(signed).toEqual([1, 2, 3, 4].map((treeSize) => ({ treeSize, proven: true })));
  });

  it("an append whose fsync fails hands out no head, and the next head is on the disk", async () => {
    const file = join(mkdtempSync(join(tmpdir(), "durable-fail-")), "log.jsonl");
    const sink = fileLog(file, generateKeyPair());
    await sink.append("first");
    disk.failSync = file;
    await expect(sink.append("second")).rejects.toThrow(/EIO/);
    // the line that failed its fsync is whole in the file: it is a leaf with no receipt, as a leaf whose head was refused
    const { treeHead, inclusion } = await sink.append("third");
    expect(inclusion.leafIndex).toBe(2);
    expect(provedAfterPowerLoss(file, headOf(treeHead))).toBe(true);
  });
});
