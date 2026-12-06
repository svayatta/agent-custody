// The witness and the anchor read their state strictly: a file that is there and holds no state stops them. So each
// file that they write must be whole and on the disk before its name points at it, or a power loss leaves an empty
// file that stops them. This test counts the fsync calls, by path, that their writes make.
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";

const synced = vi.hoisted(() => [] as string[]);
vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const paths = new Map<number, string>();
  const openSync = ((path: string, flags: string, mode?: number) => {
    const fd = fs.openSync(path, flags, mode);
    paths.set(fd, String(path));
    return fd;
  }) as typeof fs.openSync;
  const fsyncSync = (fd: number) => {
    synced.push(paths.get(fd) ?? "?");
    fs.fsyncSync(fd);
  };
  return { ...fs, default: { ...fs, openSync, fsyncSync }, openSync, fsyncSync };
});

const { Anchor } = await import("../src/anchor.ts");
const { dsseSign, generateKeyPair } = await import("../src/crypto.ts");
const { TREEHEAD_TYPE } = await import("../src/receipt.ts");
const { Witness } = await import("../src/witness.ts");

describe("what the witness and the anchor write", () => {
  const logKey = generateKeyPair();
  const shown = { rootHash: "ab".repeat(32) };
  /** a log with one checkpoint at size 1, whose root the test can change to show a second history */
  const stub = (async (input: string | URL | Request) => {
    if (String(input).endsWith("agent-custody-log.json")) return Response.json({ keys: [{ keyid: logKey.keyid, alg: "ed25519", publicKeyPem: logKey.publicKey.export({ type: "spki", format: "pem" }), validFrom: "2026-01-01T00:00:00.000Z" }] });
    return Response.json({ envelope: dsseSign(TREEHEAD_TYPE, { treeSize: 1, rootHash: shown.rootHash, timestamp: "t", log: "durable" }, logKey) });
  }) as typeof fetch;
  const options = (outDir: string) => ({ logUrl: "http://log.test/", checkpointsUrl: "http://checkpoints.test/", tenants: ["default"], outDir, fetch: stub, warn: () => {} });
  /** the paths that were synchronized since the last call, with the process id and the time of an alarm taken out */
  const since = (dir: string) => synced.splice(0).map((p) => p.replace(dir, "").replace(/\.\d+\.tmp$/, ".tmp").replace(/ALARM-.*\.json/, "ALARM-time.json"));

  it("the anchor's state, records, and alarms are on the disk, and so is their directory, before each name points at them", async () => {
    const dir = mkdtempSync(join(tmpdir(), "durable-anchor-"));
    shown.rootHash = "ab".repeat(32);
    const chain = { chainId: 1, address: `0x${"11".repeat(20)}`, send: async () => `0x${"ab".repeat(32)}`, included: async () => ({ blockNumber: 7, ok: true, finalized: true }) };
    const a = new Anchor({ ...options(dir), chain, waitMs: 0 });
    synced.length = 0;
    expect((await a.runOnce()).tx.outcome).toBe("anchored");
    // the state with the pinned log keys, the state with the transaction in flight, the records, then the state with the checkpoint anchored
    expect(since(dir)).toEqual(["/state.json.tmp", "", "/state.json.tmp", "", "/default/1.json.tmp", "/default", "/default/latest.json.tmp", "/default", "/state.json.tmp", "", "/state.json.tmp", ""]);
    shown.rootHash = "ee".repeat(32);
    expect((await a.runOnce()).tenants[0]).toMatchObject({ outcome: "refused" });
    expect(since(dir)).toEqual(["/default/ALARM-time.json.tmp", "/default", "/default/ALARM.json.tmp", "/default"]);
  });

  it("the witness's state, signatures, and alarms are on the disk in that order", async () => {
    const dir = mkdtempSync(join(tmpdir(), "durable-witness-"));
    shown.rootHash = "ab".repeat(32);
    const w = new Witness({ ...options(dir), key: generateKeyPair() });
    synced.length = 0;
    expect((await w.runOnce())[0]).toMatchObject({ outcome: "countersigned" });
    expect(since(dir)).toEqual(["/default/state.json.tmp", "/default", "/default/1.json.tmp", "/default", "/default/latest.json.tmp", "/default"]);
    shown.rootHash = "ee".repeat(32);
    expect((await w.runOnce())[0]).toMatchObject({ outcome: "refused" });
    expect(since(dir)).toEqual(["/default/ALARM-time.json.tmp", "/default", "/default/ALARM.json.tmp", "/default"]);
  });
});
