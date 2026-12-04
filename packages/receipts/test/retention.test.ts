// Pruning exists so retention can reach the receipt log without breaking a single proof.
import { spawnSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadSdkConfig } from "../src/config.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { MerkleLog } from "../src/log.ts";
import { pruneLog } from "../src/retention.ts";
import { createSdkIssuer } from "../src/sdk/index.ts";
import { auditExtends, verifyBundle } from "../src/verify.ts";
import { buildSdkFixture } from "../scripts/fixture.ts";

/** A log leaf with the two fields that retention reads, and the files an issuer keeps for that receipt id. */
function logWith(leaves: { receiptId: string; timestamp?: unknown }[]): { logFile: string; receiptsDir: string; files: (id: string) => string[] } {
  const dir = mkdtempSync(join(tmpdir(), "prune-"));
  const logFile = join(dir, "log.jsonl");
  const receiptsDir = join(dir, "receipts");
  mkdirSync(join(receiptsDir, "salts"), { recursive: true });
  const files = (id: string) => [join(receiptsDir, `${id}.json`), join(receiptsDir, "salts", `${id}.json`), join(receiptsDir, `${id}.authorization.json`)];
  const log = new MerkleLog(logFile);
  for (const predicate of leaves) {
    log.append(JSON.stringify({ payload: Buffer.from(JSON.stringify({ predicate })).toString("base64") }));
    for (const file of files(predicate.receiptId)) writeFileSync(file, "{}");
  }
  log.close();
  return { logFile, receiptsDir, files };
}

describe("receipt-log retention", () => {
  it("pruned leaves keep their hash: later receipts still verify against the log, audits still pass, and the content is gone", async () => {
    const fx = buildSdkFixture(mkdtempSync(join(tmpdir(), "prune-")));
    const issuer = createSdkIssuer(loadSdkConfig(fx.configFile));
    const early = await issuer.record({ tool: "customer.lookup", args: { id: "c1", secret: "SSN-123" } }, { status: "executed", result: { name: "Alex" } });
    const cutoff = new Date(Date.now() + 5).toISOString();
    await new Promise((r) => setTimeout(r, 10));
    const late = await issuer.record({ tool: "customer.lookup", args: { id: "c2" } }, { status: "executed", result: { name: "Sam" } });
    const rootBefore = new MerkleLog(fx.logFile).root();
    expect(readFileSync(fx.logFile, "utf8")).not.toContain("SSN-123"); // the leaf is base64; check via the decoded receipt instead
    const r = pruneLog(fx.logFile, cutoff, fx.receiptsDir);
    expect(r.pruned.map((p) => p.leafIndex)).toEqual([0]);
    expect(r.kept).toBe(1);
    expect(r.bundlesRemoved).toBe(1);
    expect(existsSync(join(fx.receiptsDir, `${JSON.parse(Buffer.from(early.envelope.payload, "base64").toString()).predicate.receiptId}.json`))).toBe(false);
    const lines = readFileSync(fx.logFile, "utf8").trim().split("\n");
    expect(JSON.parse(lines[0]!)).toHaveProperty("pruned");
    expect(new MerkleLog(fx.logFile).root()).toBe(rootBefore);
    const keys = { issuerKeys: [loadPublicKey(fx.appPub)], principalKeys: [] };
    expect(verifyBundle(late, { ...keys, logFile: fx.logFile }).ok).toBe(true);
    // a holder of the pruned receipt's bundle can still prove it was in the log
    expect(verifyBundle(early, { ...keys, logFile: fx.logFile }).ok).toBe(true);
    expect(auditExtends(early.treeHead, late.treeHead, new MerkleLog(fx.logFile).consistencyProof(1, 2), keys.issuerKeys).ok).toBe(true);
    // pruning again with the same cutoff is a no-op: pruned leaves stay pruned, later leaves stay whole
    expect(pruneLog(fx.logFile, cutoff, fx.receiptsDir).pruned).toEqual([]);
  });

  it("compares the cutoff and a receipt's time as instants", () => {
    const { logFile, receiptsDir } = logWith([{ receiptId: "a", timestamp: "2026-12-04T10:00:00.500Z" }, { receiptId: "b", timestamp: "2026-12-04T10:30:00.000Z" }]);
    expect(pruneLog(logFile, "2026-12-04T10:00:00Z", receiptsDir).pruned).toEqual([]);
    expect(pruneLog(logFile, "2026-12-04T11:00:00+01:00", receiptsDir).pruned).toEqual([]);
    expect(pruneLog(logFile, "2026-12-04T10:00:00.501Z", receiptsDir).pruned.map((p) => p.receiptId)).toEqual(["a"]);
  });

  it("keeps a leaf at the cutoff, and every leaf of a receipt id whichever of them is first in the log", () => {
    const { logFile, receiptsDir, files } = logWith([
      { receiptId: "edge", timestamp: "2026-12-04T10:00:00.000Z" },
      { receiptId: "call", timestamp: "2026-12-04T12:00:00.000Z" },
      { receiptId: "call", timestamp: "2026-12-04T09:00:00.000Z" },
      { receiptId: "old", timestamp: "2026-12-04T09:59:59.999Z" },
    ]);
    const r = pruneLog(logFile, "2026-12-04T11:00:00+01:00", receiptsDir);
    expect(r.pruned.map((p) => p.receiptId)).toEqual(["old"]);
    expect(r.kept).toBe(3);
    expect([...files("edge"), ...files("call")].every((f) => existsSync(f))).toBe(true);
    expect(files("old").some((f) => existsSync(f))).toBe(false);
  });

  it("refuses a cutoff that is not an ISO time with an offset, and changes nothing", () => {
    const { logFile, receiptsDir, files } = logWith([{ receiptId: "a", timestamp: "2026-12-04T10:00:00.000Z" }]);
    const log = readFileSync(logFile, "utf8");
    for (const before of ["yesterday", "", "2026-12-05", "2026-12-05T00:00:00"]) expect(() => pruneLog(logFile, before, receiptsDir), before).toThrow(/cutoff/);
    expect(readFileSync(logFile, "utf8")).toBe(log);
    expect(files("a").every((f) => existsSync(f))).toBe(true);
  });

  it("keeps a leaf whose stored time is not an ISO time with an offset, with every leaf and file of its receipt id, and reports it", () => {
    for (const timestamp of ["soon", "2026-12-04T10:00:00", 5]) {
      const { logFile, receiptsDir, files } = logWith([{ receiptId: "a", timestamp: "2026-12-04T10:00:00.000Z" }, { receiptId: "b", timestamp }, { receiptId: "b", timestamp: "2026-12-01T00:00:00.000Z" }]);
      const r = pruneLog(logFile, "2027-01-01T00:00:00Z", receiptsDir);
      expect(r.pruned.map((p) => p.receiptId), String(timestamp)).toEqual(["a"]);
      expect(r.invalidTime).toEqual([{ leafIndex: 1, receiptId: "b" }]);
      expect(r.kept).toBe(2);
      expect(files("b").every((f) => existsSync(f))).toBe(true);
      expect(files("a").some((f) => existsSync(f))).toBe(false);
    }
  });

  it("removes no file of a receipt id that a whole leaf still has", () => {
    const { logFile, receiptsDir, files } = logWith([{ receiptId: "a" }, { receiptId: "a", timestamp: "2026-12-01T00:00:00.000Z" }]);
    expect(pruneLog(logFile, "2027-01-01T00:00:00Z", receiptsDir).pruned).toEqual([]);
    expect(files("a").every((f) => existsSync(f))).toBe(true);
  });

  it("keeps the leaves and the files of one receipt id together: all stay while one leaf is at or after the cutoff", () => {
    // an authorization, then the receipt of the same call at a later time
    const { logFile, receiptsDir, files } = logWith([{ receiptId: "call", timestamp: "2026-12-01T00:00:00.000Z" }, { receiptId: "call", timestamp: "2026-12-03T00:00:00.000Z" }]);
    const between = pruneLog(logFile, "2026-12-02T00:00:00Z", receiptsDir);
    expect(between).toEqual({ pruned: [], kept: 2, bundlesRemoved: 0, invalidTime: [] });
    expect(files("call").every((f) => existsSync(f))).toBe(true);
    const after = pruneLog(logFile, "2026-12-04T00:00:00Z", receiptsDir);
    expect(after.pruned.map((p) => p.leafIndex)).toEqual([0, 1]);
    expect(after.bundlesRemoved).toBe(1);
    expect(files("call").some((f) => existsSync(f))).toBe(false);
  });

  it("removes no file when the log cannot be rewritten", () => {
    const { logFile, receiptsDir, files } = logWith([{ receiptId: "a", timestamp: "2026-12-01T00:00:00.000Z" }]);
    const log = readFileSync(logFile, "utf8");
    mkdirSync(`${logFile}.tmp`); // the rewrite fails
    expect(() => pruneLog(logFile, "2026-12-02T00:00:00Z", receiptsDir)).toThrow();
    expect(readFileSync(logFile, "utf8")).toBe(log);
    expect(files("a").every((f) => existsSync(f))).toBe(true);
  });

  it("names each file that it cannot remove, after it removes the others, and the next prune finishes the work", () => {
    const { logFile, receiptsDir, files } = logWith([{ receiptId: "a", timestamp: "2026-12-01T00:00:00.000Z" }, { receiptId: "b", timestamp: "2026-12-01T00:00:00.000Z" }]);
    const stuck = files("a")[0]!;
    rmSync(stuck);
    mkdirSync(stuck); // unlink refuses a directory
    expect(() => pruneLog(logFile, "2026-12-02T00:00:00Z", receiptsDir)).toThrow(/a\.json/);
    expect(readFileSync(logFile, "utf8").trim().split("\n").every((l) => typeof JSON.parse(l) === "object")).toBe(true);
    expect([...files("a").slice(1), ...files("b")].some((f) => existsSync(f))).toBe(false);
    expect(JSON.parse(readFileSync(`${logFile}.prune-pending`, "utf8"))).toEqual(["a", "b"]);
    rmSync(stuck, { recursive: true });
    writeFileSync(stuck, "{}");
    const again = pruneLog(logFile, "2026-12-02T00:00:00Z", receiptsDir);
    expect(again).toEqual({ pruned: [], kept: 0, bundlesRemoved: 1, invalidTime: [] });
    expect(existsSync(stuck)).toBe(false);
    expect(existsSync(`${logFile}.prune-pending`)).toBe(false);
  });

  it("finishes a pending prune only for a receipt id that no whole leaf in the log has", () => {
    const { logFile, receiptsDir, files } = logWith([{ receiptId: "a", timestamp: "2026-12-01T00:00:00.000Z" }, { receiptId: "b", timestamp: "2026-12-03T00:00:00.000Z" }]);
    // the state that a prune leaves when it stops after the log rewrite: "a" is a hash in the log, and its files remain
    pruneLog(logFile, "2026-12-02T00:00:00Z");
    expect(files("a").every((f) => existsSync(f))).toBe(true);
    writeFileSync(`${logFile}.prune-pending`, JSON.stringify(["a", "b", "../b", 5]));
    const r = pruneLog(logFile, "2026-12-02T00:00:00Z", receiptsDir);
    expect(r).toEqual({ pruned: [], kept: 1, bundlesRemoved: 1, invalidTime: [] });
    expect(files("a").some((f) => existsSync(f))).toBe(false);
    expect(files("b").every((f) => existsSync(f))).toBe(true);
    expect(existsSync(`${logFile}.prune-pending`)).toBe(false);
  });

  it("prunes the log and leaves no pending file when the receipts directory does not exist", () => {
    const { logFile, receiptsDir } = logWith([{ receiptId: "a", timestamp: "2026-12-01T00:00:00.000Z" }]);
    rmSync(receiptsDir, { recursive: true });
    expect(pruneLog(logFile, "2026-12-02T00:00:00Z", receiptsDir)).toMatchObject({ kept: 0, bundlesRemoved: 0 });
    expect(existsSync(`${logFile}.prune-pending`)).toBe(false);
  });

  it("sets the torn tail of the log aside one time, after the rewrite", () => {
    const { logFile, receiptsDir } = logWith([{ receiptId: "a", timestamp: "2026-12-01T00:00:00.000Z" }]);
    appendFileSync(logFile, '"half a le');
    mkdirSync(`${logFile}.tmp`); // the rewrite fails
    expect(() => pruneLog(logFile, "2026-12-02T00:00:00Z", receiptsDir)).toThrow();
    expect(existsSync(`${logFile}.torn`)).toBe(false);
    rmSync(`${logFile}.tmp`, { recursive: true });
    expect(pruneLog(logFile, "2026-12-02T00:00:00Z", receiptsDir).pruned.map((p) => p.receiptId)).toEqual(["a"]);
    expect(readFileSync(`${logFile}.torn`, "utf8")).toBe('"half a le');
  });

  it("the CLI gives the cutoff to prune as it is written, and prints each leaf that prune keeps for its time", () => {
    const { logFile, receiptsDir } = logWith([{ receiptId: "a", timestamp: "2026-12-01T00:00:00.000Z" }, { receiptId: "b", timestamp: "soon" }]);
    const log = readFileSync(logFile, "utf8");
    const run = (before: string) => spawnSync(process.execPath, [join(import.meta.dirname, "..", "src", "cli.ts"), "prune", "--log", logFile, "--before", before, "--receipts", receiptsDir], { encoding: "utf8", timeout: 30_000 });
    const refused = run("2026-12-05");
    expect(refused.status).not.toBe(0);
    expect(refused.stderr).toMatch(/cutoff/);
    expect(readFileSync(logFile, "utf8")).toBe(log);
    const done = run("2026-12-05T00:00:00Z");
    expect(done.status, done.stderr).toBe(0);
    expect(done.stdout).toMatch(/pruned 1 leaf/);
    expect(done.stdout).toMatch(/leaf 1 .*kept.*not an ISO time with an offset.*receipt b/);
  }, 60_000);
});
