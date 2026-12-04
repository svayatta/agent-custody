// Pruning exists so retention can reach the receipt log without breaking a single proof.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
function logWith(leaves: { receiptId: string; timestamp: unknown }[]): { logFile: string; receiptsDir: string; files: (id: string) => string[] } {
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

  it("refuses a cutoff or a stored time that is not an ISO time with an offset, and changes nothing", () => {
    const { logFile, receiptsDir, files } = logWith([{ receiptId: "a", timestamp: "2026-12-04T10:00:00.000Z" }]);
    const log = readFileSync(logFile, "utf8");
    for (const before of ["yesterday", "", "2026-12-05", "2026-12-05T00:00:00"]) expect(() => pruneLog(logFile, before, receiptsDir), before).toThrow(/cutoff/);
    for (const timestamp of ["soon", "2026-12-04T10:00:00", 5]) {
      const bad = logWith([{ receiptId: "a", timestamp: "2026-12-04T10:00:00.000Z" }, { receiptId: "b", timestamp }]);
      const whole = readFileSync(bad.logFile, "utf8");
      expect(() => pruneLog(bad.logFile, "2027-01-01T00:00:00Z", bad.receiptsDir), String(timestamp)).toThrow(/leaf 1/);
      expect(readFileSync(bad.logFile, "utf8")).toBe(whole);
      expect(bad.files("a").every((f) => existsSync(f))).toBe(true);
    }
    expect(readFileSync(logFile, "utf8")).toBe(log);
    expect(files("a").every((f) => existsSync(f))).toBe(true);
  });

  it("keeps the leaves and the files of one receipt id together: all stay while one leaf is at or after the cutoff", () => {
    // an authorization, then the receipt of the same call at a later time
    const { logFile, receiptsDir, files } = logWith([{ receiptId: "call", timestamp: "2026-12-01T00:00:00.000Z" }, { receiptId: "call", timestamp: "2026-12-03T00:00:00.000Z" }]);
    const between = pruneLog(logFile, "2026-12-02T00:00:00Z", receiptsDir);
    expect(between).toEqual({ pruned: [], kept: 2, bundlesRemoved: 0 });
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

  it("names each file that it cannot remove, after it removes the others", () => {
    const { logFile, receiptsDir, files } = logWith([{ receiptId: "a", timestamp: "2026-12-01T00:00:00.000Z" }, { receiptId: "b", timestamp: "2026-12-01T00:00:00.000Z" }]);
    const stuck = files("a")[0]!;
    rmSync(stuck);
    mkdirSync(stuck); // unlink refuses a directory
    expect(() => pruneLog(logFile, "2026-12-02T00:00:00Z", receiptsDir)).toThrow(/a\.json/);
    expect(readFileSync(logFile, "utf8").trim().split("\n").every((l) => typeof JSON.parse(l) === "object")).toBe(true);
    expect([...files("a").slice(1), ...files("b")].some((f) => existsSync(f))).toBe(false);
  });
});
