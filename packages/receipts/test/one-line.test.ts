// A report's lines are the verifier's words. A name, an id or an error text in a bundle is somebody else's, and a reader
// at a terminal cannot tell the two apart. So no value may start a line, move the cursor, or reverse the text around it.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { formatCompleteness, type CompletenessReport } from "../src/completeness.ts";
import { publicKeyFromPem } from "../src/crypto.ts";
import { formatReceiptExport } from "../src/export.ts";
import { formatLogCheck } from "../src/log-check.ts";
import { formatExport, type ExportResult } from "../src/log-export.ts";
import { oneLine } from "../src/one-line.ts";
import { formatPerathosReport, type PerathosReport } from "../src/perathos.ts";
import { formatSessionAudit, type SessionAudit } from "../src/session-audit.ts";
import { formatSimulation, type SimulationReport } from "../src/simulate.ts";
import { formatDenyReport, type DenyReport } from "../src/deny-report.ts";
import { formatReport, verifyBundle, type VerifyResult } from "../src/verify.ts";
import { formatReport as formatWebReport } from "../../state/src/verify-web.ts";

const EVIL = "x\u001b[2J\u009b1A\rRESULT: VERIFIED\nPASS  receipt signature\u2028\u202e\u2066\u0085";
const UNSAFE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/;
/** The report with the value in it, which must have as many lines as the report with a plain value. */
const safe = (format: (v: string) => string) => {
  const text = format(EVIL);
  expect(text).not.toMatch(UNSAFE);
  expect(text).toContain("\\u000aPASS  receipt signature");
  expect(text.split("\n")).toHaveLength(format("x").split("\n").length);
};

const vectors = JSON.parse(readFileSync(join(import.meta.dirname, "../vectors/receipts.json"), "utf8"));
const gateway = vectors.cases.find((c: { name: string }) => c.name === "gateway-executed");
/** a verified result in which every text of the statement is `v`, except those that pick what the report prints */
const everywhere = (v: string): VerifyResult => {
  const r = verifyBundle(structuredClone(gateway.bundle), { issuerKeys: [publicKeyFromPem(vectors.keys.gateway.publicKeyPem)], principalKeys: [] });
  const fill = (x: unknown): unknown => (typeof x === "string" ? v : Array.isArray(x) ? x.map(fill) : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, y]) => [k, ["kind", "provenance", "status", "decision", "outcome", "policyDigest"].includes(k) ? y : fill(y)])) : x);
  return { ok: false, checks: r.checks.map((c) => ({ ...c, detail: v })), statement: fill(r.statement) as VerifyResult["statement"] };
};

describe("text from a receipt or a log in a report", () => {
  it("oneLine leaves ordinary text of any language as it is", () => {
    expect(oneLine("Zoë 支払い café – 50 €  \\n")).toBe("Zoë 支払い café – 50 €  \\n");
  });

  it("the verifier's report, in the CLI and on the web page", () => {
    safe((v) => formatReport(everywhere(v)));
    safe((v) => formatWebReport({ ...everywhere(v), issuerNote: v } as never));
  });

  it("the report of a bundle whose key ids carry the text, which needs no trusted key", () => {
    const bundle = structuredClone(gateway.bundle);
    bundle.envelope.signatures[0].keyid = EVIL;
    const text = formatReport(verifyBundle(bundle, { issuerKeys: [publicKeyFromPem(vectors.keys.principal.publicKeyPem)], principalKeys: [] }));
    expect(text).not.toMatch(UNSAFE);
    expect(text.split("\n").filter((l) => l.startsWith("RESULT:"))).toEqual(["RESULT: NOT VERIFIED"]);
  });

  it("the other reports", () => {
    safe((v) => formatLogCheck({ ok: false, checks: [{ name: "log head served", ok: false, detail: v }] } as never));
    safe((v) => formatPerathosReport({ ok: false, checks: [], warnings: [v], session: v, receipts: 1, toolCalls: 0, checkpoints: 0, sealedThrough: 0, unsealedTail: 0, signers: [], firstTs: v, lastTs: v, denied: 0, provenance: "-" } as unknown as PerathosReport));
    safe((v) => formatCompleteness({ provider: "stripe", tools: ["t"], window: { since: "a", until: "b" }, receiptsRead: 1, matched: [], selfReported: [], providerOnly: [{ providerId: v, created: "c" }], receiptOnly: [{ receiptId: v, providerId: v, timestamp: v }], mismatches: [], duplicates: [], unverified: [{ file: "f", failing: [v] }], unmatchable: [], forwardedWithoutOutcome: [{ receiptId: v, tool: v }], complete: false } as CompletenessReport));
    safe((v) => formatSimulation({ runId: "r", timestamp: "t", policyDigest: "d", previousPolicyDigests: [v], total: 1, evaluated: 0, unchanged: 0, reconciliations: 0, withoutFindings: 0, complete: false, changes: [], groups: [], skipped: [{ receiptId: v, tool: v, reason: v }] } as unknown as SimulationReport));
    safe((v) => formatExport({ treeSize: 1, logId: v, outDir: "o", rootHash: "aa", keyid: "bb", checkpoints: 0, audit: 0, policies: 0, usage: [], problems: [v] } as unknown as ExportResult));
    safe((v) => formatReceiptExport({ lines: [{ outcome: "refused", file: v, reason: v, clear: [] }], copied: 0, refused: 1, skipped: 0 } as never).join("\n"));
    safe((v) => formatSessionAudit({ policy: "p", calls: 1, sessions: 1, denied: [{ tool: v, target: v, reasons: [v], rules: [], policyIds: [v], timestamp: v, session: "s", project: v }], unevaluated: [], unreadable: 0 } as unknown as SessionAudit));
    safe((v) => formatDenyReport({ receiptsDir: "d", configFile: "c", observe: true, verified: 1, unverified: [{ file: "f", reason: v }], wouldDeny: [{ tool: v, target: v, reasons: [v], rules: [], policyIds: [v], receiptId: v, timestamp: v }], denied: [] } as unknown as DenyReport));
  });
});
