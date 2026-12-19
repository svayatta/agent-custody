// A build of an agent is what makes it behave as it does: its model, the model's parameters, and files such as the
// system prompt and the tool list. Its fingerprint is one digest over all of them. An evaluator signs the result of a
// test suite for one fingerprint, the principal's grant names the fingerprint it was signed for, and the gateway lets
// the grant's agent call a protected tool only while a trusted, passing result for that fingerprint is in force.
//
// It proves which build was registered and tested. It does not prove what is running.
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { digestOf, dsseSign, dsseVerifiers, sha256Hex, type Envelope, type KeyPair, type PublicKeyRef } from "./crypto.ts";

export const BUILD_RESULT_TYPE = "application/vnd.agent-custody.build-result+json";
export const DEFAULT_BUILD_RESULT_HOURS = 24 * 30;

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const Timestamp = z.iso.datetime({ offset: true });
const Count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

/** What a build is made of. `files` are paths relative to the manifest, such as the system prompt and the tool list. */
export const BuildManifestSchema = z.strictObject({
  version: z.literal("0.1"),
  model: z.string().min(1),
  parameters: z.record(z.string(), z.unknown()).optional(),
  files: z.array(z.string().min(1).refine((p) => !isAbsolute(p) && !p.split(/[\\/]/).includes(".."), { message: "a file is a path inside the manifest's directory" })).min(1)
    .refine((files) => new Set(files).size === files.length, { message: "each file is listed once" }),
});
export type BuildManifest = z.infer<typeof BuildManifestSchema>;

/** The fingerprint of the build that a manifest file describes: a sha256 over the model, its parameters, and each file's name and digest. */
export function buildFingerprint(manifestFile: string): string {
  const parsed = BuildManifestSchema.safeParse(JSON.parse(readFileSync(manifestFile, "utf8")));
  if (!parsed.success) throw new Error(`${manifestFile} is not a build manifest: ${parsed.error.issues.map((i) => `${i.path.join(".") || "manifest"}: ${i.message}`).join("; ")}`);
  const { files, ...rest } = parsed.data;
  const base = dirname(resolve(manifestFile));
  const digests = [...files].sort().map((path) => ({ path, sha256: sha256Hex(readFileSync(join(base, path))) }));
  return digestOf({ ...rest, files: digests });
}

export const BuildResultSchema = z.strictObject({
  version: z.literal("0.1"),
  /** the fingerprint of the build that was tested */
  build: Sha256,
  /** the test suite that ran: a name, and the sha256 of its file */
  suite: z.strictObject({ name: z.string().min(1), digest: Sha256 }),
  /** sha256 of the results file the counts were read from */
  resultsDigest: Sha256,
  passed: Count,
  /** tests that failed, or that could not run */
  failed: Count,
  issuedAt: Timestamp,
  expiresAt: Timestamp,
}).refine((r) => Date.parse(r.expiresAt) > Date.parse(r.issuedAt), { message: "a result expires after it is issued", path: ["expiresAt"] });
export type BuildResult = z.infer<typeof BuildResultSchema>;

/** Every test passed, and at least one ran. */
export const buildPassed = (r: Pick<BuildResult, "passed" | "failed">): boolean => r.passed > 0 && r.failed === 0;

/** The counts of a results file: promptfoo's JSON output, or `{ "passed": n, "failed": n }`. A test that could not run counts as failed. */
export function readTestCounts(text: string): { passed: number; failed: number } {
  const doc = JSON.parse(text) as { results?: { stats?: Record<string, unknown> }; passed?: unknown; failed?: unknown } | null;
  const stats = doc?.results?.stats;
  const counts = stats ? [stats.successes, stats.failures, stats.errors] : [doc?.passed, doc?.failed, 0];
  if (!counts.every((n) => Count.safeParse(n).success)) throw new Error('the results file has no counts: give promptfoo\'s JSON output, or { "passed": n, "failed": n }');
  const [passed, failed, errors] = counts as [number, number, number];
  return { passed, failed: failed + errors };
}

export function signBuildResult(key: KeyPair, result: BuildResult): Envelope {
  return dsseSign(BUILD_RESULT_TYPE, BuildResultSchema.parse(result), key);
}

export const buildResultFile = (dir: string, build: string): string => join(dir, `${build}.json`);

/** Puts a build's result in the directory, in place of an earlier one: a build that fails a later run is no longer tested. */
export function writeBuildResult(dir: string, build: string, envelope: Envelope): string {
  mkdirSync(dir, { recursive: true });
  const file = buildResultFile(dir, Sha256.parse(build));
  const temp = `${file}.${randomUUID()}.tmp`;
  writeFileSync(temp, JSON.stringify(envelope, null, 2));
  renameSync(temp, file);
  return file;
}

export type BuildResultCheck = { ok: true; result: BuildResult; keyid: string } | { ok: false; error: string };

/** The result an evaluator signed, under one of the trusted keys. It says nothing about which build, or whether the tests passed. */
export function verifyBuildResult(envelope: unknown, evaluatorKeys: PublicKeyRef[]): BuildResultCheck {
  try {
    const env = envelope as Envelope;
    if (env.payloadType !== BUILD_RESULT_TYPE) return { ok: false, error: "it is not a build result" };
    const keyid = dsseVerifiers(env, evaluatorKeys)[0];
    if (!keyid) return { ok: false, error: "no trusted evaluator key signed it" };
    const parsed = BuildResultSchema.safeParse(JSON.parse(Buffer.from(env.payload, "base64").toString("utf8")));
    return parsed.success ? { ok: true, result: parsed.data, keyid } : { ok: false, error: "it is malformed" };
  } catch {
    return { ok: false, error: "it is malformed" };
  }
}

/** Why a result does not let `build` act at `at`, or null. */
export function buildResultProblem(r: BuildResult, build: string, at: string): string | null {
  const t = Date.parse(at);
  if (r.build !== build) return "the test result is for another build";
  if (!buildPassed(r)) return r.failed ? `${r.failed} of ${r.passed + r.failed} tests failed` : "no test ran";
  if (!(t >= Date.parse(r.issuedAt))) return "the test result is not yet valid";
  if (!(t < Date.parse(r.expiresAt))) return `the test result expired at ${r.expiresAt}`;
  return null;
}

/** The gateway's check of the build that the grant names, on a tool in `testedBuilds.tools`. */
export interface BuildEvidence {
  /** the fingerprint the grant names; absent when it names none, or when its word for it cannot count */
  digest?: string;
  status: "tested" | "refused";
  reason?: string;
  /** the evaluator's signed result, when a trusted key signed one for this build */
  result?: Envelope;
  checkedAt: string;
  provenance: "observed";
}

/** Reads the result for the grant's build and decides. A result that is missing or cannot be read refuses the call. */
export function checkTestedBuild(build: string | undefined, refusal: string | undefined, dir: string, evaluatorKeys: PublicKeyRef[], at: string): BuildEvidence {
  const refused = (reason: string, more: Partial<BuildEvidence> = {}): BuildEvidence => ({ ...more, status: "refused", reason, checkedAt: at, provenance: "observed" });
  if (refusal) return refused(refusal);
  if (build === undefined) return refused("the grant names no build");
  let envelope: Envelope;
  try {
    envelope = JSON.parse(readFileSync(buildResultFile(dir, build), "utf8")) as Envelope;
  } catch (e) {
    return refused((e as NodeJS.ErrnoException).code === "ENOENT" ? "the build has no test result" : "the test result cannot be read", { digest: build });
  }
  const checked = verifyBuildResult(envelope, evaluatorKeys);
  if (!checked.ok) return refused(`the test result is refused: ${checked.error}`, { digest: build });
  // only the signatures that hold: anything else in the file is not the evaluator's
  const result: Envelope = { payloadType: envelope.payloadType, payload: envelope.payload, signatures: envelope.signatures.filter((s) => dsseVerifiers({ ...envelope, signatures: [s] }, evaluatorKeys).length > 0).map(({ keyid, sig }) => ({ keyid, sig })) };
  const problem = buildResultProblem(checked.result, build, at);
  return problem ? refused(problem, { digest: build, result }) : { digest: build, status: "tested", result, checkedAt: at, provenance: "observed" };
}
