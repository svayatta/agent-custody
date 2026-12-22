// Generates the conformance vectors in vectors/. Run with `bun run vectors`; commit the result.
// The vectors are a snapshot: keys, receipts, logs, and expected verdicts produced by this implementation, so that a
// verifier written elsewhere can prove it agrees. Regenerate only when the format changes, never to make a test pass.
import { withhold } from "../src/capture.ts";
import { APPROVAL_META_KEY, APPROVAL_TYPE, createApproval } from "../src/approval.ts";
import { createDelegation, delegateFrom, DELEGATION_TYPE, grantDigest } from "../src/delegation.ts";
import { base58btcEncode, didKeyOf } from "../src/did-key.ts";
import { writeRevokedGrants } from "../src/revocation.ts";
import nodeFs, { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canonicalize, digestOf, dsseCountersign, dsseSign, pae, generateKeyPair, loadPrivateKey, loadPublicKey, sha256Hex, type Envelope, type KeyPair, publicKeyToPem, writeKeyPair as writeApprovalKeyPair } from "../src/crypto.ts";
import { createGateway, RECEIPT_META_KEY, createGatewayHost } from "../src/gateway.ts";
import { loadConfig, loadSdkConfig } from "../src/config.ts";
import { consistencyProof, inclusionProof, leafHash, rootOf } from "../src/log.ts";
import { fileLog, serveLog, type LogSink } from "../src/log-sink.ts";
import { RECEIPT_TYPE, TREEHEAD_TYPE, type AuthorizationStatement, type ReceiptBundle, type ReceiptStatement } from "../src/receipt.ts";
import { createSdkIssuer } from "../src/sdk/index.ts";
import { auditExtends, verifyBundle, type VerifyOptions } from "../src/verify.ts";
import type { IdpKey } from "../src/approval-idp.ts";
import { stripeSignature } from "../src/upstream.ts";
import { buildFixture, buildSdkFixture } from "./fixture.ts";
import { startSlackApi, slackPress } from "./channel-fixtures.ts";
import { channelRound, readChannelAsked, storeSlackPress } from "../src/approval-channels.ts";
import { approvalRequestId, readApprovalRequest } from "../src/approval-requests.ts";
import { financialFixture } from "./financial-fixture.ts";
import { OPERATION_META_KEY } from "../src/operations.ts";
import { createHmac, generateKeyPairSync, randomUUID, sign as rawSign, type KeyObject } from "node:crypto";
import { createServer } from "node:http";
import { createDoorHost, RECEIPT_HEADER, serveDoor } from "../src/door.ts";
import { grantHeader } from "../src/gateway-http.ts";
import { loadDoorConfig } from "../src/config.ts";
import { buildDoorFixture, startOrigin } from "./door-fixture.ts";
import { startPartner } from "./fake-partner.ts";
import { startContentEngine } from "./fake-content-engine.ts";
import { signAuthzenAnswer } from "../src/authzen.ts";
import { startAuthzen } from "./fake-authzen.ts";
import { createEgressHost, serveEgress } from "../src/egress.ts";
import { loadEgressConfig } from "../src/config.ts";
import { EGRESS_AGENT, EGRESS_SECRET, buildEgressFixture, connectThrough, proxyAuth, startEcho } from "./egress-fixture.ts";
import { ACS_RECEIPT_KEY, createAcsGuardian, type AcsResponse } from "../src/acs.ts";
import { startIssuer } from "./oauth-issuer.ts";
import { signBuildResult, writeBuildResult, type BuildResult } from "../src/build.ts";

const out = join(import.meta.dirname, "..", "vectors");
const decode = (b: ReceiptBundle) => JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement;
const bundleFile = (dir: string, id: string) => JSON.parse(readFileSync(join(dir, `${id}.json`), "utf8")) as ReceiptBundle;
const logLines = (file: string) => readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l) as string);

interface Case {
  name: string;
  description: string;
  bundle: ReceiptBundle;
  issuerKeys: string[];
  principalKeys: string[];
  logKeys: string[];
  upstreamKeys?: string[];
  /** keys of decision services that sign their answers (an AuthZEN service) */
  policyKeys?: string[];
  /** keys of a content engine that signs its findings; the facts argsFindings and resultFindings are checked under these when given */
  findingsKeys?: string[];
  /** keys of evaluators that sign the test results of agent builds */
  evaluatorKeys?: string[];
  approvalKeys?: string[];
  /** the IdP trusted to attest approvals: its issuer, its keys (see `idpKeys`), and the gateway's client id there, pinned */
  idp?: { issuer: string; keys: string[]; clientId?: string };
  /** shared secrets for provider-native deliveries; test values, published on purpose */
  providerSecrets?: { stripe?: string; github?: string };
  /** the log id the verifier is told to expect on the tree head */
  logId?: string;
  /** the verifier is told to require a strict gateway receipt */
  requireStrict?: boolean;
  log: string[] | null;
  expected: { ok: boolean; failing: string[] };
}

const keys: Record<string, { publicKeyPem: string; keyid: string }> = {};
const pems: Record<string, string> = {};
/** IdP public keys as JWKs: an IdP's keys are RSA or P-256, not Ed25519, so they are kept apart from `keys` */
const idpKeys: Record<string, IdpKey> = {};
function key(name: string, pubFile: string) {
  const pem = readFileSync(pubFile, "utf8");
  pems[name] = pem;
  keys[name] = { publicKeyPem: pem, keyid: loadPublicKey(pubFile).keyid };
}

/** Re-sign a statement whose predicate was edited, with the issuer's key, keeping the original tree head and proof. */
function resigned(bundle: ReceiptBundle, issuer: KeyPair, edit: (st: ReceiptStatement) => void): ReceiptBundle {
  const st = decode(bundle);
  edit(st);
  return { ...bundle, envelope: dsseSign(RECEIPT_TYPE, st, issuer) };
}

/** Re-sign a receipt after `edit` changed the predicate of its precommit, which is re-signed too, with the issuer's key. */
function resignedPrecommit(bundle: ReceiptBundle, issuer: KeyPair, edit: (ap: AuthorizationStatement["predicate"]) => void): ReceiptBundle {
  return resigned(bundle, issuer, (st) => {
    const authorization = st.predicate.authorization!;
    const original = JSON.parse(Buffer.from(authorization.envelope.payload, "base64").toString()) as AuthorizationStatement;
    edit(original.predicate);
    authorization.envelope = dsseSign(RECEIPT_TYPE, original, issuer);
  });
}

const cases: Case[] = [];
function addCase(c: Omit<Case, "expected">, opts?: Partial<VerifyOptions>) {
  const tmp = mkdtempSync(join(tmpdir(), "vectors-"));
  const logFile = c.log ? join(tmp, "log.jsonl") : undefined;
  if (c.log && logFile) writeFileSync(logFile, c.log.map((l) => JSON.stringify(l)).join("\n") + "\n");
  const r = verifyBundle(c.bundle, {
    issuerKeys: c.issuerKeys.map((k) => keyFrom(k)),
    principalKeys: c.principalKeys.map((k) => keyFrom(k)),
    logKeys: c.logKeys.map((k) => keyFrom(k)),
    ...(c.upstreamKeys ? { upstreamKeys: c.upstreamKeys.map((k) => keyFrom(k)) } : {}),
    ...(c.policyKeys ? { policyKeys: c.policyKeys.map((k) => keyFrom(k)) } : {}),
    ...(c.findingsKeys ? { findingsKeys: c.findingsKeys.map((k) => keyFrom(k)) } : {}),
    ...(c.evaluatorKeys ? { evaluatorKeys: c.evaluatorKeys.map((k) => keyFrom(k)) } : {}),
    ...(c.approvalKeys ? { approvalKeys: c.approvalKeys.map((k) => keyFrom(k)) } : {}),
    ...(c.idp ? { idp: { ...c.idp, keys: c.idp.keys.map((k) => idpKeys[k]!) } } : {}),
    ...(c.providerSecrets ? { providerSecrets: c.providerSecrets } : {}),
    ...(c.logId ? { logId: c.logId } : {}),
    ...(c.requireStrict ? { requireStrict: true } : {}),
    ...(logFile ? { logFile } : {}),
    ...opts,
  });
  cases.push({ ...c, expected: { ok: r.ok, failing: r.checks.filter((x) => !x.ok).map((x) => x.name) } });
}
import { publicKeyFromPem } from "../src/crypto.ts";
const keyFrom = (name: string) => publicKeyFromPem(pems[name]!);

// ---- gateway receipts: executed, denied, and edited-then-resigned variants ----
const gfx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-gateway-")));
key("gateway", gfx.gatewayPub);
key("principal", gfx.principalPub);
key("upstream", gfx.upstreamPub);
const gatewayKey = loadPrivateKey(join(gfx.dir, "keys", "gateway.key"));
const gw = await createGateway(loadConfig(gfx.configFile));
const ok = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 50000 }, _meta: { "agent-custody/model": "vector-model" } });
const denied = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 5000000 } });
await gw.close();
const executed = bundleFile(gfx.receiptsDir, String(ok._meta?.[RECEIPT_META_KEY]));
const deniedBundle = bundleFile(gfx.receiptsDir, String(denied._meta?.[RECEIPT_META_KEY]));
const glog = logLines(gfx.logFile);
const G = { issuerKeys: ["gateway"], principalKeys: ["principal"], logKeys: [] as string[] };

addCase({ name: "gateway-executed", description: "An in-policy refund through the gateway: delegation attested, facts observed, executed. Every check passes with the log.", bundle: executed, ...G, log: glog });

// ---- strict mode: every call precommitted to a remote hash-only log, and the receipt says so ----
const strictFx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-strict-")));
key("strict-gateway", strictFx.gatewayPub);
key("strict-principal", strictFx.principalPub);
const strictRaw = JSON.parse(readFileSync(strictFx.configFile, "utf8"));
delete strictRaw.logFile;
// the log has a key of its own: a strict receipt passes under a log key that is not the issuer's key
const strictLogKey = generateKeyPair();
const strictLogPub = writeApprovalKeyPair(strictLogKey, join(strictFx.dir, "log-keys"), "log").pubFile;
key("strict-log", strictLogPub);
writeFileSync(strictFx.configFile, JSON.stringify({ ...strictRaw, strict: true, log: { url: "https://log.invalid", hashOnly: true, keys: [strictLogPub] } }));
const strictKey = loadPrivateKey(join(strictFx.dir, "keys", "gateway.key"));
// the log is reached as if over HTTP; behind it is a file, so the case carries its leaves
const strictFile = fileLog(strictFx.logFile, strictLogKey);
const strictSink: LogSink = { kind: "http", where: "https://log.invalid", append: (leaf) => strictFile.append(leaf) };
const strictCfg = loadConfig(strictFx.configFile);
const strictHost = await createGatewayHost(strictCfg, { log: strictSink });
const strictCall = await strictHost.open(JSON.parse(readFileSync(strictCfg.grantFile!, "utf8")) as Envelope).handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 50000 } });
await strictHost.close();
const strictBundle = bundleFile(strictFx.receiptsDir, String(strictCall._meta?.[RECEIPT_META_KEY]));
// the log this fixture pins has a key of its own (strict-log), and the verifier is given that key as the log key
const S = { issuerKeys: ["strict-gateway"], principalKeys: ["strict-principal"], logKeys: ["strict-log"], requireStrict: true };
addCase({ name: "gateway-strict", description: "A refund through a strict gateway, verified with strict required and the log's key given. The log's key is not the issuer's key. The issuer says `strict: true`, the log's key signed the tree heads, and the authorization was committed to the log before the call was forwarded.", bundle: strictBundle, ...S, log: logLines(strictFx.logFile) });
addCase({ name: "gateway-executed-strict-required", description: "The ordinary executed refund, verified with strict required. Its issuer does not say strict, no log key is given for its tree head, and the call went out with no authorization committed first: the three strict checks fail.", bundle: executed, ...G, requireStrict: true, log: glog });
addCase({ name: "resigned-strict-authorization-removed", description: "The strict receipt with its authorization removed, re-signed. The issuer still says strict, but the executed call carries no precommit, so `strict: call precommitted before forwarding` fails.", bundle: resigned(strictBundle, strictKey, (st) => { delete st.predicate.authorization; }), ...S, log: logLines(strictFx.logFile) });
addCase({ name: "resigned-strict-claimed-without-precommit", description: "The ordinary executed refund re-signed with `issuer.strict: true` added. Claiming strict does not make a call precommitted: `strict: call precommitted before forwarding` fails, and `strict: tree head signed by a log key` fails with no log key given.", bundle: resigned(executed, gatewayKey, (st) => { st.predicate.issuer.strict = true; }), ...G, requireStrict: true, log: glog });

// ---- human approvals: exact payload, distinct signers, single use, and expiry ----
const afx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-approvals-")));
const human = generateKeyPair(), secondHuman = generateKeyPair();
const humanFiles = writeApprovalKeyPair(human, join(afx.dir, "keys"), "human");
const secondFiles = writeApprovalKeyPair(secondHuman, join(afx.dir, "keys"), "second-human");
key("approval-gateway", afx.gatewayPub);
key("approval-principal", afx.principalPub);
key("human", humanFiles.pubFile);
key("second-human", secondFiles.pubFile);
const acfg = loadConfig(afx.configFile);
acfg.approvals = { trustedKeys: [humanFiles.pubFile, secondFiles.pubFile], usedDir: join(afx.dir, "used-approvals"), tools: [{ tool: "stripe.refund", minApprovers: 2 }] };
acfg.precommit = ["stripe.refund"];
const agw = await createGateway(acfg);
const aargs = { customer_id: "cust_123", amount: 2500, currency: "GBP", beneficiary: "acct_42" };
const abinding = { principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: aargs };
const ae = dsseCountersign(createApproval(human, { ...abinding, expiresAt: new Date(Date.now() + 3600_000).toISOString() }), secondHuman);
const approved = await agw.handleCall({ name: "stripe.refund", arguments: aargs, _meta: { [APPROVAL_META_KEY]: ae } });
const reused = await agw.handleCall({ name: "stripe.refund", arguments: aargs, _meta: { [APPROVAL_META_KEY]: ae } });
const changed = await agw.handleCall({ name: "stripe.refund", arguments: { ...aargs, amount: 2501 }, _meta: { [APPROVAL_META_KEY]: ae } });
const expiredApproval = dsseCountersign(createApproval(human, { ...abinding, issuedAt: new Date(Date.now() - 120_000).toISOString(), expiresAt: new Date(Date.now() - 60_000).toISOString() }), secondHuman);
const aexpired = await agw.handleCall({ name: "stripe.refund", arguments: aargs, _meta: { [APPROVAL_META_KEY]: expiredApproval } });
await agw.close();
const approvedBundle = bundleFile(afx.receiptsDir, String(approved._meta?.[RECEIPT_META_KEY]));
const approvalIssuer = loadPrivateKey(join(afx.dir, "keys", "gateway.key"));
const alog = logLines(afx.logFile);
const A = { issuerKeys: ["approval-gateway"], principalKeys: ["approval-principal"], logKeys: [] as string[], approvalKeys: ["human", "second-human"] };
addCase({ name: "gateway-approved-two-humans", description: "Two distinct trusted humans signed the exact refund payload; the gateway precommitted the approval, atomically consumed it, and forwarded once.", bundle: approvedBundle, ...A, log: alog });
addCase({ name: "resigned-precommit-envelope-declared-withheld-in-clear", description: "The precommit's note names the arguments and the approval envelope as withheld, but its envelope is in clear, and its approval names two signers that did not sign it. A declared envelope counts as withheld only while a commitment stands there, so the clear envelope is checked: `authorization approval was valid` fails in all three verifiers.", bundle: resignedPrecommit(approvedBundle, approvalIssuer, (ap) => {
  ap.approval!.approverKeyids = ["0".repeat(64), "1".repeat(64)];
  ap.capture = { mode: "digest", withheld: [["request", "args"], ["approval", "envelope"]] };
}), ...A, log: alog });
addCase({ name: "gateway-approval-used", description: "The same approval was presented again. The gateway withheld the call; the refusal is an authentic receipt.", bundle: bundleFile(afx.receiptsDir, String(reused._meta?.[RECEIPT_META_KEY])), ...A, log: alog });
addCase({ name: "gateway-approval-payload-changed", description: "One penny changed after approval. The gateway denied the action with the binding failure in the receipt.", bundle: bundleFile(afx.receiptsDir, String(changed._meta?.[RECEIPT_META_KEY])), ...A, log: alog });
addCase({ name: "gateway-approval-expired", description: "An expired approval was refused; the denied receipt still verifies.", bundle: bundleFile(afx.receiptsDir, String(aexpired._meta?.[RECEIPT_META_KEY])), ...A, log: alog });
addCase({ name: "gateway-approved-without-human-trust", description: "The approved receipt with no human keys trusted. Neither the gateway nor delegation keys substitute for human approval keys.", bundle: approvedBundle, ...A, approvalKeys: [], log: alog });
addCase({ name: "gateway-approved-only-one-human-trusted", description: "A two-person action with only one of the human keys trusted fails approval verification.", bundle: approvedBundle, ...A, approvalKeys: ["human"], log: alog });
for (const field of ["amount", "currency", "beneficiary", "extra"] as const) {
  addCase({ name: `resigned-approved-${field}-changed`, description: `The gateway re-signed a changed ${field} and recomputed the request digest. The humans' unchanged signatures still bind the original full payload, so the approval check fails.`, bundle: resigned(approvedBundle, approvalIssuer, (st) => {
    st.predicate.request.args[field] = field === "amount" ? 2501 : "changed";
    st.predicate.request.argsDigest = digestOf(st.predicate.request.args);
    st.subject[0]!.digest.sha256 = st.predicate.request.argsDigest;
  }), ...A, log: alog });
}
addCase({ name: "resigned-approval-consumed-after-expiry", description: "A consumed time after the signed expiry fails even though the receipt's initial timestamp was within the approval window.", bundle: resigned(approvedBundle, approvalIssuer, (st) => { st.predicate.approval!.consumedAt = new Date(Date.now() + 7200_000).toISOString(); }), ...A, log: alog });
addCase({ name: "resigned-approval-checked-before-issuance", description: "The final consumption time is valid but the recorded check precedes the human's signature window; approval time validation must check both.", bundle: resigned(approvedBundle, approvalIssuer, (st) => { st.predicate.approval!.checkedAt = new Date(Date.now() - 7200_000).toISOString(); }), ...A, log: alog });
addCase({ name: "resigned-approval-not-consumed", description: "An executed call with its consumption record removed is inconsistent with single-use approval enforcement.", bundle: resigned(approvedBundle, approvalIssuer, (st) => { delete st.predicate.approval!.consumedAt; }), ...A, log: alog });
addCase({ name: "resigned-approval-denied-but-forwarded", description: "An executed call whose approval status is denied fails approval/execution consistency.", bundle: resigned(approvedBundle, approvalIssuer, (st) => { st.predicate.approval!.status = "denied"; }), ...A, log: alog });
for (const part of ["execution", "approval"] as const) addCase({ name: `resigned-${part}-array-status`, description: "An array whose string conversion resembles a status is not a status; reject it before the equality-based execution and approval checks.", bundle: resigned(approvedBundle, approvalIssuer, (st) => { (st.predicate[part] as unknown as { status: unknown }).status = [part === "execution" ? "executed" : "approved"]; }), ...A, log: alog });
addCase({ name: "resigned-approval-withheld", description: "An approval hidden behind a capture commitment cannot bypass the approval checks: approval is structural evidence.", bundle: resigned(approvedBundle, approvalIssuer, (st) => { (st.predicate as unknown as { approval: unknown }).approval = withhold(st.predicate.approval).commitment; st.predicate.capture = { mode: "digest", withheld: [["approval"]] }; }), ...A, log: alog });
for (const field of ["status", "checkedAt", "approverKeyids"] as const) addCase({ name: `resigned-precommit-approval-${field}`, description: "The precommit approval record is changed and re-signed while the final receipt keeps a valid approval. The initial authorization must itself record a valid approval.", bundle: resigned(approvedBundle, approvalIssuer, (st) => {
  const authorization = st.predicate.authorization!;
  const original = JSON.parse(Buffer.from(authorization.envelope.payload, "base64").toString()) as { predicate: { approval: NonNullable<ReceiptStatement["predicate"]["approval"]> } };
  if (field === "status") original.predicate.approval.status = "denied";
  if (field === "checkedAt") original.predicate.approval.checkedAt = new Date(Date.now() - 7200_000).toISOString();
  if (field === "approverKeyids") original.predicate.approval.approverKeyids = [human.keyid, human.keyid];
  authorization.envelope = dsseSign(RECEIPT_TYPE, original, approvalIssuer);
}), ...A, log: alog });
for (const malformed of ["fractional-amount", "unknown-field", "bad-date"] as const) addCase({ name: `resigned-human-approval-${malformed}`, description: "Both human keys signed a malformed approval payload. A trusted signature does not exempt it from schema checks.", bundle: resigned(approvedBundle, approvalIssuer, (st) => {
  const value = JSON.parse(Buffer.from(st.predicate.approval!.envelope!.payload, "base64").toString());
  if (malformed === "fractional-amount") value.amount = 25.01;
  if (malformed === "unknown-field") value.unrecognized = "not part of the approval format";
  if (malformed === "bad-date") value.issuedAt = "2026-02-30T12:00:00Z";
  st.predicate.approval!.envelope = dsseCountersign(dsseSign(APPROVAL_TYPE, value, human), secondHuman);
}), ...A, log: alog });

// A refusal that carried a valid approval, and an approved call under a private args rule. The refusal needs no human
// keys. Under the private rule the approval envelope is a commitment, so its checks pass as committed.
for (const variant of ["clear", "private"] as const) {
  const vfx = buildFixture(mkdtempSync(join(tmpdir(), `vectors-approval-${variant}-`)));
  key(`approval-${variant}-gateway`, vfx.gatewayPub);
  key(`approval-${variant}-principal`, vfx.principalPub);
  const vcfg = loadConfig(vfx.configFile);
  vcfg.approvals = { trustedKeys: [humanFiles.pubFile], usedDir: join(vfx.dir, "used-approvals"), tools: [{ tool: "stripe.refund", minApprovers: 1 }] };
  vcfg.precommit = ["stripe.refund"];
  if (variant === "private") vcfg.capture = { "*": { args: { mode: "digest" } } };
  const approval = () => ({ [APPROVAL_META_KEY]: createApproval(human, { ...abinding, expiresAt: new Date(Date.now() + 3600_000).toISOString() }) });
  const permitting = await createGateway(vcfg);
  const forwardedCall = await permitting.handleCall({ name: "stripe.refund", arguments: aargs, _meta: approval() });
  await permitting.close();
  // the policy file is read at start: a second gateway on the same directory, with a policy that forbids the call
  writeFileSync(join(vfx.dir, "policy.cedar"), "forbid(principal, action, resource);");
  const refusing = await createGateway(vcfg);
  const cedarDenied = await refusing.handleCall({ name: "stripe.refund", arguments: aargs, _meta: approval() });
  await refusing.close();
  const V = { issuerKeys: [`approval-${variant}-gateway`], principalKeys: [`approval-${variant}-principal`], logKeys: [] as string[] };
  const vlog = logLines(vfx.logFile);
  addCase({ name: `gateway-approval-cedar-denied${variant === "private" ? "-private-args" : ""}`, description: `A valid single-human approval was presented and the Cedar policy then denied the call${variant === "private" ? ", with the arguments withheld (digest)" : ""}. The gateway records the approval as approved and the call as denied. The call was never forwarded, so the receipt verifies without any human key.`, bundle: bundleFile(vfx.receiptsDir, String(cedarDenied._meta?.[RECEIPT_META_KEY])), ...V, log: vlog });
  if (variant === "private") addCase({ name: "gateway-approved-private-args", description: "A forwarded call with an approval under a private args rule (digest). The receipt withholds the approval envelope, which carries the action fields and an unsalted digest of the arguments. The signature, window, and binding checks pass as committed; the status, the times, and the signer ids stay in clear.", bundle: bundleFile(vfx.receiptsDir, String(forwardedCall._meta?.[RECEIPT_META_KEY])), ...V, approvalKeys: ["human"], log: vlog });
  if (variant === "private") {
    const privateBundle = bundleFile(vfx.receiptsDir, String(forwardedCall._meta?.[RECEIPT_META_KEY]));
    const privateKey = loadPrivateKey(join(vfx.dir, "keys", "gateway.key"));
    addCase({ name: "resigned-precommit-envelope-commitment-extra-field", description: "The precommit's approval envelope is a commitment with one more field than its variant has. It is not a commitment, so no verifier counts the envelope as withheld: `authorization carries this approval` and `authorization approval was valid` fail.", bundle: resignedPrecommit(privateBundle, privateKey, (ap) => { ap.approval!.envelope = { ...(ap.approval!.envelope as object), note: "clear" } as unknown as Envelope; }), ...V, approvalKeys: ["human"], log: vlog });
    for (const [name, path, why] of [
      ["resigned-precommit-note-empty-segment", ["request", "args", ""], "a path with an empty segment"],
      ["resigned-precommit-note-result-digest", ["execution", "resultDigest"], "the structural part `execution.resultDigest`"],
      ["resigned-precommit-note-inside-structural", ["operation", "budget", "currency"], "a path inside the structural part `operation.budget`"],
    ] as const) addCase({ name, description: `The precommit's note names ${why} beside its withheld arguments and approval envelope. Such a note is malformed and names nothing, in all three verifiers, so the envelope commitment is not counted as withheld: \`authorization approval was valid\` fails.`, bundle: resignedPrecommit(privateBundle, privateKey, (ap) => { ap.capture = { mode: "digest", withheld: [...ap.capture!.withheld, [...path]] }; }), ...V, approvalKeys: ["human"], log: vlog });
  }
}
// ---- approvals answered in Slack: the gateway's observation, which no approver's or IdP's key attests ----
{
  const SIGNING = "vector-slack-signing-secret";
  process.env.VECTOR_SLACK_TOKEN = "vector-slack-token";
  process.env.VECTOR_SLACK_SIGNING = SIGNING;
  const slackApi = await startSlackApi();
  const TEAM = "T0VECTOR";
  const CHANNEL = "C0VECTOR";
  const ALICE = "U0ALICE";
  const BOB = "U0BOB";
  const run = async (name: string, o: { minApprovers: 1 | 2; presses: ("alice" | "bob" | "deny")[]; private?: boolean }) => {
    const cfx = buildFixture(mkdtempSync(join(tmpdir(), `vectors-channel-${name}-`)));
    key(`channel-${name}-gateway`, cfx.gatewayPub);
    key(`channel-${name}-principal`, cfx.principalPub);
    const ccfg = loadConfig(cfx.configFile);
    ccfg.approvals = {
      trustedKeys: [], usedDir: join(cfx.dir, "used-approvals"), requests: { dir: join(cfx.dir, "requests") },
      channels: { consoleUrl: "https://console.example.com/", slack: { tokenEnv: "VECTOR_SLACK_TOKEN", signingSecretEnv: "VECTOR_SLACK_SIGNING", teamId: TEAM, apiUrl: slackApi.url } },
      tools: [{ tool: "stripe.refund", minApprovers: o.minApprovers, channel: { slack: { to: CHANNEL, approvers: [ALICE, BOB] }, mode: "answer" } }],
    };
    ccfg.precommit = ["stripe.refund"];
    if (o.private) ccfg.capture = { "*": { args: { mode: "digest" } } };
    const cgw = await createGateway(ccfg);
    const waiting = await cgw.handleCall({ name: "stripe.refund", arguments: aargs });
    const request = readApprovalRequest(ccfg.approvals.requests!.dir, approvalRequestId(abinding))!;
    const round = channelRound(request.requestId, request.nonce!);
    const asked = readChannelAsked(ccfg.approvals.usedDir, round)!;
    for (const who of o.presses) {
      storeSlackPress(ccfg.approvals.requests!.dir, round, slackPress({ secret: SIGNING, round, user: who === "bob" ? BOB : ALICE, team: TEAM, channel: CHANNEL, messageTs: asked.ref.slice(asked.ref.indexOf("/") + 1), ...(who === "deny" ? { action: "deny" as const } : {}) }));
    }
    const answered = await cgw.handleCall({ name: "stripe.refund", arguments: aargs });
    await cgw.close();
    return { cfx, waiting: bundleFile(cfx.receiptsDir, String(waiting._meta?.[RECEIPT_META_KEY])), answered: bundleFile(cfx.receiptsDir, String(answered._meta?.[RECEIPT_META_KEY])), keys: { issuerKeys: [`channel-${name}-gateway`], principalKeys: [`channel-${name}-principal`], logKeys: [] as string[] }, log: logLines(cfx.logFile), issuer: loadPrivateKey(join(cfx.dir, "keys", "gateway.key")) };
  };
  const one = await run("one", { minApprovers: 1, presses: ["alice"] });
  addCase({ name: "gateway-channel-approved", description: "An approval answered in Slack by one listed approver. The receipt names the channel, the message, and the person, and every verifier labels the approval as observed by the gateway: no approver's or IdP's signature attests it, and no approval key is needed.", bundle: one.answered, ...one.keys, log: one.log });
  addCase({ name: "gateway-channel-waiting", description: "The refusal of a call whose approval had been asked in Slack and not yet answered. It records the channel and nobody who answered, and verifies without any key for approvals.", bundle: one.waiting, ...one.keys, log: one.log });
  const two = await run("two", { minApprovers: 2, presses: ["alice", "bob"] });
  addCase({ name: "gateway-channel-approved-two-people", description: "A two-person rule answered in Slack by two distinct listed approvers.", bundle: two.answered, ...two.keys, log: two.log });
  const priv = await run("private", { minApprovers: 1, presses: ["alice"], private: true });
  addCase({ name: "gateway-channel-approved-private", description: "An approval answered in Slack under a private args rule (digest). The channel record holds the config's names, the vendor's id for the message, the approver's id, and times, so it stays in clear and every check passes.", bundle: priv.answered, ...priv.keys, log: priv.log });
  const denied = await run("denied", { minApprovers: 1, presses: ["deny"] });
  addCase({ name: "gateway-channel-refused", description: "A listed approver denied the request in Slack. The call was not forwarded; the denial receipt records who denied it, and verifies without any key for approvals.", bundle: denied.answered, ...denied.keys, log: denied.log });
  const R = (name: string, description: string, edit: (a: NonNullable<ReceiptStatement["predicate"]["approval"]>, st: ReceiptStatement) => void, source = one) =>
    addCase({ name: `resigned-channel-${name}`, description, bundle: resigned(source.answered, source.issuer, (st) => edit(st.predicate.approval!, st)), ...source.keys, log: source.log });
  R("observed-by-approver", "The channel record says an approver observed it, not the gateway. The record is not a channel approval record: `structural parts in clear` fails.", (a) => { (a.channel as any).observedBy = "approver"; });
  R("with-envelope", "A channel approval that also carries an approval envelope. An approval observed in a channel carries no envelope: `structural parts in clear` fails.", (a) => { a.envelope = createApproval(human, { ...abinding, expiresAt: new Date(Date.now() + 3600_000).toISOString() }); });
  R("with-idp", "A channel approval that also carries an IdP record. It carries no IdP token: `structural parts in clear` fails.", (a) => { a.idp = { attestedBy: "idp-key", issuer: "https://idp.example.com", clientId: "c", approver: "a@example.com", binding: "binding_message", actionDigest: "0".repeat(64) }; });
  R("via-email", "The channel names a vendor that no verifier knows. `structural parts in clear` fails.", (a) => { (a.channel as any).via = "email"; });
  R("answered-by-twice", "The same person listed twice among those who answered, to reach a count of two. `structural parts in clear` fails.", (a) => { a.requiredApprovers = 2; a.channel!.answeredBy = [ALICE, ALICE]; });
  R("short", "A two-person rule answered by one person, and executed. `approval answer (observed by the gateway)` and `approval consistent with execution` fail.", (a) => { a.requiredApprovers = 2; });
  R("approver-keyids", "A channel approval that lists an approver key id. No key signed it: `approval consistent with execution` fails.", (a) => { a.approverKeyids = [human.keyid]; });
  R("after-expiry", "The approval was consumed after the window of the message ended. `approval valid at forward time` fails.", (a) => { a.channel!.expiresAt = new Date(Date.parse(a.channel!.askedAt) + 1000).toISOString(); a.channel!.askedAt = new Date(Date.parse(a.channel!.askedAt) - 1000).toISOString(); a.checkedAt = a.channel!.expiresAt; a.consumedAt = new Date(Date.parse(a.channel!.expiresAt) + 5000).toISOString(); });
  R("withheld", "A capture note that withholds `approval.channel`. The record is structural and stays in clear: `structural parts in clear` fails.", (a, st) => { st.predicate.capture = { mode: "digest", withheld: [["approval", "channel"]] }; });
  addCase({ name: "resigned-channel-precommit-differs", description: "The precommit records another person than the receipt does. `authorization carries this approval` fails.", bundle: resignedPrecommit(one.answered, one.issuer, (ap) => { ap.approval!.channel!.answeredBy = [BOB]; }), ...one.keys, log: one.log });
  await slackApi.close();
}

// A grant revoked right after the approval was consumed: the call is withheld, the approval stays recorded as approved
// with its consumption time, and the precommit exists. Verifies without human keys. The revocation is written from the
// durable claim's fsync, as the gateway tests do, so that it lands between the claim and the forward.
for (const variant of ["clear", "private"] as const) {
  const rfx = buildFixture(mkdtempSync(join(tmpdir(), `vectors-approval-revoked-${variant}-`)));
  key(`approval-revoked-${variant}-gateway`, rfx.gatewayPub);
  key(`approval-revoked-${variant}-principal`, rfx.principalPub);
  const rcfg = loadConfig(rfx.configFile);
  rcfg.approvals = { trustedKeys: [humanFiles.pubFile], usedDir: join(rfx.dir, "used-approvals"), tools: [{ tool: "stripe.refund", minApprovers: 1 }] };
  rcfg.precommit = ["stripe.refund"];
  rcfg.revokedGrants = join(rfx.dir, "revoked.json");
  if (variant === "private") rcfg.capture = { "*": { args: { mode: "digest" } } };
  const revoking = await createGateway(rcfg);
  const realFsync = nodeFs.fsyncSync;
  nodeFs.fsyncSync = (fd: number) => { realFsync(fd); writeFileSync(rcfg.revokedGrants!, JSON.stringify([revoking.grantDigest])); };
  syncBuiltinESMExports();
  const revoked = await revoking.handleCall({ name: "stripe.refund", arguments: aargs, _meta: { [APPROVAL_META_KEY]: createApproval(human, { ...abinding, expiresAt: new Date(Date.now() + 3600_000).toISOString() }) } });
  nodeFs.fsyncSync = realFsync;
  syncBuiltinESMExports();
  await revoking.close();
  addCase({ name: `gateway-approval-revoked-after-consumption${variant === "private" ? "-private-args" : ""}`, description: `The grant was revoked after the gateway consumed a valid approval and before it forwarded the call${variant === "private" ? ", with the arguments withheld (digest)" : ""}. The call is withheld; the approval is recorded as approved and consumed, and a precommit exists. No call was forwarded, so the receipt verifies without any human key.`, bundle: bundleFile(rfx.receiptsDir, String(revoked._meta?.[RECEIPT_META_KEY])), issuerKeys: [`approval-revoked-${variant}-gateway`], principalKeys: [`approval-revoked-${variant}-principal`], logKeys: [], log: logLines(rfx.logFile) });
}
// The rule keeps the arguments whole in clear and the result private: an approved envelope stays in clear, so the
// binding check runs. A crafted receipt that withholds it beside clear arguments fails instead of passing as committed.
{
  const cfx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-approval-args-clear-")));
  key("approval-args-clear-gateway", cfx.gatewayPub);
  key("approval-args-clear-principal", cfx.principalPub);
  const ccfg = loadConfig(cfx.configFile);
  ccfg.approvals = { trustedKeys: [humanFiles.pubFile], usedDir: join(cfx.dir, "used-approvals"), tools: [{ tool: "stripe.refund", minApprovers: 1 }] };
  ccfg.capture = { "*": { args: { mode: "clear" }, result: { mode: "digest" } } };
  ccfg.precommit = ["stripe.refund"];
  const clearArgs = await createGateway(ccfg);
  const clearCall = await clearArgs.handleCall({ name: "stripe.refund", arguments: aargs, _meta: { [APPROVAL_META_KEY]: createApproval(human, { ...abinding, expiresAt: new Date(Date.now() + 3600_000).toISOString() }) } });
  await clearArgs.close();
  const C = { issuerKeys: ["approval-args-clear-gateway"], principalKeys: ["approval-args-clear-principal"], logKeys: [] as string[], approvalKeys: ["human"], log: logLines(cfx.logFile) };
  const clearBundle = bundleFile(cfx.receiptsDir, String(clearCall._meta?.[RECEIPT_META_KEY]));
  addCase({ name: "gateway-approved-args-clear-result-private", description: "A forwarded call with an approval, under a rule that keeps the arguments whole in clear and the result private. The approved envelope stays in clear beside the clear arguments, so the signature, window, and binding checks all run and pass.", bundle: clearBundle, ...C });
  const clearGatewayKey = loadPrivateKey(join(cfx.dir, "keys", "gateway.key"));
  const hideEnvelope = (st: { predicate: { approval?: { envelope?: unknown }; capture?: { mode: "digest" | "encrypted"; withheld: string[][] } } }, commitment: unknown) => {
    (st.predicate.approval as { envelope?: unknown }).envelope = commitment;
    st.predicate.capture = { mode: "digest", withheld: [...(st.predicate.capture?.withheld ?? []), ["approval", "envelope"]] };
  };
  addCase({ name: "resigned-approval-envelope-withheld-beside-clear-args", description: "The issuer re-signed the receipt with the approval envelope replaced by a commitment and the capture note naming it, while the arguments are in clear. A verifier must not pass the human signatures as committed: with the arguments public the binding could be checked, so the check fails.", bundle: resigned(clearBundle, clearGatewayKey, (st) => hideEnvelope(st, withhold(st.predicate.approval!.envelope).commitment)), ...C });
  // the same, in the precommit too: both statements carry one commitment, so "authorization carries this approval" holds
  // and only the check on the precommit's own approval can fail
  addCase({ name: "resigned-precommit-approval-envelope-withheld-beside-clear-args", description: "The receipt and its precommit both carry one commitment in place of the approval envelope, with the arguments in clear. The precommit's approval must not pass as committed either: `authorization approval was valid` fails beside the receipt's own signature check.", bundle: resigned(clearBundle, clearGatewayKey, (st) => {
    const commitment = withhold(st.predicate.approval!.envelope).commitment;
    const authorization = st.predicate.authorization!;
    const original = JSON.parse(Buffer.from(authorization.envelope.payload, "base64").toString()) as { predicate: Parameters<typeof hideEnvelope>[0]["predicate"] };
    hideEnvelope(original, commitment);
    authorization.envelope = dsseSign(RECEIPT_TYPE, original, clearGatewayKey);
    hideEnvelope(st, commitment);
  }), ...C });
  /** The receipt re-signed after `edit` changes the predicate of its precommit, which is re-signed too. */
  const editPrecommit = (edit: (ap: Parameters<typeof hideEnvelope>[0]["predicate"] & { request: { args: unknown } }, st: Parameters<typeof hideEnvelope>[0] & { predicate: { request: { args: unknown } } }) => void) => resigned(clearBundle, clearGatewayKey, (st) => {
    const authorization = st.predicate.authorization!;
    const original = JSON.parse(Buffer.from(authorization.envelope.payload, "base64").toString());
    edit(original.predicate, st as never);
    authorization.envelope = dsseSign(RECEIPT_TYPE, original, clearGatewayKey);
  });
  for (const [name, withheld] of [["resigned-precommit-capture-note-not-a-list", "not-an-array"], ["resigned-precommit-capture-note-null-path", [null]]] as const) {
    addCase({ name, description: `The precommit's capture note is malformed (\`withheld\` is ${JSON.stringify(withheld)}), and its approval envelope is a commitment. A malformed note names nothing, so no verifier counts the envelope as withheld, and none throws: \`authorization carries this approval\` and \`authorization approval was valid\` fail.`, bundle: editPrecommit((ap) => {
      ap.approval!.envelope = withhold(ap.approval!.envelope).commitment;
      (ap as { capture?: unknown }).capture = { mode: "digest", withheld };
    }), ...C });
  }
  addCase({ name: "resigned-approval-repeated-signer", description: "The receipt's approval record names the same trusted signer two times for a 1-of-1 approval. Each approver key id counts once: `approval consistent with execution` fails.", bundle: resigned(clearBundle, clearGatewayKey, (st) => { st.predicate.approval!.approverKeyids = [st.predicate.approval!.approverKeyids[0]!, st.predicate.approval!.approverKeyids[0]!]; }), ...C });
  addCase({ name: "resigned-approval-unverified-signer", description: "The approval envelope, in the receipt and in its precommit, gets a second signature entry that names the second human's key id over bytes that key never signed, and the approval record names both key ids for a 1-of-1 approval. Both humans' keys are trusted. A key id counts only for a signature that verified over the approval: `approval signatures (human keys)` and `authorization approval was valid` fail.", bundle: resigned(clearBundle, clearGatewayKey, (st) => {
    const authorization = st.predicate.authorization!;
    const original = JSON.parse(Buffer.from(authorization.envelope.payload, "base64").toString()) as AuthorizationStatement;
    for (const a of [st.predicate.approval!, original.predicate.approval!]) {
      const env = a.envelope as Envelope;
      a.envelope = { ...env, signatures: [...env.signatures, { keyid: keys["second-human"]!.keyid, sig: Buffer.alloc(64).toString("base64") }] };
      a.approverKeyids = [...a.approverKeyids, keys["second-human"]!.keyid];
    }
    authorization.envelope = dsseSign(RECEIPT_TYPE, original, clearGatewayKey);
  }), ...C, approvalKeys: ["human", "second-human"] });
  addCase({ name: "resigned-precommit-args-clear-receipt-args-withheld", description: "The receipt withholds the arguments and the approval envelope. Its precommit carries the same envelope commitment, and its note names only the envelope, with the arguments in clear. Both withheld paths are read from the precommit's own note, so the precommit's envelope is withheld beside clear arguments: `authorization approval was valid` fails.", bundle: editPrecommit((ap, st) => {
    const commitment = withhold(st.predicate.approval!.envelope).commitment;
    hideEnvelope({ predicate: ap }, commitment);
    hideEnvelope(st, commitment);
    st.predicate.request.args = withhold(st.predicate.request.args).commitment;
    st.predicate.capture = { mode: "digest", withheld: [["request", "args"], ...st.predicate.capture!.withheld.filter((w) => w[0] !== "request")] };
  }), ...C });
}
// a private args rule whose clear list covers every argument of the call: nothing is withheld under request.args, so the
// approved envelope stays in clear and the binding check runs, as it does under a rule that keeps the arguments whole
{
  const lfx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-approval-args-listed-")));
  key("approval-args-listed-gateway", lfx.gatewayPub);
  key("approval-args-listed-principal", lfx.principalPub);
  const lcfg = loadConfig(lfx.configFile);
  lcfg.approvals = { trustedKeys: [humanFiles.pubFile], usedDir: join(lfx.dir, "used-approvals"), tools: [{ tool: "stripe.refund", minApprovers: 1 }] };
  lcfg.capture = { "*": { args: { mode: "digest", clear: Object.keys(aargs) } } };
  lcfg.precommit = ["stripe.refund"];
  const listed = await createGateway(lcfg);
  const listedCall = await listed.handleCall({ name: "stripe.refund", arguments: aargs, _meta: { [APPROVAL_META_KEY]: createApproval(human, { ...abinding, expiresAt: new Date(Date.now() + 3600_000).toISOString() }) } });
  await listed.close();
  addCase({ name: "gateway-approved-args-all-clear-listed", description: "A forwarded call with an approval under a private args rule whose clear list names every argument of the call. Nothing under request.args is withheld, so the approved envelope stays in clear and the signature, window, and binding checks all run and pass, in the receipt and in the precommit.", bundle: bundleFile(lfx.receiptsDir, String(listedCall._meta?.[RECEIPT_META_KEY])), issuerKeys: ["approval-args-listed-gateway"], principalKeys: ["approval-args-listed-principal"], logKeys: [], approvalKeys: ["human"], log: logLines(lfx.logFile) });
}
addCase({ name: "resigned-approval-checked-at-no-offset", description: "The approval record's checkedAt and consumedAt carry no offset. Date.parse would read them as local time, so the window checks would depend on the verifier's time zone. Both verifiers refuse such a time as a structural fault.", bundle: resigned(approvedBundle, approvalIssuer, (st) => {
  st.predicate.approval!.checkedAt = st.predicate.approval!.checkedAt.replace("Z", "");
  st.predicate.approval!.consumedAt = st.predicate.approval!.consumedAt!.replace("Z", "");
}), ...A, log: alog });

// ---- approvals through the enterprise IdP: the gateway asks the approver by OpenID CIBA, and the IdP's signed ID token is the approval ----
{
  const idpPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
  idpKeys.idp = { ...(idpPair.publicKey.export({ format: "jwk" }) as Record<string, string>), kid: "vector-idp-1", use: "sig", alg: "RS256" };
  const issuer = "https://idp.vectors.invalid";
  const clientId = "vector-gateway";
  const part = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const jws = (header: Record<string, unknown>, claims: Record<string, unknown>, signer: (input: Buffer) => Buffer) => {
    const input = `${part(header)}.${part(claims)}`;
    return `${input}.${signer(Buffer.from(input)).toString("base64url")}`;
  };
  const rs256 = (k: KeyObject) => (input: Buffer) => rawSign("sha256", input, k);
  const mint = (claims: Record<string, unknown>, k: KeyObject = idpPair.privateKey) => jws({ alg: "RS256", typ: "JWT", kid: "vector-idp-1" }, claims, rs256(k));
  // keys an IdP's key set might list that no verifier may use for RS256: a small exponent, a short modulus, a P-256 key
  const e3Pair = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 3 });
  const shortPair = generateKeyPairSync("rsa", { modulusLength: 1024 });
  const ecPair = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwkOf = (k: KeyObject, kid: string, alg: string) => ({ ...(k.export({ format: "jwk" }) as Record<string, string>), kid, use: "sig", alg });
  idpKeys["idp-e3"] = jwkOf(e3Pair.publicKey, "vector-idp-e3", "RS256");
  idpKeys["idp-1024"] = jwkOf(shortPair.publicKey, "vector-idp-1024", "RS256");
  idpKeys["idp-ec"] = jwkOf(ecPair.publicKey, "vector-idp-ec", "ES256");
  const claimsOf = (token: string) => JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString()) as Record<string, unknown>;
  // a fixture CIBA server on loopback: it approves, or refuses, at the first poll, and puts the requested
  // authorization_details into the ID token
  let refuse = false;
  const requests = new Map<string, URLSearchParams>();
  const idp = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => body += chunk);
    req.on("end", () => {
      const json = (status: number, value: unknown) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(value)); };
      if (req.url === "/jwks") return json(200, { keys: [idpKeys.idp] });
      const form = new URLSearchParams(body);
      if (req.url === "/bc-authorize") {
        const id = randomUUID();
        requests.set(id, form);
        return json(200, { auth_req_id: id, expires_in: 60, interval: 1 });
      }
      const asked = requests.get(form.get("auth_req_id") ?? "");
      if (!asked) return json(400, { error: "invalid_grant" });
      if (refuse) return json(400, { error: "access_denied" });
      const details = asked.has("authorization_details") ? JSON.parse(asked.get("authorization_details")!) : undefined;
      const now = Math.floor(Date.now() / 1000);
      json(200, { access_token: "vector-access-token", token_type: "Bearer", id_token: mint({ iss: issuer, sub: "approver-7", aud: clientId, iat: now, exp: now + 600, ...(details ? { authorization_details: details } : {}) }), ...(details ? { authorization_details: details } : {}) });
    });
  });
  await new Promise<void>((resolve) => idp.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${(idp.address() as { port: number }).port}`;
  process.env.AGENT_CUSTODY_VECTORS_CIBA_SECRET = "vector-client-secret";
  const run = async (name: string, binding: "authorization_details" | "binding_message") => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), `vectors-idp-${name}-`)));
    key(`idp-${name}-gateway`, fx.gatewayPub);
    key(`idp-${name}-principal`, fx.principalPub);
    const cfg = loadConfig(fx.configFile);
    cfg.approvals = { trustedKeys: [], usedDir: join(fx.dir, "used-approvals"), idp: { issuer, backchannelEndpoint: `${base}/bc-authorize`, tokenEndpoint: `${base}/token`, jwksUri: `${base}/jwks`, clientId, clientSecretEnv: "AGENT_CUSTODY_VECTORS_CIBA_SECRET", binding }, tools: [{ tool: "stripe.refund", minApprovers: 1, idp: { approver: "alice@example.com", ...(binding === "authorization_details" ? { subject: "approver-7" } : {}) } }] };
    cfg.precommit = ["stripe.refund"];
    const g = await createGateway(cfg);
    refuse = false;
    const approvedCall = await g.handleCall({ name: "stripe.refund", arguments: aargs });
    refuse = true;
    const refusedCall = await g.handleCall({ name: "stripe.refund", arguments: aargs });
    await g.close();
    const ids = { issuerKeys: [`idp-${name}-gateway`], principalKeys: [`idp-${name}-principal`], logKeys: [] as string[], log: logLines(fx.logFile) };
    return { ids, gatewayKey: loadPrivateKey(join(fx.dir, "keys", "gateway.key")), approved: bundleFile(fx.receiptsDir, String(approvedCall._meta?.[RECEIPT_META_KEY])), refused: bundleFile(fx.receiptsDir, String(refusedCall._meta?.[RECEIPT_META_KEY])) };
  };
  const rar = await run("rar", "authorization_details");
  const message = await run("message", "binding_message");
  // a session opened with an access token for user_456: someone else approves its refund through the IdP
  const tokenAudience = "https://tools.example/mcp";
  const as = await startIssuer(tokenAudience);
  const tokenRun = await (async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-idp-token-")));
    key("idp-token-gateway", fx.gatewayPub);
    const cfg = loadConfig(fx.configFile);
    cfg.oauth = { issuer: as.issuer, audience: tokenAudience, algorithms: ["RS256"], clockSkewSeconds: 60, timeoutMs: 3000, cacheSeconds: 300, scopePrefix: "" };
    cfg.approvals = { trustedKeys: [], usedDir: join(fx.dir, "used-approvals"), idp: { issuer, backchannelEndpoint: `${base}/bc-authorize`, tokenEndpoint: `${base}/token`, jwksUri: `${base}/jwks`, clientId, clientSecretEnv: "AGENT_CUSTODY_VECTORS_CIBA_SECRET", binding: "authorization_details" }, tools: [{ tool: "stripe.refund", minApprovers: 1, idp: { approver: "alice@example.com" } }] };
    cfg.precommit = ["stripe.refund"];
    const host = await createGatewayHost(cfg);
    refuse = false;
    const call = await (await host.openToken(as.mint({ scope: "stripe.refund customer.lookup" }))).handleCall({ name: "stripe.refund", arguments: aargs });
    await host.close();
    return { ids: { issuerKeys: ["idp-token-gateway"], principalKeys: [] as string[], logKeys: [] as string[], log: logLines(fx.logFile) }, gatewayKey: loadPrivateKey(join(fx.dir, "keys", "gateway.key")), approved: bundleFile(fx.receiptsDir, String(call._meta?.[RECEIPT_META_KEY])) };
  })();
  await as.close();
  idp.close();
  // the trusted IdP: its issuer and key set, and the gateway's client id there, pinned
  const trusted = { issuer, keys: ["idp"], clientId };
  const I = { ...rar.ids, idp: trusted };
  addCase({ name: "gateway-idp-approved", description: "The gateway held a refund, asked the configured approver through the IdP by OpenID CIBA with the action digest in authorization_details, and forwarded the call once the IdP's signed ID token approved it. The token carries the action digest, and its subject is the one the rule requires. With the IdP trusted by its issuer and key set, and the gateway's client pinned, `approval signature (IdP key)` passes: the approval is attested by the IdP's key, not by the approver's own.", bundle: rar.approved, ...I });
  addCase({ name: "gateway-idp-approved-without-idp-keys", description: "The same receipt with no IdP trusted. Neither the gateway's key nor any human key substitutes for the IdP's: `approval signature (IdP key)` and `authorization approval was valid` fail.", bundle: rar.approved, ...rar.ids });
  addCase({ name: "gateway-idp-approved-another-issuer", description: "The same receipt, with the same keys trusted for another issuer, as with an IdP whose keys are shared across tenants. The token and the receipt name an issuer that is not the trusted one: `approval signature (IdP key)` and `authorization approval was valid` fail.", bundle: rar.approved, ...rar.ids, idp: { ...trusted, issuer: `${issuer}/another-tenant` } });
  addCase({ name: "gateway-idp-approved-another-client", description: "The same receipt, with another client id pinned. The receipt names a client that is not the pinned one: `approval signature (IdP key)` and `authorization approval was valid` fail.", bundle: rar.approved, ...rar.ids, idp: { ...trusted, clientId: "another-gateway" } });
  addCase({ name: "gateway-idp-approved-binding-message", description: "The gateway sent a short summary and a digest prefix in binding_message, and the IdP's token does not carry the digest. The approval verifies under the IdP's keys, with no client pinned. The token cannot prove what was approved, so `approval payload binding not checked` passes in place of `approval payload binding`, and says so.", bundle: message.approved, ...message.ids, idp: { issuer, keys: ["idp"] } });
  addCase({ name: "gateway-idp-refused", description: "The approver refused at the IdP (access_denied). The call is denied, the receipt records the refusal and no token, and it verifies with no IdP trusted.", bundle: rar.refused, ...rar.ids });
  // a re-signed receipt whose approval, in the receipt and in its precommit, is changed by `edit`
  const bothOf = (r: { approved: ReceiptBundle; gatewayKey: KeyPair }) => (edit: (idp: NonNullable<NonNullable<ReceiptStatement["predicate"]["approval"]>["idp"]>, a: NonNullable<ReceiptStatement["predicate"]["approval"]>) => void) => resigned(r.approved, r.gatewayKey, (st) => {
    const authorization = st.predicate.authorization!;
    const original = JSON.parse(Buffer.from(authorization.envelope.payload, "base64").toString()) as AuthorizationStatement;
    for (const a of [st.predicate.approval!, original.predicate.approval!]) edit(a.idp!, a);
    authorization.envelope = dsseSign(RECEIPT_TYPE, original, r.gatewayKey);
  });
  const both = bothOf(rar);
  const withToken = (token: string) => both((i) => { i.token = token; });
  const claims = claimsOf(decode(rar.approved).predicate.approval!.idp!.token!);
  const strangerToken = mint(claims, generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey);
  const otherActionToken = mint({ ...claims, authorization_details: [{ type: "agent_custody_action", actionDigest: "0".repeat(64) }] });
  const callerToken = mint({ ...claims, sub: "user_456" });
  const noDigestToken = mint({ ...claims, authorization_details: undefined });
  const iat = claims.iat as number;
  addCase({ name: "resigned-idp-token-another-key", description: "The token, in the receipt and in its precommit, is replaced by one with the same claims signed by a key the IdP does not list: `approval signature (IdP key)` and `authorization approval was valid` fail.", bundle: withToken(strangerToken), ...I });
  addCase({ name: "resigned-idp-token-another-action", description: "The token is replaced by one the IdP signed for another action: its authorization_details carry another digest. `approval payload binding` fails.", bundle: withToken(otherActionToken), ...I });
  addCase({ name: "resigned-idp-token-without-digest", description: "The token is replaced by one the IdP signed without authorization_details. The gateway asked in authorization_details, so the token must carry the digest in its signed claims: `approval payload binding` fails.", bundle: withToken(noDigestToken), ...I });
  addCase({ name: "resigned-idp-approver-is-caller", description: "The token is replaced by one the IdP signed for the principal of the call. The approver is never the caller: `approval signature (IdP key)` and `authorization approval was valid` fail.", bundle: withToken(callerToken), ...I });
  const T = { ...tokenRun.ids, idp: trusted };
  addCase({ name: "gateway-token-idp-approved", description: "A refund by a session opened with an access token for user_456, held for the approver the config names and approved through the IdP by approver-7. The approval binds the session's principal and agent, `oauth:user_456` and `oauth:support-agent`, and verifies as one under a grant does.", bundle: tokenRun.approved, ...T });
  addCase({ name: "resigned-idp-approver-is-token-subject", description: "The IdP's token is replaced by one it signed for user_456, the access token's subject. The principal is `oauth:user_456`, and an `oauth:` name counts as the subject it carries: the approver is the caller, so `approval signature (IdP key)` and `authorization approval was valid` fail.", bundle: bothOf(tokenRun)((i) => { i.token = mint({ ...claimsOf(i.token!), sub: "user_456" }); }), ...T });
  addCase({ name: "resigned-idp-subject-another", description: "The record requires another subject than the token's. Only the subject the rule names approves: `approval signature (IdP key)` and `authorization approval was valid` fail.", bundle: both((i) => { i.subject = "approver-8"; }), ...I });
  addCase({ name: "resigned-idp-record-another-action", description: "The record's action digest is changed beside a token that carries no digest. The record no longer names this call: `approval payload binding` fails.", bundle: both((i) => { i.actionDigest = "1".repeat(64); i.token = noDigestToken; }), ...I });
  addCase({ name: "resigned-idp-envelope-beside-token", description: "The approval carries a human approval envelope beside the IdP's record. An approval is one or the other: `structural parts in clear` fails.", bundle: both((_i, a) => { a.envelope = { payloadType: APPROVAL_TYPE, payload: "e30=", signatures: [] }; }), ...I });
  addCase({ name: "resigned-idp-key-ids-named", description: "The receipt's approval names an approver key id. No approver key signed an approval the IdP attested: `approval consistent with execution` fails.", bundle: resigned(rar.approved, rar.gatewayKey, (st) => { st.predicate.approval!.approverKeyids = ["0".repeat(64)]; }), ...I });
  // Tokens every verifier refuses. Each is re-signed into the receipt and its precommit, so the log inclusion checks fail
  // too; what matters is that `approval signature (IdP key)`, or the token's window, fails in all three verifiers alike.
  const withKeys = (...names: string[]) => ({ ...rar.ids, idp: { ...trusted, keys: ["idp", ...names] } });
  const header = { alg: "RS256", typ: "JWT", kid: "vector-idp-1" };
  addCase({ name: "resigned-idp-token-es256", description: "The token is replaced by one with the same claims signed with ES256 by a P-256 key the IdP lists. It verifies: only the log inclusion checks fail.", bundle: withToken(jws({ alg: "ES256", typ: "JWT", kid: "vector-idp-ec" }, claims, (input) => rawSign("sha256", input, { key: ecPair.privateKey, dsaEncoding: "ieee-p1363" }))), ...withKeys("idp-ec") });
  addCase({ name: "resigned-idp-token-alg-none", description: "The token is unsigned, with alg none: it is refused.", bundle: withToken(jws({ ...header, alg: "none" }, claims, () => Buffer.alloc(0))), ...I });
  addCase({ name: "resigned-idp-token-hs256", description: "The token is signed with HS256, keyed with the IdP's public key: an IdP token is RS256 or ES256 only, and it is refused.", bundle: withToken(jws({ ...header, alg: "HS256" }, claims, (input) => createHmac("sha256", idpPair.publicKey.export({ format: "pem", type: "spki" })).update(input).digest())), ...I });
  addCase({ name: "resigned-idp-token-crit", description: "The token, signed by the IdP's key, names a critical header parameter: it is refused.", bundle: withToken(jws({ ...header, crit: ["exp"] }, claims, rs256(idpPair.privateKey))), ...I });
  addCase({ name: "resigned-idp-token-expired", description: "The token, signed by the IdP's key, expired before the approval was checked: `approval valid at forward time` and `authorization approval was valid` fail.", bundle: withToken(mint({ ...claims, iat: iat - 30, exp: iat - 1 })), ...I });
  addCase({ name: "resigned-idp-token-another-audience", description: "The token, signed by the IdP's key, is for another client: it is refused.", bundle: withToken(mint({ ...claims, aud: "another-gateway" })), ...I });
  addCase({ name: "resigned-idp-token-another-issuer", description: "The token, signed by the IdP's key, names another issuer, as a token of another tenant of the same IdP does: it is refused.", bundle: withToken(mint({ ...claims, iss: `${issuer}/another-tenant` })), ...I });
  addCase({ name: "resigned-idp-token-small-exponent", description: "The token is signed by an RSA key with exponent 3 that the key set lists: no verifier uses such a key, and the token is refused.", bundle: withToken(jws({ ...header, kid: "vector-idp-e3" }, claims, rs256(e3Pair.privateKey))), ...withKeys("idp-e3") });
  addCase({ name: "resigned-idp-token-short-modulus", description: "The token is signed by a 1024-bit RSA key that the key set lists: no verifier uses a modulus under 2048 bits, and the token is refused.", bundle: withToken(jws({ ...header, kid: "vector-idp-1024" }, claims, rs256(shortPair.privateKey))), ...withKeys("idp-1024") });
  addCase({ name: "resigned-idp-token-ec-key-rs256-header", description: "The token's header says RS256 and names a P-256 key of the key set: a key is used only for its own algorithm, and the token is refused.", bundle: withToken(jws({ ...header, kid: "vector-idp-ec" }, claims, (input) => rawSign("sha256", input, { key: ecPair.privateKey, dsaEncoding: "ieee-p1363" }))), ...withKeys("idp-ec") });
  addCase({ name: "resigned-idp-token-kid-mismatch", description: "The token is signed by the IdP's key but names a kid the key set does not list: a token is checked only under the key it names, and it is refused.", bundle: withToken(jws({ ...header, kid: "vector-idp-2" }, claims, rs256(idpPair.privateKey))), ...I });
}

// ---- arguments with special keys: an own property named __proto__ is in the digest, as it was in the call ----
const protoFx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-proto-")));
key("proto-gateway", protoFx.gatewayPub);
key("proto-principal", protoFx.principalPub);
const pgwProto = await createGateway(loadConfig(protoFx.configFile));
const protoCall = await pgwProto.handleCall({ name: "stripe.refund", arguments: JSON.parse('{"customer_id":"cust_123","amount":2500,"__proto__":{"polluted":true}}') as Record<string, unknown> });
await pgwProto.close();
addCase({ name: "gateway-executed-proto-key", description: "The call's arguments carry an own property named __proto__. The receipt records it and the args digest covers it (a canonicaliser that loses the key fails the digest check).", bundle: bundleFile(protoFx.receiptsDir, String(protoCall._meta?.[RECEIPT_META_KEY])), issuerKeys: ["proto-gateway"], principalKeys: ["proto-principal"], logKeys: [], log: logLines(protoFx.logFile) });

// ---- private evidence: the receipt carries commitments where the capture rule withholds; the digests are over the whole call ----
process.env.VECTORS_CAPTURE_KEY = "9f1c2e3d4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0";
const capFx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-capture-")));
key("capture-gateway", capFx.gatewayPub);
key("capture-principal", capFx.principalPub);
key("capture-upstream", capFx.upstreamPub);
{
  const cfg = JSON.parse(readFileSync(capFx.configFile, "utf8"));
  cfg.capture = { "stripe.refund": { args: { mode: "encrypted", clear: ["customer_id", "amount"] }, result: { mode: "digest" }, facts: { mode: "encrypted" } } };
  cfg.captureKeyEnv = "VECTORS_CAPTURE_KEY";
  writeFileSync(capFx.configFile, JSON.stringify(cfg));
}
const capGw = await createGateway(loadConfig(capFx.configFile));
const privateCall = await capGw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500, reason: "customer called from +44 20 7946 0000" } });
await capGw.close();
const privateBundle = bundleFile(capFx.receiptsDir, String(privateCall._meta?.[RECEIPT_META_KEY]));
const CAP = { issuerKeys: ["capture-gateway"], principalKeys: ["capture-principal"], logKeys: [] as string[] };
// the arguments private and the result in clear: the result's _meta is withheld, the plain attestation stays
const clrFx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-capture-clear-result-")));
key("clear-result-gateway", clrFx.gatewayPub);
key("clear-result-principal", clrFx.principalPub);
key("clear-result-upstream", clrFx.upstreamPub);
{
  const cfg = JSON.parse(readFileSync(clrFx.configFile, "utf8"));
  cfg.capture = { "stripe.refund": { args: { mode: "digest", clear: ["amount"] }, result: { mode: "clear" } } };
  writeFileSync(clrFx.configFile, JSON.stringify(cfg));
}
const clrGw = await createGateway(loadConfig(clrFx.configFile));
const clrCall = await clrGw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500, reason: "customer called from +44 20 7946 0000" } });
await clrGw.close();
addCase({ name: "gateway-private-clear-result-upstream-attested", description: "A refund whose arguments are withheld (digest) and whose result the rule leaves in clear. The result's _meta is withheld, as it always is under a private rule, and the upstream's plain attestation stays in clear beside the result. With the upstream key given, `upstream signature (upstream key)` runs and passes in both verifiers: the signature covers the content and isError, never _meta. The expected outcome alone cannot tell a pass from a skip; the wrong-key case beside it shows the check runs.", bundle: bundleFile(clrFx.receiptsDir, String(clrCall._meta?.[RECEIPT_META_KEY])), issuerKeys: ["clear-result-gateway"], principalKeys: ["clear-result-principal"], logKeys: [], upstreamKeys: ["clear-result-upstream"], log: logLines(clrFx.logFile) });
addCase({ name: "gateway-private-clear-result-upstream-wrong-key", description: "The same receipt with the principal's key offered as the upstream key. The check runs rather than being skipped for the withheld _meta, so `upstream signature (upstream key)` fails in both verifiers; everything else passes.", bundle: bundleFile(clrFx.receiptsDir, String(clrCall._meta?.[RECEIPT_META_KEY])), issuerKeys: ["clear-result-gateway"], principalKeys: ["clear-result-principal"], logKeys: [], upstreamKeys: ["clear-result-principal"], log: logLines(clrFx.logFile) });
addCase({ name: "gateway-executed-private", description: "A refund whose capture rule withholds the note (encrypted), the provider's answer (digest), and the customer record (encrypted): the receipt carries commitments, the digests are over the whole call, and without the key or a disclosure the verifier passes them as committed, not recomputed, and does not check the upstream's signature.", bundle: privateBundle, ...CAP, upstreamKeys: ["capture-upstream"], log: logLines(capFx.logFile) });
// a Rego deny message can quote the arguments (needs the opa binary, as the Rego tests do)
const regoFx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-rego-private-")));
{
  writeFileSync(join(regoFx.dir, "policy.rego"), 'package agentcustody\n\ndeny contains concat("", ["customer ", input.context.args.customer_id, " is flagged"]) if input.action == "stripe.refund"\n');
  const cfg = JSON.parse(readFileSync(regoFx.configFile, "utf8"));
  writeFileSync(regoFx.configFile, JSON.stringify({ ...cfg, policyFile: "policy.rego", capture: { "*": { args: { mode: "digest" } } } }));
}
key("rego-private-gateway", regoFx.gatewayPub);
key("rego-private-principal", regoFx.principalPub);
const regoGw = await createGateway(loadConfig(regoFx.configFile));
const regoDenied = await regoGw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
await regoGw.close();
addCase({ name: "gateway-rego-denied-private", description: "A refund that a Rego `deny` rule refuses, with a message that quotes the customer id, under a rule that withholds the arguments (digest). The reasons name only the rule (`data.agentcustody.deny`). The message is in `policy.errors`, which the rule withholds, so the customer id is not in clear anywhere in the receipt. Every verifier passes `withheld policy.errors` as committed.", bundle: bundleFile(regoFx.receiptsDir, String(regoDenied._meta?.[RECEIPT_META_KEY])), issuerKeys: ["rego-private-gateway"], principalKeys: ["rego-private-principal"], logKeys: [], log: logLines(regoFx.logFile) });
// ---- an AuthZEN service decides each call: the service, its answer, and the digest of the request in the receipt ----
{
  const serviceKey = generateKeyPair();
  const signing = await startAuthzen({ key: serviceKey });
  const plain = await startAuthzen();
  const zfx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-authzen-")));
  const servicePub = writeApprovalKeyPair(serviceKey, join(zfx.dir, "keys"), "authzen").pubFile;
  key("authzen-gateway", zfx.gatewayPub);
  key("authzen-principal", zfx.principalPub);
  key("authzen-upstream", zfx.upstreamPub);
  key("authzen-service", servicePub);
  const base = JSON.parse(readFileSync(zfx.configFile, "utf8"));
  delete base.policyFile;
  // three gateways over one log and one receipts directory, one after another: a service that does not sign; one that
  // signs, with its key in the config; and the same under a rule that withholds the arguments
  const run = async (authzen: Record<string, unknown>, calls: { amount: number; mode?: "answer" | "error" }[], capture?: unknown, more: Record<string, unknown> = {}) => {
    writeFileSync(zfx.configFile, JSON.stringify({ ...base, authzen, ...(capture ? { capture } : {}), ...more }));
    const g = await createGateway(loadConfig(zfx.configFile));
    const bundles: ReceiptBundle[] = [];
    for (const c of calls) {
      plain.mode = c.mode ?? "answer";
      bundles.push(bundleFile(zfx.receiptsDir, String((await g.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: c.amount } }))._meta?.[RECEIPT_META_KEY])));
    }
    await g.close();
    return bundles;
  };
  const [observed, unanswered] = await run({ url: plain.url }, [{ amount: 5000 }, { amount: 5000, mode: "error" }]);
  const [attested, attestedOther, attestedDenied] = await run({ url: signing.url, keyFile: "keys/authzen.pub" }, [{ amount: 5000 }, { amount: 7000 }, { amount: 500000 }]);
  const [attestedPrivate] = await run({ url: signing.url, keyFile: "keys/authzen.pub" }, [{ amount: 5000 }], { "*": { args: { mode: "digest" } } });
  const [, attestedRate] = await run({ url: signing.url, keyFile: "keys/authzen.pub" }, [{ amount: 5000 }, { amount: 5000 }], undefined, { rateLimits: { agent: { minute: 10 } } });
  // a sub-agent under a chain (principal -> planner -> refunder): the service is asked about each agent under one receipt id
  writeFileSync(zfx.configFile, JSON.stringify({ ...base, authzen: { url: signing.url, keyFile: "keys/authzen.pub" } }));
  const zPrincipal = loadPrivateKey(join(zfx.dir, "keys", "principal.key"));
  const zPlanner = generateKeyPair();
  const zt0 = Date.now();
  const zParent = createDelegation(zPrincipal, { version: "0.1", principal: "user_456", agent: "planner", scopes: ["stripe.refund", "customer.lookup"], issuedAt: new Date(zt0 - 3600_000).toISOString(), expiresAt: new Date(zt0 + 7200_000).toISOString(), agentKey: publicKeyToPem(zPlanner.publicKey) });
  const zChild = delegateFrom(zParent, zPlanner, { agent: "refunder", scopes: ["stripe.refund"] });
  const zHost = await createGatewayHost(loadConfig(zfx.configFile));
  const zSession = zHost.open(zChild);
  const chainCall = async () => {
    const before = signing.seen.length;
    const r = await zSession.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 5000 } });
    return { bundle: bundleFile(zfx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY])), asked: signing.seen.slice(before) };
  };
  const chainAllowed = await chainCall();
  signing.refuse = { planner: "deny" };
  const chainRefused = await chainCall();
  signing.refuse = {};
  await zHost.close();
  // a session opened with an access token: the service is asked about oauth:support-agent for oauth:user_456, with the token in the context
  const zAudience = "https://tools.example/mcp";
  const zIssuer = await startIssuer(zAudience);
  writeFileSync(zfx.configFile, JSON.stringify({ ...base, authzen: { url: signing.url, keyFile: "keys/authzen.pub" }, oauth: { issuer: zIssuer.issuer, audience: zAudience } }));
  const zTokenHost = await createGatewayHost(loadConfig(zfx.configFile));
  const zTokenCall = await (await zTokenHost.openToken(zIssuer.mint({ scope: "stripe.refund customer.lookup" }))).handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 5000 } });
  const tokenAttested = bundleFile(zfx.receiptsDir, String(zTokenCall._meta?.[RECEIPT_META_KEY]));
  await zTokenHost.close();
  await zIssuer.close();
  await signing.close();
  await plain.close();
  const zlog = logLines(zfx.logFile);
  const zKey = loadPrivateKey(join(zfx.dir, "keys", "gateway.key"));
  const Z = { issuerKeys: ["authzen-gateway"], principalKeys: ["authzen-principal"], logKeys: [] as string[], log: zlog };
  const keyed = { policyKeys: ["authzen-service"] };
  addCase({ name: "gateway-authzen-observed", description: "An AuthZEN service decided the refund: the gateway sent it the agent with its principal as the subject, the tool as the action and the resource, and the arguments, facts, and grant as the context. The receipt's `policy` carries `reasons: [\"authzen\"]`, the sha256 of the endpoint as `policyDigest`, and `authzen: { url, requestDigest, answer }`. The service does not sign, so the decision is observed and the receipt verifies with the gateway's keys alone.", bundle: observed!, ...Z });
  addCase({ name: "gateway-authzen-unanswered", description: "The service answered 500. No answer is a deny: the call is refused, `policy.errors` says why, and `policy.authzen` carries the endpoint and the digest of the request sent, with no answer. The receipt verifies.", bundle: unanswered!, ...Z });
  addCase({ name: "gateway-authzen-attested", description: "The service signs its answer in the upstream attestation format, for the receipt named in X-Request-ID and the tool, over the digest of `{ request: <requestDigest>, answer }`. The gateway checked it under `authzen.keyFile`, so the decision is attested and the envelope is in `policy.authzen.attestation`. With the service's key given as a policy key, `policy signature (policy key)` passes in every verifier: the signature holds, and `requestDigest` is the digest of the request rebuilt from the receipt's arguments, facts, and grant.", bundle: attested!, ...Z, ...keyed });
  addCase({ name: "gateway-authzen-attested-denied", description: "A refund over the limit: the service signs `decision: false` with a reason in its context, the call is refused, and the attested deny verifies with the service's key.", bundle: attestedDenied!, ...Z, ...keyed });
  addCase({ name: "gateway-authzen-without-key", description: "The attested receipt checked without the service's key. The decision is marked attested and the reader cannot confirm it, so `policy signature (policy key)` fails rather than being skipped.", bundle: attested!, ...Z });
  addCase({ name: "gateway-authzen-wrong-key", description: "The attested receipt with the principal's key offered in place of the service's: `policy signature (policy key)` fails; everything else passes.", bundle: attested!, ...Z, policyKeys: ["authzen-principal"] });
  addCase({ name: "gateway-authzen-upstream-keys-only", description: "The attested receipt with the service's key offered as an upstream key, beside the key of the upstream that signed the result. An upstream key checks a signed result only: the result's signature passes, and `policy signature (policy key)` fails, since no policy key was given.", bundle: attested!, ...Z, upstreamKeys: ["authzen-service", "authzen-upstream"] });
  addCase({ name: "gateway-authzen-attested-private", description: "An attested decision under a rule that withholds the arguments (digest). `policy.authzen` is withheld whole: the answer is the service's text and the request digest is over the arguments. The policy row stays in clear, and `policy signature not checked` passes with the service's key given.", bundle: attestedPrivate!, ...Z, ...keyed });
  addCase({ name: "gateway-authzen-rate-limits", description: "A gateway with `rateLimits`: the service read the call counts as `context.rate`, beside the arguments, facts, and grant, and signed its allow over that request. The receipt carries the counts as `rate`, and every verifier rebuilds them into the request, so `policy signature (policy key)` passes.", bundle: attestedRate!, ...Z, ...keyed });
  addCase({ name: "resigned-authzen-rate-changed", description: "The receipt with rate limits re-signed with the gateway's key and other counts in `rate`. The signed request had the counts the gateway saw, so `policy signature (policy key)` fails (and the log inclusion of the changed leaf).", bundle: resigned(attestedRate!, zKey, (st) => { st.predicate.rate = { ...st.predicate.rate!, agent: { burst: 1, minute: 1, day: 1 } }; }), ...Z, ...keyed });
  addCase({ name: "gateway-authzen-chain-attested", description: "A refund by a sub-agent under a delegation chain (principal -> planner -> refunder). The gateway asked the service about each agent, the planner first, under one receipt id, and records the last agent's exchange for an allow: `requestDigest` is the digest of the request whose subject is the refunder, rebuilt from the receipt with the chain in `context.grant.chain`.", bundle: chainAllowed.bundle, ...Z, ...keyed });
  addCase({ name: "gateway-authzen-chain-refused", description: "The same chain with the service refusing the planner. One refusal denies the call, and the receipt records the refusing agent's exchange: the signed `decision: false` to the request whose subject is the planner. `policy.errors` says the planner, above the refunder in the chain, is not allowed.", bundle: chainRefused.bundle, ...Z, ...keyed });
  addCase({ name: "resigned-authzen-moved", description: "The signed answer of one allowed refund pasted into another allowed refund's receipt, re-signed with the gateway's key. The signature binds the receipt it was made for, so `policy signature (policy key)` fails with the service's key given (and the log inclusion of the changed leaf).", bundle: resigned(attestedOther!, zKey, (st) => { st.predicate.policy = decode(attested!).predicate.policy; }), ...Z, ...keyed });
  addCase({ name: "gateway-token-authzen-attested", description: "A refund by a session opened with an access token, decided by the service, which signed its answer. The gateway asked about the agent `oauth:support-agent` for the principal `oauth:user_456`, with the token's issuer, subject, client, and scopes in the context in place of a grant. A verifier rebuilds that request from the receipt's `token` record, and `policy signature (policy key)` passes.", bundle: tokenAttested, ...Z, ...keyed });
  addCase({ name: "resigned-token-authzen-scopes-changed", description: "The token receipt re-signed with the gateway's key and one more scope in its `token` record. The service signed for the token as the gateway checked it, so the rebuilt request is another one: `policy signature (policy key)` fails.", bundle: resigned(tokenAttested, zKey, (st) => { st.predicate.token!.scopes = [...st.predicate.token!.scopes, "other.tool"]; }), ...Z, ...keyed });
  addCase({ name: "resigned-authzen-decision-flipped", description: "The attested deny re-signed with the decision changed to allow. The signed answer still verifies, but its decision is false: `policy signature (policy key)` fails, beside `policy decision consistent with execution` (and the log inclusion of the changed leaf).", bundle: resigned(attestedDenied!, zKey, (st) => { st.predicate.policy!.decision = "allow"; }), ...Z, ...keyed });
  addCase({ name: "resigned-authzen-attested-unsigned", description: "The observed receipt re-signed with the decision marked attested. It carries the answer and no signature, so `policy signature (policy key)` fails with the service's key given (and the log inclusion of the changed leaf).", bundle: resigned(observed!, zKey, (st) => { st.predicate.policy!.provenance = "attested"; }), ...Z, ...keyed });
  addCase({ name: "resigned-authzen-args-changed", description: "The attested allow of a refund of 5000 re-signed with the gateway's key as a refund of 500000, the receipt id, the tool, and the signed answer kept. The signature still holds, but the request rebuilt from the receipt's arguments is not the one the service answered, so `policy signature (policy key)` fails (and the log inclusion of the changed leaf).", bundle: resigned(attested!, zKey, (st) => { st.predicate.request.args = { ...st.predicate.request.args, amount: 500000 }; st.predicate.request.argsDigest = digestOf(st.predicate.request.args); st.subject[0]!.digest.sha256 = st.predicate.request.argsDigest; }), ...Z, ...keyed });
  addCase({ name: "resigned-authzen-args-withheld", description: "The attested allow re-signed with the arguments withheld behind a commitment, as a capture rule does, and the signed answer left in clear. Without the arguments the request cannot be rebuilt, so no verifier may pass the signature as bound to this call: `policy signature not checked` passes in its place, and only the log inclusion of the changed leaf fails.", bundle: resigned(attested!, zKey, (st) => { st.predicate.request.args = { $rest: withhold(st.predicate.request.args).commitment }; st.predicate.capture = { mode: "digest", withheld: [["request", "args", "$rest"]] }; }), ...Z, ...keyed });
  {
    // the planner's allow, signed by the service for this receipt, recorded for the call: an allow needs every agent's,
    // and the receipt records the last agent's, so an earlier agent's answer does not support it
    const st = decode(chainAllowed.bundle);
    const planner = chainAllowed.asked.find((a) => a.body.subject.id === "planner")!;
    const answer = { decision: true };
    const authzen = { url: signing.url, requestDigest: planner.digest, answer, attestation: signAuthzenAnswer(answer, serviceKey, st.predicate.receiptId, "stripe.refund", planner.digest) };
    addCase({ name: "resigned-authzen-chain-earlier-agent", description: "The chain's allowed refund re-signed with the planner's signed allow in place of the refunder's, a genuine answer for this receipt and tool. For an allow the receipt records the last agent's exchange, so `policy signature (policy key)` fails (and the log inclusion of the changed leaf).", bundle: resigned(chainAllowed.bundle, zKey, (x) => { (x.predicate.policy as { authzen?: unknown }).authzen = authzen; }), ...Z, ...keyed });
  }
}
// commitment-shaped data without a capture note is ordinary data: the digest covers it and a verifier must not take it for a withheld field
const shapedFx = buildSdkFixture(mkdtempSync(join(tmpdir(), "vectors-shaped-")));
key("shaped-app", shapedFx.appPub);
const shapedSdk = createSdkIssuer(loadSdkConfig(shapedFx.configFile));
const shapedBundle = await shapedSdk.record({ tool: "stripe.refund", args: { customer_id: "cust_123", amount: 100 } }, { status: "executed", result: { content: [{ type: "text", text: "{\"status\":\"succeeded\"}" }], extra: { $custody: "withheld", sha256: "00".repeat(32), salt: "00".repeat(16) } } });
const shapedKey = loadPrivateKey(join(shapedFx.dir, "keys", "app.key"));
addCase({ name: "sdk-malformed-commitment-resigned", description: "An SDK receipt whose request argument is replaced by `{ $custody: \"withheld\" }` with no sha256 and no salt, a capture note naming that path added, the original digest kept, re-signed. A tag without the fields a verifier checks is not a commitment, so the note is not borne out and the args digest check fails in both verifiers.", bundle: resigned(shapedBundle, shapedKey, (st) => { (st.predicate.request.args as Record<string, unknown>).amount = { $custody: "withheld" }; (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: [["request", "args", "amount"]] }; }), issuerKeys: ["shaped-app"], principalKeys: [], logKeys: [], log: logLines(shapedFx.logFile) });
addCase({ name: "sdk-array-hash-commitment-resigned", description: "As above, with `sha256` an array holding one well-formed hash instead of a string. A pattern test that coerces its argument would take it for a commitment; both verifiers require a string, and the args digest check fails.", bundle: resigned(shapedBundle, shapedKey, (st) => { (st.predicate.request.args as Record<string, unknown>).amount = { $custody: "withheld", sha256: ["00".repeat(32)] }; (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: [["request", "args", "amount"]] }; }), issuerKeys: ["shaped-app"], principalKeys: [], logKeys: [], log: logLines(shapedFx.logFile) });
addCase({ name: "sdk-array-keyid-commitment-resigned", description: "An encrypted-shaped commitment whose `keyid` is an array holding one hex string. Not a commitment in either verifier; the args digest check fails.", bundle: resigned(shapedBundle, shapedKey, (st) => { (st.predicate.request.args as Record<string, unknown>).amount = { $custody: "encrypted", alg: "A256GCM", keyid: ["00".repeat(32)], iv: "AAAA", ciphertext: "AAAA", tag: "AAAA", sha256: "00".repeat(32) }; (st.predicate as { capture?: unknown }).capture = { mode: "encrypted", withheld: [["request", "args", "amount"]] }; }), issuerKeys: ["shaped-app"], principalKeys: [], logKeys: [], log: logLines(shapedFx.logFile) });
addCase({ name: "gateway-undeclared-envelope-commitment-resigned", description: "An executed receipt with a clear result whose upstream envelope is replaced by a well-formed commitment, with no capture note naming it, re-signed. The note, not the shape, says what is withheld: with the upstream key given, the signature check fails instead of being skipped.", bundle: resigned(executed, gatewayKey, (st) => { (st.predicate.execution as { upstream: { envelope: unknown } }).upstream.envelope = { $custody: "withheld", sha256: "00".repeat(32) }; }), ...G, upstreamKeys: ["upstream"], log: glog });
// a crafted issuer withholds a structural part, or writes a note no issuer writes: the verifiers refuse the statement outright
const structural = (name: string, description: string, edit: (st: ReceiptStatement) => void) => addCase({ name, description, bundle: resigned(executed, gatewayKey, edit), ...G, upstreamKeys: ["upstream"], log: glog });
structural("resigned-status-withheld", "The executed receipt's execution.status replaced by a well-formed commitment, named in the note, re-signed. A note may not name what a verifier reads to run its checks: the statement fails `structural parts in clear` in both verifiers.", (st) => { const w = withhold("executed"); (st.predicate.execution as { status: unknown }).status = w.commitment; (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: [["execution", "status"]] }; });
structural("resigned-tool-withheld", "The whole `tool` replaced by a commitment and named in the note. Fails `structural parts in clear`.", (st) => { const w = withhold(st.predicate.tool); (st.predicate as { tool: unknown }).tool = w.commitment; (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: [["tool"]] }; });
structural("resigned-delegation-withheld", "The grant replaced by a commitment and named in the note. Fails `structural parts in clear` rather than throwing.", (st) => { const w = withhold(st.predicate.delegation); (st.predicate as { delegation: unknown }).delegation = w.commitment; (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: [["delegation"]] }; });
structural("resigned-note-malformed", "A capture note that is a number. Fails `structural parts in clear` in both verifiers, the same way.", (st) => { (st.predicate as { capture?: unknown }).capture = 5; });
structural("resigned-note-path-twice", "A capture note naming the same path twice. No issuer writes one; fails `structural parts in clear` in both verifiers.", (st) => { (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: [["request", "args", "customer_id"], ["request", "args", "customer_id"]] }; });
structural("resigned-note-path-proto", "A capture note whose path begins with __proto__. A lookup of that head in an ordinary object would throw; both verifiers fail `structural parts in clear` instead.", (st) => { (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: [["__proto__", "x"]] }; });
structural("resigned-clear-result-envelope-withheld", "The executed receipt with its result in clear and its upstream envelope replaced by a digest-only commitment named in the note, re-signed. A withheld signature beside a result in clear is not a reason to skip the check: with the upstream key given, `upstream signature (upstream key)` fails in both verifiers.", (st) => { const w = withhold("gone"); (st.predicate.execution as { upstream: { envelope: unknown } }).upstream.envelope = w.commitment; (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: [["execution", "upstream", "envelope"]] }; });
structural("resigned-note-path-string", "A capture note whose path is a string rather than segments. Fails `structural parts in clear` in both verifiers, the same way.", (st) => { (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: ["request.args.customer_id"] }; });
// a crafted issuer leaves out a part that the spec requires and the verifiers read: both refuse the statement before any check reads it
structural("resigned-policy-no-digest", "The executed receipt's policy without `policyDigest`, re-signed. The spec requires the digest of the policy text; both verifiers fail `structural parts in clear` instead of throwing.", (st) => { delete (st.predicate.policy as { policyDigest?: string }).policyDigest; });
structural("resigned-principal-no-keyid", "The executed receipt's attested principal without `keyid`, re-signed. The spec gives an attested principal a key id; both verifiers fail `structural parts in clear` instead of throwing.", (st) => { delete (st.predicate.principal as { keyid?: string }).keyid; });
// a crafted issuer writes a label stronger than its evidence: a reader relies on the provenance column, so every verifier refuses the statement
const NO_ISSUER = "No issuer writes it; `structural parts in clear` fails in all three verifiers.";
for (const part of ["tool", "session", "model", "request", "execution"] as const) structural(`resigned-${part}-labelled-attested`, `The executed receipt with its \`${part}\` labelled attested, re-signed. Nothing in a receipt attests it: an execution that an upstream signed is labelled observed, and the report raises it when the signature verifies. ${NO_ISSUER}`, (st) => { (st.predicate[part] as { provenance: string }).provenance = "attested"; });
structural("resigned-agent-attested-without-delegation", `The executed receipt with its grant removed, its principal claimed, and its agent still labelled attested, re-signed. Only the grant attests an agent. ${NO_ISSUER}`, (st) => { delete st.predicate.delegation; st.predicate.principal = { id: "user_456", provenance: "claimed" }; });
structural("resigned-tool-label-unknown", `The executed receipt with its tool labelled \`verified\`, which is not a label of this format, re-signed. ${NO_ISSUER}`, (st) => { (st.predicate.tool as { provenance: string }).provenance = "verified"; });
structural("resigned-policy-errors-string", `The executed receipt with \`policy.errors\` a string beside its allow, re-signed. The errors are a list, or a commitment to one: a string would hide an error from the check of an allow. ${NO_ISSUER}`, (st) => { (st.predicate.policy as { errors: unknown }).errors = "the policy did not evaluate"; });
for (const part of ["tool", "execution"] as const) addCase({ name: `sdk-${part}-labelled-observed-resigned`, description: `An SDK receipt with its \`${part}\` labelled observed, re-signed. An SDK runs inside the agent's process and observes nothing from outside it, so each of its labels is claimed. ${NO_ISSUER}`, bundle: resigned(shapedBundle, shapedKey, (st) => { (st.predicate[part] as { provenance: string }).provenance = "observed"; }), issuerKeys: ["shaped-app"], principalKeys: [], logKeys: [], log: logLines(shapedFx.logFile) });
addCase({ name: "gateway-private-short-tag-resigned", description: "The private receipt's encrypted commitment over the arguments with its tag cut to 4 bytes, re-signed with the gateway key. A tag shorter than 16 bytes is not a commitment in either verifier, so the note is not borne out and the args digest check fails.", bundle: resigned(privateBundle, loadPrivateKey(join(capFx.dir, "keys", "gateway.key")), (st) => { (st.predicate.request.args as Record<string, { tag: string }>)["$rest"]!.tag = "AAAAAA=="; }), ...CAP, log: logLines(capFx.logFile) });
addCase({ name: "gateway-private-padded-iv-tag-resigned", description: "The private receipt's encrypted commitment over the arguments with its iv replaced by 16 characters of base64 that decode to 3 bytes and its tag by 24 characters that decode to 4 bytes (extra padding), re-signed with the gateway key. The iv and the tag are canonical base64 of 12 and 16 bytes, or the value is not a commitment in any verifier, so the note is not borne out and the args digest check fails.", bundle: resigned(privateBundle, loadPrivateKey(join(capFx.dir, "keys", "gateway.key")), (st) => { const c = (st.predicate.request.args as Record<string, { iv: string; tag: string }>)["$rest"]!; c.iv = "AAAA============"; c.tag = "AAAAAA=================="; }), ...CAP, log: logLines(capFx.logFile) });
addCase({ name: "gateway-private-noncanonical-tag-resigned", description: "The private receipt's encrypted commitment over the arguments with a 16-byte tag in base64 that is not canonical (stray bits after the last byte), re-signed with the gateway key. Not a commitment in any verifier; the args digest check fails.", bundle: resigned(privateBundle, loadPrivateKey(join(capFx.dir, "keys", "gateway.key")), (st) => { (st.predicate.request.args as Record<string, { tag: string }>)["$rest"]!.tag = "AAAAAAAAAAAAAAAAAAAAAB=="; }), ...CAP, log: logLines(capFx.logFile) });
addCase({ name: "gateway-private-noncanonical-ciphertext-resigned", description: "The private receipt's encrypted commitment over the arguments with its ciphertext replaced by `A`, which is not canonical base64, re-signed with the gateway key. The ciphertext is non-empty canonical base64, or the value is not a commitment in any verifier; the args digest check fails.", bundle: resigned(privateBundle, loadPrivateKey(join(capFx.dir, "keys", "gateway.key")), (st) => { (st.predicate.request.args as Record<string, { ciphertext: string }>)["$rest"]!.ciphertext = "A"; }), ...CAP, log: logLines(capFx.logFile) });
addCase({ name: "gateway-private-commitment-extra-field-resigned", description: "The private receipt with the whole arguments named in the capture note and replaced by the encrypted commitment over the rest with `amount: 100` added beside its fields, re-signed with the gateway key. A commitment has exactly the fields of its variant: with a field beside it, it is not a commitment in any verifier, so a reader without the key cannot be shown one amount while the key restores another. The args digest check fails.", bundle: resigned(privateBundle, loadPrivateKey(join(capFx.dir, "keys", "gateway.key")), (st) => { const args = st.predicate.request.args as Record<string, unknown>; st.predicate.request.args = { ...(args["$rest"] as Record<string, unknown>), amount: 100 }; const note = (st.predicate as { capture: { mode: string; withheld: string[][] } }).capture; note.withheld = [["request", "args"], ...note.withheld.filter((w) => w[0] !== "request" || w[1] !== "args")]; }), ...CAP, log: logLines(capFx.logFile) });
structural("resigned-note-path-inside-another", "A capture note naming `request.args` and also `request.args.$rest`, inside it. No issuer writes one: a restored value could then come from two places. Fails `structural parts in clear` in all three verifiers.", (st) => { (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: [["request", "args"], ["request", "args", "$rest"]] }; });
addCase({ name: "sdk-custody-shaped-data-resigned", description: "An SDK receipt whose result carries data shaped like a commitment but no capture note, with the result edited and re-signed. The data is ordinary, the digest covers it, and the result digest check fails: a verifier must not skip a digest on the shape of the data.", bundle: resigned(shapedBundle, shapedKey, (st) => { (st.predicate.execution as { result: { content: { text: string }[] } }).result.content[0]!.text = "{\"status\":\"refunded twice\"}"; }), issuerKeys: ["shaped-app"], principalKeys: [], logKeys: [], log: logLines(shapedFx.logFile) });


// ---- a call refused because the grant had expired: the denial is a true record, issued outside the window ----
const efx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-expired-")), 1200);
key("expired-gateway", efx.gatewayPub);
key("expired-principal", efx.principalPub);
const egw = await createGateway(loadConfig(efx.configFile));
await new Promise((r) => setTimeout(r, 1400));
const expiredCall = await egw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
await egw.close();
addCase({ name: "gateway-denied-expired-grant", description: "The session's grant expired before this call; the gateway denied it and issued the receipt after the window. Denied, so the validity check passes with a note; an executed receipt timestamped outside the window would not.", bundle: bundleFile(efx.receiptsDir, String(expiredCall._meta?.[RECEIPT_META_KEY])), issuerKeys: ["expired-gateway"], principalKeys: ["expired-principal"], logKeys: [], log: logLines(efx.logFile) });
addCase({ name: "gateway-denied", description: "An over-limit refund denied by policy. The receipt exists, execution is denied, and every check passes.", bundle: deniedBundle, ...G, log: glog });
addCase({ name: "gateway-executed-upstream-attested", description: "The executed receipt verified with the upstream's key as well: the upstream signed its result for this receipt, so the execution is attested, not only observed.", bundle: executed, ...G, upstreamKeys: ["upstream"], log: glog });
addCase({ name: "gateway-executed-upstream-wrong-key", description: "The same receipt with the principal's key offered as the upstream key. The upstream signature check fails; everything else passes.", bundle: executed, ...G, upstreamKeys: ["principal"], log: glog });
addCase({ name: "gateway-executed-no-log-copy", description: "The same executed receipt verified without a copy of the log: inclusion still proven against the signed tree head, the log-file check simply absent.", bundle: executed, ...G, log: null });
addCase({ name: "wrong-issuer-key", description: "Verified against the principal's key as if it were the issuer's. The signature check fails first and nothing else is decided.", bundle: executed, issuerKeys: ["principal"], principalKeys: ["principal"], logKeys: [], log: glog });
addCase({ name: "tampered-payload", description: "One character of the base64 payload changed. The signature no longer verifies.", bundle: { ...executed, envelope: { ...executed.envelope, payload: executed.envelope.payload.replace(/^(.)/, (c) => (c === "A" ? "B" : "A")) } }, ...G, log: glog });
addCase({ name: "resigned-tool-out-of-scope", description: "Predicate edited to name a tool outside the grant, then re-signed with the real gateway key. The signature passes; the scope check fails; the log no longer contains this leaf.", bundle: resigned(executed, gatewayKey, (st) => { st.predicate.tool.name = "stripe.payout"; st.subject[0]!.name = `tool-call:stripe.payout:${st.predicate.receiptId}`; }), ...G, log: glog });
addCase({ name: "resigned-policy-inconsistent", description: "Predicate edited so the policy says deny while execution says executed, re-signed with the gateway key.", bundle: resigned(executed, gatewayKey, (st) => { st.predicate.policy!.decision = "deny"; }), ...G, log: glog });
addCase({ name: "resigned-args-digest", description: "Request args edited without updating the digest, re-signed with the gateway key.", bundle: resigned(executed, gatewayKey, (st) => { (st.predicate.request.args as Record<string, unknown>).amount = 1; }), ...G, log: glog });
addCase({ name: "resigned-body-note-without-commitment", description: "The executed receipt's capture note says the provider's delivery body is withheld, the evidence is removed, the result edited, re-signed with the gateway key. A note naming a path the receipt carries no commitment for fails that path's check in both verifiers, and the edited result fails its digest.", bundle: resigned(executed, gatewayKey, (st) => { const ex = st.predicate.execution as { upstream?: unknown; result: { content: { text: string }[] } }; delete ex.upstream; (st.predicate as { capture?: unknown }).capture = { mode: "digest", withheld: [["execution", "upstream", "rawBody"]] }; ex.result.content[0]!.text = "edited"; }), ...G, log: glog });
addCase({ name: "resigned-result-digest", description: "Execution result edited without updating the result digest, re-signed with the gateway key. The result digest check fails.", bundle: resigned(executed, gatewayKey, (st) => { (st.predicate.execution as { result: unknown }).result = { content: [{ type: "text", text: "edited" }] }; }), ...G, log: glog });
{
  // JSON.parse reads 1e400, and a 400-digit integer, as Infinity, which canonical JSON writes as null, as JSON.stringify does
  const st = decode(executed);
  (st.predicate.request.args as Record<string, unknown>).count = Infinity;
  (st.predicate.execution as { result: Record<string, unknown> }).result.total = Infinity;
  st.predicate.request.argsDigest = st.subject[0]!.digest.sha256 = digestOf(st.predicate.request.args);
  (st.predicate.execution as { resultDigest: string }).resultDigest = digestOf((st.predicate.execution as { result: unknown }).result);
  const text = Buffer.from(canonicalize(st).replace('"count":null', '"count":1e400').replace('"total":null', `"total":1${"0".repeat(400)}`));
  if (!text.includes("1e400")) throw new Error("vectors: the number out of range is not in the statement");
  const envelope: Envelope = { payloadType: RECEIPT_TYPE, payload: text.toString("base64"), signatures: [{ keyid: gatewayKey.keyid, sig: rawSign(null, pae(RECEIPT_TYPE, text), gatewayKey.privateKey).toString("base64") }] };
  addCase({ name: "resigned-number-out-of-range", description: "The executed receipt re-signed with an argument written as 1e400 and a result field written as an integer of 401 digits. A JSON parser reads both as a number that is not finite, and canonical JSON writes such a number as null, as JSON.stringify does. The digests were computed that way, so they hold, and no verifier throws; the re-signed receipt loses its inclusion.", bundle: { ...executed, envelope }, ...G, log: glog });
  // NaN, Infinity and -Infinity are not JSON: every verifier refuses a payload that holds them, as JSON.parse does
  const literal = Buffer.from(canonicalize(st).replace('"count":null', '"count":NaN').replace('"total":null', '"total":Infinity').replace('"amount":', '"amount":-Infinity,"was":'));
  if (!literal.includes("-Infinity")) throw new Error("vectors: the literal is not in the statement");
  const literalEnvelope: Envelope = { payloadType: RECEIPT_TYPE, payload: literal.toString("base64"), signatures: [{ keyid: gatewayKey.keyid, sig: rawSign(null, pae(RECEIPT_TYPE, literal), gatewayKey.privateKey).toString("base64") }] };
  addCase({ name: "resigned-number-literal-not-json", description: "The executed receipt re-signed with NaN, Infinity and -Infinity written as literals. They are not JSON, so every verifier refuses the payload, as JSON.parse does.", bundle: { ...executed, envelope: literalEnvelope }, ...G, log: glog });
}
{
  // an envelope with one signer is read as dsseVerify reads it: the first signature by a trusted key decides, and no
  // later signature is read, so every verifier names the same signer
  const second = generateKeyPair();
  key("second-gateway", writeApprovalKeyPair(second, join(gfx.dir, "keys"), "second-gateway").pubFile);
  const payload = Buffer.from(executed.envelope.payload, "base64");
  const byGateway = executed.envelope.signatures[0]!;
  const bySecond = { keyid: second.keyid, sig: rawSign(null, pae(RECEIPT_TYPE, payload), second.privateKey).toString("base64") };
  const two = { issuerKeys: ["gateway", "second-gateway"], principalKeys: ["principal"], logKeys: [] as string[], log: glog };
  addCase({ name: "two-signatures-first-does-not-verify", description: "The executed receipt with a second signature put first: a signature by another trusted issuer key that does not verify, then the gateway's good signature. The first signature by a trusted key decides, so the envelope fails.", bundle: { ...executed, envelope: { ...executed.envelope, signatures: [{ ...bySecond, sig: Buffer.alloc(64).toString("base64") }, byGateway] } }, ...two });
  addCase({ name: "two-signatures-first-is-not-the-issuer", description: "The executed receipt with a second good signature put first, by another trusted issuer key. The first signature decides the signer, and the receipt names the gateway's key, so the issuer keyid does not match the signer. The log holds the envelope with one signature, so the inclusion proof fails too.", bundle: { ...executed, envelope: { ...executed.envelope, signatures: [bySecond, byGateway] } }, ...two });
}
addCase({ name: "inclusion-proof-wrong-index", description: "The inclusion proof's leaf index changed. The tree head still verifies; the proof does not.", bundle: { ...executed, inclusion: { ...executed.inclusion, leafIndex: executed.inclusion.leafIndex + 1 } }, ...G, log: glog });
addCase({ name: "log-copy-from-another-log", description: "Verified against a copy of a different log. Everything passes except the recomputed root.", bundle: executed, ...G, log: ["not-the-same-leaf"] });

// ---- a sub-agent under a delegation chain: principal -> planner -> refunder ----
const dfx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-chain-")));
key("gateway-chain", dfx.gatewayPub);
key("principal-chain", dfx.principalPub);
const dgatewayKey = loadPrivateKey(join(dfx.dir, "keys", "gateway.key"));
{
  const principalKey = loadPrivateKey(join(dfx.dir, "keys", "principal.key"));
  const planner = generateKeyPair();
  const t0 = Date.now();
  const parent = createDelegation(principalKey, { version: "0.1", principal: "user_456", agent: "planner", scopes: ["stripe.refund", "customer.lookup"], issuedAt: new Date(t0 - 3600_000).toISOString(), expiresAt: new Date(t0 + 7200_000).toISOString(), agentKey: publicKeyToPem(planner.publicKey) });
  const child = delegateFrom(parent, planner, { agent: "refunder", scopes: ["stripe.refund"] });
  const host = await createGatewayHost(loadConfig(dfx.configFile));
  const session = host.open(child);
  const cok = await session.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
  await host.close();
  const chained = bundleFile(dfx.receiptsDir, String(cok._meta?.[RECEIPT_META_KEY]));
  const dlog = logLines(dfx.logFile);
  const D = { issuerKeys: ["gateway-chain"], principalKeys: ["principal-chain"], logKeys: [] as string[] };
  // the same chain with the child's scope escalated beyond the parent's, signed by the planner's real key
  const escalated = createDelegation(planner, { version: "0.1", principal: "user_456", agent: "refunder", scopes: ["stripe.refund", "stripe.payout"], issuedAt: new Date(t0).toISOString(), expiresAt: new Date(t0 + 3600_000).toISOString(), parent });
  addCase({ name: "gateway-chain-executed", description: "A refund by a sub-agent under a two-link delegation chain: the principal granted the planner, whose key the grant names; the planner delegated the refund to the refunder. The chain verifies to the principal's key, the receipt names the refunder and the principal, and every check passes.", bundle: chained, ...D, log: dlog });
  // the principal's grant and three delegations below it: the longest chain the gateway accepts
  {
    const [lead, sub] = [generateKeyPair(), generateKeyPair()];
    const scopes = ["stripe.refund"];
    const second = delegateFrom(parent, planner, { agent: "lead", scopes, agentKey: publicKeyToPem(lead.publicKey) });
    const third = delegateFrom(second, lead, { agent: "sub", scopes, agentKey: publicKeyToPem(sub.publicKey) });
    const fourth = delegateFrom(third, sub, { agent: "refunder", scopes });
    const chainHost = await createGatewayHost(loadConfig(dfx.configFile));
    const call = await chainHost.open(fourth).handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
    await chainHost.close();
    addCase({ name: "gateway-chain-four-links-executed", description: "A refund under a chain of four links: the principal's grant and three delegations below it, the longest chain the gateway accepts. Every verifier walks four links, and every check passes.", bundle: bundleFile(dfx.receiptsDir, String(call._meta?.[RECEIPT_META_KEY])), ...D, log: logLines(dfx.logFile) });
  }
  // a grant's window is [issuedAt, expiresAt): a forwarded call (executed, failed, or error) must sit inside it
  const grantUntil = (expiresAt: string) => createDelegation(principalKey, { version: "0.1", principal: "user_456", agent: "refunder", scopes: ["stripe.refund"], issuedAt: new Date(t0 - 3600_000).toISOString(), expiresAt });
  addCase({ name: "resigned-grant-expires-at-receipt-time", description: "The receipt's grant replaced by a direct grant from the principal that expires at the receipt's own timestamp, then the receipt re-signed with the gateway key. The window is half-open, so an executed call at `expiresAt` is outside it: `delegation valid at receipt time` fails; the re-signed receipt also loses its inclusion.", bundle: resigned(chained, dgatewayKey, (st) => { st.predicate.delegation = { envelope: grantUntil(st.predicate.timestamp), provenance: "attested" }; }), ...D, log: dlog });
  addCase({ name: "resigned-error-after-grant-expired", description: "The receipt re-signed as a call whose upstream threw (status error), under a direct grant from the principal that expired a minute before the receipt's timestamp. An error follows a forward, so the call must sit inside the window: `delegation valid at receipt time` fails; the re-signed receipt also loses its inclusion.", bundle: resigned(chained, dgatewayKey, (st) => {
    st.predicate.delegation = { envelope: grantUntil(new Date(Date.parse(st.predicate.timestamp) - 60_000).toISOString()), provenance: "attested" };
    st.predicate.execution = { status: "error", error: "upstream unreachable", provenance: "observed" };
  }), ...D, log: dlog });
  // #43: a child window that sorts inside the parent's as a string but lies outside it in time. The child's start is
  // written with a +02:00 offset, so its text is "later" than the parent's UTC start while the instant is earlier.
  const childStart = new Date(t0).toISOString().replace("Z", "+02:00"); // = t0 - 2h, written as t0 local
  const offsetWindow = dsseSign(DELEGATION_TYPE, { version: "0.1", principal: "user_456", agent: "refunder", scopes: ["stripe.refund"], issuedAt: childStart, expiresAt: new Date(t0 + 7200_000).toISOString(), parent }, planner);
  addCase({ name: "gateway-chain-offset-window-resigned", description: "The chain's leaf re-issued with a start time written in a +02:00 offset: as text it sorts after the parent's start, as an instant it is an hour before it. Both verifiers must compare instants and refuse the link; the re-signed receipt also loses its inclusion.", bundle: resigned(chained, dgatewayKey, (st) => { st.predicate.delegation = { envelope: offsetWindow, provenance: "attested" }; }), ...D, log: dlog });
  addCase({ name: "gateway-chain-escalated-resigned", description: "The same receipt with the chain's leaf replaced by one giving the refunder a scope the planner never held, signed with the planner's real key, then the receipt re-signed with the gateway key. The chain check fails on that link; the re-signed receipt also loses its inclusion.", bundle: resigned(chained, dgatewayKey, (st) => { st.predicate.delegation = { envelope: escalated, provenance: "attested" }; }), ...D, log: dlog });
  // a did:key agent is its key: the gateway refuses these two grants, so each is pasted into the receipt and re-signed
  const didGrant = (agent: string, agentKey?: string) => createDelegation(principalKey, { version: "0.1", principal: "user_456", agent, scopes: ["stripe.refund"], issuedAt: new Date(t0 - 3600_000).toISOString(), expiresAt: new Date(t0 + 7200_000).toISOString(), ...(agentKey ? { agentKey } : {}) });
  const didResigned = (g: Envelope) => resigned(chained, dgatewayKey, (st) => { st.predicate.agent.id = (JSON.parse(Buffer.from(g.payload, "base64").toString()) as { agent: string }).agent; st.predicate.delegation = { envelope: g, provenance: "attested" }; });
  addCase({ name: "gateway-did-key-garbled-resigned", description: "The receipt's grant replaced by one the principal signed for the agent `did:key:z6Mk0bad`, which does not decode to an Ed25519 key, the receipt's agent set to that identifier, then the receipt re-signed with the gateway key. `delegation signature (principal key)` fails, although the principal's signature on the grant is good; the re-signed receipt also loses its inclusion.", bundle: didResigned(didGrant("did:key:z6Mk0bad")), ...D, log: dlog });
  // the neutral point: R = that point and S = 0 is a valid signature of every message under it, so anyone holds this "key"
  const neutralDid = `did:key:z${base58btcEncode(Uint8Array.from([0xed, 0x01, 1, ...new Array(31).fill(0)]))}`;
  addCase({ name: "gateway-did-key-small-order-resigned", description: `The receipt's grant replaced by one the principal signed for the agent \`${neutralDid}\`, the did:key of the Ed25519 neutral point, whose signatures anyone can forge, the receipt's agent set to that identifier, then the receipt re-signed with the gateway key. \`delegation signature (principal key)\` fails, although the principal's signature on the grant is good; the re-signed receipt also loses its inclusion.`, bundle: didResigned(didGrant(neutralDid)), ...D, log: dlog });
  addCase({ name: "gateway-did-key-split-agent-key-resigned", description: "The receipt's grant replaced by one the principal signed that names its agent by the did:key of one Ed25519 key and carries another key in `agentKey`, the receipt's agent set to that did:key, then the receipt re-signed with the gateway key. The grant says two things about who the agent is: `delegation signature (principal key)` fails; the re-signed receipt also loses its inclusion.", bundle: didResigned(didGrant(didKeyOf(planner.publicKey), publicKeyToPem(generateKeyPair().publicKey))), ...D, log: dlog });
}

// ---- observe mode: the decision is recorded, never enforced; the receipt says so and the verifier holds it to that ----
const ofx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-observe-")));
{
  const cfg = JSON.parse(readFileSync(ofx.configFile, "utf8"));
  cfg.mode = "observe";
  writeFileSync(ofx.configFile, JSON.stringify(cfg));
}
key("gateway-observe", ofx.gatewayPub);
key("principal-observe", ofx.principalPub);
const ogatewayKey = loadPrivateKey(join(ofx.dir, "keys", "gateway.key"));
const ogw = await createGateway(loadConfig(ofx.configFile));
const observed = await ogw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 5000000 } });
await ogw.close();
const observedBundle = bundleFile(ofx.receiptsDir, String(observed._meta?.[RECEIPT_META_KEY]));
const olog = logLines(ofx.logFile);
const O = { issuerKeys: ["gateway-observe"], principalKeys: ["principal-observe"], logKeys: [] as string[] };
addCase({ name: "gateway-observe-denied", description: "The over-limit refund through a gateway in observe mode: the policy says deny, the call was forwarded anyway, and the receipt carries enforced: false. Every check passes; the consistency check names the mode.", bundle: observedBundle, ...O, log: olog });
addCase({ name: "resigned-observe-flag-stripped", description: "The same receipt with enforced: false removed and re-signed with the gateway key: a deny now claims to have been enforced beside an executed call, and the consistency check fails.", bundle: resigned(observedBundle, ogatewayKey, (st) => { delete st.predicate.policy!.enforced; }), ...O, log: olog });
const opFx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-observe-precommit-")));
{
  const cfg = JSON.parse(readFileSync(opFx.configFile, "utf8"));
  writeFileSync(opFx.configFile, JSON.stringify({ ...cfg, mode: "observe", precommit: ["stripe.refund"] }));
}
key("gateway-observe-precommit", opFx.gatewayPub);
key("principal-observe-precommit", opFx.principalPub);
const opGw = await createGateway(loadConfig(opFx.configFile));
const observedPrecommit = await opGw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 5000000 } });
await opGw.close();
const observedPrecommitBundle = bundleFile(opFx.receiptsDir, String(observedPrecommit._meta?.[RECEIPT_META_KEY]));
const OP = { issuerKeys: ["gateway-observe-precommit"], principalKeys: ["principal-observe-precommit"], logKeys: [] as string[], log: logLines(opFx.logFile) };
addCase({ name: "gateway-observe-denied-precommitted", description: "The over-limit refund through a gateway in observe mode, where the refund tool is consequential. The policy says deny and the gateway forwarded the call, so it committed the authorization to the log first, with `decision: \"deny\"` and `enforced: false`. Every verifier accepts that authorization as one that names this call.", bundle: observedPrecommitBundle, ...OP });
addCase({ name: "resigned-precommit-deny-enforced", description: "The same receipt, with `enforced: false` removed from its authorization and both statements re-signed with the gateway key. An enforced deny never authorizes a forwarded call, so `authorization names this call` fails in all three verifiers.", bundle: resignedPrecommit(observedPrecommitBundle, loadPrivateKey(join(opFx.dir, "keys", "gateway.key")), (ap) => { delete ap.policy!.enforced; }), ...OP });

// ---- a decision on the result: the policy decides again on what the upstream answered, before the agent gets it ----
const resFx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-result-policy-")));
{
  const cfg = JSON.parse(readFileSync(resFx.configFile, "utf8"));
  // no fact lookups: a tool that a fact looks up cannot have a decision on its result
  writeFileSync(resFx.configFile, JSON.stringify({ ...cfg, facts: [], resultPolicy: { "customer.lookup": { redact: ["email"] }, "stripe.refund": {} } }));
  writeFileSync(join(resFx.dir, cfg.policyFile), `permit(principal, action == Action::"customer.lookup", resource);
permit(principal, action == Action::"stripe.refund", resource) when { context.args.amount <= 5000 };
forbid(principal, action == Action::"customer.lookup", resource) when { context has result && context.result.value has email };
forbid(principal, action == Action::"customer.lookup", resource) when { context has result && context.result.value has verified && context.result.value.verified == false };
`);
}
key("result-gateway", resFx.gatewayPub);
key("result-principal", resFx.principalPub);
key("result-upstream", resFx.upstreamPub);
const resKey = loadPrivateKey(join(resFx.dir, "keys", "gateway.key"));
const resGw = await createGateway(loadConfig(resFx.configFile));
const resCalls = [
  await resGw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } }),
  await resGw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } }),
  await resGw.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_999" } }),
];
await resGw.close();
const [resDelivered, resRedacted, resWithheld] = resCalls.map((r) => bundleFile(resFx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY])));
const RES = { issuerKeys: ["result-gateway"], principalKeys: ["result-principal"], logKeys: [] as string[], upstreamKeys: ["result-upstream"], log: logLines(resFx.logFile) };
addCase({ name: "gateway-result-delivered", description: "A refund whose tool has a decision on the result. The policy allows the call and the result, and the agent got the result. The receipt carries `resultPolicy` with outcome `delivered`, and the result stays in clear. Every check passes, `result decision consistent with outcome` among them, and the upstream's signature over the result is checked.", bundle: resDelivered!, ...RES });
addCase({ name: "gateway-result-redacted", description: "A customer lookup whose result carries an email the policy forbids. The tool's rule redacts `email`, and the policy allows what is left, so the agent got the result without it. The receipt records the deny on the result, the outcome `redacted`, and the allow on the redacted result. The removed value is a commitment at `resultPolicy.redaction.fields.email`, and the whole result is committed, so no verifier checks the upstream's signature without a disclosure. Every check passes.", bundle: resRedacted!, ...RES });
addCase({ name: "gateway-result-withheld", description: "A lookup of an unverified customer. The policy still denies the result once the email is redacted, so the agent got an error, and the receipt says `withheld`. The result and the upstream's envelope are commitments, with no capture rule configured. Every check passes.", bundle: resWithheld!, ...RES });
addCase({ name: "resigned-result-delivered-beside-deny", description: "The delivered receipt with the decision on the result changed to an enforced deny and re-signed with the gateway key. An enforced deny beside a result the agent got is not borne out: `result decision consistent with outcome` fails, as does the log inclusion proof.", bundle: resigned(resDelivered!, resKey, (st) => { st.predicate.resultPolicy!.decision = "deny"; st.predicate.resultPolicy!.reasons = []; }), ...RES });
addCase({ name: "resigned-result-withheld-beside-allow", description: "The withheld receipt with the decision on the result changed to allow and re-signed. An allowed result that the agent did not get: `result decision consistent with outcome` fails, as does the log inclusion proof.", bundle: resigned(resWithheld!, resKey, (st) => { st.predicate.resultPolicy!.decision = "allow"; }), ...RES });
addCase({ name: "resigned-result-redaction-empty", description: "The redacted receipt with the redaction's fields emptied, and the note no longer naming the removed one, re-signed. A redaction that removed nothing: `result decision consistent with outcome` fails, as does the log inclusion proof.", bundle: resigned(resRedacted!, resKey, (st) => { st.predicate.resultPolicy!.redaction!.fields = {}; st.predicate.capture!.withheld = st.predicate.capture!.withheld.filter((w) => w[0] !== "resultPolicy" || w[1] !== "redaction"); }), ...RES });
addCase({ name: "resigned-result-decision-withheld", description: "The withheld receipt with the decision on the result replaced by a commitment that the note names, re-signed. The decision is a structural part: `structural parts in clear` fails in every verifier.", bundle: resigned(resWithheld!, resKey, (st) => { (st.predicate.resultPolicy as { decision: unknown }).decision = withhold("deny").commitment; st.predicate.capture!.withheld.push(["resultPolicy", "decision"]); }), ...RES });
addCase({ name: "resigned-result-withheld-in-clear", description: "The withheld receipt with a result in clear in place of its commitment, the digest recomputed over it, and the note no longer naming it, re-signed. A result kept from the agent must be a commitment: `result kept from the agent is withheld` fails, as does the log inclusion proof. Verified without the upstream key, so that no signature check fails beside it.", bundle: resigned(resWithheld!, resKey, (st) => { const result = { content: [{ type: "text", text: "{\"id\":\"cust_999\",\"verified\":false}" }] }; Object.assign(st.predicate.execution, { result, resultDigest: digestOf(result) }); st.predicate.capture!.withheld = st.predicate.capture!.withheld.filter((w) => !(w[0] === "execution" && w[1] === "result")); }), ...RES, upstreamKeys: undefined });
addCase({ name: "resigned-result-redacted-field-in-clear", description: "The redacted receipt with the removed email in clear in place of its commitment, and the note no longer naming it, re-signed. `result kept from the agent is withheld` fails, as does the log inclusion proof.", bundle: resigned(resRedacted!, resKey, (st) => { st.predicate.resultPolicy!.redaction!.fields.email = "alex@example.com"; st.predicate.capture!.withheld = st.predicate.capture!.withheld.filter((w) => w[0] !== "resultPolicy" || w[1] !== "redaction"); }), ...RES });
addCase({ name: "resigned-result-redaction-denied", description: "The redacted receipt with the decision on the redacted result changed to deny and re-signed. A redaction is recorded only when the policy allowed what was left: `structural parts in clear` fails in every verifier.", bundle: resigned(resRedacted!, resKey, (st) => { (st.predicate.resultPolicy!.redaction as { decision: string }).decision = "deny"; }), ...RES });

// ---- content checks: findings on the arguments and on the result, as facts for the policy ----
const CT_POLICY = `forbid(principal, action, resource) when { context.facts has argsFindings && context.facts.argsFindings.categories.contains("secret") };
forbid(principal, action == Action::"customer.lookup", resource) when { context.facts has resultFindings && context.facts.resultFindings.categories.contains("instruction") };
forbid(principal, action == Action::"customer.lookup", resource) when { context.facts has resultFindings && context.facts.resultFindings.kinds.contains("personal.card-number") };
permit(principal, action == Action::"customer.lookup", resource);
permit(principal, action == Action::"stripe.refund", resource) when { context.args has amount && context.args.amount <= 100000 };
`;
// a token shaped like a JSON Web Token with alg none, built here so that no source file holds one
const ctToken = `${"ey" + "J"}hbGciOiJub25lIn0.${"ey" + "J"}zdWIiOiJ2ZWN0b3IifQ.${"a".repeat(16)}`;
const ctRefund = { name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500, memo: ctToken } };
const ctLookup = (id: string) => ({ name: "customer.lookup", arguments: { customer_id: id } });
async function contentRun(tag: string, edit: (cfg: Record<string, any>) => void, calls: { name: string; arguments: Record<string, unknown> }[], engine?: { stub: Awaited<ReturnType<typeof startContentEngine>>; key: KeyPair }) {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), `vectors-content-${tag}-`)));
  const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
  cfg.facts = [];
  cfg.resultPolicy = { "customer.lookup": { redact: ["notes", "card"] } };
  if (engine) cfg.contentChecks = { engine: { name: "stand-in-engine", url: engine.stub.url, keyFile: "keys/content-engine.pub" } };
  edit(cfg);
  writeFileSync(fx.configFile, JSON.stringify(cfg));
  writeFileSync(join(fx.dir, cfg.policyFile), CT_POLICY);
  key(`content-${tag}-gateway`, fx.gatewayPub);
  key(`content-${tag}-principal`, fx.principalPub);
  key(`content-${tag}-upstream`, fx.upstreamPub);
  if (engine) key(`content-${tag}-engine`, writeApprovalKeyPair(engine.key, join(fx.dir, "keys"), "content-engine").pubFile);
  const g = await createGateway(loadConfig(fx.configFile));
  const bundles: ReceiptBundle[] = [];
  for (const call of calls) bundles.push(bundleFile(fx.receiptsDir, String((await g.handleCall(call))._meta?.[RECEIPT_META_KEY])));
  await g.close();
  const K = { issuerKeys: [`content-${tag}-gateway`], principalKeys: [`content-${tag}-principal`], logKeys: [] as string[], upstreamKeys: [`content-${tag}-upstream`], log: logLines(fx.logFile) };
  return { bundles, K, gatewayKey: loadPrivateKey(join(fx.dir, "keys", "gateway.key")) };
}
const ct = await contentRun("rules", () => {}, [ctRefund, ctLookup("cust_123"), ctLookup("cust_777")]);
const [ctArgs, ctDelivered, ctRedacted] = ct.bundles as [ReceiptBundle, ReceiptBundle, ReceiptBundle];
const ctW = await contentRun("withheld", (cfg) => { cfg.resultPolicy = { "customer.lookup": {} }; }, [ctLookup("cust_777")]);
const ctOffRun = await contentRun("off", (cfg) => { cfg.contentChecks = { enabled: false }; }, [ctRefund]);
const ctEngineKey = generateKeyPair();
const ctStub = await startContentEngine(ctEngineKey, { name: "stand-in-engine" });
let ctEngine: Awaited<ReturnType<typeof contentRun>>;
try {
  ctEngine = await contentRun("engine", (cfg) => { cfg.resultPolicy = { "customer.lookup": {} }; }, [ctRefund, ctLookup("cust_123")], { stub: ctStub, key: ctEngineKey });
} finally {
  await ctStub.close();
}
const [ctEngineArgs, ctEngineResult] = ctEngine.bundles as [ReceiptBundle, ReceiptBundle];
const CTE = { ...ctEngine.K, upstreamKeys: ["content-engine-upstream", "content-engine-engine"] };
const CTE_NOKEY = { ...ctEngine.K, upstreamKeys: ["content-engine-upstream"] };
addCase({ name: "gateway-content-args-found", description: "A refund whose memo is a token shaped like a JSON Web Token. The gateway's content checks found `secret.jwt` at `/memo` and put the finding in `facts.argsFindings`, observed, naming the detector `agent-custody` and its version; the policy's first rule refuses a call whose arguments carry a secret, and the receipt records the denial. The finding holds the kind and the field, never the token. Every check passes.", bundle: ctArgs, ...ct.K });
addCase({ name: "gateway-content-result-delivered", description: "A customer lookup whose record holds only an email. The content checks found `personal.email-address` at `/email`, and the policy allowed the result, so the agent got it. `resultPolicy.facts.resultFindings` is in clear and observed, beside the decision it informed. Every check passes.", bundle: ctDelivered, ...ct.K });
addCase({ name: "gateway-content-result-redacted", description: "A customer lookup whose record carries an instruction aimed at the model and a card number. The findings denied the result, the tool's rule removed `notes` and `card`, and the policy allowed what was left, so the agent got the record without them. `resultPolicy.facts` is one commitment, as the removed fields are, and the receipt names it. Every check passes.", bundle: ctRedacted, ...ct.K });
addCase({ name: "gateway-content-result-withheld", description: "The same lookup through a gateway whose rule for the tool has no `redact`. The findings denied the result and the agent got an error. The result, the upstream's envelope, and the findings are commitments, with no capture rule configured. Every check passes.", bundle: ctW.bundles[0]!, ...ctW.K });
addCase({ name: "gateway-content-checks-off", description: "A refund through a gateway whose content checks are turned off (`contentChecks.enabled: false`). The receipt carries no `argsFindings`, which is how a receipt made before the checks existed looks. Every check passes.", bundle: ctOffRun.bundles[0]!, ...ctOffRun.K });
addCase({ name: "gateway-content-engine-args-attested", description: "A refund whose arguments an outside content engine checked. The engine signed its verdict for this receipt and tool, the gateway checked the signature under the engine's key, and `facts.argsFindings` is attested, with the plain attestation envelope beside it. With the engine's key given, `fact argsFindings signature (upstream key)` passes.", bundle: ctEngineArgs, ...CTE });
addCase({ name: "gateway-content-engine-args-without-key", description: "The same receipt checked without the engine's key. The fact is marked attested and the reader cannot confirm it: `fact argsFindings signature (upstream key)` fails; everything else passes.", bundle: ctEngineArgs, ...CTE_NOKEY });
addCase({ name: "gateway-content-engine-result-attested", description: "A customer lookup whose result the engine checked. `resultPolicy.facts.resultFindings` is attested and in clear, because the agent got the result. With the engine's key given, `result fact resultFindings signature (upstream key)` passes.", bundle: ctEngineResult, ...CTE });
addCase({ name: "gateway-content-engine-result-without-key", description: "The same receipt checked without the engine's key. Both facts are marked attested and the reader cannot confirm them: `fact argsFindings signature (upstream key)` and `result fact resultFindings signature (upstream key)` fail; everything else passes.", bundle: ctEngineResult, ...CTE_NOKEY });
addCase({ name: "gateway-content-engine-findings-key", description: "The attested lookup checked with the engine's key given as the findings key, and the tool's own key as the upstream key: both findings checks and the upstream signature pass, and every check passes.", bundle: ctEngineResult, ...ctEngine.K, upstreamKeys: ["content-engine-upstream"], findingsKeys: ["content-engine-engine"] });
addCase({ name: "gateway-content-engine-wrong-findings-key", description: "The same receipt with the engine's key given as an upstream key and the tool's own key given as the findings key. A findings key is used for the findings alone and an upstream key does not stand in for it, so `fact argsFindings signature (upstream key)` and `result fact resultFindings signature (upstream key)` fail; the upstream's own signature still passes.", bundle: ctEngineResult, ...ctEngine.K, upstreamKeys: ["content-engine-upstream", "content-engine-engine"], findingsKeys: ["content-engine-upstream"] });
addCase({ name: "resigned-content-engine-result-verdict-changed", description: "The engine's verdict on the result with its findings, kinds, and categories emptied, and the receipt re-signed with the gateway's key. The engine's signature covers the verdict it gave: `result fact resultFindings signature (upstream key)` fails, as does the log inclusion proof.", bundle: resigned(ctEngineResult, ctEngine.gatewayKey, (st) => { const v = (st.predicate.resultPolicy!.facts as Record<string, { value: { findings: unknown[]; kinds: string[]; categories: string[] } }>).resultFindings!.value; v.findings = []; v.kinds = []; v.categories = []; }), ...CTE });
addCase({ name: "resigned-content-result-facts-in-clear", description: "The redacted receipt with `resultPolicy.facts` replaced by the findings in clear, and the note no longer naming it, re-signed. The findings point at fields of a result kept from the agent: `result kept from the agent is withheld` fails, as does the log inclusion proof.", bundle: resigned(ctRedacted, ct.gatewayKey, (st) => { const value = { detector: "agent-custody", version: "1", side: "result", complete: true, categories: ["personal"], kinds: ["personal.email-address"], findings: [{ kind: "personal.email-address", at: "/email" }] }; (st.predicate.resultPolicy as { facts: unknown }).facts = { resultFindings: { tool: "gateway.content-checks", args: {}, value, resultDigest: digestOf(value), provenance: "observed" } }; st.predicate.capture!.withheld = st.predicate.capture!.withheld.filter((w) => !(w[0] === "resultPolicy" && w[1] === "facts")); }), ...ct.K });
addCase({ name: "resigned-content-result-facts-malformed", description: "The delivered receipt with `resultPolicy.facts` set to a string, re-signed. It is not a map of facts: `structural parts in clear` fails in every verifier.", bundle: resigned(ctDelivered, ct.gatewayKey, (st) => { (st.predicate.resultPolicy as { facts: unknown }).facts = "no findings"; }), ...ct.K });
addCase({ name: "resigned-content-result-facts-undeclared", description: "The redacted receipt with the capture note no longer naming `resultPolicy.facts`, which is still a commitment, re-signed. A commitment that the note does not name is not a private receipt: `structural parts in clear` fails in every verifier.", bundle: resigned(ctRedacted, ct.gatewayKey, (st) => { st.predicate.capture!.withheld = st.predicate.capture!.withheld.filter((w) => !(w[0] === "resultPolicy" && w[1] === "facts")); }), ...ct.K });

// ---- tested builds: the grant names the agent's build, and an evaluator signed its test result ----
{
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-build-")));
  const evaluator = generateKeyPair();
  key("build-evaluator", writeApprovalKeyPair(evaluator, join(fx.dir, "keys"), "evaluator").pubFile);
  key("build-gateway", fx.gatewayPub);
  key("build-principal", fx.principalPub);
  const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
  writeFileSync(fx.configFile, JSON.stringify({ ...cfg, precommit: ["stripe.refund"], testedBuilds: { tools: ["stripe.refund"], evaluatorKeys: ["keys/evaluator.pub"], dir: "builds" } }));
  const principal = loadPrivateKey(join(fx.dir, "keys", "principal.key"));
  const issuer = loadPrivateKey(join(fx.dir, "keys", "gateway.key"));
  const [tested, untested] = ["1".repeat(64), "2".repeat(64)] as const;
  const now = Date.now();
  const window = { issuedAt: new Date(now - 60_000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() };
  const result: BuildResult = { version: "0.1", build: tested, suite: { name: "refunds.yaml", digest: "3".repeat(64) }, resultsDigest: "4".repeat(64), passed: 12, failed: 0, ...window };
  writeBuildResult(join(fx.dir, "builds"), tested, signBuildResult(evaluator, result));
  const host = await createGatewayHost(loadConfig(fx.configFile));
  const call = async (build: string) => {
    const grant = createDelegation(principal, { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["stripe.refund"], build, ...window });
    return bundleFile(fx.receiptsDir, String((await host.open(grant).handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 4500 } }))._meta?.[RECEIPT_META_KEY]));
  };
  const allowed = await call(tested);
  const refused = await call(untested);
  await host.close();
  const B = { issuerKeys: ["build-gateway"], principalKeys: ["build-principal"], logKeys: [] as string[], log: logLines(fx.logFile) };
  const E = { ...B, evaluatorKeys: ["build-evaluator"] };
  const edited = (edit: (st: ReceiptStatement) => void) => resigned(allowed, issuer, edit);
  const withResult = (change: Partial<BuildResult>, signer = evaluator) => edited((st) => { st.predicate.build!.result = signBuildResult(signer, { ...result, ...change }); });
  addCase({ name: "gateway-tested-build", description: "A refund by an agent whose grant names its build, through a gateway with `testedBuilds`. The receipt's `build` carries the fingerprint and the evaluator's signed result, 12 passed and 0 failed. With the evaluator's key given, every check passes.", bundle: allowed, ...E });
  addCase({ name: "gateway-tested-build-without-key", description: "The same receipt checked without the evaluator's key: `build result signature (evaluator key)` fails rather than being skipped; everything else passes.", bundle: allowed, ...B });
  addCase({ name: "gateway-untested-build-refused", description: "The same agent under a grant that names a build with no test result. The call is denied, `build.status` is refused with the reason, and the receipt verifies.", bundle: refused, ...E });
  addCase({ name: "resigned-untested-build-executed", description: "The executed receipt with its build changed to refused and re-signed. A forwarded call must rest on a tested build: `tested build consistent with execution` fails, as does the log inclusion proof.", bundle: edited((st) => { st.predicate.build = { digest: tested, status: "refused", reason: "the build has no test result", checkedAt: st.predicate.build!.checkedAt, provenance: "observed" }; }), ...E });
  addCase({ name: "resigned-tested-build-other-digest", description: "The executed receipt naming another build than the grant does, re-signed. `tested build is the grant's build`, `build result passing and in force`, and `authorization names this build` fail, as does the log inclusion proof.", bundle: edited((st) => { st.predicate.build!.digest = untested; }), ...E });
  addCase({ name: "resigned-tested-build-failed-test", description: "The executed receipt with a signed result in which one test failed, re-signed. `build result passing and in force` fails, as does the log inclusion proof.", bundle: withResult({ failed: 1 }), ...E });
  addCase({ name: "resigned-tested-build-expired", description: "The executed receipt with a signed result that expired before the call, re-signed. `build result passing and in force` fails, as does the log inclusion proof.", bundle: withResult({ issuedAt: new Date(now - 7200_000).toISOString(), expiresAt: new Date(now - 3600_000).toISOString() }), ...E });
  addCase({ name: "resigned-tested-build-self-signed", description: "The executed receipt with a result that the gateway's own key signed, re-signed. Only a trusted evaluator's signature counts: `build result signature (evaluator key)` fails, as does the log inclusion proof.", bundle: withResult({}, issuer), ...E });
  addCase({ name: "resigned-tested-build-without-result", description: "The executed receipt with the signed result removed from a tested build, re-signed: `structural parts in clear` fails in every verifier.", bundle: edited((st) => { delete st.predicate.build!.result; }), ...E });
}

// ---- a consequential tool: the authorization is committed to the log before the call is forwarded ----
const cfx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-precommit-")));
{
  const cfg = JSON.parse(readFileSync(cfx.configFile, "utf8"));
  cfg.precommit = ["stripe.refund"];
  writeFileSync(cfx.configFile, JSON.stringify(cfg));
}
key("gateway-3", cfx.gatewayPub);
key("principal-3", cfx.principalPub);
const cgatewayKey = loadPrivateKey(join(cfx.dir, "keys", "gateway.key"));
const cgw = await createGateway(loadConfig(cfx.configFile));
const cok = await cgw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 7500 } });
const cok2 = await cgw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 7600 } });
await cgw.close();
const committed = bundleFile(cfx.receiptsDir, String(cok._meta?.[RECEIPT_META_KEY]));
const committed2 = bundleFile(cfx.receiptsDir, String(cok2._meta?.[RECEIPT_META_KEY]));
const clog = logLines(cfx.logFile);
const C = { issuerKeys: ["gateway-3"], principalKeys: ["principal-3"], logKeys: [] as string[] };
addCase({ name: "gateway-precommit-executed", description: "A consequential refund: the gateway committed a signed authorization to the log before forwarding the call, and the receipt embeds it. The five authorization checks pass, and the authorization leaf precedes the receipt leaf.", bundle: committed, ...C, log: clog });
addCase({ name: "gateway-precommit-spliced", description: "The second refund's receipt carrying the first refund's authorization, re-signed with the gateway key. The authorization verifies as a statement but does not name this call; the re-signed receipt also loses its own inclusion.", bundle: resigned(committed2, cgatewayKey, (st) => { st.predicate.authorization = decode(committed).predicate.authorization; }), ...C, log: clog });
addCase({ name: "gateway-precommit-reordered", description: "The authorization's inclusion proof replaced by the receipt's own, so it claims a leaf after the execution. The proof fails and so does the order check.", bundle: resigned(committed, cgatewayKey, (st) => { st.predicate.authorization = { ...st.predicate.authorization!, inclusion: committed.inclusion, treeHead: committed.treeHead }; }), ...C, log: clog });
addCase({ name: "resigned-authorization-no-inclusion", description: "The committed receipt's authorization without its `inclusion` proof, re-signed. The spec gives an authorization an envelope, a tree head, and a proof; both verifiers fail `structural parts in clear` instead of throwing.", bundle: resigned(committed, cgatewayKey, (st) => { delete (st.predicate.authorization as { inclusion?: unknown }).inclusion; }), ...C, log: clog });
addCase({ name: "resigned-authorization-no-tree-head", description: "The committed receipt's authorization without its `treeHead`, re-signed. Fails `structural parts in clear` in both verifiers.", bundle: resigned(committed, cgatewayKey, (st) => { delete (st.predicate.authorization as { treeHead?: unknown }).treeHead; }), ...C, log: clog });

// ---- a provider-native delivery: the fake Stripe attaches the webhook it would send, signed with the shared secret ----
const pfx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-provider-")));
{
  const cfg = JSON.parse(readFileSync(pfx.configFile, "utf8"));
  cfg.upstream.args = [...cfg.upstream.args.filter((a: string, i: number, all: string[]) => a !== "--key" && all[i - 1] !== "--key"), "--webhook-secret", "whsec_vectors"];
  writeFileSync(pfx.configFile, JSON.stringify(cfg));
}
key("gateway-2", pfx.gatewayPub);
key("principal-2", pfx.principalPub);
const pgw = await createGateway(loadConfig(pfx.configFile));
const pok = await pgw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
await pgw.close();
const withWebhook = bundleFile(pfx.receiptsDir, String(pok._meta?.[RECEIPT_META_KEY]));
const plog = logLines(pfx.logFile);
const P = { issuerKeys: ["gateway-2"], principalKeys: ["principal-2"], logKeys: [] as string[] };
addCase({ name: "gateway-executed-stripe-webhook", description: "The upstream attached the Stripe webhook for the refund, signed with the shared secret whsec_vectors. With that secret given, the delivery verifies and binds to the refund id in the result: attested by shared secret.", bundle: withWebhook, ...P, providerSecrets: { stripe: "whsec_vectors" }, log: plog });
addCase({ name: "resigned-provider-bound-value-missing", description: "The webhook receipt with the result's content replaced (the refund id gone), the result digest recomputed, the metadata copy of the delivery kept, re-signed. The delivery's bound value must appear in what the agent received, never in the delivery's own copy in the metadata: the provider check fails.", bundle: resigned(withWebhook, loadPrivateKey(join(pfx.dir, "keys", "gateway.key")), (st) => { const ex = st.predicate.execution as { result: { content: { text: string }[] }; resultDigest: string }; ex.result.content = [{ text: "{\"refund_id\":\"re_SOMETHING_ELSE\",\"amount\":999999}" }] as never; ex.resultDigest = digestOf(ex.result); }), ...P, providerSecrets: { stripe: "whsec_vectors" }, log: plog });
{
  const pkey = loadPrivateKey(join(pfx.dir, "keys", "gateway.key"));
  type Webhook = { result: { content: { text: string }[] }; resultDigest: string; upstream: { rawBody: string; signature: string; bind: string } };
  const rebound = (edit: (ex: Webhook) => void) => resigned(withWebhook, pkey, (st) => { const ex = st.predicate.execution as unknown as Webhook; edit(ex); ex.resultDigest = digestOf(ex.result); });
  const W = { ...P, providerSecrets: { stripe: "whsec_vectors" }, log: plog };
  // re-signed into a log of its own, so that the vector is valid as a whole and shows the limit of the binding
  const onStatusEnvelope = rebound((ex) => { ex.upstream.bind = "data.object.status"; ex.result.content[0]!.text = JSON.stringify({ ...JSON.parse(ex.result.content[0]!.text), refund_id: "re_another_refund" }); }).envelope;
  const onStatusLeaf = [leafHash(canonicalize(onStatusEnvelope))];
  const onStatus: ReceiptBundle = { envelope: onStatusEnvelope, treeHead: dsseSign(TREEHEAD_TYPE, { treeSize: 1, rootHash: rootOf(onStatusLeaf), timestamp: new Date().toISOString() }, pkey), inclusion: inclusionProof(onStatusLeaf, 0) };
  addCase({ name: "resigned-provider-bind-status", description: "The webhook receipt with `bind` changed to `data.object.status` and the refund id in the result changed to another id, the result digest recomputed, re-signed. The delivery is about one refund and the result is about another. The status is in both, and the provider check passes. A verifier accepts every `bind` path and does not know which field identifies the object: the check shows that one value of the delivery is also in the result, and no more. A reader must read `bind`. The receipt is in a log of one leaf that the gateway's key signs, so every check passes.", bundle: onStatus, ...W, log: [canonicalize(onStatus.envelope)] });
  addCase({ name: "resigned-provider-bind-boolean", description: "A delivery that carries `livemode: false`, signed with the shared secret, with `bind` set to `livemode` and the same flag in the result's text, re-signed. A bound value is a string or an integer, never a boolean, so the provider check fails.", bundle: rebound((ex) => { const t = /t=([0-9]+)/.exec(ex.upstream.signature)![1]!; ex.upstream.rawBody = JSON.stringify({ ...JSON.parse(ex.upstream.rawBody), livemode: false }); ex.upstream.signature = stripeSignature(ex.upstream.rawBody, "whsec_vectors", Number(t)); ex.upstream.bind = "livemode"; ex.result.content[0]!.text = JSON.stringify({ ...JSON.parse(ex.result.content[0]!.text), livemode: false }); }), ...W });
  addCase({ name: "resigned-provider-bind-not-own-property", description: "The webhook receipt with `bind` changed to `__proto__.toString`, re-signed. A path reads own properties only, so the delivery has no value there and the provider check fails; the verifier does not stop with an error.", bundle: rebound((ex) => { ex.upstream.bind = "__proto__.toString"; }), ...W });
  addCase({ name: "resigned-provider-bound-value-inside-longer-id", description: "The webhook receipt with the refund id in the result made longer, the result digest recomputed, re-signed. The delivery's id is now only the start of another id, and the bound value must appear as a whole word: the provider check fails.", bundle: rebound((ex) => { const r = JSON.parse(ex.result.content[0]!.text) as { refund_id: string }; ex.result.content[0]!.text = JSON.stringify({ ...r, refund_id: `${r.refund_id}0a` }); }), ...W });
}
addCase({ name: "gateway-executed-stripe-webhook-wrong-secret", description: "The same receipt with the wrong secret. The provider check fails; everything else passes.", bundle: withWebhook, ...P, providerSecrets: { stripe: "whsec_other" }, log: plog });
addCase({ name: "gateway-executed-stripe-webhook-no-secret", description: "The same receipt with no secret given. The delivery is carried, not checked; every other check passes.", bundle: withWebhook, ...P, log: plog });

// ---- SDK receipts: self-reported, no delegation ----
const sfx = buildSdkFixture(mkdtempSync(join(tmpdir(), "vectors-sdk-")), undefined, "vectors");
key("app", sfx.appPub);
const sdk = createSdkIssuer(loadSdkConfig(sfx.configFile));
const sdkBundle = await sdk.record({ tool: "stripe.refund", args: { amount: 500 }, session: { id: "sess-1", toolUseId: "call-1" } }, { status: "executed", result: { refund_id: "re_1" } }, sdk.decide({ tool: "stripe.refund", args: { amount: 500 } }));
const sdkDenied = await sdk.record({ tool: "stripe.refund", args: { amount: 500000 } }, { status: "denied", reason: "over limit" }, sdk.decide({ tool: "stripe.refund", args: { amount: 500000 } }));
const slog = logLines(sfx.logFile);
addCase({ name: "sdk-executed", description: "A receipt from the in-process SDK: issuer kind sdk, principal claimed, no delegation, every field claimed. Passes; the report says what it is worth.", bundle: sdkBundle, issuerKeys: ["app"], principalKeys: [], logKeys: [], log: slog });
addCase({ name: "sdk-denied", description: "An SDK denial receipt: the wrapped function was never called.", bundle: sdkDenied, issuerKeys: ["app"], principalKeys: [], logKeys: [], log: slog });

// ---- remote log: tree heads signed by the log's key ----
const rdir = mkdtempSync(join(tmpdir(), "vectors-remote-"));
const logKp = generateKeyPair();
const { writeKeyPair } = await import("../src/crypto.ts");
const logFiles = writeKeyPair(logKp, join(rdir, "log-keys"), "log");
key("log", logFiles.pubFile);
const remote = await serveLog(join(rdir, "server-log.jsonl"), logKp, { port: 0, logId: "vectors-log" });
// hash-only: the log's file holds leaf hashes, never the receipts; the tree heads name the log
const remoteSdk = createSdkIssuer({ agentId: "remote-bot", identity: { keyFile: join(sfx.dir, "keys", "app.key") }, receiptsDir: join(rdir, "receipts"), log: { url: remote.url, hashOnly: true } });
const remoteBundle = await remoteSdk.record({ tool: "crm.lookup", args: { id: "acct:42" } }, { status: "executed", result: { plan: "pro" } });
await remoteSdk.record({ tool: "crm.lookup", args: { id: "acct:43" } }, { status: "executed", result: { plan: "free" } });
const remoteHeadLater = (await (await fetch(new URL("head", remote.url))).json()) as { treeHead: Envelope };
const remoteProof = (await (await fetch(new URL("consistency?old=1&new=2", remote.url))).json()) as { hashes: string[] };
const rlog = logLines(join(rdir, "server-log.jsonl"));
await remote.close();
addCase({ name: "remote-log-with-log-key", description: "Logged to a log run by someone else: the tree head is signed by the log's key. With that key trusted, everything passes and the report names the log key.", bundle: remoteBundle, issuerKeys: ["app"], principalKeys: [], logKeys: ["log"], log: rlog });
addCase({ name: "remote-log-expected-id", description: "The same receipt with the expected log id given. The tree head names vectors-log, so the check passes; the log file is hash-only and its root still matches.", bundle: remoteBundle, issuerKeys: ["app"], principalKeys: [], logKeys: ["log"], logId: "vectors-log", log: rlog });
addCase({ name: "remote-log-wrong-id", description: "The same receipt with a different expected log id. Only the log-id check fails.", bundle: remoteBundle, issuerKeys: ["app"], principalKeys: [], logKeys: ["log"], logId: "another-log", log: rlog });
addCase({ name: "remote-log-without-log-key", description: "The same receipt with only the issuer key trusted. The tree head signature fails; nothing about inclusion can be decided.", bundle: remoteBundle, issuerKeys: ["app"], principalKeys: [], logKeys: [], log: rlog });

// ---- which key vouches for a tree head ----
{
  /** The strict call in a log whose tree heads `signer` signs: the authorization at leaf 0 under its own tree head, the receipt after `before`, or after the authorization. */
  const ownLog = (signer: KeyPair, names: { log?: string; authLog?: string }, before: string[] = []) => {
    const head = (hashes: Buffer[], log?: string) => dsseSign(TREEHEAD_TYPE, { treeSize: hashes.length, rootHash: rootOf(hashes), timestamp: new Date().toISOString(), ...(log ? { log } : {}) }, signer);
    const st = decode(strictBundle);
    const authorization = st.predicate.authorization!.envelope;
    const first = [leafHash(canonicalize(authorization))];
    st.predicate.authorization = { envelope: authorization, treeHead: head(first, names.authLog), inclusion: inclusionProof(first, 0) };
    const envelope = dsseSign(RECEIPT_TYPE, st, strictKey);
    const lines = [...(before.length ? before : [canonicalize(authorization)]), canonicalize(envelope)];
    const all = lines.map(leafHash);
    return { bundle: { envelope, treeHead: head(all, names.log), inclusion: inclusionProof(all, all.length - 1) } as ReceiptBundle, log: lines };
  };
  const SG = { issuerKeys: ["strict-gateway"], principalKeys: ["strict-principal"] };
  addCase({ name: "local-log-with-log-key", description: "The SDK receipt from a local log, whose tree head the issuer's key signed, verified with a log key given. With a log key given, only a log key vouches for a tree head: `tree head signature` fails.", bundle: sdkBundle, issuerKeys: ["app"], principalKeys: [], logKeys: ["log"], log: slog });
  for (const [label, size] of [["a-fraction", 1.5], ["negative", -1], ["a-text", "1"]] as const) {
    const resized = { ...sdkBundle, treeHead: dsseSign(TREEHEAD_TYPE, { ...JSON.parse(Buffer.from(sdkBundle.treeHead.payload, "base64").toString()), treeSize: size }, loadPrivateKey(join(sfx.dir, "keys", "app.key"))) };
    addCase({ name: `resigned-tree-head-size-${label}`, description: `The SDK receipt with a tree head whose treeSize is ${JSON.stringify(size)}, signed by the issuer's key. A tree size is a count, a safe integer of 0 or more. A tree head with a size of another type does not verify, and no tree computation reads it: \`tree head signature\` fails, and the checks that read the tree head do not run.`, bundle: resized, issuerKeys: ["app"], principalKeys: [], logKeys: [], log: slog });
  }
  const notJson = Buffer.from("not JSON");
  const unparsed = { ...strictBundle, treeHead: { payloadType: TREEHEAD_TYPE, payload: notJson.toString("base64"), signatures: [{ keyid: strictLogKey.keyid, sig: rawSign(null, pae(TREEHEAD_TYPE, notJson), strictLogKey.privateKey).toString("base64") }] } };
  addCase({ name: "resigned-strict-tree-head-payload-not-json", description: "The strict receipt with a tree head whose payload is not JSON, signed by the log's key, verified with strict required. A tree head whose payload does not parse is no tree head, whoever signed it: `strict: tree head signed by a log key` and `tree head signature` fail.", bundle: unparsed, ...SG, logKeys: ["strict-log"], requireStrict: true, log: logLines(strictFx.logFile) });
  addCase({ name: "gateway-strict-without-log-key", description: "The strict receipt verified with strict required and no log key. The log's key signed the tree heads, and with no log key given nothing vouches for them: `strict: tree head signed by a log key`, `authorization tree head signature`, and `tree head signature` fail.", bundle: strictBundle, ...SG, logKeys: [], requireStrict: true, log: logLines(strictFx.logFile) });
  const own = ownLog(strictKey, { log: "vectors-log", authLog: "vectors-log" });
  addCase({ name: "resigned-strict-issuer-tree-heads", description: "The strict receipt in a log that the issuer's key signed by itself, its tree heads naming vectors-log, re-signed, and verified with the remote log's key, that log id, and strict required. The log's key signed neither tree head: `strict: tree head signed by a log key`, `authorization tree head signature`, and `tree head signature` fail.", bundle: own.bundle, ...SG, logKeys: ["log"], logId: "vectors-log", requireStrict: true, log: own.log });
  const otherLog = ownLog(strictLogKey, { log: "vectors-strict", authLog: "another-log" });
  addCase({ name: "resigned-authorization-tree-head-other-log", description: "A strict receipt whose tree head names vectors-strict and whose authorization's tree head names another log, both signed by the log key, verified with the log id vectors-strict. The authorization must be in the expected log too: `authorization tree head names the expected log` fails.", bundle: otherLog.bundle, ...SG, logKeys: ["strict-log"], logId: "vectors-strict", requireStrict: true, log: otherLog.log });
  const unnamed = ownLog(strictLogKey, { log: "vectors-strict" });
  addCase({ name: "resigned-authorization-tree-head-names-no-log", description: "A strict receipt whose tree head names vectors-strict and whose authorization's tree head names no log, both signed by the log key, verified with the log id vectors-strict. A tree head that names no log does not name the expected log: `authorization tree head names the expected log` fails.", bundle: unnamed.bundle, ...SG, logKeys: ["strict-log"], logId: "vectors-strict", requireStrict: true, log: unnamed.log });
  const absent = ownLog(strictLogKey, {}, ["a leaf that is not the authorization"]);
  addCase({ name: "resigned-authorization-not-in-log-copy", description: "A strict receipt whose authorization has a tree head and proof of its own, while the log copy holds another leaf at that place. The authorization's tree head is not a head of the log copy: `authorization log file root matches tree head` fails.", bundle: absent.bundle, ...SG, logKeys: ["strict-log"], requireStrict: true, log: absent.log });
}

// ---- financial operations: an unknown payment and provider-bound reconciliation ----
const ffx = await financialFixture(mkdtempSync(join(tmpdir(), "vectors-financial-")));
key("financial-gateway", ffx.gatewayPub);
key("financial-principal", ffx.principalPub);
const F = { issuerKeys: ["financial-gateway"], principalKeys: ["financial-principal"], logKeys: [] as string[] };
const fhost = await createGatewayHost(loadConfig(ffx.configFile));
try {
  ffx.api.drop = true;
  const id = randomUUID();
  const session = fhost.open(JSON.parse(readFileSync(join(ffx.dir, "grant.json"), "utf8")));
  const response = await session.handleCall({ name: "stripe.refund", arguments: { amount: 60, currency: "GBP" }, _meta: { [OPERATION_META_KEY]: id } });
  const unknown = bundleFile(ffx.receiptsDir, String(response._meta?.[RECEIPT_META_KEY]));
  addCase({ name: "financial-unknown", description: "Provider accepted a refund but its response was lost. The operation is unknown, its budget stays reserved, and its committed authorization verifies.", bundle: unknown, ...F, log: logLines(ffx.logFile) });
  ffx.records.values().next().value!.status = "succeeded";
  const reconciled = await fhost.reconcile(id);
  addCase({ name: "financial-reconciled", description: "An observed provider read closes the unknown operation as confirmed. Original identity, precommitted lookup mapping, provider idempotency key, result digest and log order all verify.", bundle: reconciled, ...F, log: logLines(ffx.logFile) });
  const fkey = loadPrivateKey(join(ffx.dir, "keys", "gateway.key"));
  for (const [name, description, edit] of [
    ["financial-wrong-operation", "A re-signed reconciliation whose operation id differs from the embedded original.", (st: ReceiptStatement) => { st.predicate.operation!.id = randomUUID(); }],
    ["financial-remapped-provider-state", "A re-signed reconciliation changes the terminal provider mapping after authorization.", (st: ReceiptStatement) => { st.predicate.reconciliation!.lookup.confirmed = ["pending"]; }],
    ["financial-unrelated-provider-record", "The issuer re-signs a provider result carrying another idempotency key, recomputing the result digest. The provider status check still fails.", (st: ReceiptStatement) => { const result = { content: [{ type: "text", text: JSON.stringify({ status: "succeeded", idempotencyKey: "0".repeat(64) }) }] }; st.predicate.execution = { status: "executed", result, resultDigest: digestOf(result), provenance: "observed" }; }],
  ] as const) addCase({ name, description, bundle: resigned(reconciled, fkey, edit), ...F, log: logLines(ffx.logFile) });

  /** The reconciliation in a log whose tree heads `signer` signs. The original is the first receipt, with its authorization at leaf 0 under its own tree head, or that authorization alone, as after a crash. The log copy starts with `first`, or with the authorization. */
  const ownLog = (o: { signer?: KeyPair; log?: string; authLog?: string; authSize?: unknown; crash?: boolean; first?: string; strict?: boolean; auth?: (st: AuthorizationStatement) => void }) => {
    const head = (hashes: Buffer[], log?: string, size: unknown = hashes.length) => dsseSign(TREEHEAD_TYPE, { treeSize: size, rootHash: rootOf(hashes), timestamp: new Date().toISOString(), ...(log ? { log } : {}) }, o.signer ?? fkey);
    const st = decode(reconciled);
    const ost = decode(st.predicate.reconciliation!.original as ReceiptBundle);
    let authorization = ost.predicate.authorization!.envelope;
    if (o.auth) {
      const ast = JSON.parse(Buffer.from(authorization.payload, "base64").toString()) as AuthorizationStatement;
      o.auth(ast);
      authorization = dsseSign(RECEIPT_TYPE, ast, fkey);
    }
    const one = [leafHash(canonicalize(authorization))];
    const committed = { envelope: authorization, treeHead: head(one, o.authLog, o.authSize), inclusion: inclusionProof(one, 0) };
    const lines = [o.first ?? canonicalize(authorization)];
    let original: unknown = committed;
    if (!o.crash) {
      ost.predicate.authorization = committed;
      const envelope = dsseSign(RECEIPT_TYPE, ost, fkey);
      lines.push(canonicalize(envelope));
      original = { envelope, treeHead: head(lines.map(leafHash), o.log), inclusion: inclusionProof(lines.map(leafHash), 1) };
    }
    st.predicate.reconciliation!.original = original as ReceiptBundle;
    if (o.strict) st.predicate.issuer.strict = true;
    const envelope = dsseSign(RECEIPT_TYPE, st, fkey);
    lines.push(canonicalize(envelope));
    const all = lines.map(leafHash);
    return { bundle: { envelope, treeHead: head(all, o.log), inclusion: inclusionProof(all, all.length - 1) } as ReceiptBundle, log: lines };
  };
  const moved = ownLog({ log: "vectors-financial", authLog: "another-log", first: "a leaf that is not the authorization" });
  addCase({ name: "resigned-reconciliation-original-authorization-other-log", description: "A reconciliation whose original is the first receipt. The authorization in that receipt has a tree head that names another log and that is not a head of the log copy. Verified with the log id vectors-financial and the log copy. The original is held to the log id and the log copy too: `reconciliation original authorization tree head names the expected log` and `reconciliation original authorization log file root matches tree head` fail.", bundle: moved.bundle, ...F, logId: "vectors-financial", log: moved.log });
  const crashed = ownLog({ log: "vectors-financial", authLog: "another-log", crash: true, first: "a leaf that is not the authorization" });
  addCase({ name: "resigned-reconciliation-over-authorization-other-log", description: "A reconciliation whose original is an authorization alone, as after a crash. The authorization's tree head names another log and is not a head of the log copy. Verified with the log id vectors-financial and the log copy: `reconciliation original tree head names the expected log` and `reconciliation original log file root matches tree head` fail, and the two tree heads do not name the same log.", bundle: crashed.bundle, ...F, logId: "vectors-financial", log: crashed.log });
  const fraction = ownLog({ crash: true, authSize: 1.5 });
  addCase({ name: "resigned-reconciliation-over-authorization-tree-head-size-a-fraction", description: "A reconciliation whose original is an authorization alone, with a tree head whose treeSize is 1.5. A tree size is a count: the original's tree head does not verify, and no tree computation reads it. `reconciliation original tree head signature` fails.", bundle: fraction.bundle, ...F, log: fraction.log });
  const strictLater = ownLog({ signer: logKp, strict: true });
  const strictCrash = ownLog({ signer: logKp, strict: true, crash: true });
  addCase({ name: "resigned-reconciliation-over-authorization-strict-not-strict", description: "A reconciliation whose issuer says `strict: true`, over an original that is an authorization alone, as after a crash, whose issuer does not. The log's key signed the tree heads. Verified with strict required: the original authorization is held to strict mode too, and `reconciliation original strict mode in force` fails.", bundle: strictCrash.bundle, ...F, logKeys: ["log"], requireStrict: true, log: strictCrash.log });
  /** An approval record for the authorization's own call, signed by `human`; `args` changes the call that the statement names. */
  const approve = (args?: Record<string, unknown>) => (ast: AuthorizationStatement) => {
    const ap = ast.predicate;
    const envelope = createApproval(human, { principal: ap.principal.id!, agent: ap.agent.id, tool: ap.tool.name, args: args ?? ap.request.args, issuedAt: ap.timestamp, expiresAt: new Date(Date.parse(ap.timestamp) + 3600_000).toISOString() });
    ap.approval = { envelope, status: "approved", requiredApprovers: 1, checkedAt: ap.timestamp, approverKeyids: [keys.human!.keyid], provenance: "observed" };
  };
  const untrusted = ownLog({ crash: true, auth: approve() });
  addCase({ name: "resigned-reconciliation-over-authorization-approval-untrusted", description: "A reconciliation over an original that is an authorization alone, as after a crash. The authorization carries an approval that no trusted human key signed. The original is held to the approval check of an ordinary authorization: `reconciliation original authorization approval was valid` fails.", bundle: untrusted.bundle, ...F, approvalKeys: [], log: untrusted.log });
  const otherCall = ownLog({ crash: true, auth: approve({ amount: 61, currency: "GBP" }) });
  addCase({ name: "resigned-reconciliation-over-authorization-approval-other-call", description: "A reconciliation over an original that is an authorization alone, as after a crash. The authorization carries an approval that a trusted human signed for another amount. The approval is valid, but it does not bind this call: `reconciliation original approval payload binding` fails.", bundle: otherCall.bundle, ...F, approvalKeys: ["human"], log: otherCall.log });
  const unsignedFact = ownLog({ crash: true, auth: (ast) => { ast.predicate.facts = { partner: { tool: "partner.verdict", args: {}, value: "allow", resultDigest: digestOf("allow"), provenance: "attested" } }; } });
  addCase({ name: "resigned-reconciliation-over-authorization-attested-fact-unsigned", description: "A reconciliation over an original that is an authorization alone, as after a crash. The authorization has a fact marked attested that carries no signature. The original is held to the fact checks of an ordinary receipt: `reconciliation original fact partner signature (upstream key)` fails.", bundle: unsignedFact.bundle, ...F, log: unsignedFact.log });
  /** The authorization with the value at `path` under its arguments replaced by a commitment that its capture note names. */
  const withholdArg = (ast: AuthorizationStatement, path: string[]) => {
    const parent = path.slice(0, -1).reduce<Record<string, unknown>>((v, k) => v[k] as Record<string, unknown>, ast.predicate as unknown as Record<string, unknown>);
    parent[path.at(-1)!] = withhold(parent[path.at(-1)!]).commitment;
    ast.predicate.capture = { mode: "digest", withheld: [path] };
  };
  const undeclared = ownLog({ crash: true, auth: (ast) => {
    approve()(ast);
    withholdArg(ast, ["request", "args"]);
    ast.predicate.approval!.envelope = { $custody: "withheld", sha256: "9".repeat(64) } as unknown as Envelope;
  } });
  addCase({ name: "resigned-reconciliation-over-authorization-approval-envelope-not-declared", description: "A reconciliation over an original that is an authorization alone, as after a crash. The arguments are withheld and the capture note names them. The approval envelope is a commitment that the note does not name, and no human signature is there. Only an envelope that the note names counts as withheld: `reconciliation original authorization approval was valid` fails.", bundle: undeclared.bundle, ...F, approvalKeys: ["human"], log: undeclared.log });
  const otherAction = ownLog({ crash: true, auth: (ast) => {
    const envelope = createApproval(human, { principal: "mallory", agent: "other-agent", tool: "read_balance", args: {}, issuedAt: ast.predicate.timestamp, expiresAt: new Date(Date.parse(ast.predicate.timestamp) + 3600_000).toISOString() });
    approve()(ast);
    ast.predicate.approval!.envelope = envelope;
    withholdArg(ast, ["request", "args", Object.keys(ast.predicate.request.args as object)[0]!]);
  } });
  addCase({ name: "resigned-reconciliation-over-authorization-approval-other-action-args-withheld", description: "A reconciliation over an original that is an authorization alone, as after a crash. One argument is withheld. The approval in clear carries a trusted human signature, but it names another principal, agent, and tool. With an argument withheld, the principal, agent, tool, and check time still bind: `reconciliation original approval payload binding` fails.", bundle: otherAction.bundle, ...F, approvalKeys: ["human"], log: otherAction.log });
  const repeated = ownLog({ crash: true, auth: (ast) => { approve()(ast); ast.predicate.approval!.approverKeyids = [keys.human!.keyid, keys.human!.keyid]; } });
  addCase({ name: "resigned-reconciliation-over-authorization-approval-repeated-signer", description: "A reconciliation over an original that is an authorization alone, as after a crash. The approval names the same trusted signer two times. Each signer counts once: `reconciliation original authorization approval was valid` fails.", bundle: repeated.bundle, ...F, approvalKeys: ["human"], log: repeated.log });
  addCase({ name: "resigned-reconciliation-strict-original-not-strict", description: "A reconciliation whose issuer says `strict: true`, over an original whose issuer does not. The log's key signed the tree heads. Verified with strict required: the original is held to strict mode too, and `reconciliation original strict mode in force` fails.", bundle: strictLater.bundle, ...F, logKeys: ["log"], requireStrict: true, log: strictLater.log });
} finally { await fhost.close(); await ffx.close(); }

// ---- the door: receipts for arrivals at a business's own HTTP surface, issuer kind "door" ----
{
  const origin = await startOrigin();
  // a partner detection engine asked about the API route only, so the catalogue and refund cases carry no verdict
  const engineKey = generateKeyPair();
  const partner = await startPartner(engineKey);
  const dfx = buildDoorFixture(mkdtempSync(join(tmpdir(), "vectors-door-")), origin.url, { partner: { engine: "stub-engine", url: partner.url, keyFile: "keys/engine.pub", routes: ["api"] }, revokedGrants: "revoked.json" });
  key("door", dfx.doorPub);
  key("door-principal", dfx.principalPub);
  key("door-partner", writeApprovalKeyPair(engineKey, join(dfx.dir, "keys"), "engine").pubFile);
  const dhost = await createDoorHost(loadDoorConfig(dfx.configFile));
  const door = await serveDoor(dhost, { port: 0, log: () => {} });
  try {
    const arrive = async (method: string, path: string, headers: Record<string, string> = {}, body?: unknown) => {
      const res = await fetch(`${door.url}${path}`, { method, headers: { ...(body !== undefined ? { "content-type": "application/json" } : {}), ...headers }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
      await res.arrayBuffer();
      return bundleFile(dfx.receiptsDir, res.headers.get(RECEIPT_HEADER)!);
    };
    const D = { issuerKeys: ["door"], principalKeys: ["door-principal"], logKeys: [] as string[] };
    const readCatalogue = await arrive("GET", "/catalogue/shoes?colour=red");
    const refusedRefund = await arrive("POST", "/refunds", {}, { order: "o_1", amount: 1000 });
    const grant = createDelegation(dfx.principalKey, { version: "0.1", principal: "shop-owner", agent: "shopping-agent", scopes: ["refund", "api"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString() });
    const verifiedRefund = await arrive("POST", "/refunds", { authorization: `Bearer ${grantHeader(grant)}` }, { order: "o_2", amount: 4500 });
    const partnerOrders = await arrive("GET", "/api/orders", { authorization: `Bearer ${grantHeader(grant)}`, "user-agent": "Mozilla/5.0 (vectors)" });
    const partnerInvoices = await arrive("GET", "/api/invoices", { authorization: `Bearer ${grantHeader(grant)}`, "user-agent": "Mozilla/5.0 (vectors)" });
    // A passport presented to the door, case by case. A grant the door does not accept leaves the arrival claimed and
    // the receipt without a delegation; the arrival fact says why. The re-signed cases paste a grant the door refused
    // into a receipt as if the door had accepted it, and a verifier catches each with the delegation checks.
    const window = (fromMs: number, toMs: number) => ({ issuedAt: new Date(Date.now() + fromMs).toISOString(), expiresAt: new Date(Date.now() + toMs).toISOString() });
    const refundGrant = (agent: string, signer: KeyPair, w = window(-1000, 3600_000), extra: { agentKey?: string } = {}) => createDelegation(signer, { version: "0.1", principal: "shop-owner", agent, scopes: ["refund"], ...w, ...extra });
    const expiredGrant = refundGrant("late-agent", dfx.principalKey, window(-7200_000, -3600_000));
    const strangerGrant = refundGrant("stranger-agent", generateKeyPair());
    const revokedGrant = refundGrant("revoked-agent", dfx.principalKey);
    const leadKey = generateKeyPair();
    const leadGrant = refundGrant("lead-agent", dfx.principalKey, window(-1000, 3600_000), { agentKey: publicKeyToPem(leadKey.publicKey) });
    const helperGrant = delegateFrom(leadGrant, leadKey, { agent: "helper-agent", scopes: ["refund"] });
    const passport = (g: Envelope) => ({ authorization: `Bearer ${grantHeader(g)}` });
    const grantExpired = await arrive("POST", "/refunds", passport(expiredGrant), { order: "o_g1", amount: 100 });
    const grantStranger = await arrive("POST", "/refunds", passport(strangerGrant), { order: "o_g2", amount: 100 });
    const grantDelegated = await arrive("POST", "/refunds", passport(helperGrant), { order: "o_g3", amount: 100 });
    writeRevokedGrants(join(dfx.dir, "revoked.json"), [grantDigest(revokedGrant), grantDigest(leadGrant)]);
    const grantRevoked = await arrive("POST", "/refunds", passport(revokedGrant), { order: "o_g4", amount: 100 });
    const grantRevokedParent = await arrive("POST", "/refunds", passport(helperGrant), { order: "o_g5", amount: 100 });
    const dlog = logLines(dfx.logFile);
    addCase({ name: "door-unknown-executed", description: "An arrival that presented nothing reads a public route through the door: issuer kind door, principal claimed, agent `unknown` claimed, the arrival fact observed, relayed and executed. Verifies with the door's key alone.", bundle: readCatalogue, ...D, principalKeys: [], log: dlog });
    addCase({ name: "door-unknown-denied", description: "The same unknown arrival asks for a refund and the policy refuses it: a denied door receipt, nothing relayed, verified without any principal key.", bundle: refusedRefund, ...D, principalKeys: [], log: dlog });
    addCase({ name: "door-verified-executed", description: "An agent presents a grant signed by the shop's principal, in scope for the refund route: the arrival is verified, principal and agent attested, the delegation checks run, the request is committed to the log as an authorization before it is relayed, and the refund is relayed. The authorization checks run and pass.", bundle: verifiedRefund, ...D, log: dlog });
    addCase({ name: "door-verified-without-principal-trust", description: "The verified refund checked without the principal's key: the delegation signature fails, as for a gateway receipt.", bundle: verifiedRefund, ...D, principalKeys: [], log: dlog });
    const doorKey = loadPrivateKey(join(dfx.dir, "keys", "door.key"));
    addCase({ name: "resigned-door-no-policy", description: "A door receipt re-signed with its policy decision removed. A door decides every arrival by policy, so `door receipt carries a policy decision` fails.", bundle: resigned(readCatalogue, doorKey, (st) => { st.predicate.policy = null; }), ...D, principalKeys: [], log: dlog });
    // what the door would have written had it accepted the grant: the principal attested, the grant as the delegation, the refund allowed and executed
    const accepted = (bundle: ReceiptBundle, g: Envelope, principalKeyid: string) => resigned(bundle, doorKey, (st) => {
      const d = JSON.parse(Buffer.from(g.payload, "base64").toString()) as { principal: string; agent: string };
      st.predicate.principal = { id: d.principal, keyid: principalKeyid, provenance: "attested" };
      st.predicate.agent = { id: d.agent, provenance: "attested" };
      st.predicate.delegation = { envelope: g, provenance: "attested" };
      st.predicate.policy = decode(verifiedRefund).predicate.policy;
      st.predicate.execution = decode(verifiedRefund).predicate.execution;
    });
    const principalKeyid = keys["door-principal"]!.keyid;
    addCase({ name: "door-grant-expired", description: "An agent presents a grant from the shop's principal whose window ended an hour ago. The door classifies the arrival `claimed` (`grant: \"invalid\"`, the window in `grantError`) and refuses the refund. The receipt carries no delegation, its principal is claimed, and it verifies.", bundle: grantExpired, ...D, log: dlog });
    addCase({ name: "resigned-door-grant-expired", description: "The expired grant pasted into the refused arrival's receipt as an accepted passport, the refund marked executed, re-signed with the door's key: `delegation valid at receipt time` fails (and the log inclusion of the changed leaf).", bundle: accepted(grantExpired, expiredGrant, principalKeyid), ...D, log: dlog });
    addCase({ name: "door-grant-wrong-key", description: "An agent presents a grant naming the shop's principal but signed with a key the door does not trust. The arrival is `claimed` (`grant: \"invalid\"`), the refund refused, and the receipt verifies with no delegation.", bundle: grantStranger, ...D, log: dlog });
    addCase({ name: "resigned-door-grant-wrong-key", description: "The stranger's grant pasted into that receipt as an accepted passport and re-signed with the door's key: `delegation signature (principal key)` fails against the shop's principal key (and the log inclusion of the changed leaf).", bundle: accepted(grantStranger, strangerGrant, principalKeyid), ...D, log: dlog });
    addCase({ name: "door-grant-revoked", description: "An agent presents a grant from the shop's principal, in its window and scope, whose digest is in the door's `revokedGrants` file. The arrival is `claimed` (`grant: \"revoked\"`), the refund refused, and the receipt verifies with no delegation and the principal claimed. Revocation is the door's state, not the grant's: a verifier reads it from the arrival fact, and a receipt the door wrote before the revocation still verifies.", bundle: grantRevoked, ...D, log: dlog });
    addCase({ name: "door-grant-delegated", description: "A sub-agent presents a grant delegated to it by an agent whose grant names its key (principal → lead-agent → helper-agent). The door verifies the chain and relays the refund; `delegation chain to the principal` appears and passes, and the principal and the sub-agent are attested.", bundle: grantDelegated, ...D, log: dlog });
    addCase({ name: "door-grant-delegated-without-principal-trust", description: "The delegated refund checked without the principal's key: the chain does not reach a trusted principal, so `delegation signature (principal key)` and `delegation chain to the principal` fail.", bundle: grantDelegated, ...D, principalKeys: [], log: dlog });
    addCase({ name: "door-grant-delegated-parent-revoked", description: "The same sub-agent's grant after its parent's digest is put in `revokedGrants`. Revoking a grant revokes the grants delegated from it: the arrival is `claimed` (`grant: \"revoked\"`, a grant above it in its chain), the refund refused, and the receipt verifies with no delegation.", bundle: grantRevokedParent, ...D, log: dlog });
    addCase({ name: "door-partner-attested", description: "A verified agent reads the API, and the door asks its partner detection engine about the arrival. The engine signs its verdict for this receipt and route (the upstream attestation format, over the digest of the verdict); the receipt carries the `partner` fact as attested with the plain envelope beside it. With the engine's key given as an upstream key, `fact partner signature (upstream key)` passes in both verifiers.", bundle: partnerOrders, ...D, upstreamKeys: ["door-partner"], log: dlog });
    addCase({ name: "door-partner-without-key", description: "The same receipt checked without the engine's key. The fact is marked attested and the reader cannot confirm it, so `fact partner signature (upstream key)` fails rather than being skipped.", bundle: partnerOrders, ...D, log: dlog });
    addCase({ name: "door-partner-wrong-key", description: "The same receipt with the principal's key offered as the engine's key: `fact partner signature (upstream key)` fails; everything else passes.", bundle: partnerOrders, ...D, upstreamKeys: ["door-principal"], log: dlog });
    addCase({ name: "resigned-door-partner-moved", description: "The signed verdict of one arrival pasted into another arrival's receipt, re-signed with the door's key. The signature binds the receipt it was made for, so `fact partner signature (upstream key)` fails with the engine's key given (and the log inclusion of the changed leaf).", bundle: resigned(partnerInvoices, doorKey, (st) => { st.predicate.facts.partner = decode(partnerOrders).predicate.facts.partner!; }), ...D, upstreamKeys: ["door-partner"], log: dlog });
  } finally { await door.close(); await dhost.close(); await partner.close(); await origin.close(); }
}

// ---- an OAuth access token in place of a grant, at the gateway and at the door: principal and agent observed ----
{
  const audience = "https://tools.example/mcp";
  const as = await startIssuer(audience);
  const origin = await startOrigin();
  try {
    const tfx = buildFixture(mkdtempSync(join(tmpdir(), "vectors-token-")));
    key("token-gateway", tfx.gatewayPub);
    const tcfg = JSON.parse(readFileSync(tfx.configFile, "utf8"));
    writeFileSync(tfx.configFile, JSON.stringify({ ...tcfg, oauth: { issuer: as.issuer, audience, scopePrefix: "tools:" } }));
    const thost = await createGatewayHost(loadConfig(tfx.configFile));
    const session = await thost.openToken(as.mint({ scope: "openid tools:customer.lookup", claims: { jti: "at-vector-1" } }));
    const lookup = await session.handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
    const outside = await session.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
    await thost.close();
    const tokenExecuted = bundleFile(tfx.receiptsDir, String(lookup._meta?.[RECEIPT_META_KEY]));
    const tokenKey = loadPrivateKey(join(tfx.dir, "keys", "gateway.key"));
    const T = { issuerKeys: ["token-gateway"], principalKeys: [] as string[], logKeys: [] as string[], log: logLines(tfx.logFile) };
    addCase({ name: "gateway-token-executed", description: "A customer lookup through the gateway by a session opened with a JWT access token (RFC 9068) in place of a grant. The principal is `oauth:` and the token's subject, and the agent `oauth:` and its client, both observed: the gateway checked the authorisation server's signature, and the receipt carries what it checked (`token`: issuer, subject, client, scopes, audience, times, jti, scope prefix, clock skew, the key's id), never the token. The gateway's scope prefix is `tools:`, so the scope `tools:customer.lookup` names the tool and `openid` names none. No principal key is needed. The access token checks run and pass.", bundle: tokenExecuted, ...T });
    addCase({ name: "gateway-token-out-of-scope", description: "The same session asks for a refund, which its token's scopes do not name. The gateway denies the call before any policy runs, and the receipt verifies.", bundle: bundleFile(tfx.receiptsDir, String(outside._meta?.[RECEIPT_META_KEY])), ...T });
    addCase({ name: "resigned-token-principal-not-subject", description: "The executed token receipt re-signed with another principal: `access token binds principal and agent` fails (and the log inclusion of the changed leaf).", bundle: resigned(tokenExecuted, tokenKey, (st) => { st.predicate.principal = { id: "someone-else", provenance: "observed" }; }), ...T });
    addCase({ name: "resigned-token-principal-attested", description: "The executed token receipt re-signed with its principal marked attested by a key id. No principal key signed anything for a token: `access token binds principal and agent` fails.", bundle: resigned(tokenExecuted, tokenKey, (st) => { st.predicate.principal = { id: "user_456", keyid: "0".repeat(64), provenance: "attested" }; }), ...T });
    addCase({ name: "resigned-token-expired-executed", description: "The executed token receipt re-signed with the token's expiry an hour before the receipt's time, beyond the clock skew it records: an executed call outside the token's window fails `access token valid at receipt time`.", bundle: resigned(tokenExecuted, tokenKey, (st) => { st.predicate.token!.expiresAt = new Date(Date.parse(st.predicate.timestamp) - 3600_000).toISOString(); }), ...T });
    addCase({ name: "resigned-token-tool-out-of-scope", description: "The executed token receipt re-signed with scopes that do not name the tool: `executed tool within token scope` fails.", bundle: resigned(tokenExecuted, tokenKey, (st) => { st.predicate.token!.scopes = ["tools:stripe.refund"]; }), ...T });
    addCase({ name: "resigned-token-scope-prefix-dropped", description: "The executed token receipt re-signed without its scope prefix. Its scopes then name the tools `openid` and `tools:customer.lookup`, not `customer.lookup`: `executed tool within token scope` fails.", bundle: resigned(tokenExecuted, tokenKey, (st) => { delete st.predicate.token!.scopePrefix; }), ...T });
    addCase({ name: "resigned-token-agent-not-namespaced", description: "The executed token receipt re-signed with the agent as the token's bare client id, the name a grant's agent could have. A token's agent is `oauth:<client_id>`: `access token binds principal and agent` fails.", bundle: resigned(tokenExecuted, tokenKey, (st) => { st.predicate.agent = { id: "support-agent", provenance: "observed" }; }), ...T });
    addCase({ name: "resigned-token-removed", description: "The executed token receipt re-signed without its token. A gateway receipt then needs a grant, and its observed principal is neither attested nor claimed: `gateway receipt carries a delegation` and `principal is claimed, not attested` fail.", bundle: resigned(tokenExecuted, tokenKey, (st) => { delete st.predicate.token; }), ...T });
    addCase({ name: "resigned-token-and-delegation", description: "The executed token receipt re-signed with a grant beside its token. A receipt carries one or the other: `structural parts in clear` fails.", bundle: resigned(tokenExecuted, tokenKey, (st) => { st.predicate.delegation = decode(executed).predicate.delegation; }), ...T });
    addCase({ name: "resigned-token-withheld", description: "The executed token receipt re-signed with its token behind a commitment, named in the capture note. The token record is structural, never withheld: `structural parts in clear` fails.", bundle: resigned(tokenExecuted, tokenKey, (st) => { (st.predicate as unknown as { token: unknown }).token = withhold(st.predicate.token).commitment; st.predicate.capture = { mode: "digest", withheld: [["token"]] }; }), ...T });

    const tdfx = buildDoorFixture(mkdtempSync(join(tmpdir(), "vectors-door-token-")), origin.url, { oauth: { issuer: as.issuer, audience } });
    key("token-door", tdfx.doorPub);
    const tdhost = await createDoorHost(loadDoorConfig(tdfx.configFile));
    const tdoor = await serveDoor(tdhost, { port: 0, log: () => {} });
    try {
      const refund = async (scope: string) => {
        const res = await fetch(`${tdoor.url}/refunds`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${as.mint({ scope })}` }, body: JSON.stringify({ order: "o_t1", amount: 1000 }) });
        await res.arrayBuffer();
        return bundleFile(tdfx.receiptsDir, res.headers.get(RECEIPT_HEADER)!);
      };
      const inScope = await refund("refund");
      const outOfScope = await refund("api");
      const TD = { issuerKeys: ["token-door"], principalKeys: [] as string[], logKeys: [] as string[], log: logLines(tdfx.logFile) };
      addCase({ name: "door-token-verified-executed", description: "An agent presents a JWT access token in scope for the refund route. The arrival is verified (`token: \"verified\"` in the arrival fact), the principal and agent are `oauth:` and the token's subject and client, observed, and the refund is committed to the log and relayed without the token. The access token checks run and pass.", bundle: inScope, ...TD });
      addCase({ name: "door-token-out-of-scope", description: "An agent presents a JWT access token whose scopes do not name the refund route. The arrival is a claim (`token: \"out-of-scope\"`), the refund is refused, and the receipt carries no token and verifies.", bundle: outOfScope, ...TD });
    } finally { await tdoor.close(); await tdhost.close(); }
  } finally { await origin.close(); await as.close(); }
}

// ---- the door answering a proxy's authz check: issuer kind "door", framework "authz", a decision and never a result ----
{
  const origin = await startOrigin();
  const afx = buildDoorFixture(mkdtempSync(join(tmpdir(), "vectors-door-authz-")), origin.url, { authz: true, trustProxy: true });
  writeFileSync(join(afx.dir, "policy.cedar"), `permit(principal, action == Action::"catalogue", resource);\npermit(principal, action == Action::"refund", resource) when { context.facts.arrival.class == "verified" };\n`);
  key("door-authz", afx.doorPub);
  key("door-authz-principal", afx.principalPub);
  const ahost = await createDoorHost(loadDoorConfig(afx.configFile));
  const adoor = await serveDoor(ahost, { port: 0, log: () => {} });
  try {
    const ask = async (method: string, uri: string, headers: Record<string, string> = {}) => {
      const res = await fetch(`${adoor.url}/_custody`, { headers: { "x-original-method": method, "x-original-uri": uri, "x-forwarded-for": "203.0.113.7", ...headers } });
      await res.arrayBuffer();
      return bundleFile(afx.receiptsDir, res.headers.get(RECEIPT_HEADER)!);
    };
    const A = { issuerKeys: ["door-authz"], principalKeys: [] as string[], logKeys: [] as string[] };
    const allowedRead = await ask("GET", "/catalogue/shoes?colour=red");
    const refusedRefund = await ask("POST", "/refunds");
    const grant = createDelegation(afx.principalKey, { version: "0.1", principal: "shop-owner", agent: "shopping-agent", scopes: ["refund"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString() });
    const allowedRefund = await ask("POST", "/refunds", { authorization: `Bearer ${grantHeader(grant)}` });
    const alog = logLines(afx.logFile);
    addCase({ name: "door-authz-allowed", description: "nginx asks the door about a catalogue read (auth_request, X-Original-Method and X-Original-URI). The door answers 200 and relays nothing: the receipt is withheld with the allowed reason, framework `authz`, no body size or digest, and `door authz decided, relayed nothing` passes. It records the decision, never the origin's answer.", bundle: allowedRead, ...A, log: alog });
    addCase({ name: "door-authz-denied", description: "An unknown arrival's refund, asked about by the proxy, is refused: a denied authz receipt beside a deny decision.", bundle: refusedRefund, ...A, log: alog });
    addCase({ name: "door-authz-verified-precommitted", description: "A verified agent's refund, asked about by the proxy: a POST, so the authorization is committed to the log before the door answers 200, and the authorization checks run and pass.", bundle: allowedRefund, ...A, principalKeys: ["door-authz-principal"], log: alog });
    const akey = loadPrivateKey(join(afx.dir, "keys", "door.key"));
    const claimed = { status: 200, bodyBytes: 2, bodyDigest: "0".repeat(64) };
    addCase({ name: "resigned-door-authz-executed", description: "An authz receipt re-signed to say the request was executed with an origin result. A door answering an authz check never sees the origin's answer, so `door authz decided, relayed nothing` fails (and the log inclusion of the changed leaf).", bundle: resigned(allowedRead, akey, (st) => { st.predicate.execution = { status: "executed", result: claimed, resultDigest: digestOf(claimed), provenance: "observed" }; }), ...A, log: alog });
    addCase({ name: "resigned-door-authz-denied-beside-allow", description: "An authz receipt re-signed to say denied while its policy decision says allow: the check fails, as the guardian's does.", bundle: resigned(allowedRead, akey, (st) => { st.predicate.execution = { status: "denied", reason: "no", provenance: "observed" }; }), ...A, log: alog });
  } finally { await adoor.close(); await ahost.close(); await origin.close(); }
}

// ---- the egress witness: receipts for connections that went around the gateway, issuer kind "egress" ----
{
  const echo = await startEcho();
  const efx = buildEgressFixture(mkdtempSync(join(tmpdir(), "vectors-egress-")));
  key("egress", efx.witnessPub);
  const ehost = await createEgressHost(loadEgressConfig(efx.configFile));
  const witness = await serveEgress(ehost, { port: 0, log: () => {} });
  const wport = Number(new URL(witness.url).port);
  try {
    const attempt = async (target: string, auth?: string, send?: string) => {
      const a = await connectThrough(wport, target, auth);
      if (a.status === 200 && send) await new Promise((r) => { a.socket.once("data", r); a.socket.write(send); });
      a.socket.end();
      const file = join(efx.receiptsDir, `${a.headers[RECEIPT_HEADER]}.json`);
      for (let i = 0; i < 200 && !nodeFs.existsSync(file); i++) await new Promise((r) => setTimeout(r, 25));
      return bundleFile(efx.receiptsDir, a.headers[RECEIPT_HEADER]!);
    };
    const auth = proxyAuth(EGRESS_AGENT, EGRESS_SECRET);
    const refusedProvider = await attempt("api.stripe.com:443", auth);
    const tunnel = await attempt(`127.0.0.1:${echo.port}`, auth, "hello");
    const anonymous = await attempt(`127.0.0.1:${echo.port}`);
    const E = { issuerKeys: ["egress"], principalKeys: [] as string[], logKeys: [] as string[] };
    const elog = logLines(efx.logFile);
    addCase({ name: "egress-provider-denied", description: "A locked-down agent, identified by the proxy credential the witness checked, tries a direct call to a payment provider (CONNECT api.stripe.com:443). The policy refuses it: issuer kind egress, agent observed, destination observed, denied, nothing relayed. An observed bypass of the gateway, not a record of what was sent. Verifies with the witness's key alone.", bundle: refusedProvider, ...E, log: elog });
    addCase({ name: "egress-tunnel-executed", description: "An allowed CONNECT tunnel: the result records the address connected to, the open and close times, the bytes each way, and how it ended, never the payload.", bundle: tunnel, ...E, log: elog });
    addCase({ name: "egress-no-credential-denied", description: "A connection with no proxy credential: refused with 407 and receipted. The agent is `unknown`, claimed; the policy saw principal Agent::\"unknown\".", bundle: anonymous, ...E, log: elog });
    const egressKey = loadPrivateKey(join(efx.dir, "keys", "egress.key"));
    addCase({ name: "resigned-egress-no-policy", description: "An egress receipt re-signed with its policy decision removed. The witness decides every connection by policy, so `egress receipt carries a policy decision` fails.", bundle: resigned(refusedProvider, egressKey, (st) => { st.predicate.policy = null; }), ...E, log: elog });
    addCase({ name: "resigned-egress-unchecked-agent-relayed", description: "The executed tunnel re-signed with the agent claimed: the witness relays only for an agent whose credential it checked, so `egress relayed only for a checked agent` fails; the committed authorization still names the checked agent, so `authorization names this call` fails too.", bundle: resigned(tunnel, egressKey, (st) => { st.predicate.agent = { id: "unknown", provenance: "claimed" }; }), ...E, log: elog });
    addCase({ name: "resigned-egress-open-not-committed", description: "The executed tunnel re-signed with its authorization removed: the witness commits every relayed connection to the log before any byte moves, so `egress open committed before relaying` fails.", bundle: resigned(tunnel, egressKey, (st) => { delete st.predicate.authorization; }), ...E, log: elog });
    addCase({ name: "resigned-egress-internal-peer", description: "The executed tunnel re-signed as a connection to the host name registry.npmjs.org:443 whose recorded peer is 169.254.169.254, the cloud metadata address, with every digest recomputed. The witness never dials an internal address for a host name, so `egress peer matches the destination` fails; the authorization still names the original destination, so `authorization names this call` fails too.", bundle: resigned(tunnel, egressKey, (st) => {
      const p = st.predicate;
      const dest = { ...(p.facts.destination!.value as Record<string, unknown>), host: "registry.npmjs.org", port: 443 };
      p.facts.destination = { ...p.facts.destination!, value: dest, resultDigest: digestOf(dest) };
      p.tool = { name: "registry.npmjs.org:443", provenance: "observed" };
      p.request = { ...p.request, args: { ...p.request.args, host: "registry.npmjs.org", port: 443 } };
      p.request.argsDigest = digestOf(p.request.args);
      st.subject[0]!.digest.sha256 = p.request.argsDigest;
      const ex = p.execution as { result: Record<string, unknown>; resultDigest: string };
      ex.result = { ...ex.result, peer: "169.254.169.254" };
      ex.resultDigest = digestOf(ex.result);
    }), ...E, log: elog });
    addCase({ name: "resigned-egress-literal-peer-mismatch", description: "The executed tunnel to the IP literal 127.0.0.1 re-signed with its recorded peer changed to 169.254.169.254, the result digest recomputed. An IP literal is the Cedar action itself, so the peer must be that very address: `egress peer matches the destination` fails.", bundle: resigned(tunnel, egressKey, (st) => {
      const ex = st.predicate.execution as { result: Record<string, unknown>; resultDigest: string };
      ex.result = { ...ex.result, peer: "169.254.169.254" };
      ex.resultDigest = digestOf(ex.result);
    }), ...E, log: elog });
    addCase({ name: "resigned-egress-noncanonical-host", description: "The executed tunnel re-signed as a connection to the host 010.0.0.1 whose peer is 8.0.0.1, every digest recomputed. A part with a leading zero is not an IPv4 address in any of the three verifiers (Python's ipaddress refuses it too), so the host is read as a name and its public peer passes `egress peer matches the destination` everywhere; the verifiers must agree. The authorization still names the original destination, so `authorization names this call` fails.", bundle: resigned(tunnel, egressKey, (st) => {
      const p = st.predicate;
      const port = (p.facts.destination!.value as { port: number }).port;
      const dest = { ...(p.facts.destination!.value as Record<string, unknown>), host: "010.0.0.1" };
      p.facts.destination = { ...p.facts.destination!, value: dest, resultDigest: digestOf(dest) };
      p.tool = { name: `010.0.0.1:${port}`, provenance: "observed" };
      p.request = { ...p.request, args: { ...p.request.args, host: "010.0.0.1" } };
      p.request.argsDigest = digestOf(p.request.args);
      st.subject[0]!.digest.sha256 = p.request.argsDigest;
      const ex = p.execution as { result: Record<string, unknown>; resultDigest: string };
      ex.result = { ...ex.result, peer: "8.0.0.1" };
      ex.resultDigest = digestOf(ex.result);
    }), ...E, log: elog });
    addCase({ name: "resigned-egress-destination-mismatch", description: "The refused provider call re-signed to name another destination than the one the witness observed: `egress destination observed` fails.", bundle: resigned(refusedProvider, egressKey, (st) => { st.predicate.tool = { name: "registry.npmjs.org:443", provenance: "observed" }; }), ...E, log: elog });
  } finally { await ehost.close(); await witness.close(); await echo.close(); }
}

// ---- an OWASP ACS Guardian: decisions on ACS hooks, issuer kind "guardian" ----
{
  const gdir = mkdtempSync(join(tmpdir(), "vectors-acs-"));
  const gkey = generateKeyPair();
  const gfiles = writeApprovalKeyPair(gkey, join(gdir, "keys"), "guardian");
  key("guardian", gfiles.pubFile);
  const acsDir = join(import.meta.dirname, "..", "examples", "acs");
  const guardian = createAcsGuardian({ identity: { keyFile: gfiles.keyFile }, policyFile: join(acsDir, "policy.cedar"), receiptsDir: join(gdir, "receipts"), logFile: join(gdir, "log.jsonl") });
  const receiptOf = (r: AcsResponse | AcsResponse[]) => ((r as unknown as { result: { policy_data: Record<string, { receipt: ReceiptBundle }> } }).result.policy_data[ACS_RECEIPT_KEY]!.receipt);
  const sample = JSON.parse(readFileSync(join(acsDir, "tool-call-request.json"), "utf8")) as { params: Record<string, unknown> };
  const allowed = receiptOf(await guardian.handle(sample));
  const denied = receiptOf(await guardian.handle({ ...sample, id: "2", params: { ...sample.params, request_id: randomUUID(), payload: { tool: { name: "file_read" }, arguments: { path: { value: "/etc/passwd" } } } } }));
  const G = { issuerKeys: ["guardian"], principalKeys: [] as string[], logKeys: [] as string[] };
  const alog = logLines(join(gdir, "log.jsonl"));
  addCase({ name: "guardian-acs-allow", description: "The ACS README's sample steps/toolCallRequest (file_read /reports/q3-summary.md), decided by an ACS Guardian: issuer kind guardian, agent, tool, and arguments claimed (the agent's own report), policy allow, execution withheld (a Guardian forwards nothing). The acsStep fact carries the ACS request_hash and chain_hash. Verifies with the Guardian's key alone.", bundle: allowed, ...G, log: alog });
  addCase({ name: "guardian-acs-deny", description: "The same session asks to read /etc/passwd; no permit matches, so the Guardian denies and receipts the denial.", bundle: denied, ...G, log: alog });
  addCase({ name: "resigned-guardian-allow-as-executed", description: "The allow re-signed as if the Guardian had executed the call. A Guardian carries out nothing, so `guardian decided, executed nothing` fails.", bundle: resigned(allowed, gkey, (st) => { st.predicate.execution = { status: "executed", result: null, resultDigest: digestOf(null), provenance: "claimed" }; }), ...G, log: alog });
  addCase({ name: "resigned-guardian-no-policy", description: "The denial re-signed with its policy decision removed: `guardian receipt carries a policy decision` fails.", bundle: resigned(denied, gkey, (st) => { st.predicate.policy = null; }), ...G, log: alog });
}

// a witness that countersigns the log's heads, for the audit vectors below
const witness = generateKeyPair();
keys.witness = { publicKeyPem: publicKeyToPem(witness.publicKey), keyid: witness.keyid };
pems.witness = keys.witness.publicKeyPem;
writeFileSync(join(out, "receipts.json"), JSON.stringify({ version: "0.2", generated: new Date().toISOString(), note: "Each case: verify `bundle` with the named keys (see `keys`; a case's `idp` names the trusted IdP's issuer, its keys in `idpKeys`, which are JWKs, and a pinned client id) and, when `log` is not null, a copy of the log whose lines are these leaves. `expected.failing` lists the check names that must fail; `expected.ok` is true only when it is empty.", keys, idpKeys, cases }, null, 2) + "\n");

// ---- audit: consistency between two signed tree heads ----
const otherLogHead = dsseSign(TREEHEAD_TYPE, { ...(JSON.parse(Buffer.from(remoteHeadLater.treeHead.payload, "base64").toString()) as object), log: "another-log" }, logKp);
const audit = {
  version: "0.2",
  note: "auditExtends(older, newer, proof, keys, logId?, { witnessKeys? }): both tree heads must verify against a listed key and name one log, the expected one when `logId` is given; the proof is the log's consistency proof between their sizes; with `witnessKeys`, a witness key must have countersigned the newer head.",
  cases: [
    { name: "remote-log-extends", description: "The tree head from the first remote receipt and the log's later head, with the proof the log served.", older: remoteBundle.treeHead, newer: remoteHeadLater.treeHead, proof: remoteProof.hashes, keys: ["log"], expected: { ok: true, failing: [] } },
    { name: "remote-log-wrong-order", description: "The same heads the wrong way round.", older: remoteHeadLater.treeHead, newer: remoteBundle.treeHead, proof: remoteProof.hashes, keys: ["log"], expected: { ok: false, failing: ["older is not larger than newer"] } },
    { name: "remote-log-wrong-key", description: "Tree heads checked against the app key, which did not sign them.", older: remoteBundle.treeHead, newer: remoteHeadLater.treeHead, proof: remoteProof.hashes, keys: ["app"], expected: { ok: false, failing: ["older tree head signature", "newer tree head signature"] } },
    { name: "remote-log-bad-proof", description: "A proof with a hash removed.", older: remoteBundle.treeHead, newer: remoteHeadLater.treeHead, proof: remoteProof.hashes.slice(1), keys: ["log"], expected: { ok: false, failing: ["newer log extends older log"] } },
    { name: "remote-log-other-log", description: "The newer head re-signed by the log key to name another log. Both heads must name one log.", older: remoteBundle.treeHead, newer: otherLogHead, proof: remoteProof.hashes, keys: ["log"], expected: { ok: false, failing: ["both tree heads name the same log"] } },
    { name: "remote-log-expected-id", description: "The heads checked with the log id they both name.", older: remoteBundle.treeHead, newer: remoteHeadLater.treeHead, proof: remoteProof.hashes, keys: ["log"], logId: "vectors-log", expected: { ok: true, failing: [] } },
    { name: "remote-log-wrong-id", description: "The heads checked with another log id.", older: remoteBundle.treeHead, newer: remoteHeadLater.treeHead, proof: remoteProof.hashes, keys: ["log"], logId: "another-log", expected: { ok: false, failing: ["both tree heads name the expected log"] } },
    { name: "remote-log-witnessed", description: "The newer head countersigned by the witness, and the witness required.", older: remoteBundle.treeHead, newer: dsseCountersign(remoteHeadLater.treeHead, witness), proof: remoteProof.hashes, keys: ["log"], witnessKeys: ["witness"], expected: { ok: true, failing: [] } },
    { name: "remote-log-not-witnessed", description: "The witness required, and the newer head carries no witness signature.", older: remoteBundle.treeHead, newer: remoteHeadLater.treeHead, proof: remoteProof.hashes, keys: ["log"], witnessKeys: ["witness"], expected: { ok: false, failing: ["newer tree head countersigned by a witness"] } },
  ],
};
for (const c of audit.cases as { name: string; older: Envelope; newer: Envelope; proof: string[]; keys: string[]; logId?: string; witnessKeys?: string[]; expected: { ok: boolean; failing: string[] } }[]) {
  // the expected verdicts are what the reference implementation reports
  const r = auditExtends(c.older, c.newer, c.proof, c.keys.map(keyFrom), c.logId, c.witnessKeys ? { witnessKeys: c.witnessKeys.map(keyFrom) } : {});
  const got = { ok: r.ok, failing: r.checks.filter((x) => !x.ok).map((x) => x.name) };
  if (JSON.stringify(got) !== JSON.stringify(c.expected)) throw new Error(`vectors: audit case ${c.name} expects ${JSON.stringify(c.expected)}, the reference reports ${JSON.stringify(got)}`);
}
writeFileSync(join(out, "audit.json"), JSON.stringify(audit, null, 2) + "\n");

// ---- the log itself: RFC 6962 roots, RFC 9162 inclusion and consistency proofs ----
const leaves = Array.from({ length: 7 }, (_, i) => `leaf-${i}`);
const hashes = leaves.map(leafHash);
const merkle = {
  version: "0.2",
  note: "leafHash = sha256(0x00 || leaf); nodeHash = sha256(0x01 || left || right). Proof hashes are hex, leaf-to-root for inclusion; RFC 9162 order for consistency.",
  leaves,
  leafHashes: hashes.map((h) => h.toString("hex")),
  roots: Array.from({ length: 8 }, (_, n) => rootOf(hashes, n)),
  inclusion: [
    ...leaves.map((_, i) => ({ leafIndex: i, treeSize: 7, hashes: inclusionProof(hashes, i, 7).hashes, root: rootOf(hashes, 7), expected: true })),
    // a case may name its leaf hash; otherwise the leaf is leafHashes[leafIndex]
    { leafIndex: 2.5, treeSize: 7, leafHash: hashes[2]!.toString("hex"), hashes: inclusionProof(hashes, 2, 7).hashes, root: rootOf(hashes, 7), expected: false, description: "an index is an integer: leaf 2's own proof walks the same path from index 2.5 when the loop halves with floor" },
    { leafIndex: 0, treeSize: 7, hashes: inclusionProof(hashes, 0, 7).hashes.map((h, i) => (i === 0 ? `${h}\n` : h)), root: rootOf(hashes, 7), expected: false, description: "a proof hash is exactly 64 lowercase hex digits: a trailing newline is refused" },
    { leafIndex: 0, treeSize: 7, hashes: inclusionProof(hashes, 0, 7).hashes, root: rootOf(hashes, 7).toUpperCase(), expected: false, description: "a root is 64 lowercase hex digits, as a signed tree head must carry it" },
  ],
  consistency: [
    ...[[0, 7], [1, 7], [2, 5], [3, 7], [4, 7], [5, 6], [7, 7]].map(([m, n]) => ({ oldSize: m, newSize: n, oldRoot: rootOf(hashes, m!), newRoot: rootOf(hashes, n!), hashes: consistencyProof(hashes, m!, n!), expected: true })),
    { oldSize: 3, newSize: 7, oldRoot: rootOf(hashes, 3), newRoot: rootOf(hashes.map((h, i) => (i === 1 ? leafHash("leaf-1-edited") : h)), 7), hashes: consistencyProof(hashes.map((h, i) => (i === 1 ? leafHash("leaf-1-edited") : h)), 3, 7), expected: false, description: "leaf 1 rewritten after the older head was taken" },
    { oldSize: 0, newSize: 7, oldRoot: rootOf(hashes, 7), newRoot: rootOf(hashes, 7), hashes: [], expected: false, description: "an old head of size 0 whose root is not the empty tree's root, sha256 of nothing" },
    { oldSize: 0, newSize: 7, oldRoot: rootOf(hashes, 0), newRoot: rootOf(hashes, 7), hashes: [hashes[0]!.toString("hex")], expected: false, description: "RFC 9162 has no consistency proof from size 0: a hash beside the empty tree's root is refused" },
    { oldSize: 0, newSize: 7, oldRoot: rootOf(hashes, 0).toUpperCase(), newRoot: rootOf(hashes, 7), hashes: [], expected: false, description: "a root is 64 lowercase hex digits, as a signed tree head must carry it: the empty tree's root in uppercase is refused" },
    { oldSize: 0, newSize: 0, oldRoot: "ab".repeat(32), newRoot: "ab".repeat(32), hashes: [], expected: false, description: "two heads of size 0 with the same root that is not the empty tree's root" },
    { oldSize: 0, newSize: 0, oldRoot: rootOf(hashes, 0), newRoot: rootOf(hashes, 0), hashes: [], expected: true, description: "two heads of size 0, each with the empty tree's root" },
    { oldSize: 1.5, newSize: 7, oldRoot: rootOf(hashes, 1), newRoot: rootOf(hashes, 7), hashes: consistencyProof(hashes, 1, 7), expected: false, description: "a size is an integer: the proof from size 1 also passes from 1.5 when the loop halves with floor" },
    { oldSize: 1, newSize: 6.5, oldRoot: rootOf(hashes, 1), newRoot: rootOf(hashes, 7), hashes: consistencyProof(hashes, 1, 7), expected: false, description: "a size is an integer: the proof to size 7 also passes to 6.5" },
    { oldSize: 1, newSize: 7, oldRoot: rootOf(hashes, 1), newRoot: rootOf(hashes, 7), hashes: consistencyProof(hashes, 1, 7).map((h, i) => (i === 0 ? `${h}\n` : h)), expected: false, description: "a proof hash is exactly 64 lowercase hex digits: a trailing newline is refused" },
  ],
};
writeFileSync(join(out, "merkle.json"), JSON.stringify(merkle, null, 2) + "\n");

// ---- canonical JSON, digests, keyids, and the DSSE pre-authentication encoding ----
const values: unknown[] = [{ b: 1, a: [3, { z: null, y: "ÿ" }], c: undefined }, "plain", 42, [1, 2, 3], { nested: { deep: { deeper: true } } }, {}];
const kp = generateKeyPair();
const env = dsseSign("application/vnd.example+json", { hello: "world" }, kp);
const canonical = {
  version: "0.2",
  note: "canonical JSON: keys sorted, no whitespace, undefined dropped. digest = hex sha256 of the canonical string. keyid = hex sha256 of the SPKI DER public key. DSSE PAE = 'DSSEv1 ' + len(type) + ' ' + type + ' ' + len(payload) + ' ' + payload, signed with Ed25519.",
  values: values.map((v) => ({ value: v ?? null, canonical: canonicalize(v), digest: digestOf(v) })),
  keyid: { publicKeyPem: kp.publicKey.export({ type: "spki", format: "pem" }), keyid: kp.keyid },
  dsse: { publicKeyPem: kp.publicKey.export({ type: "spki", format: "pem" }), envelope: env, payloadJson: canonicalize({ hello: "world" }), paeHex: Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(env.payloadType)} ${env.payloadType} ${Buffer.from(env.payload, "base64").length} `), Buffer.from(env.payload, "base64")]).toString("hex"), paeSha256: sha256Hex(Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(env.payloadType)} ${env.payloadType} ${Buffer.from(env.payload, "base64").length} `), Buffer.from(env.payload, "base64")])), expected: true },
};
writeFileSync(join(out, "canonical.json"), JSON.stringify(canonical, null, 2) + "\n");

console.log(`wrote ${cases.length} receipt cases, ${audit.cases.length} audit cases, merkle and canonical vectors to ${out}`);
