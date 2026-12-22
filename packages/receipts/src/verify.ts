// Independent verification of a receipt bundle. Needs only public keys, and optionally a copy of the log.
import { internalAddress, isAddressLiteral, sameAddress } from "./addresses.ts";
import { canonicalize, digestOf, dsseVerifiers, dsseVerify, type Envelope, type PublicKeyRef } from "./crypto.ts";
import { buildPassed, buildResultProblem, verifyBuildResult } from "./build.ts";
import { approvalActionDigest, isApprovalTime, verifyApproval, verifyApprovalStatement, type ChannelApprovalRecord, type IdpApprovalRecord } from "./approval.ts";
import { approverIsCaller, idpTokenBinding, verifyIdpToken, type IdpKey, type IdpTokenCheck } from "./approval-idp.ts";
import { digestSaltFor, getAt, isCommitment, pathKey, pathText, restorePaths, under, type How, type Restoration } from "./capture.ts";
import { authzenRequest } from "./authzen.ts";
import { decodeDelegation, DELEGATION_TYPE, delegationHasParent, delegationValidAt, describeChain, grantChainAgents, verifyDelegation } from "./delegation.ts";
import { accessTokenProblem, OAUTH_ID_PREFIX, scopeOf, type AccessTokenRecord } from "./access-token.ts";
import { leafHash, MerkleLog, verifyConsistency, verifyInclusion } from "./log.ts";
import { checkProvider, checkUpstream, contentDigest, isProviderAttestation, type ProviderSecrets } from "./upstream.ts";
import { AUTHORIZATION_PREDICATE_TYPE, RECEIPT_PREDICATE_TYPE, RECEIPT_TYPE, TREEHEAD_TYPE, type AuthorizationBundle, type AuthorizationPredicate, type AuthorizationStatement, type ApprovalRecord, type ReceiptBundle, type ReceiptPredicate, type ReceiptStatement, type TreeHead } from "./receipt.ts";
import { oneLine } from "./one-line.ts";

export interface Check {
  name: string;
  ok: boolean;
  detail?: string;
}

export interface VerifyOptions {
  /** keys trusted to have issued receipts: gateway keys, SDK application keys */
  issuerKeys: PublicKeyRef[];
  principalKeys: PublicKeyRef[];
  /** Human approval keys, trusted independently of receipt issuers and delegation principals. Required for an approved action. */
  approvalKeys?: PublicKeyRef[];
  /**
   * The IdP trusted to attest approvals: its issuer, its public keys (the `keys` of its JWKS), and, to pin it, the
   * gateway's client id there. A token is checked under these keys only, and both its `iss` and the receipt's issuer
   * must be this issuer. Required for an approved action that the IdP attested.
   */
  idp?: { issuer: string; keys: IdpKey[]; clientId?: string };
  /** keys of logs run by someone other than the issuer; with any given, every tree head is checked against these only, never against the issuer keys */
  logKeys?: PublicKeyRef[];
  /** keys of upstreams that sign their results; with one given, an execution carrying an upstream signature is checked and becomes attested */
  upstreamKeys?: PublicKeyRef[];
  /** keys of a content engine that signs its findings; with one given, the facts argsFindings and resultFindings are checked under these and not under `upstreamKeys` */
  findingsKeys?: PublicKeyRef[];
  /** Evaluators trusted to sign the test results of agent builds. Required for a receipt that says the build was tested. */
  evaluatorKeys?: PublicKeyRef[];
  /** keys of decision services that sign their answers (an AuthZEN service); with one given, a decision marked attested is checked */
  policyKeys?: PublicKeyRef[];
  /** shared secrets for provider-native deliveries; with the matching one given, an execution carrying a Stripe or GitHub delivery is checked */
  providerSecrets?: ProviderSecrets;
  /** If given, the root is recomputed from this log file at the receipt's tree size and compared. */
  logFile?: string;
  /** If given, every tree head in the bundle must name this log, so a head from another tenant's log cannot be presented as this one's. */
  logId?: string;
  /** Require a strict gateway receipt: one whose issuer says it ran in strict mode, whose tree head a key in `logKeys` signed, and whose call, if forwarded, carries the authorization committed before it. */
  requireStrict?: boolean;
  /**
   * The withheld values, as `agent-custody reveal` writes them or the party that holds them hands them over: a partial
   * predicate with `{ $custody: "disclosed", salt, value }` at each withheld path (`{ receiptId, request: { args: { reason: {...} } }, execution: { result: { content: {...} }, error, upstream: { rawBody } }, policy: { errors }, facts: { <name>: { value, args } } }`).
   * The digests are then recomputed and every disclosed value checked against its commitment under its salt.
   */
  disclosed?: Record<string, unknown> & { receiptId?: string };
  /** the customer's capture key: encrypted fields are revealed and the digests recomputed */
  captureKey?: Buffer;
}

export interface VerifyResult {
  ok: boolean;
  checks: Check[];
  statement: ReceiptStatement | null;
}

const short = (s: string) => s.slice(0, 12);
/**
 * The keys that vouch for a tree head. A tree head is the log's statement, so a reader who gives log keys accepts a
 * tree head under those keys only. The issuer keys vouch for a tree head only for a reader who gives no log key: the
 * issuer's own local log.
 */
const headKeys = (opts: VerifyOptions) => (opts.logKeys?.length ? opts.logKeys : opts.issuerKeys);
/** A tree size is a count. A tree head with a size of another type does not verify, and no tree computation reads it. */
const isSize = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0;

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
/** An access token as a receipt records it: what the issuer checked of the token, never the token. */
const isTokenRecord = (t: unknown): t is AccessTokenRecord & { provenance: "observed" } =>
  isObject(t) && typeof t.issuer === "string" && typeof t.subject === "string" && typeof t.clientId === "string" && typeof t.audience === "string" && typeof t.keyid === "string" &&
  Array.isArray(t.scopes) && t.scopes.every((x) => typeof x === "string") && isApprovalTime(t.expiresAt) && (t.notBefore === undefined || isApprovalTime(t.notBefore)) &&
  isApprovalTime(t.issuedAt) && (t.jti === undefined || typeof t.jti === "string") && (t.scopePrefix === undefined || typeof t.scopePrefix === "string") &&
  Number.isSafeInteger(t.clockSkewSeconds) && (t.clockSkewSeconds as number) >= 0 && t.provenance === "observed";
/** The principal and the agent are `oauth:` and the token's subject and client, observed, on the receipt of an issuer that checks tokens: a gateway or a door. */
const tokenBinds = (p: Pick<ReceiptPredicate, "issuer" | "principal" | "agent" | "token">): boolean =>
  !!p.token && (p.issuer.kind === "gateway" || p.issuer.kind === "door") && p.principal.provenance === "observed" && p.principal.id === `${OAUTH_ID_PREFIX}${p.token.subject}` && p.agent.provenance === "observed" && p.agent.id === `${OAUTH_ID_PREFIX}${p.token.clientId}`;
/** Whether the token's scopes name the tool, or at the door the route. */
const tokenCovers = (t: AccessTokenRecord, tool: string) => t.scopes.includes(scopeOf(tool, t.scopePrefix ?? ""));
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const hex64 = (v: unknown) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
function operationProblem(o: unknown): string | null {
  if (!isObject(o) || (o.id !== undefined && (typeof o.id !== "string" || !UUID.test(o.id))) || typeof o.originalReceiptId !== "string" || !UUID.test(o.originalReceiptId)) return "operation ids are not UUIDs";
  if (!hex64(o.idempotencyKey) || !hex64(o.lookupDigest)) return "operation idempotencyKey or lookupDigest is not a sha256";
  if (!["submitted", "pending", "confirmed", "failed", "unknown"].includes(String(o.status)) || o.provenance !== "observed") return "operation status or provenance is invalid";
  if (!isObject(o.budget) || typeof o.budget.id !== "string" || !o.budget.id.length || o.budget.id.length > 128 || typeof o.budget.currency !== "string" || !/^[A-Z]{3}$/.test(o.budget.currency) || typeof o.budget.period !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(o.budget.period)) return "operation budget is invalid";
  return null;
}
/** Provider records are JSON in the first text result, just as the gateway's ordinary fact extraction reads them. */
function providerValue(result: unknown, path: string): unknown {
  let record: unknown;
  if (isObject(result) && Array.isArray(result.content)) {
    const text = result.content.find((c) => isObject(c) && c.type === "text");
    if (isObject(text) && typeof text.text === "string") {
      try { record = JSON.parse(text.text); } catch { return undefined; }
    }
  }
  return path.split(".").reduce<unknown>((v, k) => isObject(v) && Object.hasOwn(v, k) ? v[k] : undefined, record);
}

type Add = (name: string, ok: boolean, detail?: string) => unknown;
const APPROVAL_VALID_DETAIL = "the precommit must record an approved statement with trusted signer observations and a check inside its validity window";
const APPROVAL_SEALED_DETAIL = "the envelope is withheld, so only the recorded status, times, and signer count are checked; disclose it or give the capture key to check the signatures";

/** An answer is counted from this long before the vendor's time of the message, for the clocks of two machines. */
const CHANNEL_CLOCK_SKEW_SECONDS = 60;
const CHANNEL_ANSWER_CHECK = "approval answer (observed by the gateway)";
const CHANNEL_BINDING_CHECK = "approval payload binding not checked";
const CHANNEL_BINDING_DETAIL = "only the gateway's record ties the answer to this call: nothing the approver signed names it";
const CHANNEL_NAMES = { slack: "Slack", jira: "Jira", servicenow: "ServiceNow" } as const;
const channelAnswerDetail = (c: ChannelApprovalRecord) => `answered in ${CHANNEL_NAMES[c.via]} by ${c.answeredBy.join(", ")}; observed by the gateway only: no approver's or IdP's signature attests it`;
/** whether every time is in `[askedAt - 60 s, expiresAt)` */
const channelInWindow = (c: ChannelApprovalRecord, times: string[]) => times.every((t) => Date.parse(t) >= Date.parse(c.askedAt) - CHANNEL_CLOCK_SKEW_SECONDS * 1000 && Date.parse(t) < Date.parse(c.expiresAt));

type IdpApproval = ApprovalRecord & { idp: IdpApprovalRecord };
/**
 * The token of an approval that the IdP attested, checked under the trusted IdP's keys, for its issuer and the pinned
 * client or the record's; whether its subject is the one the record requires and its approver is not the caller, and
 * whether `times` fall inside its window.
 */
function idpApprovalToken(a: IdpApproval, caller: { principal: string | null; agent: string }, times: string[], opts: VerifyOptions) {
  const pin = opts.idp;
  const t: IdpTokenCheck = !pin ? { ok: false, error: "no IdP is trusted; give its issuer and public keys (--idp-issuer, --idp-keys) to check it" }
    : a.idp.issuer !== pin.issuer ? { ok: false, error: "the approval names another IdP than the trusted one" }
    : pin.clientId !== undefined && a.idp.clientId !== pin.clientId ? { ok: false, error: "the approval names another client than the trusted one" }
    : verifyIdpToken(a.idp.token, pin.keys, { issuer: pin.issuer, clientId: pin.clientId ?? a.idp.clientId });
  const isCaller = t.ok && approverIsCaller(a.idp.approver, t.claims.sub, { principal: caller.principal ?? "", agent: caller.agent });
  const otherSubject = t.ok && a.idp.subject !== undefined && t.claims.sub !== a.idp.subject;
  const inWindow = t.ok && times.every((time) => Date.parse(time) >= Date.parse(t.issuedAt) && Date.parse(time) < Date.parse(t.expiresAt));
  const detail = !t.ok ? t.error : isCaller ? "the approver is the caller" : otherSubject ? "the IdP's token names another subject than the rule's"
    : `attested by the IdP's key${t.kid ? ` ${t.kid}` : ""} at ${a.idp.issuer}, not by the approver's own key; ${String(t.claims.sub)} approved`;
  return { token: t, signed: t.ok && !isCaller && !otherSubject, inWindow, detail };
}

/**
 * `approval payload binding` for an approval that the IdP attested: the record names the action of this call, and the
 * token carries it, or under binding_message names no other. Under binding_message a token carries no action digest,
 * so it cannot prove what was approved: that check is `approval payload binding not checked`.
 */
function idpBinding(a: IdpApproval, claims: Record<string, unknown>, call: { principal: string | null; agent: string; tool: string; args: Record<string, unknown> }): { name: string; ok: boolean; detail: string } {
  const name = "approval payload binding";
  let digest: string | undefined;
  try {
    digest = approvalActionDigest({ principal: call.principal ?? "", agent: call.agent, tool: call.tool, args: call.args, ...(a.fields ? { fields: a.fields } : {}) });
  } catch {
    digest = undefined;
  }
  if (digest === undefined || digest !== a.idp.actionDigest) return { name, ok: false, detail: "the IdP approval is for another action" };
  const shown = idpTokenBinding(claims, digest);
  if (shown === "carried") return { name, ok: true, detail: "the IdP's token carries the action digest: principal, agent, tool, full arguments, amount, currency, and beneficiary match" };
  if (shown === "other") return { name, ok: false, detail: "the IdP's token names another action" };
  if (a.idp.binding === "authorization_details") return { name, ok: false, detail: "the IdP's token does not carry the action digest that the gateway asked about in authorization_details" };
  return { name: `${name} not checked`, ok: true, detail: "under binding_message the IdP's token does not carry the action digest, so it cannot prove what was approved; only the gateway's record names this call's action" };
}

/**
 * `authorization approval was valid`: the precommit records an approved statement, checked at or after `from` and at or
 * before `until`, inside the statement's validity window, by the trusted signers it names. An envelope withheld beside
 * arguments in clear is not a private receipt (see "approval signatures (human keys)").
 */
function precommitApproval(ac: ApprovalRecord | undefined, envelope: unknown, envelopeWithheld: boolean, argsWithheld: boolean, from: string, until: string, opts: VerifyOptions, caller: { principal: string | null; agent: string }) {
  if (ac?.channel) {
    const valid = ac.status === "approved" && ac.provenance === "observed" && isApprovalTime(ac.checkedAt) && channelInWindow(ac.channel, [ac.checkedAt]) &&
      Date.parse(ac.checkedAt) >= Date.parse(from) && Date.parse(ac.checkedAt) <= Date.parse(until) && Array.isArray(ac.approverKeyids) && ac.approverKeyids.length === 0 && ac.channel.answeredBy.length >= ac.requiredApprovers;
    return { valid, sealed: false, signed: null };
  }
  if (ac?.idp) {
    const { signed, inWindow } = idpApprovalToken(ac as IdpApproval, caller, [ac.checkedAt], opts);
    const valid = ac.status === "approved" && ac.provenance === "observed" && isApprovalTime(ac.checkedAt) && signed && inWindow &&
      Date.parse(ac.checkedAt) >= Date.parse(from) && Date.parse(ac.checkedAt) <= Date.parse(until) && Array.isArray(ac.approverKeyids) && ac.approverKeyids.length === 0;
    return { valid, sealed: false, signed: null };
  }
  // a commitment counts as a withheld envelope only where the capture note declares it and nothing restored it
  const sealed = envelopeWithheld && isCommitment(envelope) && argsWithheld;
  const signed = ac && !sealed ? verifyApprovalStatement(envelope, opts.approvalKeys ?? [], ac.requiredApprovers) : null;
  const valid = !!ac && ac.status === "approved" && ac.provenance === "observed" && isApprovalTime(ac.checkedAt) && (sealed || !!signed?.ok) &&
    (!signed?.ok || (Date.parse(ac.checkedAt) >= Date.parse(signed.approval.issuedAt) && Date.parse(ac.checkedAt) < Date.parse(signed.approval.expiresAt))) &&
    Date.parse(ac.checkedAt) >= Date.parse(from) && Date.parse(ac.checkedAt) <= Date.parse(until) &&
    Array.isArray(ac.approverKeyids) && new Set(ac.approverKeyids).size === ac.approverKeyids.length && ac.approverKeyids.length >= ac.requiredApprovers && (!signed?.ok || ac.approverKeyids.every((id) => signed.approverKeyids.includes(id)));
  return { valid, sealed, signed };
}

/**
 * The gateway's record that the grant's agent build passed its tests. A forwarded call must rest on a tested build, and
 * a record that says so is checked again: the principal's grant names the same build, and a trusted evaluator signed a
 * passing result for it that was in force at the gateway's check. `grant` is null when no verified grant stands behind it.
 */
function buildChecks(p: AuthorizationPredicate | ReceiptPredicate, forwarded: boolean, grant: { build?: string | undefined; delegated: boolean } | null, opts: VerifyOptions, add: Add): void {
  const b = p.build;
  if (!b) return;
  add("tested build consistent with execution", p.issuer.kind === "gateway" && (!forwarded || b.status === "tested"), b.status === "refused" ? `build refused: ${b.reason ?? "not tested"}` : undefined);
  if (b.status !== "tested") return;
  add("tested build is the grant's build", !!grant && !grant.delegated && grant.build === b.digest, !grant ? "no verified grant names a build" : grant.delegated ? "the grant is delegated" : `${short(b.digest!)}; what was registered and tested, not what is running`);
  const signed = verifyBuildResult(b.result, opts.evaluatorKeys ?? []);
  add("build result signature (evaluator key)", signed.ok, signed.ok ? `keyid ${short(signed.keyid)}` : opts.evaluatorKeys?.length ? signed.error : "give the evaluator's public key (--evaluator-key) to check it");
  if (!signed.ok) return;
  const r = signed.result;
  const problem = buildResultProblem(r, b.digest!, b.checkedAt) ?? (Date.parse(b.checkedAt) < Date.parse(p.timestamp) ? "the build was checked before the call" : null);
  add("build result passing and in force", buildPassed(r) && !problem, problem ?? `${r.passed} passed, 0 failed in ${r.suite.name}; ${r.issuedAt} .. ${r.expiresAt}`);
}

/** the keys that check a fact's signature: a content engine's findings go to `findingsKeys` when any are given */
const findingsKeysFor = (name: string, opts: VerifyOptions) => ((name === "argsFindings" || name === "resultFindings") && opts.findingsKeys?.length ? opts.findingsKeys : opts.upstreamKeys);

/** `fact <name> signature (upstream key)` for each fact its source signed, read from the statement as restored. */
function attestedFactChecks(p: AuthorizationPredicate | ReceiptPredicate, back: Restoration<AuthorizationPredicate | ReceiptPredicate>, opts: VerifyOptions, add: Add): void {
  const note = p.capture;
  const full = back.predicate;
  for (const [name, f] of Object.entries(p.facts)) {
    if (f.provenance !== "attested") continue;
    const label = `fact ${name} signature (upstream key)`;
    const keys = findingsKeysFor(name, opts);
    const valuePath = ["facts", name, "value"];
    const envPath = ["facts", name, "attestation"];
    const valueHidden = back.problems.some((x) => under(x.path, valuePath)) || back.missing.some((w) => under(w, valuePath));
    const stillWithheld = (note?.withheld ?? []).some((w) => pathKey(w) === pathKey(envPath)) && back.missing.some((w) => pathKey(w) === pathKey(envPath));
    const restored = (full.facts as Record<string, { value?: unknown; attestation?: unknown }>)[name];
    const env = restored?.attestation as Envelope | undefined;
    const wellFormed = !!env && typeof env === "object" && typeof env.payload === "string" && Array.isArray(env.signatures);
    if (valueHidden) add(`fact ${name} signature not checked`, true, "the value is withheld; disclose it or give the capture key to check its signature");
    else if (stillWithheld) add(label, false, "the value is in clear but its signature is withheld; disclose it or give the capture key to check it");
    else if (!wellFormed) add(label, false, "the fact is marked attested and carries no signature, and the capture note does not say it is withheld");
    else if (!keys?.length) add(label, false, `the fact is marked attested; give the signer's public key (${name === "argsFindings" || name === "resultFindings" ? "--findings-key" : "--upstream-key"}) to check it`);
    else {
      const u = checkUpstream(env, keys, { receiptId: p.receiptId, tool: p.tool.name, contentDigest: digestOf(restored!.value) });
      add(label, u.ok, u.ok ? `keyid ${short(u.keyid)}` : u.error);
    }
  }
}

/** `result fact <name> signature (upstream key)` for each fact on the result its source signed (a content engine's verdict), read from the statement as restored. */
function resultFactChecks(p: ReceiptPredicate, back: Restoration<AuthorizationPredicate | ReceiptPredicate>, opts: VerifyOptions, add: Add): void {
  const restored = (back.predicate as Partial<ReceiptPredicate>).resultPolicy?.facts;
  if (!isObject(restored) || isCommitment(restored)) return;
  for (const [name, f] of Object.entries(restored as Record<string, { provenance?: unknown; value?: unknown; attestation?: unknown }>)) {
    if (!isObject(f) || f.provenance !== "attested") continue;
    const label = `result fact ${name} signature (upstream key)`;
    const keys = findingsKeysFor(name, opts);
    const env = f.attestation as Envelope | undefined;
    const wellFormed = !!env && typeof env === "object" && typeof env.payload === "string" && Array.isArray(env.signatures);
    if (!wellFormed) add(label, false, "the fact is marked attested and carries no signature");
    else if (!keys?.length) add(label, false, `the fact is marked attested; give the signer's public key (${name === "argsFindings" || name === "resultFindings" ? "--findings-key" : "--upstream-key"}) to check it`);
    else {
      const u = checkUpstream(env, keys, { receiptId: p.receiptId, tool: p.tool.name, contentDigest: digestOf(f.value) });
      add(label, u.ok, u.ok ? `keyid ${short(u.keyid)}` : u.error);
    }
  }
}

/**
 * `policy signature (policy key)` for a decision its service signed (an AuthZEN answer, authzen.ts), read from the
 * statement as restored. The signature binds this receipt and tool to the request's digest and the answer, and the
 * answer's decision is the receipt's. The digest is checked against the request rebuilt from the call the receipt
 * records, so an answer about other arguments, facts, or another grant fails.
 */
function attestedPolicyCheck(p: AuthorizationPredicate | ReceiptPredicate, back: Restoration<AuthorizationPredicate | ReceiptPredicate>, opts: VerifyOptions, add: Add): void {
  if (p.policy?.provenance !== "attested") return;
  const label = "policy signature (policy key)";
  const r = back.predicate;
  const hidden = (path: string[]) => [...back.problems.map((x) => x.path), ...back.missing].some((w) => under(w, path) || under(path, w));
  const e = (r.policy as { authzen?: unknown } | null)?.authzen as { requestDigest?: unknown; answer?: { decision?: unknown }; attestation?: Envelope } | undefined;
  const env = e?.attestation;
  const wellFormed = isObject(e) && typeof e.requestDigest === "string" && isObject(e.answer) && !!env && typeof env === "object" && typeof env.payload === "string" && Array.isArray(env.signatures);
  if (hidden(["policy", "authzen"])) add("policy signature not checked", true, "the service's answer is withheld; disclose it or give the capture key to check its signature");
  else if (!wellFormed) add(label, false, "the decision is marked attested and carries no signed answer, and the capture note does not say it is withheld");
  else if (hidden(["request", "args"]) || hidden(["delegation"]) || Object.keys(r.facts).some((n) => hidden(["facts", n, "value"]))) add("policy signature not checked", true, "the call's arguments, facts, or grant are withheld; disclose them or give the capture key to check the service's answer against the call");
  else if (!opts.policyKeys?.length) add(label, false, "the decision is marked attested; give the service's public key (--policy-key) to check it");
  else {
    const u = checkUpstream(env, opts.policyKeys, { receiptId: p.receiptId, tool: p.tool.name, contentDigest: digestOf({ request: e.requestDigest, answer: e.answer }) });
    const asked = askedAbout(r, e.requestDigest as string);
    const decision = e.answer!.decision;
    const agrees = typeof decision === "boolean" && decision === (p.policy.decision === "allow");
    add(label, u.ok && asked && agrees, !u.ok ? u.error : !asked ? "the signed answer is about another request: its digest is not that of this call's arguments, facts, and grant" : agrees ? `keyid ${short(u.keyid)}` : `the signed answer's decision is ${JSON.stringify(decision)}, and the receipt says ${p.policy.decision}`);
  }
}

/**
 * True when `requestDigest` is that of a request the gateway sends for this call (authzenRequest): it asks once for each
 * agent of the delegation chain, or once for an access token's client, and records the last agent's exchange for an
 * allow and a refusing agent's for a deny.
 */
function askedAbout(r: AuthorizationPredicate | ReceiptPredicate, requestDigest: string): boolean {
  if (!isObject(r.request?.args)) return false;
  let chain: string[];
  let authority: Record<string, unknown>;
  if (r.token !== undefined && !r.delegation) {
    if (!isTokenRecord(r.token)) return false;
    const t = r.token;
    chain = [`${OAUTH_ID_PREFIX}${t.clientId}`];
    authority = { token: { issuer: t.issuer, subject: t.subject, clientId: t.clientId, scopes: t.scopes } };
  } else {
    const env = r.delegation?.envelope;
    const grant = env?.payloadType === DELEGATION_TYPE ? decodeDelegation(env) : null;
    if (!env || !grant) return false;
    chain = grantChainAgents(env);
    authority = { grant: { principal: grant.principal, scopes: grant.scopes, chain } };
  }
  const rate = isObject(r.rate) ? { rate: { agent: r.rate.agent, tool: r.rate.tool } } : {};
  const context = { args: r.request.args, facts: Object.fromEntries(Object.entries(r.facts).map(([name, f]) => [name, f.value])), ...authority, ...rate };
  return (r.policy?.decision === "allow" ? chain.slice(-1) : chain).some((agentId) => digestOf(authzenRequest({ agentId, tool: r.tool.name, context })) === requestDigest);
}

/** The checks `requireStrict` adds for any statement: the issuer says strict, and a log key signed the tree head. */
function strictChecks(issuer: { kind: string; strict?: boolean }, treeHead: Envelope, opts: VerifyOptions, add: Add): void {
  add("strict mode in force", issuer.kind === "gateway" && issuer.strict === true, issuer.strict === true ? undefined : "the issuer does not say it ran in strict mode");
  // strict mode logs to a log that the operator does not run, and only that log's key shows that a tree head is its own
  const byLogKey = dsseVerify(treeHead, opts.logKeys ?? []).ok;
  add("strict: tree head signed by a log key", byLogKey, byLogKey ? undefined : opts.logKeys?.length ? "none of the given log keys signed the tree head" : "give the public key of the gateway's remote log (--log-key); an issuer key does not show that the log is remote");
}

/** Verify a pre-forward authorization on its own when a crash prevented an outcome receipt being written. */
function verifyOriginalAuthorization(bundle: AuthorizationBundle, opts: VerifyOptions): { ok: boolean; predicate: AuthorizationPredicate | null; checks: Check[] } {
  const checks: Check[] = [];
  const add = (name: string, ok: boolean, detail?: string) => checks.push({ name, ok, ...(detail === undefined ? {} : { detail }) });
  const sig = dsseVerify(bundle.envelope, opts.issuerKeys);
  const st = sig.ok ? sig.payload as AuthorizationStatement : null;
  const typed = !!st && bundle.envelope.payloadType === RECEIPT_TYPE && st.predicateType === AUTHORIZATION_PREDICATE_TYPE;
  add("authorization signature (issuer key)", sig.ok && typed);
  if (!sig.ok || !st || !typed) return { ok: false, predicate: null, checks };
  const p = st.predicate;
  // Authorizations have no session, model, or execution; validate the parts they share with ordinary receipts.
  const problem = structuralProblem({ ...p, session: { id: null, toolUseId: null, provenance: "claimed" }, model: { id: null, provenance: "claimed" }, execution: { status: "withheld", provenance: "observed" } });
  add("structural parts in clear", !problem, problem ?? undefined);
  if (problem) return { ok: false, predicate: null, checks };
  add("authorization issued by the gateway", (p.issuer.kind === "gateway" || p.issuer.kind === "door") && p.issuer.keyid === sig.keyid, p.issuer.kind === "door" ? "a door commits a request before relaying it, as a gateway commits a call" : undefined);
  add("authorization operation is submitted", p.issuer.kind === "door" || p.operation?.status === "submitted", p.issuer.kind === "door" ? "a door has no operations" : undefined);
  add("authorization permits the original call", p.policy?.decision === "allow" ? Array.isArray(p.policy.errors) && p.policy.errors.length === 0 : p.policy?.decision === "deny" && p.policy.enforced === false);
  // the original is held to what the reader asks of the receipt, as an original receipt is
  if (opts.requireStrict) strictChecks(p.issuer, bundle.treeHead, opts, add);
  if (p.token) {
    add("access token binds principal and agent", tokenBinds(p));
    add("access token valid at receipt time", accessTokenProblem(p.token, p.timestamp) === null);
    add("executed tool within token scope", tokenCovers(p.token, p.tool.name));
  } else {
    const del = p.delegation && verifyDelegation(p.delegation.envelope, opts.principalKeys);
    add("delegation signature (principal key)", !!del?.ok);
    if (del?.ok) {
      const d = del.delegation;
      add("delegation binds principal and agent", d.principal === p.principal.id && d.agent === p.agent.id && p.principal.provenance === "attested" && p.principal.keyid === del.keyid);
      add("delegation valid at receipt time", delegationValidAt(d, p.timestamp));
      add("executed tool within delegated scope", d.scopes.includes(p.tool.name));
    }
    buildChecks(p, true, del?.ok ? { build: del.delegation.build, delegated: del.chain.length > 1 } : null, opts, add);
  }
  const back = restorePaths(p, p.capture, undefined, opts.captureKey);
  add("captured commitments are well formed", back.problems.length === 0, back.problems[0]?.error);
  const missingArgs = back.missing.some((w) => under(w, ["request", "args"]));
  add("request args digest", st.subject[0]?.digest.sha256 === p.request.argsDigest && (missingArgs || digestOf(back.predicate.request.args, digestSaltFor(back, p.capture, ["request", "args"])) === p.request.argsDigest));
  // The call was forwarded, or may have been, so the precommit's approval must be valid, as for an ordinary receipt.
  // No receipt carries the approval here, so the approval must also bind this authorization's own call.
  if (p.approval) {
    const argsWithheld = (p.capture?.withheld ?? []).some((w) => under(w, ["request", "args"]));
    const envelope = (back.predicate.approval as { envelope?: unknown } | undefined)?.envelope;
    const envelopeWithheld = back.missing.some((w) => pathKey(w) === pathKey(["approval", "envelope"]));
    const { valid, sealed, signed } = precommitApproval(p.approval, envelope, envelopeWithheld, argsWithheld, p.timestamp, p.approval.checkedAt, opts, { principal: p.principal.id, agent: p.agent.id });
    add("authorization approval was valid", valid, sealed ? APPROVAL_SEALED_DETAIL : APPROVAL_VALID_DETAIL);
    if (p.approval.channel) {
      add(CHANNEL_BINDING_CHECK, true, CHANNEL_BINDING_DETAIL);
    } else if (p.approval.idp) {
      const { token } = idpApprovalToken(p.approval as IdpApproval, { principal: p.principal.id, agent: p.agent.id }, [p.approval.checkedAt], opts);
      if (token.ok) {
        const binding = missingArgs ? { name: "approval payload binding", ok: false, detail: "the arguments are withheld, so the action digest cannot be recomputed" } : idpBinding(p.approval as IdpApproval, token.claims, { principal: p.principal.id, agent: p.agent.id, tool: p.tool.name, args: back.predicate.request.args });
        add(binding.name, binding.ok, binding.detail);
      }
    } else if (signed?.ok) {
      if (missingArgs) {
        // the arguments stay committed, but the approval must still name this principal, agent, and tool, and be valid at the check
        const a = signed.approval;
        const at = Date.parse(p.approval.checkedAt);
        const binds = a.principal === p.principal.id && a.agent === p.agent.id && a.tool === p.tool.name && at >= Date.parse(a.issuedAt) && at < Date.parse(a.expiresAt);
        add("approval payload binding", binds, binds ? "principal, agent, and tool match; the arguments are withheld, so disclose them or give the capture key to recompute the rest" : "the approval names another principal, agent, or tool, or is not valid at the check time");
      } else {
        const binding = verifyApproval(envelope, opts.approvalKeys ?? [], { principal: p.principal.id ?? "", agent: p.agent.id, tool: p.tool.name, args: back.predicate.request.args, ...(p.approval.fields ? { fields: p.approval.fields } : {}) }, { at: p.approval.checkedAt, minApprovers: p.approval.requiredApprovers });
        add("approval payload binding", binding.ok, binding.ok ? "principal, agent, tool, full arguments, amount, currency, and beneficiary match" : binding.error);
      }
    }
  }
  attestedFactChecks(p, back, opts, add);
  attestedPolicyCheck(p, back, opts, add);
  const th = dsseVerify(bundle.treeHead, headKeys(opts));
  const sized = th.ok && isSize((th.payload as TreeHead | null)?.treeSize);
  add("tree head signature", sized && bundle.treeHead.payloadType === TREEHEAD_TYPE);
  if (th.ok && sized) {
    const head = th.payload as TreeHead;
    if (opts.logId !== undefined) add("tree head names the expected log", head.log === opts.logId);
    add("log inclusion proof", head.treeSize === bundle.inclusion.treeSize && verifyInclusion(leafHash(canonicalize(bundle.envelope)), bundle.inclusion, head.rootHash));
    if (opts.logFile) {
      try { add("log file root matches tree head", MerkleLog.rootFromFile(opts.logFile, head.treeSize) === head.rootHash); }
      catch { add("log file root matches tree head", false); }
    }
  }
  return { ok: checks.every((c) => c.ok), predicate: p, checks };
}
/** The parts of a statement a capture note may never name: what a verifier reads to run its checks. A note naming one, or a commitment sitting there, is not a private receipt but a broken one. */
const STRUCTURAL_TOP = new Set(["receiptId", "timestamp", "issuer", "principal", "agent", "delegation", "token", "tool", "authorization", "build", "capture"]);
// The approval record's envelope and reason are withheld under a private rule; its status, times, and signer ids are not.
const STRUCTURAL_IN: Record<string, Set<string>> = { approval: new Set(["status", "requiredApprovers", "checkedAt", "consumedAt", "approverKeyids", "fields", "channel", "provenance"]), request: new Set(["argsDigest", "provenance"]), execution: new Set(["status", "resultDigest", "provenance"]), policy: new Set(["decision", "reasons", "policyDigest", "enforced", "provenance"]), consumed: new Set(["provenance"]), session: new Set(["provenance"]), model: new Set(["provenance"]), operation: new Set(["idempotencyKey", "lookupDigest", "status", "budget", "originalReceiptId", "provenance"]), reconciliation: new Set(["original", "lookup"]), resultPolicy: new Set(["decision", "reasons", "policyDigest", "enforced", "provenance", "outcome"]) };
/** Why a capture note is malformed or names a structural part, or null. */
function noteProblem(note: unknown): string | null {
  if (!isObject(note) || (note.mode !== "digest" && note.mode !== "encrypted") || !Array.isArray(note.withheld)) return "the capture note is malformed";
  if (new Set(note.withheld.map((w) => JSON.stringify(w))).size !== note.withheld.length) return "the capture note names a path twice";
  for (const w of note.withheld) {
    if (!Array.isArray(w) || w.length === 0 || !w.every((s) => typeof s === "string" && s.length > 0)) return "the capture note names a malformed path";
    const path = w as string[];
    if (note.withheld.some((o) => Array.isArray(o) && o.length > path.length && path.every((s, i) => o[i] === s))) return "the capture note names a path inside another";
    const head = path[0]!;
    // a structural part, the object above it, or a path inside it; the Python verifier applies the same rule
    const named = STRUCTURAL_TOP.has(head) || (Object.hasOwn(STRUCTURAL_IN, head) && (path.length === 1 || STRUCTURAL_IN[head]!.has(path[1]!))) || head === "facts" && (path.length <= 2 || path[2] === "tool" || path[2] === "provenance") || (head === "execution" && path[1] === "upstream" && (path.length === 2 || path[2] === "provider")) || (head === "execution" && path[1] === "result" && path[2] === "isError") || (head === "resultPolicy" && path[1] === "redaction" && !(path[2] === "fields" && path.length >= 4));
    if (named) return `the capture note names a structural part: ${pathText(path)}`;
  }
  return null;
}
/** The paths a well-formed capture note names; a malformed note names none, as in the Python verifier. */
function notePaths(p: { capture?: unknown } | undefined): string[][] {
  const note = p?.capture;
  return note === undefined || noteProblem(note) !== null ? [] : (note as { withheld: string[][] }).withheld;
}
/**
 * A label stronger than its evidence, or null. A reader relies on the provenance column, and the issuer writes it. What
 * may be attested has a check of its own: the principal, the grant, a fact, and the policy decision. The agent is
 * attested by the grant. An execution that an upstream signed is labelled observed, and the report raises it when the
 * signature verifies. An SDK runs inside the agent's process, so everything it says is claimed.
 */
function labelProblem(p: Record<string, unknown>): string | null {
  const sdk = (isObject(p.issuer) ? p.issuer.kind : undefined) === "sdk";
  const facts = (f: unknown): [string, unknown][] => (isObject(f) ? Object.values(f).map((x) => ["fact", x]) : []);
  const parts: [string, unknown][] = [...Object.entries(p), ...facts(p.facts), ...facts(isObject(p.resultPolicy) ? p.resultPolicy.facts : undefined)];
  for (const [name, part] of parts) {
    const label = isObject(part) ? part.provenance : undefined;
    if (label === undefined) continue;
    if (label !== "attested" && label !== "observed" && label !== "claimed") return `${name} has a provenance that is not attested, observed, or claimed`;
    if (label === "attested" && !["principal", "delegation", "fact", "policy"].includes(name) && !(name === "agent" && p.delegation !== undefined)) return `${name} is labelled attested, and nothing in the receipt attests it`;
    if (label === "observed" && sdk) return `${name} is labelled observed, and an SDK only claims`;
  }
  return null;
}

/**
 * Why a statement cannot be verified at all, or null: the capture note is malformed, names a structural part, or a
 * structural part is not what every check assumes it to be. Checked once, before anything reads the statement, so that
 * a crafted note cannot hide the status, the tool, the decision, or the digests behind a commitment and still verify.
 */
export function structuralProblem(p: unknown): string | null {
  if (!isObject(p)) return "the predicate is not an object";
  if (p.capture !== undefined) {
    const problem = noteProblem(p.capture);
    if (problem) return problem;
  }
  if (typeof p.receiptId !== "string" || typeof p.timestamp !== "string") return "receiptId or timestamp is not a string";
  if (!isObject(p.issuer) || !isObject(p.principal) || !isObject(p.agent) || !isObject(p.session) || !isObject(p.model)) return "issuer, principal, agent, session, or model is not an object";
  if (p.principal.provenance === "attested" && typeof p.principal.keyid !== "string") return "an attested principal has no keyid";
  if (!isObject(p.tool) || typeof p.tool.name !== "string") return "tool.name is not a string";
  if (!isObject(p.request) || typeof p.request.argsDigest !== "string" || !isObject(p.request.args)) return "request.args or request.argsDigest is not what it should be";
  if (!isObject(p.execution) || typeof p.execution.status !== "string" || !["executed", "failed", "denied", "error", "withheld"].includes(p.execution.status)) return "execution.status is not a status";
  if (p.policy !== null && (!isObject(p.policy) || (p.policy.decision !== "allow" && p.policy.decision !== "deny") || !Array.isArray(p.policy.reasons) || typeof p.policy.policyDigest !== "string")) return "policy is neither null nor a decision";
  if (isObject(p.policy) && p.policy.errors !== undefined && !Array.isArray(p.policy.errors) && !isCommitment(p.policy.errors)) return "policy.errors is not a list";
  if (!isObject(p.facts) || Object.values(p.facts).some((f) => !isObject(f) || typeof f.tool !== "string")) return "facts is not a map of facts";
  if (p.consumed !== undefined && !isObject(p.consumed)) return "consumed is not an object";
  if (p.delegation !== undefined && (!isObject(p.delegation) || !isObject(p.delegation.envelope))) return "delegation is not a signed envelope";
  if (p.token !== undefined && !isTokenRecord(p.token)) return "token is not an access token record";
  if (p.token !== undefined && p.delegation !== undefined) return "a receipt carries a grant or an access token, not both";
  if (p.authorization !== undefined && (!isObject(p.authorization) || !isObject(p.authorization.envelope) || !isObject(p.authorization.treeHead) || !isObject(p.authorization.inclusion))) return "authorization is not a bundle";
  if (p.build !== undefined) {
    const b = p.build;
    const sha = (v: unknown) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
    if (!isObject(b) || (b.status !== "tested" && b.status !== "refused") || (b.digest !== undefined && !sha(b.digest)) || (b.reason !== undefined && typeof b.reason !== "string") || (b.result !== undefined && !isObject(b.result)) || !isApprovalTime(b.checkedAt) || b.provenance !== "observed") return "build is not a tested build record";
    if (b.status === "tested" && (b.digest === undefined || b.result === undefined)) return "a tested build has no digest and result";
  }
  if (p.approval !== undefined) {
    const a = p.approval;
    if (!isObject(a) || typeof a.status !== "string" || !["approved", "denied"].includes(a.status) || (a.requiredApprovers !== 1 && a.requiredApprovers !== 2) || !isApprovalTime(a.checkedAt) || !Array.isArray(a.approverKeyids) || !a.approverKeyids.every((k) => typeof k === "string") || a.provenance !== "observed") return "approval is not an approval record";
    if (a.consumedAt !== undefined && !isApprovalTime(a.consumedAt)) return "approval consumption time is not a timestamp";
    if (a.fields !== undefined && (!isObject(a.fields) || Object.entries(a.fields).some(([k, v]) => !["amount", "currency", "beneficiary"].includes(k) || typeof v !== "string" || !v.length))) return "approval field mapping is malformed";
    if (a.idp !== undefined) {
      const i = a.idp;
      const nonempty = (v: unknown) => typeof v === "string" && v.length > 0;
      if (!isObject(i) || i.attestedBy !== "idp-key" || !nonempty(i.issuer) || !nonempty(i.clientId) || !nonempty(i.approver) || (i.subject !== undefined && !nonempty(i.subject)) || (i.binding !== "authorization_details" && i.binding !== "binding_message") || !hex64(i.actionDigest) || (i.token !== undefined && typeof i.token !== "string")) return "approval idp is not an IdP approval record";
      if (a.envelope !== undefined) return "an approval the IdP attested carries no approval envelope";
    }
    if (a.channel !== undefined) {
      const c = a.channel;
      if (!isObject(c) || c.observedBy !== "gateway" || !["slack", "jira", "servicenow"].includes(c.via as string) || typeof c.ref !== "string" || !/^[A-Za-z0-9._/-]{1,200}$/.test(c.ref) ||
        !Array.isArray(c.answeredBy) || !c.answeredBy.every((x) => typeof x === "string" && /^[A-Za-z0-9:_-]{1,128}$/.test(x)) || new Set(c.answeredBy).size !== c.answeredBy.length ||
        !isApprovalTime(c.askedAt) || !isApprovalTime(c.expiresAt) || !(Date.parse(c.askedAt) < Date.parse(c.expiresAt))) return "approval channel is not a channel approval record";
      if (a.envelope !== undefined || a.idp !== undefined) return "an approval observed in a channel carries no approval envelope or IdP token";
    }
  }
  if (p.operation !== undefined) {
    const problem = operationProblem(p.operation);
    if (problem) return problem;
  }
  if (p.reconciliation !== undefined) {
    const r = p.reconciliation;
    if (!isObject(r) || !isObject(r.original) || !isObject(r.original.envelope) || !isObject(r.original.treeHead) || !isObject(r.original.inclusion) || !isObject(r.lookup)) return "reconciliation is not a lookup and an original bundle";
    const l = r.lookup;
    const statuses = (v: unknown) => Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === "string" && s.length > 0 && s.length <= 128);
    const path = (v: unknown) => typeof v === "string" && v.length > 0 && v.length <= 512 && v.split(".").every((s) => s.length > 0);
    if (typeof l.tool !== "string" || !l.tool.length || !isObject(l.args) || !path(l.statusPath) || !path(l.identityPath) || !statuses(l.confirmed) || !statuses(l.failed) || (l.confirmed as string[]).some((s) => (l.failed as string[]).includes(s))) return "reconciliation lookup is malformed or its terminal statuses overlap";
  }
  if (isObject(p.execution.upstream) && typeof p.execution.upstream.provider !== "undefined" && typeof p.execution.upstream.provider !== "string") return "execution.upstream.provider is not a string";
  if (p.resultPolicy !== undefined) {
    const r = p.resultPolicy;
    if (!isObject(r) || (r.decision !== "allow" && r.decision !== "deny") || !Array.isArray(r.reasons) || typeof r.policyDigest !== "string" || (r.enforced !== undefined && typeof r.enforced !== "boolean") || r.provenance !== "observed" || !["delivered", "withheld", "redacted"].includes(r.outcome as string)) return "resultPolicy is not a decision on the result";
    const x = r.redaction;
    if (x !== undefined && (!isObject(x) || !isObject(x.fields) || x.decision !== "allow" || !Array.isArray(x.reasons) || typeof x.policyDigest !== "string")) return "resultPolicy.redaction is not a redaction";
    if (r.facts !== undefined && !isCommitment(r.facts) && (!isObject(r.facts) || Object.values(r.facts).some((f) => !isObject(f) || typeof f.tool !== "string"))) return "resultPolicy.facts is not a map of facts";
    if (isCommitment(r.facts) && !((p.capture as { withheld?: string[][] } | undefined)?.withheld ?? []).some((w) => pathKey(w) === pathKey(["resultPolicy", "facts"]))) return "resultPolicy.facts is a commitment that the capture note does not name";
  }
  return labelProblem(p);
}

export function verifyBundle(bundle: ReceiptBundle, opts: VerifyOptions): VerifyResult {
  const checks: Check[] = [];
  const add = (name: string, ok: boolean, detail?: string) => {
    checks.push(detail === undefined ? { name, ok } : { name, ok, detail });
    return ok;
  };
  const done = (statement: ReceiptStatement | null): VerifyResult => ({ ok: checks.every((c) => c.ok), checks, statement });

  const sig = dsseVerify(bundle.envelope, opts.issuerKeys);
  if (!sig.ok) {
    add("receipt signature (issuer key)", false, sig.error);
    return done(null);
  }
  add("receipt signature (issuer key)", true, `keyid ${short(sig.keyid)}`);
  const st = sig.payload as ReceiptStatement;
  if (!add("receipt payload type", bundle.envelope.payloadType === RECEIPT_TYPE && st.predicateType === RECEIPT_PREDICATE_TYPE)) return done(null);
  const broken = structuralProblem(st.predicate);
  if (!add("structural parts in clear", !broken, broken ?? undefined)) return done(null);
  const p = st.predicate;

  add("issuer kind is known", p.issuer.kind === "gateway" || p.issuer.kind === "sdk" || p.issuer.kind === "door" || p.issuer.kind === "egress" || p.issuer.kind === "guardian", `${p.issuer.kind}${p.issuer.framework ? ` / ${p.issuer.framework}` : ""}`);
  add("issuer keyid matches signer", p.issuer.keyid === sig.keyid);
  if (opts.requireStrict) {
    strictChecks(p.issuer, bundle.treeHead, opts, add);
    // under strict mode every call is precommitted; a provider read the operator ran is a lookup, not a call
    const forwarded = p.execution.status === "executed" || p.execution.status === "failed" || p.execution.status === "error";
    add("strict: call precommitted before forwarding", !forwarded || !!p.reconciliation || !!p.authorization, forwarded && !p.reconciliation && !p.authorization ? `the call was ${p.execution.status} with no authorization committed first` : undefined);
  }
  if (p.operation) {
    add("operation observed by gateway", p.issuer.kind === "gateway" && p.operation.provenance === "observed");
    if (!p.reconciliation) {
      // A retry of an existing operation has a receipt of its own. It is withheld (never forwarded again) and names the original.
      const retry = p.operation.originalReceiptId !== p.receiptId;
      add("operation names this original receipt", !retry || p.execution.status === "withheld");
      const refused = p.execution.status === "withheld" || p.execution.status === "denied";
      add("operation awaits provider reconciliation", retry || ["submitted", "pending", "unknown"].includes(p.operation.status) || refused && p.operation.status === "failed");
      add("operation carries committed authorization", refused || !!p.authorization);
    }
  }

  if (p.issuer.kind === "gateway") {
    // a session opened with an access token has no grant: the token's checks below stand in for the delegation's
    if (!p.token) add("gateway receipt carries a delegation", p.delegation !== undefined);
    add("gateway receipt carries a policy decision", p.policy !== null);
  }
  // A door decides every arrival by policy; an arrival carries a grant only when it chose to present one.
  if (p.issuer.kind === "door") add("door receipt carries a policy decision", p.policy !== null);
  // In authz mode the door answers a proxy's check and relays nothing: the receipt is a decision, never a result.
  if (p.issuer.kind === "door" && p.issuer.framework === "authz") {
    const decided = p.execution.status === "withheld" || (p.execution.status === "denied" && p.policy?.decision === "deny");
    add("door authz decided, relayed nothing", decided, decided ? `${p.policy?.decision}; a decision for the proxy, which relays: the door saw neither the body nor the origin's answer` : `the receipt says ${p.execution.status} with a policy ${p.policy?.decision ?? "absent"}`);
  }
  // An egress witness saw a connection that went around the gateway: where it went and how much, never what was sent.
  // Its destination is its own observation; its agent is only as good as the proxy credential it checked.
  if (p.issuer.kind === "egress") {
    add("egress receipt carries a policy decision", p.policy !== null);
    const dest = Object.hasOwn(p.facts, "destination") ? p.facts.destination : undefined;
    const seen = dest?.value as { host?: unknown; port?: unknown } | undefined;
    const name = typeof seen?.host === "string" && typeof seen.port === "number" ? `${seen.host.includes(":") ? `[${seen.host}]` : seen.host}:${seen.port}` : undefined;
    add("egress destination observed", p.tool.provenance === "observed" && dest?.provenance === "observed" && name === p.tool.name, name === p.tool.name ? `${p.tool.name}; an observed bypass of the gateway, not a record of what was sent` : `the destination fact names ${name ?? "nothing"}, the receipt ${p.tool.name}`);
    const relayed = p.execution.status === "executed" || p.execution.status === "failed" || p.execution.status === "error";
    add("egress relayed only for a checked agent", !relayed || p.agent.provenance === "observed", p.agent.provenance === "observed" ? `${p.agent.id}, by the proxy credential the witness checked` : relayed ? `the connection was ${p.execution.status} for an agent the witness did not check` : "no agent was checked and nothing was relayed");
    add("egress open committed before relaying", !relayed || !!p.authorization, relayed ? (p.authorization ? "the connection was in the log before any byte moved" : `the connection was ${p.execution.status} with nothing committed first`) : "nothing was relayed");
    // An IP literal is the action itself: the peer must be that very address. A host name must have led to a public address.
    const host = typeof seen?.host === "string" ? seen.host : "";
    const literal = isAddressLiteral(host);
    const reached = p.execution.status === "executed" || p.execution.status === "failed";
    const peer = p.execution.status === "executed" || p.execution.status === "failed" ? (p.execution.result as { peer?: unknown } | null)?.peer : undefined;
    const peerOk = typeof peer === "string" && (literal ? sameAddress(peer, host) : !internalAddress(peer));
    add("egress peer matches the destination", !reached || peerOk, !reached ? "no connection was made" : literal ? `${host}, an address the policy named, reached ${typeof peer === "string" ? peer : "no recorded peer"}` : `${host} reached ${typeof peer === "string" ? peer : "no recorded peer"}${peerOk ? ", a public address" : ""}`);
  }

  // A Guardian decides and carries out nothing: an allow is withheld (nothing forwarded), a deny is denied.
  if (p.issuer.kind === "guardian") {
    add("guardian receipt carries a policy decision", !!p.policy && typeof p.policy === "object" && !Array.isArray(p.policy));
    const decided = p.execution.status === "denied" ? p.policy?.decision === "deny" : p.execution.status === "withheld" && p.policy?.decision === "allow";
    add("guardian decided, executed nothing", decided, decided ? `${p.policy?.decision}; the agent asked, reports the call itself, and is trusted to honor the answer` : `the receipt says ${p.execution.status} with a policy ${p.policy?.decision ?? "absent"}`);
  }

  if (p.delegation) {
    const del = verifyDelegation(p.delegation.envelope, opts.principalKeys);
    add("delegation signature (principal key)", del.ok, del.ok ? `signed by ${short(del.keyid)}` : del.error);
    // A chained grant: every link signed by the key its parent names, scopes and windows nested, one principal
    // throughout. The line appears only when the grant embeds a parent, and fails with the link that broke.
    const chained = delegationHasParent(p.delegation.envelope);
    if (chained) add("delegation chain to the principal", del.ok, del.ok ? `${describeChain(del.chain)} (${del.chain.length - 1} delegation(s))` : del.error);
    if (del.ok) {
      const d = del.delegation;
      const principalKeyid = p.principal.provenance === "attested" ? p.principal.keyid : null;
      add("delegation binds principal and agent", d.principal === p.principal.id && d.agent === p.agent.id && del.keyid === principalKeyid);
      const inScope = d.scopes.includes(p.tool.name);
      const executed = p.execution.status === "executed" || p.execution.status === "failed";
      // a call the gateway refused after the grant ran out is still a true record; only a forwarded call (executed,
      // failed, or error) has to sit inside the window
      const valid = delegationValidAt(d, p.timestamp);
      const forwarded = executed || p.execution.status === "error";
      add("delegation valid at receipt time", valid || !forwarded || !!p.reconciliation, valid ? `${d.issuedAt} .. ${d.expiresAt}` : p.reconciliation ? "operator reconciliation; the original authorization's grant window is checked separately" : `${d.issuedAt} .. ${d.expiresAt}; the call was ${p.execution.status}, so the grant ${forwarded ? "had to be" : "need not have been"} in force`);
      add("executed tool within delegated scope", !executed || inScope, inScope ? p.tool.name : `${p.tool.name} not in [${d.scopes.join(", ")}]`);
    }
    buildChecks(p, p.execution.status === "executed" || p.execution.status === "failed" || p.execution.status === "error", del.ok ? { build: del.delegation.build, delegated: del.chain.length > 1 } : null, opts, add);
  } else if (p.token) {
    const t = p.token;
    buildChecks(p, p.execution.status === "executed" || p.execution.status === "failed" || p.execution.status === "error", null, opts, add);
    const binds = tokenBinds(p);
    add("access token binds principal and agent", binds, binds ? `subject ${t.subject}, client ${t.clientId}, from ${t.issuer}: the ${p.issuer.kind} checked the authorisation server's signature (key ${short(t.keyid)}), and the receipt does not hold the token, so the check cannot be repeated` : "on a gateway or door receipt, the principal and the agent must be oauth: and the token's subject and client, observed");
    const executed = p.execution.status === "executed" || p.execution.status === "failed";
    const forwarded = executed || p.execution.status === "error";
    const valid = accessTokenProblem(t, p.timestamp) === null;
    const window = `${t.notBefore ?? "issued"} .. ${t.expiresAt}, ${t.clockSkewSeconds} s allowed for clock skew`;
    add("access token valid at receipt time", valid || !forwarded || !!p.reconciliation, valid ? window : p.reconciliation ? "operator reconciliation; the original authorization's token window is checked separately" : `${window}; the call was ${p.execution.status}, so the token ${forwarded ? "had to be" : "need not have been"} in force`);
    const inScope = tokenCovers(t, p.tool.name);
    add("executed tool within token scope", !executed || inScope, inScope ? scopeOf(p.tool.name, t.scopePrefix ?? "") : `${scopeOf(p.tool.name, t.scopePrefix ?? "")} not in [${t.scopes.join(", ")}]`);
  } else {
    add("principal is claimed, not attested", p.principal.provenance === "claimed", "no signed delegation in this receipt");
    buildChecks(p, p.execution.status === "executed" || p.execution.status === "failed" || p.execution.status === "error", null, opts, add);
  }

  // Private evidence: the signed capture note names every path whose value is withheld behind a commitment. Each path
  // is put back when the receipt carries the value, when it is disclosed, or when the capture key reveals it; a digest
  // over values that are all back is recomputed (with the salt the statement carries), and otherwise the check passes
  // as a commitment and says so. The note decides, never the shape of the data: a path it names must hold a
  // commitment, and commitment-shaped data it does not name is ordinary data, inside the digest.
  const subjectOk = st.subject[0]?.digest.sha256 === p.request.argsDigest;
  const note = p.capture;
  if (opts.disclosed && typeof opts.disclosed === "object" && "receiptId" in opts.disclosed && opts.disclosed.receiptId !== undefined) {
    add("disclosure names this receipt", opts.disclosed.receiptId === p.receiptId, opts.disclosed.receiptId === p.receiptId ? undefined : `the disclosure is for receipt ${String(opts.disclosed.receiptId)}`);
  }
  const back = restorePaths(p, note, opts.disclosed, opts.captureKey);
  const full = back.predicate;
  const committedNote = (paths: string[][]) => {
    const encrypted = paths.filter((w) => (getAt(p, w) as { $custody?: string } | undefined)?.$custody === "encrypted").length;
    return `committed, not recomputed: ${paths.length} value(s) withheld${encrypted ? ` (${encrypted} encrypted)` : ""}; ${encrypted ? "give the capture key or " : ""}disclose them to recompute`;
  };
  const claimed = new Set<string>();
  /** the state of the withheld paths under a prefix, and the paths it claims for its check line */
  const region = (prefix: string[]) => {
    const paths = (note?.withheld ?? []).filter((w) => under(w, prefix));
    for (const w of paths) claimed.add(pathKey(w));
    const problem = back.problems.find((x) => under(x.path, prefix))?.error ?? null;
    const missing = back.missing.filter((w) => under(w, prefix));
    const hows = [...new Set(paths.map((w) => back.restored.get(pathKey(w))).filter((h): h is How => !!h))];
    const how = hows.length === 2 ? "disclosed and decrypted" : hows[0];
    return { paths, problem, missing, how };
  };
  const args = region(["request", "args"]);
  if (args.problem) add("request args digest", false, args.problem);
  else if (args.missing.length) add("request args digest", subjectOk, committedNote(args.missing));
  else add("request args digest", digestOf(full.request.args, digestSaltFor(back, note, ["request", "args"])) === p.request.argsDigest && subjectOk, args.how ? `recomputed from ${args.how} values` : undefined);
  // An upstream error can follow a side effect too; every attempted forward must have consumed a valid approval.
  const forwarded = ["executed", "failed", "error"].includes(p.execution.status);
  if (p.approval) {
    const a = p.approval;
    const consumed = a.consumedAt !== undefined && Date.parse(a.consumedAt) >= Date.parse(a.checkedAt) && Date.parse(a.checkedAt) >= Date.parse(p.timestamp);
    // each approver key id counts once, as in the Python verifier; an IdP's token is signed by no approver key
    const distinct = Array.isArray(a.approverKeyids) && (a.channel ? a.approverKeyids.length === 0 && a.channel.answeredBy.length >= a.requiredApprovers : a.idp ? a.approverKeyids.length === 0 && typeof a.idp.token === "string" : new Set(a.approverKeyids).size === a.approverKeyids.length && a.approverKeyids.length >= a.requiredApprovers);
    add("approval consistent with execution", !forwarded || (a.status === "approved" && consumed && distinct), a.status === "denied" ? `approval refused: ${typeof a.reason === "string" ? a.reason : "not approved"}` : "single use is enforced by the gateway's persistent store; one receipt cannot prove absence of reuse elsewhere");
    // Only a forwarded call must rest on a valid approval. A refusal is an authentic record whatever its approval was:
    // missing, expired, forged, already used, or valid for a call that the policy or the grant then refused.
    if (forwarded && a.status === "approved" && a.channel) {
      const at = a.consumedAt ?? a.checkedAt;
      const c = a.channel;
      add(CHANNEL_ANSWER_CHECK, c.answeredBy.length >= a.requiredApprovers, c.answeredBy.length >= a.requiredApprovers ? channelAnswerDetail(c) : "fewer people answered than the approval requires");
      add(CHANNEL_BINDING_CHECK, true, CHANNEL_BINDING_DETAIL);
      add("approval valid at forward time", channelInWindow(c, [a.checkedAt, at]), `${c.askedAt} .. ${c.expiresAt}; checked at ${at}`);
    } else if (forwarded && a.status === "approved" && a.idp) {
      const at = a.consumedAt ?? a.checkedAt;
      const { token, signed, inWindow, detail } = idpApprovalToken(a as IdpApproval, { principal: p.principal.id, agent: p.agent.id }, [a.checkedAt, at], opts);
      add("approval signature (IdP key)", signed, detail);
      if (token.ok) {
        add("approval valid at forward time", inWindow, `${token.issuedAt} .. ${token.expiresAt}; checked at ${at}`);
        if (args.problem) add("approval payload binding", false, args.problem);
        else if (args.missing.length) add("approval payload binding", false, "the arguments are withheld, so the action digest cannot be recomputed");
        else {
          const binding = idpBinding(a as IdpApproval, token.claims, { principal: p.principal.id, agent: p.agent.id, tool: p.tool.name, args: full.request.args });
          add(binding.name, binding.ok, binding.detail);
        }
      }
    } else if (forwarded && a.status === "approved") {
      // The envelope is withheld under a private rule: it carries the action fields and a digest of the arguments.
      const sealed = region(["approval", "envelope"]);
      if (sealed.problem) add("approval signatures (human keys)", false, sealed.problem);
      // The issuer withholds the envelope only when it withholds the arguments. With the arguments in clear, a withheld
      // envelope would let an issuer skip the binding check, so it fails rather than passes as committed.
      else if (sealed.missing.length && !args.paths.length) add("approval signatures (human keys)", false, "the approval envelope is withheld but the arguments are in clear; the binding cannot be checked");
      else if (sealed.missing.length) add("approval signatures (human keys)", true, committedNote(sealed.missing));
      else {
        const envelope = (full.approval as { envelope?: unknown }).envelope;
        const signed = verifyApprovalStatement(envelope, opts.approvalKeys ?? [], a.requiredApprovers);
        const reported = signed.ok && new Set(a.approverKeyids).size >= a.requiredApprovers && a.approverKeyids.every((id) => signed.approverKeyids.includes(id));
        add("approval signatures (human keys)", signed.ok && reported, signed.ok ? `${signed.approverKeyids.length} distinct trusted signature(s)` : signed.error);
        if (signed.ok) {
          const at = a.consumedAt ?? a.checkedAt;
          const valid = [a.checkedAt, at].every((time) => Date.parse(time) >= Date.parse(signed.approval.issuedAt) && Date.parse(time) < Date.parse(signed.approval.expiresAt));
          add("approval valid at forward time", valid, `${signed.approval.issuedAt} .. ${signed.approval.expiresAt}; checked at ${at}`);
          if (args.problem) add("approval payload binding", false, args.problem);
          else if (args.missing.length) add("approval payload binding", true, committedNote(args.missing));
          else {
            const binding = verifyApproval(envelope, opts.approvalKeys ?? [], { principal: p.principal.id ?? "", agent: p.agent.id, tool: p.tool.name, args: full.request.args, ...(a.fields ? { fields: a.fields } : {}) }, { at, minApprovers: a.requiredApprovers });
            add("approval payload binding", binding.ok, binding.ok ? "principal, agent, tool, full arguments, amount, currency, and beneficiary match" : binding.error);
          }
        }
      }
    }
  }
  // a captured fact: its commitments are checked against a disclosure or the key; the policy decided on the real value
  for (const name of Object.keys(p.facts)) {
    for (const part of ["value", "args"] as const) {
      const r = region(["facts", name, part]);
      if (!r.paths.length) continue;
      if (r.problem) add(`fact ${name} ${part}`, false, r.problem);
      else add(`fact ${name} ${part}`, true, r.missing.length ? committedNote(r.missing) : `commitments hold against the ${r.how} value`);
    }
  }
  const executedOrFailed = p.execution.status === "executed" || p.execution.status === "failed";
  let result: { content: unknown; isError?: boolean } | null = null;
  if (executedOrFailed) {
    const r = region(["execution", "result"]);
    const ex = full.execution as { result: unknown; resultDigest: string };
    if (r.problem) add("execution result digest", false, r.problem);
    else if (r.missing.length) {
      add("execution result digest", true, committedNote(r.missing));
      // the upstream checks read the content, isError, and structuredContent, never _meta, which carries what the
      // upstream wrote and is withheld beside a result the rule leaves in clear: with only _meta withheld they still run
      if (r.missing.every((w) => pathKey(w) === pathKey(["execution", "result", "_meta"]))) result = ex.result as { content: unknown; isError?: boolean };
    } else {
      add("execution result digest", digestOf(ex.result, digestSaltFor(back, note, ["execution", "result"])) === ex.resultDigest, r.how ? `recomputed from ${r.how} values` : undefined);
      result = ex.result as { content: unknown; isError?: boolean };
    }
  }
  // every other withheld path gets its own line: a message, a denial reason, a provider's delivery body, a part added later
  for (const w of note?.withheld ?? []) {
    if (claimed.has(pathKey(w))) continue;
    const problem = back.problems.find((x) => pathKey(x.path) === pathKey(w))?.error;
    const how = back.restored.get(pathKey(w));
    add(`withheld ${pathText(w)}`, !problem, problem ?? (how ? `holds against the ${how} value` : committedNote([w])));
  }
  // A fact its source signed (the door's partner verdict): the issuer marks it attested after checking the signature
  // under its configured key, and the reader checks it again under the key it trusts for that source. The signature
  // binds this receipt and route, so a verdict moved from another arrival fails here. A decision an AuthZEN service
  // signed is checked the same way, under the key the reader trusts for that service.
  attestedFactChecks(p, back, opts, add);
  resultFactChecks(p, back, opts, add);
  attestedPolicyCheck(p, back, opts, add);
  const evidence = executedOrFailed && "upstream" in p.execution ? p.execution.upstream : undefined;
  if (executedOrFailed && evidence) {
    // The evidence as restored: the delivery body or the signed envelope may have been withheld with the result. A
    // check is skipped only for a part the signed note declares withheld and the verifier could not restore; a body
    // or an envelope that is simply not there, or commitment-shaped without the note saying so, fails the check.
    const restoredEvidence = (full.execution as { upstream?: { rawBody?: unknown; envelope?: unknown } }).upstream;
    const withheldStill = (path: string[]) => (note?.withheld ?? []).some((w) => pathKey(w) === pathKey(path)) && back.missing.some((w) => pathKey(w) === pathKey(path));
    if (isProviderAttestation(evidence)) {
      if (opts.providerSecrets) {
        const re = restoredEvidence as { rawBody?: unknown; signature?: unknown; bind?: unknown } | undefined;
        const parts = ["rawBody", "signature", "bind"] as const;
        if (!result || parts.some((f) => withheldStill(["execution", "upstream", f]))) add("upstream signature not checked", true, "the result, the delivery body, its signature, or its bind is withheld; disclose them or give the capture key to check the provider's delivery");
        else if (parts.some((f) => typeof re?.[f] !== "string")) add("upstream signature (provider secret)", false, "the receipt carries no delivery body, signature, or bind to check, and the capture note does not say they are withheld");
        else {
          const u = checkProvider({ ...evidence, rawBody: re!.rawBody as string, signature: re!.signature as string, bind: re!.bind as string }, opts.providerSecrets, { timestamp: p.timestamp, result });
          add("upstream signature (provider secret)", u.ok, u.ok ? u.keyid : u.error);
        }
      }
    } else if ((opts.upstreamKeys?.length ?? 0) > 0) {
      const env = restoredEvidence?.envelope as Envelope | undefined;
      const wellFormed = !!env && typeof env === "object" && typeof env.payload === "string" && Array.isArray(env.signatures);
      if (!result) add("upstream signature not checked", true, "the result is withheld; disclose it or give the capture key to check the upstream's signature against it");
      // the issuer withholds the envelope beside a result it leaves in clear only when the envelope is anything but the plain attestation for this call (a field, a claim, or an encoding the upstream added); a verifier given the upstream's key is then told, not waved past
      else if (withheldStill(["execution", "upstream", "envelope"])) add("upstream signature (upstream key)", false, "the result is in clear but the upstream's signature is withheld; disclose it or give the capture key to check it");
      else if (!wellFormed) add("upstream signature (upstream key)", false, "the receipt carries no upstream envelope to check, and the capture note does not say it is withheld");
      else {
        const u = checkUpstream(env, opts.upstreamKeys!, { receiptId: p.receiptId, tool: p.tool.name, contentDigest: contentDigest(result) });
        // the attestation covers content and isError only
        const unsigned = (result as { structuredContent?: unknown }).structuredContent !== undefined ? "; it does not cover structuredContent" : "";
        add("upstream signature (upstream key)", u.ok, u.ok ? `keyid ${short(u.keyid)}${unsigned}` : u.error);
      }
    }
  }
  if (p.policy) {
    // a deny that was not enforced (observe mode, enforced: false on the receipt) may sit beside an executed call; an enforced one never does
    const consistent = p.policy.decision === "allow" ? p.execution.status !== "denied" : p.policy.enforced === false ? p.execution.status !== "denied" : p.execution.status === "denied";
    add("policy decision consistent with execution", consistent, `${p.policy.decision}${p.policy.enforced === false ? " (observe mode, not enforced)" : ""} -> ${p.execution.status}`);
    // a withheld error list is a non-empty one: the issuer leaves an empty list in clear
    const errors = isCommitment(p.policy.errors) || (Array.isArray(p.policy.errors) && p.policy.errors.length > 0);
    add("no policy errors on an allow", !(p.policy.decision === "allow" && errors));
  }
  if (p.resultPolicy) {
    // A result is decided on only once the call ran. The agent got the result on an allow, or on a deny that observe
    // mode did not enforce; an enforced deny withheld it, or removed at least one field before the policy allowed the rest.
    const r = p.resultPolicy;
    const errors = isCommitment(r.errors) || (Array.isArray(r.errors) && r.errors.length > 0);
    const removed = r.redaction ? Object.keys(r.redaction.fields).length : 0;
    const consistent = executedOrFailed && (r.outcome === "delivered" ? !r.redaction && (r.decision === "allow" ? !errors : r.enforced === false) : r.decision === "deny" && r.enforced !== false && (r.outcome === "withheld" ? !r.redaction : removed > 0));
    add("result decision consistent with outcome", consistent, `${r.decision}${r.enforced === false ? " (observe mode, not enforced)" : ""} -> ${r.outcome}${removed ? ` without ${removed} field(s)` : ""}, ${p.execution.status}`);

    // What the agent did not get is a commitment the note names, never in clear: the result but for its error flag, what
    // the upstream wrote beside it but for the provider's name, the decision's error text, and each removed field.
    if (r.outcome === "withheld" || r.outcome === "redacted") {
      const named = new Set((note?.withheld ?? []).map(pathKey));
      const committed = (path: string[]) => named.has(pathKey(path)) && isCommitment(getAt(p, path));
      const res = (p.execution as { result?: unknown }).result;
      const upstream = (p.execution as { upstream?: unknown }).upstream;
      const inClear = [
        ...(committed(["execution", "result"]) ? [] : isObject(res) ? Object.entries(res).filter(([k, v]) => (k === "isError" ? typeof v !== "boolean" : !committed(["execution", "result", k]))).map(([k]) => `execution.result.${k}`) : ["execution.result"]),
        ...(isObject(upstream) ? Object.keys(upstream).filter((k) => k !== "provider" && !committed(["execution", "upstream", k])).map((k) => `execution.upstream.${k}`) : []),
        ...(Array.isArray(r.errors) && r.errors.length === 0 || committed(["resultPolicy", "errors"]) ? [] : ["resultPolicy.errors"]),
        ...(r.redaction ? Object.keys(r.redaction.fields).filter((f) => !committed(["resultPolicy", "redaction", "fields", f])).map((f) => `resultPolicy.redaction.fields.${f}`) : []),
        ...(r.facts !== undefined && !committed(["resultPolicy", "facts"]) ? ["resultPolicy.facts"] : []),
      ];
      add("result kept from the agent is withheld", inClear.length === 0, inClear.length ? `in clear: ${inClear.join(", ")}` : `the result${removed ? ` and ${removed} removed field(s)` : ""} committed`);
    }
  }

  if (p.reconciliation) {
    const r = p.reconciliation;
    // Refuse nesting before the recursive verifier is called; the original must be the first operation attempt.
    const osig = dsseVerify(r.original.envelope, opts.issuerKeys);
    const ost = osig.ok ? osig.payload as ReceiptStatement | AuthorizationStatement : null;
    const original = ost?.predicate;
    const eligible = isObject(original) && !("reconciliation" in original);
    let originalOk = false;
    if (eligible && ost) {
      try {
        const nested = ost.predicateType === RECEIPT_PREDICATE_TYPE
          ? verifyBundle(r.original, { ...opts, disclosed: undefined })
          : verifyOriginalAuthorization(r.original, opts);
        originalOk = nested.ok;
        for (const c of nested.checks) add(`reconciliation original ${c.name}`, c.ok, c.detail);
      } catch {
        add("reconciliation original bundle is well formed", false);
      }
    }
    add("reconciliation original evidence verifies", eligible && originalOk);
    const o = original?.operation;
    const op = p.operation;
    const linked = !!o && !!op && !operationProblem(o) && ["submitted", "pending", "unknown"].includes(o.status) && o.originalReceiptId === original!.receiptId && op.originalReceiptId === original!.receiptId && p.receiptId !== original!.receiptId && (op.id === undefined || o.id === undefined || op.id === o.id) && op.idempotencyKey === o.idempotencyKey && op.lookupDigest === o.lookupDigest && canonicalize(op.budget) === canonicalize(o.budget) && canonicalize(p.principal) === canonicalize(original!.principal) && canonicalize(p.agent) === canonicalize(original!.agent) && canonicalize(p.tool) === canonicalize(original!.tool) && canonicalize(p.delegation) === canonicalize(original!.delegation) && canonicalize(p.token) === canonicalize(original!.token) && p.issuer.keyid === original!.issuer.keyid && Date.parse(p.timestamp) >= Date.parse(original!.timestamp);
    add("reconciliation links the original operation", linked);
    add("reconciliation lookup matches authorization", !!o && digestOf(r.lookup) === o.lookupDigest);
    const lookupArgs = region(["request", "args"]);
    add("reconciliation lookup args match request", !lookupArgs.problem && (lookupArgs.missing.length > 0 || canonicalize(full.request.args) === canonicalize(r.lookup.args)), lookupArgs.missing.length > 0 ? "request arguments committed under the capture rule" : undefined);
    const before = r.original.inclusion.leafIndex < bundle.inclusion.leafIndex && r.original.inclusion.treeSize <= bundle.inclusion.treeSize;
    const oth = dsseVerify(r.original.treeHead, headKeys(opts));
    const cth = dsseVerify(bundle.treeHead, headKeys(opts));
    add("reconciliation logged after original", before && oth.ok && cth.ok && isObject(oth.payload) && isObject(cth.payload) && oth.payload.log === cth.payload.log);
    const terminal = op?.status === "confirmed" || op?.status === "failed";
    add("reconciliation records a terminal provider outcome", terminal && p.execution.status === "executed" && p.execution.provenance === "observed");
    const rr = region(["execution", "result"]);
    if (rr.problem) add("reconciliation provider status", false, rr.problem);
    else if (rr.missing.some((w) => pathKey(w) !== pathKey(["execution", "result", "_meta"]))) add("reconciliation provider status", true, "provider result withheld; disclose it or give the capture key to recompute the gateway-observed status");
    else {
      const ex = full.execution as { result?: unknown };
      const status = providerValue(ex.result, r.lookup.statusPath);
      const mapped = typeof status === "string" ? r.lookup.confirmed.includes(status) ? "confirmed" : r.lookup.failed.includes(status) ? "failed" : null : null;
      const identity = providerValue(ex.result, r.lookup.identityPath);
      add("reconciliation provider status", terminal && mapped === op?.status && identity === op?.idempotencyKey && !(isObject(ex.result) && ex.result.isError === true), "provider read observed by the gateway and bound to its idempotency key; no independent provider signature is implied");
    }
  }

  const logKeys = opts.logKeys ?? [];
  if (p.authorization) {
    // The gateway says it committed this call to the log before forwarding it. Check that the committed statement is
    // the issuer's, describes this very call, sits in the log, and sits there before the receipt does.
    const a = p.authorization;
    const asig = dsseVerify(a.envelope, opts.issuerKeys);
    const ast = asig.ok ? (asig.payload as AuthorizationStatement) : null;
    const typed = !!ast && a.envelope.payloadType === RECEIPT_TYPE && ast.predicateType === AUTHORIZATION_PREDICATE_TYPE;
    add("authorization signature (issuer key)", asig.ok && typed && asig.keyid === sig.keyid, asig.ok ? (typed ? `keyid ${short(asig.keyid)}` : "not an authorization statement") : asig.error);
    if (ast && typed) {
      const ap = ast.predicate;
      const same = ap.receiptId === p.receiptId && ap.tool.name === p.tool.name && ap.request.argsDigest === p.request.argsDigest && ap.agent.id === p.agent.id && ap.principal.id === p.principal.id && (ap.policy?.decision === "allow" || ap.policy?.decision === "deny" && ap.policy.enforced === false);
      add("authorization names this call", same, same ? `${ap.tool.name} for receipt ${short(ap.receiptId)}` : "committed for a different receipt, tool, arguments, agent, or decision");
      if (ap.build || p.build) add("authorization names this build", ap.build?.digest === p.build?.digest && (!forwarded || ap.build?.status === "tested"));
      if (ap.approval || p.approval) {
        const stable = (approval: typeof p.approval) => approval ? { envelope: approval.envelope, idp: approval.idp, channel: approval.channel, requiredApprovers: approval.requiredApprovers, fields: approval.fields } : null;
        const carries = canonicalize(stable(ap.approval)) === canonicalize(stable(p.approval));
        add("authorization carries this approval", carries, "approval envelope or IdP token, signer requirement, and argument mapping must match the precommit");
        // A refusal needs no human keys, so the precommit's approval is checked for a forwarded call only.
        if (forwarded) {
          const ac = ap.approval;
          // Under a private rule the precommit carries the receipt's commitment to the envelope: it is checked once restored.
          const envelope = ac && isCommitment(ac.envelope) && carries ? (full.approval as { envelope?: unknown } | undefined)?.envelope : ac?.envelope;
          // both read from the authorization's own note, as the Python verifier does; a malformed note names nothing
          const named = notePaths(ap);
          const envelopeWithheld = named.some((w) => pathKey(w) === pathKey(["approval", "envelope"]));
          const { valid, sealed } = precommitApproval(ac, envelope, envelopeWithheld, named.some((w) => under(w, ["request", "args"])), p.timestamp, p.approval?.checkedAt ?? "", opts, { principal: p.principal.id, agent: p.agent.id });
          add("authorization approval was valid", valid, sealed ? APPROVAL_SEALED_DETAIL : APPROVAL_VALID_DETAIL);
        }
      }
      if (p.operation || ap.operation) {
        const o = p.operation;
        const aop = ap.operation;
        add("authorization names this operation", !!o && !!aop && !operationProblem(aop) && aop.status === "submitted" && (aop.id === undefined || o.id === undefined || aop.id === o.id) && aop.idempotencyKey === o.idempotencyKey && aop.lookupDigest === o.lookupDigest && aop.originalReceiptId === o.originalReceiptId && canonicalize(aop.budget) === canonicalize(o.budget));
      }
      const ath = dsseVerify(a.treeHead, headKeys(opts));
      add("authorization tree head signature", ath.ok && a.treeHead.payloadType === TREEHEAD_TYPE, ath.ok ? `keyid ${short(ath.keyid)}` : ath.error);
      if (ath.ok) {
        const ahead = ath.payload as TreeHead;
        if (opts.logId !== undefined) add("authorization tree head names the expected log", ahead.log === opts.logId, ahead.log ? `log ${ahead.log}` : "tree head names no log");
        const included = ahead.treeSize === a.inclusion.treeSize && verifyInclusion(leafHash(canonicalize(a.envelope)), a.inclusion, ahead.rootHash);
        add("authorization log inclusion proof", included, `leaf ${a.inclusion.leafIndex} of ${a.inclusion.treeSize}`);
        const before = a.inclusion.leafIndex < bundle.inclusion.leafIndex && a.inclusion.treeSize <= bundle.inclusion.treeSize;
        add("authorization logged before execution", before, `authorization leaf ${a.inclusion.leafIndex}, receipt leaf ${bundle.inclusion.leafIndex}`);
        if (opts.logFile) {
          let root = "";
          try {
            // a tree size is a count: a value of another type has no root in the copy
            if (isSize(ahead.treeSize)) root = MerkleLog.rootFromFile(opts.logFile, ahead.treeSize);
          } catch {
            // the copy has no root at that size
          }
          add("authorization log file root matches tree head", !!root && root === ahead.rootHash, root ? `recomputed at tree size ${ahead.treeSize}` : "the log copy has no root at the authorization's tree size");
        }
      }
    }
  }
  const th = dsseVerify(bundle.treeHead, headKeys(opts));
  const byLog = th.ok && logKeys.some((k) => k.keyid === th.keyid);
  const sized = th.ok && isSize((th.payload as TreeHead | null)?.treeSize);
  add("tree head signature", sized && bundle.treeHead.payloadType === TREEHEAD_TYPE, !th.ok ? th.error : sized ? `${byLog ? "log key" : "issuer key"} ${short(th.keyid)}` : "the tree size is not a count");
  if (th.ok && sized) {
    const head = th.payload as TreeHead;
    if (opts.logId !== undefined) add("tree head names the expected log", head.log === opts.logId, head.log ? `log ${head.log}` : "tree head names no log");
    add("tree head matches inclusion proof size", head.treeSize === bundle.inclusion.treeSize);
    const included = verifyInclusion(leafHash(canonicalize(bundle.envelope)), bundle.inclusion, head.rootHash);
    add("log inclusion proof", included, `leaf ${bundle.inclusion.leafIndex} of ${bundle.inclusion.treeSize}, root ${short(head.rootHash)}`);
    if (opts.logFile) {
      let root = "";
      try {
        root = MerkleLog.rootFromFile(opts.logFile, head.treeSize);
      } catch (e) {
        add("log file root matches tree head", false, String(e instanceof Error ? e.message : e));
      }
      if (root) add("log file root matches tree head", root === head.rootHash, `recomputed ${short(root)}`);
    }
  }
  return done(st);
}

export interface AuditResult {
  ok: boolean;
  checks: Check[];
  older: TreeHead | null;
  newer: TreeHead | null;
}

/**
 * Does the newer tree head extend the older one? Both must be signed by a trusted log or issuer key, and the proof
 * must be the log's consistency proof between the two sizes. A pass means nothing in the older log was rewritten.
 */
export interface AuditOptions {
  /** with these, the newer head must also carry a signature by one of them: a witness that is not the log's operator */
  witnessKeys?: PublicKeyRef[];
}

export function auditExtends(older: Envelope, newer: Envelope, proof: string[], keys: PublicKeyRef[], logId?: string, opts: AuditOptions = {}): AuditResult {
  const checks: Check[] = [];
  const add = (name: string, ok: boolean, detail?: string) => {
    checks.push(detail === undefined ? { name, ok } : { name, ok, detail });
    return ok;
  };
  const decode = (label: string, env: Envelope): TreeHead | null => {
    const v = dsseVerify(env, keys);
    add(`${label} tree head signature`, v.ok && env.payloadType === TREEHEAD_TYPE, v.ok ? `keyid ${short(v.keyid)}` : v.error);
    return v.ok ? (v.payload as TreeHead) : null;
  };
  const a = decode("older", older);
  const b = decode("newer", newer);
  if (!a || !b) return { ok: false, checks, older: a, newer: b };
  if (logId !== undefined) add("both tree heads name the expected log", a.log === logId && b.log === logId, `expected ${logId}, got ${a.log ?? "none"} and ${b.log ?? "none"}`);
  else if (a.log !== b.log) add("both tree heads name the same log", false, `${a.log ?? "none"} and ${b.log ?? "none"}`);
  if (!add("older is not larger than newer", a.treeSize <= b.treeSize, `${a.treeSize} -> ${b.treeSize}`)) return { ok: false, checks, older: a, newer: b };
  const consistent = verifyConsistency(a.treeSize, a.rootHash, b.treeSize, b.rootHash, proof);
  add("newer log extends older log", consistent, consistent ? `${proof.length} proof hashes` : "history was rewritten, or the proof is for other tree heads");
  if (opts.witnessKeys && opts.witnessKeys.length > 0) {
    const by = dsseVerifiers(newer, opts.witnessKeys);
    add("newer tree head countersigned by a witness", by.length > 0, by.length ? `witness ${short(by[0]!)}` : "no witness signature on the newer head");
  }
  return { ok: checks.every((c) => c.ok), checks, older: a, newer: b };
}

/** What kind of evidence the issuer gives; a door answering a proxy's authz check gives a decision only. */
const issuerNote = (issuer: { kind: string; framework?: string }) => (issuer.kind === "door" && issuer.framework === "authz" ? ISSUER_NOTE["door/authz"]! : ISSUER_NOTE[issuer.kind] ?? "unknown issuer kind");

const ISSUER_NOTE: Record<string, string> = {
  gateway: "enforced outside the agent's process; the agent could neither skip nor forge this receipt",
  sdk: "self-reported by the agent's own process; tamper-evident after issue, but nothing here was enforced outside the agent",
  door: "enforced in front of the business's own HTTP surface; the arriving party could not forge this receipt and is attested only when it presented a grant, and a request that reached the origin some other way leaves no receipt",
  "door/authz": "decided by the door for a proxy in front of the business's own HTTP surface (nginx auth_request or Envoy ext_authz): the receipt records the decision, not the result, since the proxy relayed an allowed request and the door saw neither its body nor the origin's answer; the arriving party could not forge this receipt and is attested only when it presented a grant",
  guardian: "decided by an ACS Guardian outside the agent's process and signed with its own key, so the decision is attributable to it; the call is the agent's own report, and the agent could skip the Guardian or ignore its answer",
  egress: "observed by a forward proxy in the agent's network path, for a connection that went around the gateway: where it went and how much, never what was sent; the agent is known only by the proxy credential the witness checked, and a connection that skipped the proxy (no lockdown) leaves no receipt at all",
};

/** Human-readable report: checks, then every field with its provenance so the reader knows what was proven vs. claimed. */
export function formatReport(r: VerifyResult): string {
  const lines: string[] = [];
  for (const c of r.checks) lines.push(`${c.ok ? "PASS" : "FAIL"}  ${c.name}${c.detail ? `  (${c.detail})` : ""}`);
  lines.push("");
  lines.push(r.ok ? "RESULT: VERIFIED" : "RESULT: NOT VERIFIED");
  if (!r.statement) return lines.map(oneLine).join("\n");
  const p = r.statement.predicate;
  lines.push("");
  lines.push(`ISSUER: ${p.issuer.kind}${p.issuer.framework ? ` (${p.issuer.framework})` : ""}${p.issuer.strict ? ", strict mode" : ""}, ${issuerNote(p.issuer)}`);
  lines.push("");
  lines.push("field           provenance  value");
  const row = (f: string, prov: string, v: unknown) => lines.push(`${f.padEnd(15)} ${prov.padEnd(11)} ${typeof v === "string" ? v : JSON.stringify(v)}`);
  row("principal", p.principal.provenance, p.principal.id ?? "(none)");
  row("agent", p.agent.provenance, p.agent.id);
  const idText = (v: unknown) => (typeof v === "string" ? v : v === null || v === undefined ? "-" : "(withheld under the capture rule)");
  if (p.session.id || p.session.toolUseId) row("session", p.session.provenance, `${idText(p.session.id)} / ${idText(p.session.toolUseId)}`);
  row("model", p.model.provenance, p.model.id === null ? "(none supplied)" : idText(p.model.id));
  row("tool", p.tool.provenance, p.tool.name);
  row("args", p.request.provenance, p.request.args);
  for (const [k, f] of Object.entries(p.facts)) {
    if (f.provenance !== "attested") {
      row(`fact.${k}`, f.provenance, f.value);
      continue;
    }
    const signed = r.checks.find((c) => c.name === `fact ${k} signature (upstream key)`);
    row(`fact.${k}`, f.provenance, `${JSON.stringify(f.value)}${signed ? (signed.ok ? ` (signed by ${signed.detail})` : " (signature FAILED)") : " (signature not checked)"}`);
  }
  if (p.reconciliation) row("policy", "-", "(none evaluated: a provider read, not a call)");
  else if (p.policy) {
    const signed = p.policy.provenance === "attested" ? r.checks.find((c) => c.name === "policy signature (policy key)") : undefined;
    const note = p.policy.provenance !== "attested" ? "" : signed ? (signed.ok ? ` (signed by ${signed.detail})` : " (signature FAILED)") : " (signature not checked)";
    row("policy", p.policy.provenance, `${p.policy.decision}${p.policy.enforced === false ? " (observe mode, not enforced)" : ""} [${p.policy.reasons.join(",")}] policy ${short(p.policy.policyDigest)}${note}`);
  } else row("policy", "-", "(none evaluated)");
  if (p.consumed) row("consumed", p.consumed.provenance, !Array.isArray(p.consumed.factIds) ? "(withheld under the capture rule)" : p.consumed.factIds.length === 0 ? "(no facts shown before this call)" : p.consumed.factIds);
  if (p.authorization) {
    const committed = r.checks.filter((c) => c.name.startsWith("authorization ")).every((c) => c.ok);
    row("authorization", "observed", committed ? `committed to the log as leaf ${p.authorization.inclusion.leafIndex}, before the call was forwarded` : "carried, but its checks FAILED");
  } else if (p.execution.status === "withheld" && p.issuer.kind !== "guardian" && !(p.issuer.kind === "door" && p.issuer.framework === "authz")) row("authorization", "observed", "the log would not commit it; the call was not forwarded");
  if (p.approval) {
    const a = p.approval;
    // an approval through the IdP says whose key attests it, and what its token can show of the action
    const shown = a.idp ? r.checks.find((c) => c.name.startsWith("approval payload binding"))?.detail : undefined;
    const who = a.channel ? `${a.channel.answeredBy.length ? `answered in ${CHANNEL_NAMES[a.channel.via]} (${a.channel.ref}) by ${a.channel.answeredBy.join(", ")}` : `asked in ${CHANNEL_NAMES[a.channel.via]} (${a.channel.ref}); no answer by a listed approver is recorded`}, observed by the gateway only: no approver's or IdP's signature` : a.idp ? `through the IdP ${a.idp.issuer}, attested by the IdP's key, not the approver's own; ${a.idp.approver} was asked${shown ? `; ${shown}` : ""}` : `${a.requiredApprovers} approver(s) required`;
    row("approval", a.provenance, `${a.status}; ${who}${a.consumedAt ? `; consumed ${a.consumedAt}` : ""}${typeof a.reason === "string" ? `; ${a.reason}` : ""}`);
  }
  const upstreamCheck = r.checks.find((c) => c.name === "upstream signature (upstream key)" || c.name === "upstream signature (provider secret)");
  const hasUpstream = (p.execution.status === "executed" || p.execution.status === "failed") && !!p.execution.upstream;
  const byProvider = hasUpstream && isProviderAttestation((p.execution as { upstream?: unknown }).upstream);
  const attestedAs = upstreamCheck?.ok ? (byProvider ? "attested (shared secret)" : "attested") : p.execution.provenance;
  const note = !hasUpstream ? "" : upstreamCheck ? (upstreamCheck.ok ? ` (${byProvider ? upstreamCheck.detail : `signed by upstream ${upstreamCheck.detail}`})` : " (upstream signature FAILED)") : byProvider ? " (carries a provider delivery; pass the provider secret to check it)" : " (carries an upstream signature; pass --upstream-key to check it)";
  // a refusal says why, as the receipt records it; under a capture rule the reason is a commitment, and the report says so rather than printing it
  const reason = "reason" in p.execution ? p.execution.reason : undefined;
  const why = reason === undefined ? "" : typeof reason === "string" ? `: ${reason}` : ": (reason withheld under the capture rule)";
  row("execution", attestedAs, `${p.reconciliation ? "provider read, " : ""}${p.execution.status}${why}${note}`);
  if (p.resultPolicy) row("result policy", p.resultPolicy.provenance, `${p.resultPolicy.decision}${p.resultPolicy.enforced === false ? " (observe mode, not enforced)" : ""} [${p.resultPolicy.reasons.join(",")}] -> ${p.resultPolicy.outcome}${p.resultPolicy.redaction ? ` without ${Object.keys(p.resultPolicy.redaction.fields).join(", ")}` : ""}`);
  const resultFacts = p.resultPolicy?.facts;
  if (resultFacts !== undefined && isCommitment(resultFacts)) row("result facts", "-", "(withheld under the capture rule)");
  else if (resultFacts !== undefined) {
    for (const [k, f] of Object.entries(resultFacts)) {
      const signed = f.provenance === "attested" ? r.checks.find((c) => c.name === `result fact ${k} signature (upstream key)`) : undefined;
      const note = f.provenance !== "attested" ? "" : signed ? (signed.ok ? ` (signed by ${signed.detail})` : " (signature FAILED)") : " (signature not checked)";
      row(`result.${k}`, f.provenance, `${JSON.stringify(f.value)}${note}`);
    }
  }
  return lines.map(oneLine).join("\n");
}
