// Human in the loop for signed approvals. A protected call that arrives without an approval leaves a request
// here; an approver reviews it and signs it with their own key (`agent-custody approvals approve`); the same call sent
// again picks the signed envelope up. The directory is untrusted storage: the gateway verifies every envelope it takes
// from it exactly as it verifies one an agent sends in `_meta`, so a write to it can do no more than an agent can.
// A request file is used only when its id and its digest are those of the call it holds, and an approver signs only
// the statement built from that call.
import { randomBytes, randomUUID, sign } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { APPROVAL_TYPE, approvalConsumed, approvalStatement, verifyApproval, verifyApprovalStatement, type Approval, type ApprovalBinding } from "./approval.ts";
import { canonicalize, digestOf, pae, sha256Hex, type Envelope, type KeyPair, type PublicKeyRef } from "./crypto.ts";

/** Where a refusal names the request it opened: `{ requestId, status }` in the result's `_meta`. */
export const APPROVAL_REQUEST_META_KEY = "agent-custody/approval-request";

const Nonempty = z.string().min(1);
const Timestamp = z.iso.datetime({ offset: true });
const RequestId = z.string().regex(/^[0-9a-f]{64}$/);
const RequestSchema = z.strictObject({
  version: z.literal("0.1"),
  requestId: RequestId,
  createdAt: Timestamp,
  binding: z.strictObject({
    principal: Nonempty,
    agent: Nonempty,
    tool: Nonempty,
    args: z.record(z.string(), z.unknown()),
    fields: z.strictObject({ amount: Nonempty.optional(), currency: Nonempty.optional(), beneficiary: Nonempty.optional() }).optional(),
  }),
  argsDigest: z.string().regex(/^[0-9a-f]{64}$/),
  requiredApprovers: z.union([z.literal(1), z.literal(2)]),
  /** the receipt of the refused call that opened the request */
  receiptId: Nonempty,
  status: z.enum(["pending", "approved", "denied"]),
  /** the approval signed so far: one signature while a two-person rule waits for the second */
  envelope: z.strictObject({ payloadType: Nonempty, payload: Nonempty, signatures: z.array(z.strictObject({ keyid: Nonempty, sig: Nonempty })).min(1) }).optional(),
  decidedAt: Timestamp.optional(),
  /** why an approver denied it */
  reason: z.string().max(1000).optional(),
  /** a fresh value for each asking in a channel: the round that a message names is derived from it, never the request id */
  nonce: z.string().regex(/^[0-9a-f]{64}$/).optional(),
});
export type ApprovalRequest = z.infer<typeof RequestSchema>;

/**
 * One request per exact call: the same principal, agent, tool, field mapping, and arguments always name the same request.
 * The id is the whole digest, because it is what joins the call an approver reads to the call they sign.
 */
export function approvalRequestId(binding: ApprovalBinding): string {
  const { principal, agent, tool } = binding;
  // one key order, so that a mapping read back from a file names the same request
  const fields = binding.fields ? { amount: binding.fields.amount, currency: binding.fields.currency, beneficiary: binding.fields.beneficiary } : null;
  return sha256Hex(JSON.stringify({ principal, agent, tool, fields, argsDigest: digestOf(binding.args) }));
}

/**
 * The tag of one asking of one request in a channel: a digest of the request id and the file's nonce. The request id is
 * an unsalted digest of the arguments, so no message carries it; the round names the asking and nothing else.
 */
export const channelRound = (requestId: string, nonce: string): string => sha256Hex(`${requestId}:${nonce}`);

/**
 * The status to show for a request answered in a channel. Its file stays pending after the call is forwarded, because only
 * the gateway's consumption record says the round was used; showing it as waiting would invite a Deny that blocks the next call.
 */
export const requestStatusShown = (usedDir: string, r: { status: string; requestId: string; nonce?: string }): string =>
  r.status === "pending" && r.nonce && approvalConsumed(usedDir, channelRound(r.requestId, r.nonce)) ? "used" : r.status;

const fileOf = (dir: string, requestId: string) => join(dir, `${RequestId.parse(requestId)}.json`);

/** The request, or undefined when there is none or the file is not a request: its id and its digest must be those of the call it holds. */
export function readApprovalRequest(dir: string, requestId: string): ApprovalRequest | undefined {
  let text: string;
  try {
    text = readFileSync(fileOf(dir, requestId), "utf8");
  } catch {
    return undefined;
  }
  try {
    const parsed = RequestSchema.safeParse(JSON.parse(text));
    if (!parsed.success || parsed.data.requestId !== requestId) return undefined;
    const binding = parsed.data.binding as ApprovalBinding;
    return approvalRequestId(binding) === requestId && digestOf(binding.args) === parsed.data.argsDigest ? parsed.data : undefined;
  } catch {
    return undefined;
  }
}

/** Every request in the directory, oldest first. Files that are not requests are skipped. */
export function listApprovalRequests(dir: string): ApprovalRequest[] {
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return [];
  }
  return names
    .filter((n) => /^[0-9a-f]{64}\.json$/.test(n))
    .map((n) => readApprovalRequest(dir, n.slice(0, 64)))
    .filter((r): r is ApprovalRequest => r !== undefined)
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
}

function write(dir: string, request: ApprovalRequest): ApprovalRequest {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = fileOf(dir, request.requestId);
  const tmp = `${file}.${randomUUID()}.tmp`;
  writeFileSync(tmp, JSON.stringify(request, null, 2) + "\n", { mode: 0o600 });
  renameSync(tmp, file);
  return request;
}

export type ApprovalPickup =
  | { envelope: Envelope; requestId: string }
  | { requestId: string; status: "pending" | "denied"; previous?: string; nonce?: string };

/**
 * The gateway's side, for a protected call that came without an approval. An approved request whose envelope `usable`
 * accepts, and that `usedDir` has not consumed, gives its envelope. A pending or denied request is reported as it is.
 * Anything else (no request, a file that is not one, an approval used or no longer accepted, a partial approval that
 * expired) opens a new pending request; `previous` says why the approval of the last one was not taken.
 */
export function pickupApproval(
  dir: string,
  usedDir: string,
  binding: ApprovalBinding,
  requiredApprovers: 1 | 2,
  receiptId: string,
  at: string,
  usable: (envelope: Envelope) => { ok: true } | { ok: false; error: string },
  options: { nonce?: boolean } = {},
): ApprovalPickup {
  const requestId = approvalRequestId(binding);
  const found = readApprovalRequest(dir, requestId);
  let previous: string | undefined;
  // a denial's reason is the file's free text: the gateway reports that the call was denied, not what the file says
  if (found?.status === "denied") return { requestId, status: "denied" };
  if (found && lapsed(found, at)) previous = "expired before every approver signed";
  else if (found?.status === "pending" && found.requiredApprovers === requiredApprovers) {
    // a request that is asked in a channel needs a nonce; one found without it gets one, and keeps every other field
    const nonce = options.nonce ? found.nonce ?? write(dir, { ...found, nonce: randomBytes(32).toString("hex") }).nonce : undefined;
    return { requestId, status: "pending", ...(nonce ? { nonce } : {}) };
  }
  if (found?.status === "approved" && found.envelope) {
    const env = found.envelope as Envelope;
    const id = approvalIdOf(env);
    const checked = usable(env);
    if (id && approvalConsumed(usedDir, id)) previous = "has been used";
    else if (!checked.ok) previous = `was not accepted: ${checked.error}`;
    else return { envelope: env, requestId };
  }
  const nonce = options.nonce ? randomBytes(32).toString("hex") : undefined;
  write(dir, { version: "0.1", requestId, createdAt: at, binding: structuredClone(binding), argsDigest: digestOf(binding.args), requiredApprovers, receiptId, status: "pending", ...(nonce ? { nonce } : {}) });
  return { requestId, status: "pending", ...(previous ? { previous } : {}), ...(nonce ? { nonce } : {}) };
}

export type ChannelPickup = { requestId: string; status: "denied" } | { requestId: string; status: "pending"; round: string; previous?: string };

/**
 * The gateway's side, for a call under a rule that is answered in a channel. No signature is evidence here, so an
 * approved file counts for nothing. A denied request is reported as it is. A pending request that has this call's
 * number of approvers and a nonce is taken as it is, unless `over` says that its round is over (it gives the reason);
 * anything else opens a new pending request with a new nonce, which is a new round.
 */
export function pickupChannelRound(
  dir: string,
  binding: ApprovalBinding,
  requiredApprovers: 1 | 2,
  receiptId: string,
  at: string,
  over: (round: string) => string | undefined,
): ChannelPickup {
  const requestId = approvalRequestId(binding);
  const found = readApprovalRequest(dir, requestId);
  if (found?.status === "denied") return { requestId, status: "denied" };
  let previous: string | undefined;
  if (found?.status === "pending" && found.requiredApprovers === requiredApprovers && found.nonce) {
    const round = channelRound(requestId, found.nonce);
    previous = over(round);
    if (previous === undefined) return { requestId, status: "pending", round };
  }
  const nonce = randomBytes(32).toString("hex");
  write(dir, { version: "0.1", requestId, createdAt: at, binding: structuredClone(binding), argsDigest: digestOf(binding.args), requiredApprovers, receiptId, status: "pending", nonce });
  return { requestId, status: "pending", round: channelRound(requestId, nonce), ...(previous ? { previous } : {}) };
}

function approvalIdOf(env: Envelope): string | undefined {
  try {
    const id = (JSON.parse(Buffer.from(env.payload, "base64").toString("utf8")) as { approvalId?: unknown }).approvalId;
    return typeof id === "string" ? id : undefined;
  } catch {
    return undefined;
  }
}

// A partial approval past its expiry can never be completed. The expiry is read without a signature check, because
// the only effect is that the envelope is dropped.
function lapsed(request: ApprovalRequest, at: string): boolean {
  const expiresAt = request.status === "pending" ? approvalRequestExpiresAt(request) : undefined;
  return expiresAt !== undefined && Date.parse(at) >= Date.parse(expiresAt);
}

function pending(dir: string, requestId: string, at: string): ApprovalRequest {
  const request = readApprovalRequest(dir, requestId);
  if (!request) {
    throw new Error(existsSync(fileOf(dir, requestId))
      ? `the file of approval request ${requestId} in ${dir} is not a request for the call that its id names; delete it, and the gateway opens the request again on the next call`
      : `no approval request ${requestId} in ${dir}`);
  }
  if (request.status !== "pending") throw new Error(`approval request ${requestId} is already ${request.status}`);
  if (!lapsed(request, at)) return request;
  const { envelope: _expired, ...open } = request;
  return open;
}

/** The bytes an approver signs: the statement of `binding`, with the id and the window of the approval it continues. */
function statementOf(binding: ApprovalBinding, of: { approvalId?: string; issuedAt: string; expiresAt: string }): string {
  return Buffer.from(canonicalize(approvalStatement({ ...binding, ...(of.approvalId ? { approvalId: of.approvalId } : {}), issuedAt: of.issuedAt, expiresAt: of.expiresAt }))).toString("base64");
}

/**
 * The approval a pending request already carries, or undefined when it carries none. The directory is untrusted, so the
 * envelope must pass the gateway's checks for this request's call, and its payload must be exactly the statement of
 * that call. Anything else throws.
 */
function carried(request: ApprovalRequest, trusted: PublicKeyRef[], checks: { at: string; minApprovers: 1; maxLifetimeSeconds?: number }): Approval | undefined {
  if (!request.envelope) return undefined;
  const { requestId } = request;
  const refuse = (why: string): never => {
    throw new Error(`approval request ${requestId} ${why}; delete it, and the gateway opens it again on the next call`);
  };
  if (request.requiredApprovers < 2) return refuse("needs one approver, yet carries a signature");
  const first = verifyApproval(request.envelope, trusted, request.binding as ApprovalBinding, checks);
  if (!first.ok) return refuse(`carries a signature that does not stand (${first.error})`);
  if (statementOf(request.binding as ApprovalBinding, first.approval) !== request.envelope.payload) return refuse("carries a signature that does not stand (its payload is not the statement of this call)");
  return first.approval;
}

/**
 * The approver's side: sign the request's exact call with `key`. The first signature sets the expiry (`expiresAt`); a
 * second approver countersigns the same payload, whose expiry was set by the first. The request is approved once it
 * carries `requiredApprovers` distinct keys. The key stays where this runs; only the signed envelope is written, and
 * only after the checks of `signApprovalRequest`.
 */
export function approveApprovalRequest(dir: string, requestId: string, key: KeyPair, opts: { expiresAt: string; trusted: PublicKeyRef[]; at?: string; maxLifetimeSeconds?: number }): ApprovalRequest {
  const at = opts.at ?? new Date().toISOString();
  const p = approvalRequestPayload(dir, requestId, { ...opts, at });
  const sig = sign(null, Buffer.from(p.pae, "base64"), key.privateKey).toString("base64");
  return signApprovalRequest(dir, requestId, { payload: p.payload, keyid: key.keyid, sig }, opts.trusted, { at, ...(opts.maxLifetimeSeconds !== undefined ? { maxLifetimeSeconds: opts.maxLifetimeSeconds } : {}) });
}

/** When the approval a request carries stops being valid, read from its signed payload. */
export function approvalRequestExpiresAt(request: ApprovalRequest): string | undefined {
  try {
    const expiresAt = (JSON.parse(Buffer.from(request.envelope?.payload ?? "", "base64").toString("utf8")) as { expiresAt?: unknown }).expiresAt;
    return typeof expiresAt === "string" ? expiresAt : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The key ids whose signatures stand on the approval a request carries: each verifies with a trusted key over the
 * statement of the request's call. The key ids in the file are the directory's word, and so is a partial approval
 * that expired.
 */
export function approvalRequestSigners(request: ApprovalRequest, trusted: PublicKeyRef[], at: string = new Date().toISOString()): string[] {
  try {
    const checked = request.envelope && !lapsed(request, at) ? verifyApprovalStatement(request.envelope, trusted) : undefined;
    return checked?.ok && statementOf(request.binding as ApprovalBinding, checked.approval) === request.envelope!.payload ? checked.approverKeyids : [];
  } catch {
    return [];
  }
}

function signed(dir: string, request: ApprovalRequest, envelope: Envelope, at: string): ApprovalRequest {
  const done = new Set(envelope.signatures.map((s) => s.keyid)).size >= request.requiredApprovers;
  return write(dir, { ...request, envelope, ...(done ? { status: "approved" as const, decidedAt: at } : {}) });
}

/**
 * What an approver signs for a pending request, when the signing happens elsewhere (the console signs in the browser):
 * the statement of the request's call, and the DSSE bytes a signature is made over. The statement is always built from
 * the request's call, never copied from the directory: it expires at `expiresAt`, or it repeats the id and the window
 * of the approval already signed once under a two-person rule, after that approval passes the checks of
 * `signApprovalRequest`. Nothing is written until `signApprovalRequest` gets a signature that verifies.
 */
export function approvalRequestPayload(dir: string, requestId: string, opts: { expiresAt: string; trusted: PublicKeyRef[]; at?: string; maxLifetimeSeconds?: number }): { payloadType: string; payload: string; pae: string; signedBy: string[] } {
  const at = opts.at ?? new Date().toISOString();
  const request = pending(dir, requestId, at);
  const first = carried(request, opts.trusted, { at, minApprovers: 1, ...(opts.maxLifetimeSeconds !== undefined ? { maxLifetimeSeconds: opts.maxLifetimeSeconds } : {}) });
  const payload = statementOf(request.binding as ApprovalBinding, first ?? { issuedAt: at, expiresAt: opts.expiresAt });
  return { payloadType: APPROVAL_TYPE, payload, pae: pae(APPROVAL_TYPE, Buffer.from(payload, "base64")).toString("base64"), signedBy: first ? approvalRequestSigners(request, opts.trusted, at) : [] };
}

/**
 * Add a signature. It is kept only if it verifies with a trusted key and its payload is the statement of this request's
 * exact call, inside the lifetime cap: the same checks the gateway makes. A countersignature is added only to an
 * envelope whose signature already passes them: the directory is untrusted, and a payload planted there must never get
 * a second signature for a call nobody reviewed. A partial approval that expired is dropped, and the signature is the
 * first of a new one.
 */
export function signApprovalRequest(dir: string, requestId: string, sig: { payload: string; keyid: string; sig: string }, trusted: PublicKeyRef[], opts: { at?: string; maxLifetimeSeconds?: number } = {}): ApprovalRequest {
  const at = opts.at ?? new Date().toISOString();
  const request = pending(dir, requestId, at);
  const checks = { at, minApprovers: 1 as const, ...(opts.maxLifetimeSeconds !== undefined ? { maxLifetimeSeconds: opts.maxLifetimeSeconds } : {}) };
  carried(request, trusted, checks);
  if (request.envelope && sig.payload !== request.envelope.payload) throw new Error(`approval request ${requestId} already carries a signed payload, and this signature is over another one`);
  if (request.envelope?.signatures.some((s) => s.keyid === sig.keyid)) throw new Error(`approval request ${requestId} is already signed with key ${sig.keyid}; a second approver must use a different key`);
  const one: Envelope = { payloadType: APPROVAL_TYPE, payload: sig.payload, signatures: [{ keyid: sig.keyid, sig: sig.sig }] };
  const checked = verifyApproval(one, trusted, request.binding as ApprovalBinding, checks);
  if (!checked.ok) throw new Error(`the signature was not accepted: ${checked.error}`);
  if (statementOf(request.binding as ApprovalBinding, checked.approval) !== sig.payload) throw new Error("the signature was not accepted: its payload is not the statement of this call");
  return signed(dir, request, request.envelope ? { ...(request.envelope as Envelope), signatures: [...request.envelope.signatures, one.signatures[0]!] } : one, at);
}

/** The approver's side: refuse the request. The gateway keeps refusing that exact call, and says so, until the request is deleted. */
export function denyApprovalRequest(dir: string, requestId: string, opts: { reason?: string; at?: string } = {}): ApprovalRequest {
  const at = opts.at ?? new Date().toISOString();
  const { envelope: _signedSoFar, ...rest } = pending(dir, requestId, at);
  return write(dir, { ...rest, status: "denied", decidedAt: at, ...(opts.reason ? { reason: opts.reason.slice(0, 1000) } : {}) });
}
