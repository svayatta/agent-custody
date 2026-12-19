// The receipt: an in-toto Statement whose predicate records one tool call with per-field provenance.
import type { AuthzenEvidence } from "./authzen.ts";
import type { Envelope } from "./crypto.ts";
import type { CaptureNote, Commitment } from "./capture.ts";
import type { InclusionProof } from "./log.ts";
import type { PolicyDecision } from "./policy.ts";
import type { UpstreamEvidence } from "./upstream.ts";
import type { ApprovalRecord } from "./approval.ts";
import type { BuildEvidence } from "./build.ts";
import type { AccessTokenRecord } from "./access-token.ts";
import type { CredentialRecord } from "./token-exchange.ts";
export type { ApprovalRecord } from "./approval.ts";

export const RECEIPT_TYPE = "application/vnd.in-toto+json";
export const RECEIPT_PREDICATE_TYPE = "https://agent-custody.dev/receipt/v0.2";
/** The statement a gateway commits to the log before forwarding a consequential call; the receipt for that call embeds it. */
export const AUTHORIZATION_PREDICATE_TYPE = "https://agent-custody.dev/authorization/v0.1";
export const TREEHEAD_TYPE = "application/vnd.agent-custody.treehead+json";

/**
 * Provenance of a receipt field. This is the honest part of the design.
 *  - attested: signed by a key other than the issuer's (today: the principal's delegation key)
 *  - observed: the issuer obtained this deterministically, outside the agent's control (an out-of-process issuer only; an egress witness marks the agent observed when it checked the agent's proxy credential)
 *  - claimed:  originates from the agent, the model, or the agent's own process, with no independent check
 */
export type Provenance = "attested" | "observed" | "claimed";

/**
 * Who produced the receipt. This is the first thing a verifier should read.
 *  - gateway: an out-of-process enforcement point; the agent could neither skip nor forge it
 *  - sdk:     an interceptor inside the agent's own process; self-reported, tamper-evident after issue but not before
 *  - door:    an out-of-process enforcement point in front of a business's own HTTP surface; the arriving agent, caller,
 *             or browser could neither skip nor forge it, and has no grant unless it presented one
 *  - egress:  a forward proxy in a locked-down agent's network path, for connections that do not go to the gateway; it
 *             saw where traffic went and how much, never what was sent. Each receipt is an observed bypass of the gateway
 *  - guardian: an OWASP ACS Guardian outside the agent's process. The decision is its own and signed with its key; the
 *             call is the agent's report. The agent could skip asking or ignore the answer, so nothing here was enforced
 */
export type IssuerKind = "gateway" | "sdk" | "door" | "egress" | "guardian";

/** the facts the gateway's content checks set: the findings on a call's arguments, and on a tool's result */
export const ARGS_FINDINGS = "argsFindings";
export const RESULT_FINDINGS = "resultFindings";

export interface FactRecord {
  tool: string;
  args: Record<string, unknown>;
  /** the value as recorded; under a capture rule, commitments where fields were withheld (the receipt's `capture` note names them) */
  value: unknown;
  /** the digest of the lookup's full result; under a capture rule a commitment to that result (the receipt shows only the selected value, the rest is private), named in the `capture` note */
  resultDigest: string | Commitment;
  /** `attested` only when `attestation` carries its source's signature over `value` for this receipt and tool, checked by the issuer; a verifier checks it again under the source's key */
  provenance: "observed" | "attested";
  /** the source's attestation envelope (upstream.ts format, over the digest of `value`); the door's partner verdict carries one. Withheld unless it is exactly that plain attestation beside a value in clear */
  attestation?: Envelope | Commitment;
}

/** A gateway's durable financial operation identity; execution still describes only the tool/API call. */
export interface OperationEvidence {
  id: string;
  idempotencyKey: string;
  /** Commits the configured provider read and status mapping before the financial call is forwarded. */
  lookupDigest: string;
  status: "submitted" | "pending" | "confirmed" | "failed" | "unknown";
  /** Amounts stay in the original request, under its capture rule, rather than being copied into public metadata. */
  budget: { id: string; currency: string; period: string };
  originalReceiptId: string;
  provenance: "observed";
}

/**
 * The calls a gateway with `rateLimits` let past its limits in the last 10 seconds (`burst`), 60 seconds (`minute`),
 * and 24 hours (`day`, counted by the minute, so a call stays in it for at least 24 hours and less than 24 hours and a
 * minute), this call included: by the agent the principal's grant names (for a delegated grant, the first agent of the
 * chain), and to this tool by every agent. Counted in the gateway process's memory. A refused call is not counted: its
 * counts are the ones it would have made.
 */
export interface RateEvidence {
  agent: { burst: number; minute: number; day: number };
  tool: { burst: number; minute: number; day: number };
  provenance: "observed";
}

/** A later provider read, observed by the gateway, linked to the original signed, logged operation. */
export interface ReconciliationEvidence {
  original: ReceiptBundle | AuthorizationBundle;
  lookup: { tool: string; args: Record<string, unknown>; statusPath: string; identityPath: string; confirmed: string[]; failed: string[] };
}

export interface ReceiptPredicate {
  receiptId: string;
  timestamp: string;
  /** `strict` is the gateway's own statement that it ran in strict mode: every call precommitted to a remote, hash-only log, and no outbox */
  issuer: { kind: IssuerKind; keyid: string; version: string; framework?: string; strict?: boolean };
  /** `observed` only beside `token`: `oauth:` and the token's subject, whom the authorisation server's signature vouched for */
  principal: { id: string; keyid: string; provenance: "attested" } | { id: string; provenance: "observed" } | { id: string | null; provenance: "claimed" };
  agent: { id: string; provenance: Provenance };
  /** Present on gateway receipts of a grant. Absent when the issuer had no signed grant to check against. */
  delegation?: { envelope: Envelope; provenance: "attested" };
  /**
   * Present in place of `delegation` when the call's authority was an OAuth access token: what the issuer checked of it,
   * never the token. Observed, because the receipt does not hold the token, so a reader cannot check the authorisation
   * server's signature again. No principal key signed anything.
   */
  token?: AccessTokenRecord & { provenance: "observed" };
  /** The gateway's payload-bound human approval check, when this tool requires approval. */
  approval?: ApprovalRecord;
  /** Correlation ids from the host, when it supplied any. Never checked, always claimed. */
  session: { id: string | null; toolUseId: string | null; provenance: "claimed" };
  model: { id: string | null; provenance: "claimed" };
  /** upstream names which of several upstreams served the tool; absent when the gateway has one */
  tool: { name: string; provenance: Provenance; upstream?: string };
  /** `args` as the receipt carries them; `argsDigest` is over the whole call's arguments, salted from the field salts when any are withheld. Withheld fields hold commitments. */
  request: { args: Record<string, unknown>; argsDigest: string; provenance: "claimed" };
  facts: Record<string, FactRecord>;
  /**
   * Fact ids the agent had been shown, through this gateway, by the time of this call: every id an upstream declared
   * in its result _meta under "agent-custody/facts" on an earlier call in the session. Observed, because the gateway
   * saw those results itself. Absent on SDK receipts. This is what the agent relied on, as an upper bound.
   */
  consumed?: { factIds: string[] | Commitment; provenance: "observed" };
  /** Present on a gateway receipt when the config has `rateLimits`, for a call under a grant in force and in its scopes: the counts the policy saw as `context.rate`. */
  rate?: RateEvidence;
  /** Present on a gateway receipt for a tool in `testedBuilds.tools`: the build the grant names, and the evaluator's signed test result for it. */
  build?: BuildEvidence;
  /**
   * null when the issuer evaluated no policy. Under a capture rule a non-empty `errors` is a commitment: the evaluator's
   * messages can repeat a withheld value; so is `authzen`. `attested` only when the AuthZEN service signed its answer
   * for this receipt and tool, checked by the issuer; a verifier checks it again under the service's key.
   */
  policy: (Omit<PolicyDecision, "errors" | "authzen"> & { errors: string[] | Commitment; authzen?: AuthzenEvidence | Commitment; provenance: Provenance }) | null;
  /**
   * Present when the tool is one the gateway treats as consequential: the authorization statement it committed to the
   * log before forwarding the call, with that leaf's inclusion proof and tree head. A verifier checks that it names
   * this receipt, this tool, and these arguments, and that its leaf precedes the receipt's. Without it, evidence of a
   * side effect exists only after the side effect.
   */
  authorization?: AuthorizationBundle;
  /**
   * The upstreams that this call asked for a credential of the caller's for, in place of the gateway's own, one record
   * each, for a lookup or for the call: the caller's access token, exchanged for one whose audience is that upstream.
   * Recorded before the exchange, so a failed one is named too; the execution says whether anything was sent. Never the
   * credential. Observed: a reader cannot check what the authorisation server issued without the token.
   */
  credentials?: CredentialRecord[];
  operation?: OperationEvidence;
  /** The provider read's full result is execution.result and follows the ordinary result capture rule. */
  reconciliation?: ReconciliationEvidence;
  execution:
    | {
        status: "executed" | "failed";
        /** the result as the receipt carries it; `resultDigest` is over the whole result, salted from the field salts when any are withheld */
        result: unknown;
        resultDigest: string;
        provenance: Provenance;
        /** an upstream's own signature over what it returned, bound to this receipt and checked with the upstream's key; or a provider's delivery, checked with the provider's shared secret */
        upstream?: UpstreamEvidence;
      }
    | { status: "denied"; reason: string | Commitment; provenance: Provenance }
    | { status: "error"; error: string | Commitment; provenance: Provenance }
    /** the policy allowed the call but the gateway did not forward it, because the log would not commit the authorization first */
    | { status: "withheld"; reason: string | Commitment; provenance: Provenance };
  /**
   * The policy's second decision, on the result, for a tool the gateway config names in `resultPolicy`; beside an
   * executed or failed call only. `outcome` is what the agent got: the result, an error in its place, or the result
   * without the fields in `redaction`, after the policy allowed what was left. Every value the agent did not get is a
   * commitment in the receipt: the result, the removed fields, and the decision's errors.
   */
  resultPolicy?: Omit<PolicyDecision, "errors"> & {
    errors: string[] | Commitment;
    provenance: "observed";
    outcome: "delivered" | "withheld" | "redacted";
    redaction?: { fields: Record<string, unknown>; decision: "allow"; reasons: string[]; policyDigest: string };
    /** the inputs of the decision on the result that the call's own facts do not hold: the content checks' findings on the result (`resultFindings`). One commitment under a capture rule or when the result is kept from the agent */
    facts?: Record<string, FactRecord> | Commitment;
  };
  /**
   * Private evidence: present when a capture rule, or the decision on the result, withheld anything. Names every path
   * in this predicate that holds a commitment in place of its value, and the mode. A verifier trusts this note, not the
   * shape of the data.
   */
  capture?: CaptureNote;
}

/** What the gateway commits before a consequential call goes out: everything the receipt will say, except the outcome. */
export type AuthorizationPredicate = Pick<ReceiptPredicate, "receiptId" | "timestamp" | "issuer" | "principal" | "agent" | "delegation" | "token" | "approval" | "tool" | "request" | "facts" | "consumed" | "rate" | "build" | "policy" | "capture" | "operation">;

export interface AuthorizationStatement {
  _type: "https://in-toto.io/Statement/v1";
  subject: { name: string; digest: { sha256: string } }[];
  predicateType: typeof AUTHORIZATION_PREDICATE_TYPE;
  predicate: AuthorizationPredicate;
}

/** The committed authorization: the same three parts as a receipt bundle. Written to `receipts/<receiptId>.authorization.json` and embedded in the receipt. */
export interface AuthorizationBundle {
  envelope: Envelope; // signed AuthorizationStatement
  treeHead: Envelope;
  inclusion: InclusionProof;
}

export function buildAuthorizationStatement(p: AuthorizationPredicate): AuthorizationStatement {
  return {
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: `tool-call:${p.tool.name}:${p.receiptId}`, digest: { sha256: p.request.argsDigest } }],
    predicateType: AUTHORIZATION_PREDICATE_TYPE,
    predicate: p,
  };
}

export interface ReceiptStatement {
  _type: "https://in-toto.io/Statement/v1";
  subject: { name: string; digest: { sha256: string } }[];
  predicateType: typeof RECEIPT_PREDICATE_TYPE;
  predicate: ReceiptPredicate;
}

export interface TreeHead {
  treeSize: number;
  rootHash: string;
  timestamp: string;
  /** which log this head belongs to, when the log serves more than one; a verifier told which log to expect checks it */
  log?: string;
}

/** True for a size and a root as a tree head carries them: a count of leaves, and 32 bytes of lowercase hex. */
export const isSizeAndRoot = (treeSize: unknown, rootHash: unknown): boolean => Number.isSafeInteger(treeSize) && (treeSize as number) >= 0 && typeof rootHash === "string" && /^[0-9a-f]{64}$/.test(rootHash);

/**
 * A signed payload as a tree head, or null when it does not have the shape of one. A signature shows who signed a
 * payload, not what the payload holds: a size goes into file names and proofs, so it must be a count before it is used.
 */
export function treeHeadOf(payload: unknown): TreeHead | null {
  const h = payload as Partial<TreeHead> | null;
  return !!h && typeof h === "object" && isSizeAndRoot(h.treeSize, h.rootHash) && typeof h.timestamp === "string" && (h.log === undefined || typeof h.log === "string") ? (h as TreeHead) : null;
}

/** What gets written to disk and handed to a verifier. Self-contained apart from public keys. */
export interface ReceiptBundle {
  envelope: Envelope; // signed ReceiptStatement
  treeHead: Envelope; // signed TreeHead
  inclusion: InclusionProof;
}

export function buildStatement(p: ReceiptPredicate): ReceiptStatement {
  return {
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: `tool-call:${p.tool.name}:${p.receiptId}`, digest: { sha256: p.request.argsDigest } }],
    predicateType: RECEIPT_PREDICATE_TYPE,
    predicate: p,
  };
}
