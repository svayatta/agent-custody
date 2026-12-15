// An OpenID AuthZEN service (Authorization API 1.0) that decides each call: PingOne Authorize, or any decision service
// behind an access evaluation endpoint. The gateway asks about the subject (the agent, with its principal), the action
// and the resource (the tool), and the context (the arguments, the facts it fetched, and the grant or the access token), and allows the call
// only on a well-formed answer whose decision is true: an error, a timeout, a redirect, or a malformed answer is a deny.
// The receipt records the endpoint, the sha256 of the request as sent, and the answer. A service that signs its answer
// in the upstream attestation format (upstream.ts), for the receipt the gateway names in X-Request-ID, makes the
// decision attested: with `keyFile`, only such an answer counts, and a reader holding the key checks it again. The
// request carries the call's arguments and the bearer token, so the endpoint must be https, or http on a loopback
// address, and a redirect is refused rather than followed.
import { OAUTH_ID_PREFIX } from "./access-token.ts";
import { isPlainEnvelope } from "./capture.ts";
import { canonicalize, digestOf, dsseSign, loadPublicKey, sha256Hex, type Envelope, type KeyPair, type PublicKeyRef } from "./crypto.ts";
import { opaUrlProblem } from "./opa-server.ts";
import type { PolicyDecision, PolicyRequest } from "./policy.ts";
import { checkUpstream, UPSTREAM_TYPE, type UpstreamAttestation } from "./upstream.ts";
import { readCapped } from "./web-bot-auth.ts";

export interface AuthzenConfig {
  /** the access evaluation endpoint, e.g. https://pdp.example.com/access/v1/evaluation */
  url: string;
  /** environment variable holding a bearer token for the service */
  tokenEnv?: string;
  /** milliseconds one decision may take, the answer included; past that the call is denied. Default 2000 */
  timeoutMs?: number;
  /** the service's Ed25519 public key file: only an answer it signed for this call counts, and the decision is attested */
  keyFile?: string;
}

/** An access evaluation request, as the gateway sends it. */
export interface AuthzenRequest {
  subject: { type: "agent"; id: string; properties: { principal: unknown } };
  action: { name: string };
  resource: { type: "tool"; id: string };
  context: Record<string, unknown>;
}

/** The service's answer as the receipt records it: every member it sent but `signature`. */
export type AuthzenAnswer = Record<string, unknown> & { decision: boolean; context?: Record<string, unknown> };

/** The exchange with the service, in the receipt's `policy.authzen`. */
export interface AuthzenEvidence {
  /** the endpoint asked */
  url: string;
  /** sha256 of the request body as sent, which is the canonical JSON of the request */
  requestDigest: string;
  /** present only for a well-formed answer the gateway accepted */
  answer?: AuthzenAnswer;
  /** the service's signature over the request digest and the answer, for this receipt and tool; present only when it verified under `keyFile` */
  attestation?: Envelope;
}

export interface AuthzenPolicy {
  /** the policy digest of every decision the service makes: the sha256 of the endpoint */
  digest: string;
  /** the decision for one call of receipt `receiptId`; anything but a well-formed answer (signed, with a key) is a deny */
  decide(req: PolicyRequest, receiptId: string): Promise<PolicyDecision>;
}

/** the reason of every decision the service answered */
export const AUTHZEN_REASON = "authzen";
const MAX_ANSWER_BYTES = 64 * 1024;
// The answer goes into the receipt, and canonical JSON is written recursively: 64 KiB of brackets would overflow the stack.
const MAX_ANSWER_DEPTH = 32;

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const depthOf = (value: unknown): number => {
  let max = 0;
  const stack: [unknown, number][] = [[value, 0]];
  while (stack.length) {
    const [v, d] = stack.pop()!;
    max = Math.max(max, d);
    if (v && typeof v === "object") for (const c of Object.values(v)) stack.push([c, d + 1]);
  }
  return max;
};

/** Why the gateway will not ask this endpoint, or null. The URL is written into every receipt and log line, so it may carry no credential. */
export function authzenUrlProblem(url: string): string | null {
  const u = new URL(url);
  if (u.username || u.password) return `${u.host}: the URL carries a user name or password; give a token with tokenEnv instead`;
  if (u.search) return `${u.origin}${u.pathname}: the URL carries a query string, and the URL is written into every receipt`;
  return opaUrlProblem(url);
}

export function authzenDigest(url: string): string {
  return sha256Hex(url);
}

/** The request for one agent's decision. The context is the one a Cedar or Rego policy reads. */
export function authzenRequest(req: PolicyRequest): AuthzenRequest {
  const grant = req.context.grant as { principal?: unknown } | undefined;
  const token = req.context.token as { subject?: unknown } | undefined;
  const principal = grant?.principal ?? (typeof token?.subject === "string" ? `${OAUTH_ID_PREFIX}${token.subject}` : null);
  return {
    subject: { type: "agent", id: req.agentId, properties: { principal } },
    action: { name: req.tool },
    resource: { type: "tool", id: req.tool },
    context: req.context,
  };
}

/** What a signed answer covers: the request it answers, by digest, and the answer, so an answer cannot be moved to another question. */
export function authzenContentDigest(requestDigest: string, answer: unknown): string {
  return digestOf({ request: requestDigest, answer });
}

/** For services and their adapters: the signature of an answer, for the receipt named in X-Request-ID and the tool in `action.name`. `requestDigest` is the sha256 of the request body as received. */
export function signAuthzenAnswer(answer: AuthzenAnswer, key: KeyPair, receiptId: string, tool: string, requestDigest: string): Envelope {
  const payload: UpstreamAttestation = { receiptId, tool, contentDigest: authzenContentDigest(requestDigest, answer) };
  return dsseSign(UPSTREAM_TYPE, payload, key);
}

/**
 * The answer as the receipt records it, or why it is not one: a JSON object whose `decision` is a boolean and whose
 * `context`, when present, is an object. With a key, its `signature` must verify under that key and be exactly the
 * plain attestation of this answer to this request, for this receipt and tool.
 */
export function checkAuthzenAnswer(body: unknown, key: PublicKeyRef | undefined, expected: { receiptId: string; tool: string; requestDigest: string }): { answer: AuthzenAnswer; attestation?: Envelope } | string {
  if (!isObject(body)) return "the answer is not a JSON object";
  if (depthOf(body) > MAX_ANSWER_DEPTH) return `the answer nests more than ${MAX_ANSWER_DEPTH} levels deep`;
  const { signature, ...answer } = body;
  if (typeof answer.decision !== "boolean") return "the answer's decision is not a boolean";
  if (answer.context !== undefined && !isObject(answer.context)) return "the answer's context is not an object";
  if (!key) return { answer: answer as AuthzenAnswer };
  if (signature === undefined) return "the answer is not signed, and authzen.keyFile requires a signature";
  const digest = authzenContentDigest(expected.requestDigest, answer);
  const signed = checkUpstream(signature as Envelope, [key], { receiptId: expected.receiptId, tool: expected.tool, contentDigest: digest });
  if (!signed.ok) return `the answer's signature does not hold: ${signed.error}`;
  if (!isPlainEnvelope(signature, expected.receiptId, expected.tool, digest)) return "the signature envelope carries more than the attestation of this answer";
  return { answer: answer as AuthzenAnswer, attestation: signature as Envelope };
}

export function createAuthzenPolicy(cfg: AuthzenConfig): AuthzenPolicy {
  const problem = authzenUrlProblem(cfg.url);
  if (problem) throw new Error(`authzen: ${problem}`);
  const token = cfg.tokenEnv ? process.env[cfg.tokenEnv] ?? (() => { throw new Error(`authzen: environment variable ${cfg.tokenEnv} is not set`); })() : undefined;
  const key = cfg.keyFile ? loadPublicKey(cfg.keyFile) : undefined;
  const { url } = cfg;
  const digest = authzenDigest(url);
  return {
    digest,
    async decide(req, receiptId) {
      const body = canonicalize(authzenRequest(req));
      const evidence: AuthzenEvidence = { url, requestDigest: sha256Hex(body) };
      const deny = (error: string): PolicyDecision => ({ decision: "deny", reasons: [], errors: [`authzen: ${error}`], policyDigest: digest, authzen: evidence });
      let raw: Buffer | null;
      try {
        const res = await fetch(url, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json", "x-request-id": receiptId, ...(token ? { authorization: `Bearer ${token}` } : {}) },
          body,
          redirect: "manual",
          signal: AbortSignal.timeout(cfg.timeoutMs ?? 2000),
        });
        if (res.status !== 200) {
          await res.body?.cancel().catch(() => undefined);
          return deny(res.status >= 300 && res.status < 400 ? `the service answered a redirect (${res.status}); the gateway does not follow it` : `the service answered ${res.status}`);
        }
        raw = await readCapped(res, MAX_ANSWER_BYTES);
      } catch (e) {
        return deny(`the service did not answer: ${e instanceof Error ? e.message : String(e)}`);
      }
      if (raw === null) return deny(`the answer is larger than ${MAX_ANSWER_BYTES} bytes`);
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw.toString("utf8"));
      } catch {
        return deny("the answer is not JSON");
      }
      const checked = checkAuthzenAnswer(parsed, key, { receiptId, tool: req.tool, requestDigest: evidence.requestDigest });
      if (typeof checked === "string") return deny(checked);
      return { decision: checked.answer.decision ? "allow" : "deny", reasons: [AUTHZEN_REASON], errors: [], policyDigest: digest, authzen: { ...evidence, ...checked } };
    },
  };
}
