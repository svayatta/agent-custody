// Receipts for Amazon Bedrock AgentCore Gateway: one Lambda function that the gateway invokes at both of its
// interception points, for MCP targets. At REQUEST it checks the agent's grant, decides with the Cedar policy, commits
// a consequential call to the log, and answers a refused call itself, so the target never runs. At RESPONSE it records
// what the gateway answered and issues the receipt. The two invocations share only the bucket: the REQUEST leaves the
// decision there under a key that both compute from the request, and the RESPONSE takes it. AgentCore's own policy
// runs after the REQUEST interceptor, so a receipt records this interceptor's decision and never AgentCore's.
import { createPrivateKey, createPublicKey, randomUUID } from "node:crypto";
import { awsFromEnv, readSecret, s3Store, type S3Store } from "./aws.ts";
import { canonicalize, digestOf, dsseSign, dsseVerify, keyidOf, publicKeyFromPem, sha256Hex, type Envelope, type KeyPair, type PublicKeyRef } from "./crypto.ts";
import { delegationValidAt, grantChainDigests, verifyDelegation, type Delegation } from "./delegation.ts";
import { denies } from "./denies.ts";
import { DID_KEY_PREFIX } from "./did-key.ts";
import { GRANT_HEADER, parseGrantHeader } from "./grant-header.ts";
import type { Issuer } from "./issue.ts";
import { httpLog } from "./log-http.ts";
import { createObjectIssuer } from "./object-issuer.ts";
import { chainDecision, evaluate, policyDigest, type PolicyDecision } from "./policy.ts";
import type { ReceiptPredicate } from "./receipt.ts";
import { ReceiptPending, refusedLines, type FlushResult } from "./receipt-pending.ts";

export const AGENTCORE_VERSION = "0.1.0";
/** the receipt's `issuer.framework`; its kind is `gateway` */
export const AGENTCORE_FRAMEWORK = "agentcore-gateway";
// the gateway's own result keys
const RECEIPT_META_KEY = "agent-custody/receipt";
const LOG_PENDING_META_KEY = "agent-custody/log-pending";
/** every refusal of this interceptor is a JSON-RPC error with this code, and a message that starts `agent-custody: ` */
export const AGENTCORE_ERROR_CODE = -32000;
/** a forwarded call's decision, signed so that nothing but this interceptor's own REQUEST can put a decision in a receipt */
const PENDING_TYPE = "application/vnd.agent-custody.agentcore-pending+json";
/** a refusal of this interceptor, signed so that the RESPONSE can tell it from a target's answer of the same shape */
const REFUSAL_TYPE = "application/vnd.agent-custody.agentcore-refusal+json";
/** how long a forwarded call's decision stands, by default: far past the longest call, a Lambda target's 15 minutes */
export const PENDING_MAX_AGE_SECONDS = 3600;

/** The function's environment variables. Lambda sets the AWS ones. */
export interface AgentCoreEnv {
  [name: string]: string | undefined;
}

/** What the REQUEST leaves for the RESPONSE: the bucket's conditional write, read, and delete. */
export type PendingStore = Pick<S3Store, "create" | "get" | "delete">;

export interface AgentCoreIO {
  /** the issuer's signing key, which also signs a forwarded call's decision */
  key: KeyPair;
  issuer: Issuer;
  pending: PendingStore;
  /** the receipts' key prefix in the bucket */
  prefix: string;
  /** the Cedar policy text */
  policy: string;
  trustedPrincipalKeys: PublicKeyRef[];
  /** digests of revoked grants (`grantDigest`) */
  revokedGrants: ReadonlySet<string>;
  /** the tools committed to the log before they are forwarded, by their gateway names; `*` for every tool */
  precommit: ReadonlySet<string>;
  /** how long a forwarded call's decision stands: an older one is not used, and gives way to the same call made again */
  pendingMaxAgeMs: number;
}

const pemKeys = (text: string) => [...text.matchAll(/-----BEGIN PUBLIC KEY-----[\s\S]+?-----END PUBLIC KEY-----/g)].map((m) => publicKeyFromPem(m[0]));

const stringList = (env: AgentCoreEnv, name: string): string[] => {
  const text = env[name];
  if (!text) return [];
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new Error(`${name} is not JSON`);
  }
  if (!Array.isArray(v) || !v.every((s) => typeof s === "string")) throw new Error(`${name} must be a JSON array of strings`);
  return v as string[];
};

/**
 * Builds the interceptor's I/O from the function's environment. The signing key, and the log token when there is one,
 * are read from Secrets Manager; receipts go to the S3 bucket and to the log over HTTP, whose keys are pinned. Throws,
 * naming the variable, when the environment is incomplete.
 */
export async function agentCoreIO(env: AgentCoreEnv, f: typeof fetch = fetch): Promise<AgentCoreIO> {
  const need = (name: string) => {
    const v = env[name];
    if (!v) throw new Error(`${name} is not set`);
    return v;
  };
  const aws = { ...awsFromEnv(env), fetch: f };
  const bucket = need("RECEIPTS_BUCKET");
  if (bucket.includes(".")) throw new Error(`RECEIPTS_BUCKET may not contain a dot: the bucket is reached as <bucket>.s3.<region>.amazonaws.com, and S3's certificate covers one label there`);
  const prefix = env.RECEIPTS_PREFIX ?? "";
  if (prefix.split("/").some((segment) => segment === "." || segment === "..")) throw new Error("RECEIPTS_PREFIX may not have a . or .. segment");
  const maxAge = env.PENDING_MAX_AGE_SECONDS ?? String(PENDING_MAX_AGE_SECONDS);
  if (!/^[1-9][0-9]{0,6}$/.test(maxAge)) throw new Error("PENDING_MAX_AGE_SECONDS must be a whole number of seconds, above 0");
  const policy = need("POLICY");
  const trustedPrincipalKeys = pemKeys(need("TRUSTED_PRINCIPAL_KEYS"));
  if (!trustedPrincipalKeys.length) throw new Error("TRUSTED_PRINCIPAL_KEYS holds no public key");
  const logKeys = pemKeys(need("LOG_KEYS"));
  if (!logKeys.length) throw new Error("LOG_KEYS holds no public key");
  const revokedGrants = new Set(stringList(env, "REVOKED_GRANTS"));
  const precommit = new Set(stringList(env, "PRECOMMIT"));
  const [keyPem, token] = await Promise.all([readSecret(need("KEY_SECRET_ID"), aws), env.LOG_TOKEN_SECRET_ID ? readSecret(env.LOG_TOKEN_SECRET_ID, aws) : undefined]);
  const privateKey = createPrivateKey(keyPem);
  if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("the key in KEY_SECRET_ID is not an Ed25519 private key");
  const publicKey = createPublicKey(privateKey);
  const key: KeyPair = { privateKey, publicKey, keyid: keyidOf(publicKey) };
  const sink = httpLog(need("LOG_URL"), { keys: logKeys, fetch: f, ...(token ? { token } : {}), ...(env.LOG_ID ? { logId: env.LOG_ID } : {}), ...(env.LOG_HASH_ONLY === "true" ? { hashOnly: true } : {}) });
  const store = s3Store(bucket, aws);
  return { key, issuer: createObjectIssuer(key, store, sink, { prefix }), pending: store, prefix, policy, trustedPrincipalKeys, revokedGrants, precommit, pendingMaxAgeMs: Number(maxAge) * 1000 };
}

type Json = Record<string, unknown>;
/** a receipt but for its outcome: what the REQUEST leaves in the bucket for a forwarded call */
type Decided = Omit<ReceiptPredicate, "execution">;
const isObject = (v: unknown): v is Json => !!v && typeof v === "object" && !Array.isArray(v);
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

interface McpPayload {
  rawGatewayRequest?: { body?: unknown } | null;
  gatewayRequest?: { headers?: unknown; body?: unknown } | null;
  gatewayResponse?: { statusCode?: unknown; headers?: unknown; body?: unknown } | null;
}

/** What the function returns to the gateway. */
export interface InterceptorOutput {
  interceptorOutputVersion: "1.0";
  mcp: { transformedGatewayRequest?: { body: unknown }; transformedGatewayResponse?: { statusCode: number; headers?: unknown; body: unknown } };
}

const forward = (body: unknown): InterceptorOutput => ({ interceptorOutputVersion: "1.0", mcp: { transformedGatewayRequest: { body } } });
const respond = (statusCode: number, headers: unknown, body: unknown): InterceptorOutput => ({ interceptorOutputVersion: "1.0", mcp: { transformedGatewayResponse: { statusCode, ...(isObject(headers) ? { headers } : {}), body } } });
const rpcError = (id: unknown, text: string, data?: Json) => ({ jsonrpc: "2.0", id: id ?? null, error: { code: AGENTCORE_ERROR_CODE, message: `agent-custody: ${text}`, ...(data ? { data } : {}) } });
/** a refusal answered at REQUEST: the gateway sends it to the caller, and the target never runs */
const refusal = (id: unknown, text: string, data?: Json) => respond(200, undefined, rpcError(id, text, data));
const isToolCall = (body: unknown): body is Json => isObject(body) && body.method === "tools/call";
const headersOf = (mcp: McpPayload): Record<string, string> => {
  const given = mcp.gatewayRequest?.headers;
  return Object.fromEntries(Object.entries(isObject(given) ? given : {}).filter(([, v]) => typeof v === "string").map(([k, v]) => [k.toLowerCase(), v as string]));
};

/** A request's grant, verified, and what stands against it at a given time: revocation, or its window. */
interface Grant {
  envelope: Envelope;
  delegation: Delegation;
  keyid: string;
  chainAgents: string[];
  problem: (at: string) => string | null;
}

/** The grant that the request presents, verified under the trusted principal keys; the reason, when no grant verifies. */
function grantOf(io: AgentCoreIO, headers: Record<string, string>): Grant | string {
  const envelope = parseGrantHeader({ headers });
  if (!envelope) return `a grant is required: send the delegation envelope as base64url in ${GRANT_HEADER}, and set passRequestHeaders on the interceptor`;
  const grant = verifyDelegation(envelope, io.trustedPrincipalKeys);
  if (!grant.ok) return `delegation grant rejected: ${grant.error}`;
  const delegation = grant.delegation;
  const chainAgents = grant.chain.map((d) => d.agent);
  // A did:key names a key, and over this transport no caller shows that it holds one.
  if (chainAgents.length > 1 && delegation.agent.startsWith(DID_KEY_PREFIX)) return "delegation grant rejected: the grant is delegated and names its agent by a did:key, and the interceptor cannot check that the caller holds that key";
  const chainDigests = grantChainDigests(envelope);
  const problem = (at: string) => (chainDigests.some((d) => io.revokedGrants.has(d)) ? "has been revoked" : delegationValidAt(delegation, at) ? null : Date.parse(at) < Date.parse(delegation.issuedAt) ? "is not yet valid" : "has expired");
  return { envelope, delegation, keyid: grant.keyid, chainAgents, problem };
}

/**
 * The interceptor over its I/O, which `load` gives it on each event that needs it. A `tools/call` is decided at
 * REQUEST and recorded at RESPONSE, and a `tools/list` passes only under a grant that verifies; every other method
 * passes both points unchanged. Whatever fails, a call is forwarded only after its decision is in the bucket, and an
 * answer reaches the agent only with its receipt issued.
 */
export function createAgentCoreInterceptor(load: () => Promise<AgentCoreIO>): (event: unknown) => Promise<InterceptorOutput> {
  /**
   * The bucket key of a forwarded call's decision: named by what both points see of the request, which is the grant as
   * presented, the MCP session, and the body as the caller sent it.
   */
  const pendingKey = (io: AgentCoreIO, mcp: McpPayload) => {
    const h = headersOf(mcp);
    const raw = typeof mcp.rawGatewayRequest?.body === "string" ? mcp.rawGatewayRequest.body : canonicalize(mcp.gatewayRequest?.body ?? null);
    return `${io.prefix}pending/${sha256Hex(canonicalize([h[GRANT_HEADER] ?? null, h["mcp-session-id"] ?? null, raw]))}.json`;
  };

  /** A refusal of a `tools/call`, signed over the call's key, its JSON-RPC id, and the message, for the RESPONSE to know. */
  const signedRefusal = (io: AgentCoreIO, key: string, id: unknown, text: string, receipt?: string): InterceptorOutput => {
    const message = `agent-custody: ${text}`;
    const signature = dsseSign(REFUSAL_TYPE, { key, id: id ?? null, message }, io.key).signatures[0]!.sig;
    return refusal(id, text, { ...(receipt ? { receipt } : {}), signature });
  };
  /** Whether an answer is a refusal that this interceptor signed for this call. A target's answer of the same shape is not. */
  const isOwnRefusal = (io: AgentCoreIO, key: string, id: unknown, answer: unknown): boolean => {
    if (!isObject(answer) || !isObject(answer.error) || !isObject(answer.error.data)) return false;
    const message = answer.error.message;
    const signature = answer.error.data.signature;
    if (typeof message !== "string" || typeof signature !== "string") return false;
    const payload = Buffer.from(canonicalize({ key, id: id ?? null, message })).toString("base64");
    return dsseVerify({ payloadType: REFUSAL_TYPE, payload, signatures: [{ keyid: io.key.keyid, sig: signature }] }, [io.key]).ok;
  };

  /** The decision in the bucket under `key`, when this interceptor signed it for that key; null for anything else. */
  const decisionIn = (io: AgentCoreIO, key: string, text: string): Decided | null => {
    let signed: unknown;
    try {
      signed = JSON.parse(text);
    } catch {
      return null;
    }
    if (!isObject(signed)) return null;
    const checked = dsseVerify(signed as unknown as Envelope, [io.key]);
    const record = checked.ok && signed.payloadType === PENDING_TYPE ? (checked.payload as { key?: unknown; predicate: Decided }) : null;
    return record?.key === key ? record.predicate : null;
  };
  const standing = (io: AgentCoreIO, decided: Decided) => Date.now() - Date.parse(decided.timestamp) <= io.pendingMaxAgeMs;
  /** What holds a call's key in the bucket: nothing, a decision past its time, or anything else, which stands. */
  const holder = async (io: AgentCoreIO, key: string): Promise<"none" | "stale" | "live"> => {
    const text = await io.pending.get(key);
    if (text === null) return "none";
    const decided = decisionIn(io, key, text);
    return decided && !standing(io, decided) ? "stale" : "live";
  };
  /** Writes a call's decision under its key where none stands. A decision past its time gives way, and the write is tried once more. */
  const claim = async (io: AgentCoreIO, key: string, text: string): Promise<boolean> => {
    if (await io.pending.create(key, text)) return true;
    const held = await holder(io, key);
    if (held === "live") return false;
    if (held === "stale") await io.pending.delete(key);
    return io.pending.create(key, text);
  };

  /** Issues the receipt; a log that does not take it leaves it in the bucket's outbox, and `logPending` says so. */
  const issue = async (io: AgentCoreIO, predicate: ReceiptPredicate): Promise<{ logPending: boolean }> => {
    try {
      await io.issuer.issue(predicate, undefined, undefined, { deferLog: true });
      return { logPending: false };
    } catch (e) {
      if (!(e instanceof ReceiptPending)) throw e;
      console.error(`agent-custody agentcore: ${e.message}`);
      return { logPending: true };
    }
  };

  /** Receipts a call that is not forwarded and answers it with a JSON-RPC error. Without a receipt it is refused all the same. */
  const refuse = async (io: AgentCoreIO, key: string, id: unknown, predicate: ReceiptPredicate, text: string): Promise<InterceptorOutput> => {
    try {
      await issue(io, predicate);
      return signedRefusal(io, key, id, `${text} (receipt ${predicate.receiptId})`, predicate.receiptId);
    } catch (e) {
      console.error(`agent-custody agentcore: no receipt: ${message(e)}`);
      return signedRefusal(io, key, id, `${text} (no receipt: the receipt could not be recorded)`);
    }
  };

  async function onRequest(mcp: McpPayload, body: Json): Promise<InterceptorOutput> {
    const id = body.id;
    const io = await load();
    const key = pendingKey(io, mcp);
    const params = isObject(body.params) ? body.params : {};
    const tool = params.name;
    const args = params.arguments ?? {};
    if (typeof tool !== "string" || !tool || !isObject(args)) return signedRefusal(io, key, id, "tools/call needs a tool name and an object of arguments; the call was not forwarded");
    const headers = headersOf(mcp);
    const grant = grantOf(io, headers);
    if (typeof grant === "string") return signedRefusal(io, key, id, `${grant}; the call was not forwarded`);
    const { delegation, chainAgents } = grant;

    const receiptId = randomUUID();
    const timestamp = new Date().toISOString();
    const pDigest = policyDigest(io.policy);
    const refused = (error: string): PolicyDecision => ({ decision: "deny", reasons: [], errors: [error], policyDigest: pDigest });
    let policy: PolicyDecision;
    const problem = grant.problem(timestamp);
    if (problem) policy = refused(`delegation grant ${problem}`);
    else if (!delegation.scopes.includes(tool)) policy = refused(`tool "${tool}" is not in the delegation scopes`);
    else {
      try {
        const context = { args, facts: {}, grant: { principal: delegation.principal, scopes: delegation.scopes, chain: chainAgents } };
        policy = chainDecision(chainAgents, chainAgents.map((agentId) => evaluate(io.policy, { agentId, tool, context })));
      } catch (e) {
        policy = refused(message(e));
      }
    }

    const head = {
      receiptId,
      timestamp,
      issuer: { kind: "gateway" as const, keyid: io.issuer.keyid, version: AGENTCORE_VERSION, framework: AGENTCORE_FRAMEWORK },
      principal: { id: delegation.principal, keyid: grant.keyid, provenance: "attested" as const },
      agent: { id: delegation.agent, provenance: "attested" as const },
      delegation: { envelope: grant.envelope, provenance: "attested" as const },
      tool: { name: tool, provenance: "observed" as const },
      request: { args, argsDigest: digestOf(args), provenance: "claimed" as const },
      facts: {},
      policy: { ...policy, provenance: "observed" as const },
    };
    const decided = { ...head, session: { id: headers["mcp-session-id"] ?? null, toolUseId: typeof id === "string" || typeof id === "number" ? String(id) : null, provenance: "claimed" as const }, model: { id: null, provenance: "claimed" as const } };

    if (denies(policy)) {
      const reason = [...policy.reasons, ...policy.errors].join("; ") || "no permit policy matched";
      return refuse(io, key, id, { ...decided, execution: { status: "denied", reason, provenance: "observed" } }, `Denied by policy: ${reason}`);
    }
    const notForwarded = (decision: Decided, reason: string) => refuse(io, key, id, { ...decision, execution: { status: "withheld", reason, provenance: "observed" } }, `Not executed: ${reason}`);
    // The RESPONSE could not tell the answers of two such calls apart, so only one is in flight at a time.
    const inFlight = "a call with the same grant, session, JSON-RPC id, and arguments has not finished, so this one was not forwarded";
    let authorized: Decided = decided;
    if (io.precommit.has("*") || io.precommit.has(tool)) {
      try {
        // checked before the append, so that a call refused as in flight puts no authorization in the log
        if ((await holder(io, key)) === "live") return notForwarded(decided, inFlight);
      } catch (e) {
        return notForwarded(decided, `the bucket could not be read, so the call was not forwarded: ${message(e)}`);
      }
      try {
        authorized = { ...decided, authorization: await io.issuer.authorize(head) };
      } catch (e) {
        return notForwarded(decided, `the log did not commit the authorization, so the call was not forwarded: ${message(e)}`);
      }
    }
    const late = grant.problem(new Date().toISOString());
    if (late) return notForwarded(authorized, `the delegation grant ${late} before the call was forwarded`);
    let stored: boolean;
    try {
      stored = await claim(io, key, JSON.stringify(dsseSign(PENDING_TYPE, { key, predicate: authorized }, io.key)));
    } catch (e) {
      return notForwarded(authorized, `the call could not be recorded as pending, so it was not forwarded: ${message(e)}`);
    }
    if (!stored) return notForwarded(authorized, inFlight);
    return forward(body);
  }

  /** A tool listing goes on only under a grant that verifies and is in its time. It needs no scope, and gets no receipt. */
  async function onList(mcp: McpPayload, body: Json): Promise<InterceptorOutput> {
    const io = await load();
    const grant = grantOf(io, headersOf(mcp));
    if (typeof grant === "string") return refusal(body.id, `${grant}; the request was not forwarded`);
    const problem = grant.problem(new Date().toISOString());
    if (problem) return refusal(body.id, `delegation grant ${problem}; the request was not forwarded`);
    return forward(body);
  }

  async function onResponse(mcp: McpPayload, response: NonNullable<McpPayload["gatewayResponse"]>, id: unknown): Promise<InterceptorOutput> {
    const status = typeof response.statusCode === "number" ? response.statusCode : 200;
    const answer = response.body;
    const withhold = (text: string) => respond(status, response.headers, rpcError(id, text));
    const io = await load();
    const key = pendingKey(io, mcp);
    // this interceptor's own refusal of this call: its receipt, if any, is issued
    if (isOwnRefusal(io, key, id, answer)) return respond(status, response.headers, answer);
    const text = await io.pending.get(key);
    if (text === null) {
      if (isObject(answer) && "result" in answer) return withhold("no decision was recorded for this call before it was forwarded, so its result is withheld (the interceptor needs passRequestHeaders at both interception points)");
      return respond(status, response.headers, answer);
    }
    const predicate = decisionIn(io, key, text);
    if (!predicate) throw new Error(`the decision at ${key} is not one this interceptor signed for this call`);
    if (!standing(io, predicate)) throw new Error(`the decision at ${key} is older than PENDING_MAX_AGE_SECONDS allows, so it is not used`);
    let execution: ReceiptPredicate["execution"];
    if (isObject(answer) && isObject(answer.result)) execution = { status: answer.result.isError === true ? "failed" : "executed", result: answer.result, resultDigest: digestOf(answer.result), provenance: "observed" };
    else if (isObject(answer) && isObject(answer.error)) execution = { status: "error", error: `JSON-RPC error ${String(answer.error.code)}: ${String(answer.error.message)}`, provenance: "observed" };
    // a request from the server on a stream (an elicitation, say): the call's own answer comes later
    else if (isObject(answer) && typeof answer.method === "string") return respond(status, response.headers, answer);
    else execution = { status: "error", error: `the gateway answered HTTP ${status} with no JSON-RPC result or error`, provenance: "observed" };
    let logPending: boolean;
    try {
      ({ logPending } = await issue(io, { ...predicate, execution }));
    } catch (e) {
      console.error(`agent-custody agentcore: no receipt: ${message(e)}`);
      return withhold(`the call was forwarded and answered, and its receipt could not be recorded, so its answer is withheld; check before you send it again (receipt ${predicate.receiptId}, not recorded)`);
    }
    try {
      await io.pending.delete(key);
    } catch (e) {
      console.error(`agent-custody agentcore: the pending decision ${key} was not deleted: ${message(e)}`);
    }
    if (!isObject(answer) || !isObject(answer.result)) return respond(status, response.headers, answer);
    const meta = { ...(isObject(answer.result._meta) ? answer.result._meta : {}), [RECEIPT_META_KEY]: predicate.receiptId, ...(logPending ? { [LOG_PENDING_META_KEY]: true } : {}) };
    return respond(status, response.headers, { ...answer, result: { ...answer.result, _meta: meta } });
  }

  return async (input) => {
    const event = input as { interceptorInputVersion?: unknown; mcp?: unknown };
    if (!isObject(event) || event.interceptorInputVersion !== "1.0" || !isObject(event.mcp)) throw new Error("not an AgentCore Gateway interceptor event for an MCP target, input version 1.0");
    const mcp = event.mcp as McpPayload;
    const request = mcp.gatewayRequest;
    const body = request?.body;
    const response = mcp.gatewayResponse;
    if (!response) {
      if (!isObject(request)) return refusal(null, "the event carries no gatewayRequest, so nothing was forwarded");
      if (!isObject(body) || typeof body.method !== "string") return refusal(isObject(body) ? body.id : null, "the body is not one JSON-RPC request, so it was not forwarded; send each request on its own");
      try {
        if (body.method === "tools/call") return await onRequest(mcp, body);
        if (body.method === "tools/list") return await onList(mcp, body);
        return forward(body);
      } catch (e) {
        return refusal(body.id, `the call was not forwarded: ${message(e)}`);
      }
    }
    const status = typeof response.statusCode === "number" ? response.statusCode : 200;
    if (!isObject(request)) return respond(status, response.headers, rpcError(null, "the event carries no gatewayRequest, so the answer is withheld"));
    if (!isToolCall(body)) return respond(status, response.headers, response.body);
    try {
      return await onResponse(mcp, response, body.id);
    } catch (e) {
      console.error(`agent-custody agentcore: ${message(e)}`);
      return respond(status, response.headers, rpcError(body.id, `its answer is withheld, because no receipt could be issued for it: ${message(e)}. The call may have run; check before you send it again`));
    }
  };
}

const isScheduledEvent = (event: unknown) => isObject(event) && event.source === "aws.events" && event["detail-type"] === "Scheduled Event";

export interface AgentCoreHandlerOptions {
  /** the function's environment; `process.env` by default */
  env?: AgentCoreEnv;
  /** the fetch for S3, Secrets Manager, and the log */
  fetch?: typeof fetch;
}

/**
 * The Lambda handler. An interceptor event is decided or recorded; an EventBridge scheduled event appends the receipts
 * whose log append was pending. The I/O is built on the first event of an execution environment that needs it, and
 * built again on the next if that failed: until it is built, a call is refused at REQUEST and its answer withheld at
 * RESPONSE.
 */
export function createAgentCoreHandler(options: AgentCoreHandlerOptions = {}): (event: unknown) => Promise<InterceptorOutput | FlushResult> {
  let io: Promise<AgentCoreIO> | undefined;
  const load = () => (io ??= agentCoreIO(options.env ?? process.env, options.fetch ?? ((input, init) => fetch(input, init))).catch((e: unknown) => {
    io = undefined;
    throw e;
  }));
  const intercept = createAgentCoreInterceptor(load);
  return async (event) => {
    if (!isScheduledEvent(event)) return intercept(event);
    const r = await (await load()).issuer.flushOutbox();
    if (r.sent || r.pending || r.error) console.error(`agent-custody agentcore: outbox: ${r.sent} sent, ${r.pending} pending${r.error ? `; ${r.error}` : ""}`);
    for (const line of refusedLines(r)) console.error(`agent-custody agentcore: ${line}`);
    return r;
  };
}

/** The function's entry point: `export { handler } from "@agent-custody/receipts/agentcore"`. */
export const handler = createAgentCoreHandler();
