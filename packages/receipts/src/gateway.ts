// The MCP gateway: sits between an agent and its upstreams, MCP servers or REST APIs, enforces scope + Cedar policy,
// and emits a signed, logged receipt for every tool call, allowed or denied.
import { randomUUID } from "node:crypto";
import { appendFileSync, closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult, type Tool } from "@modelcontextprotocol/sdk/types.js";
import { strictRefusals, type FactConfig, type GatewayConfig, type OAuthConfig, type RateLimitConfig, type UpstreamConfig } from "./config.ts";
import { accessTokenProblem, createAccessTokenVerifier, OAUTH_ID_PREFIX, toolOf, type AccessTokenRecord, type AccessTokenVerifier } from "./access-token.ts";
import { digestOf, dsseVerifiers, dsseVerify, loadPrivateKey, loadPublicKey, type Envelope } from "./crypto.ts";
import { delegationValidAt, grantChainDigests, verifyDelegation, type Delegation } from "./delegation.ts";
import { DID_KEY_PREFIX } from "./did-key.ts";
import { createRateTracker, RATE_BURST_MS, RATE_MINUTE_MS } from "./door-core.ts";
import { checkTestedBuild } from "./build.ts";
import { pinProblem, reportTools, toolLine, type OfferedTool, type ToolReport } from "./tool-checks.ts";
import { APPROVAL_META_KEY, DEFAULT_APPROVAL_LIFETIME_SECONDS, approvalActionDigest, consumeApproval, verifyApproval, verifyApprovalStatement, type IdpApprovalRecord } from "./approval.ts";
import { createChannels, verifyChannelApproval, type ChannelResult } from "./approval-channels.ts";
import { approverIsCaller, createIdpClient, verifyIdpApproval, type IdpKey } from "./approval-idp.ts";
import { APPROVAL_REQUEST_META_KEY, channelRound, denyApprovalRequest, pickupApproval, pickupChannelRound, type ApprovalPickup } from "./approval-requests.ts";
import { createIssuer, ReceiptPending, type FlushResult, type PreparedReceipt } from "./issue.ts";
import { refusedLines } from "./receipt-pending.ts";
import { openLog, type LogSink } from "./log-sink.ts";
import { openExporter, type ReceiptExporter } from "./otel.ts";
import { upstreamEvidenceOf } from "./upstream.ts";
import { RestRequestRefused, restUpstream, type RestUpstreamClient, type UpstreamClient } from "./rest.ts";
import { createTokenExchange, sessionCredentials, tokenEndpointOf, type CredentialRecord, type TokenExchange } from "./token-exchange.ts";
import { mcpCallerUpstream, type McpCallerUpstream } from "./mcp-upstream.ts";
import { openVault } from "./vault.ts";
import { createVaultConsent, createVaultCredentials, upstreamOAuth, type UpstreamOAuth, type VaultConsent } from "./vault-oauth.ts";
import { a2aUpstream, sendArguments } from "./a2a.ts";
import { argsInClear, captureKeyFrom, effectiveRule } from "./capture.ts";
import { chainDecision, couldAllow, evaluate, hasPermitRule, policyDigest, policyParseErrors, redactFields, resultInput, type PolicyDecision } from "./policy.ts";
import { compileRego, evaluateRego, isRegoFile, type RegoPolicy } from "./policy-rego.ts";
import { createOpaServerPolicy } from "./opa-server.ts";
import { createAuthzenPolicy } from "./authzen.ts";
import { createContentChecks, engineFailed, withoutRemoved, type ContentFindings } from "./content-checks.ts";
import { ARGS_FINDINGS, RESULT_FINDINGS, type ApprovalRecord, type AuthorizationBundle, type AuthorizationPredicate, type FactRecord, type OperationEvidence, type RateEvidence, type ReceiptBundle, type ReceiptPredicate, type ReceiptStatement } from "./receipt.ts";
import { createRevocationList } from "./revocation.ts";
import { createStops, stopsFile } from "./stops.ts";
export { revokeGrant, writeRevokedGrants } from "./revocation.ts";
import { OPERATION_META_KEY, OperationClosed, OperationStore, ownerAlive, type OperationRecord, type OperationStatus } from "./operations.ts";

export const GATEWAY_VERSION = "0.1.0";
export const RECEIPT_META_KEY = "agent-custody/receipt";
export const MODEL_META_KEY = "agent-custody/model";
/** true on a result whose receipt is signed and kept in the outbox, and not yet in the log */
export const LOG_PENDING_META_KEY = "agent-custody/log-pending";
/** Set by the gateway on the answer to a retry of a financial operation: the receipt of the retry itself. `agent-custody/receipt` stays the receipt that holds the operation's outcome. */
export const RETRY_RECEIPT_META_KEY = "agent-custody/retry-receipt";
/**
 * Set by the gateway on the call it forwards upstream: the receipt id, and the session's agent and principal. Under a
 * grant they are the attested agent and principal. Under an access token they are `oauth:<client_id>` and `oauth:<sub>`,
 * which the gateway checked against the authorisation server's key and no principal key signed, and
 * `agent-custody/authority` is "token".
 */
export const AGENT_META_KEY = "agent-custody/agent";
export const PRINCIPAL_META_KEY = "agent-custody/principal";
/** Set by the gateway on a call it forwards for a session opened with an access token: "token". Absent under a grant. */
export const AUTHORITY_META_KEY = "agent-custody/authority";
/**
 * Set by the gateway on the call it forwards upstream: the agent ids of the verified delegation chain, root first, leaf
 * last. A grant that the principal signed has one id. The principal's signature attests only the first id; each later
 * id is named by the agent before it. The last id is the value of `agent-custody/agent`.
 */
export const CHAIN_META_KEY = "agent-custody/chain";
/** Set by the gateway on the forwarded call: the values of the facts it fetched itself for this call, by name, so an upstream can check a claimed value against what the gateway observed. */
export const OBSERVED_META_KEY = "agent-custody/observed";
/** Set by an upstream on its result: the ids of the facts it served in this call. The gateway remembers them for the session. */
export const FACTS_META_KEY = "agent-custody/facts";

export interface CallParams {
  name: string;
  arguments?: Record<string, unknown>;
  _meta?: Record<string, unknown>;
}

/** A session opened with a grant. */
export interface Gateway {
  kind: "grant";
  agentId: string;
  delegation: Delegation;
  /** sha256 over the grant's signed payload (`grantDigest` in delegation.ts): what `revoke` names */
  grantDigest: string;
  /** null while the session's grant or access token is in force at `at` (default now); otherwise why it is not: "has expired", "is not yet valid", "has been revoked". An operator's stop is not a problem of the grant: the session stays open, and its calls are refused */
  problem(at?: string): string | null;
  /** the same as `problem` */
  grantProblem(at?: string): string | null;
  /** the tools in the session's scopes, less those that a Cedar policy in enforce mode denies for every call (`couldAllow`); throws, as a call refuses, when its grant or token is not in force (`problem`) */
  listTools(): Promise<Tool[]>;
  handleCall(params: CallParams): Promise<CallToolResult>;
  close(): Promise<void>;
}

/** A session opened with an OAuth access token in place of a grant: its agent is `oauth:<client_id>`, its principal `oauth:<sub>`. */
export interface TokenGateway extends Omit<Gateway, "kind" | "delegation" | "grantDigest"> {
  kind: "token";
  /** what the gateway checked of the token, as each receipt of the session records it */
  token: AccessTokenRecord;
  /** the token as presented, for this session's calls; held in a closure, never in a field, and gone after `close()`, when this throws. Never written to a receipt or a log */
  accessToken(): string;
}

/** Why `openToken` opened no session: `invalid`, the token failed a check, so another token may pass; `unavailable`, the authorisation server could not be read. */
export class AccessTokenRejected extends Error {
  readonly outcome: "invalid" | "unavailable";
  constructor(outcome: "invalid" | "unavailable", reason: string, options?: ErrorOptions) {
    super(`access token rejected: ${reason}`, options);
    this.name = "AccessTokenRejected";
    this.outcome = outcome;
  }
}

/** Who a session acts for and what it may call: a grant, or an access token. */
interface Authority {
  kind: "grant" | "token";
  /** how refusals name it: "delegation grant" or "access token" */
  name: string;
  /** where a tool outside `scopes` is said not to be */
  scopesName: string;
  principal: string;
  agent: string;
  /** the tools the session may call */
  scopes: string[];
  /** the agents the policy decides for, root first: one, unless a grant was delegated */
  chain: string[];
  /** a delegated grant: no approval can count for it */
  delegated: boolean;
  /** the fingerprint of the agent build that the grant names */
  build?: string;
  problem(at?: string): string | null;
  validAt(at: string): boolean;
  /** the receipt's principal, agent, and grant or token */
  head: Pick<ReceiptPredicate, "principal" | "agent" | "delegation" | "token">;
  /** what the policy sees of it, beside the arguments and the facts */
  context: { grant: { principal: string; scopes: string[]; chain: string[] } } | { token: { issuer: string; subject: string; clientId: string; scopes: string[] } };
  /** an access token's session: the caller's own credential for an upstream that takes one, by exchange or from the vault; `note` is told what the receipt records of it, before the credential is asked for */
  credential?: { token(upstream: string, note: (record: CredentialRecord) => void): Promise<string> };
}

/** what one call needs to send an upstream the caller's own credential */
interface CallerCredential {
  token(upstream: string): Promise<string>;
  /** the session's own MCP session with an upstream over HTTP that takes the caller's credential */
  connection(upstream: string): McpCallerUpstream;
}

/** the clients of an upstream that takes the caller's own credential: a REST connector or an A2A agent */
type CallerClient = { callTool(params: { name: string; arguments?: Record<string, unknown>; _meta?: Record<string, unknown> }, credential?: () => Promise<string>): Promise<unknown> };

/** Returns null when an optional lookup references a call argument that is absent. */
function resolveFactArgs(template: Record<string, string>, args: Record<string, unknown>, optional = false): Record<string, unknown> | null {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(template)) {
    if (v.startsWith("$args.")) {
      const key = v.slice("$args.".length);
      if (!(key in args) || args[key] === undefined) {
        if (optional) return null;
        throw new Error(`fact argument "${k}" needs call argument "${key}", which is missing`);
      }
      out[k] = args[key];
    } else {
      out[k] = v;
    }
  }
  return out;
}

/** First text content item, JSON-parsed when possible. Tool results carry no signature, so this is "observed", never "attested". */
function extractValue(result: CallToolResult): unknown {
  const text = result.content.find((c) => c.type === "text");
  if (!text || text.type !== "text") return null;
  try {
    return JSON.parse(text.text);
  } catch {
    return text.text;
  }
}

/** Match both verifiers: dot paths traverse own properties of JSON objects, never arrays or prototypes. */
function providerField(result: CallToolResult, path: string): unknown {
  return path.split(".").reduce<unknown>((value, part) => value && typeof value === "object" && !Array.isArray(value) && Object.hasOwn(value, part) ? (value as Record<string, unknown>)[part] : undefined, extractValue(result));
}

const RATE_WINDOWS = { burst: `${RATE_BURST_MS / 1000} seconds`, minute: `${RATE_MINUTE_MS / 1000} seconds`, day: "24 hours" } as const;

/** Each window of `limit` that `counts`, the call itself included, would take past it, as the refusal names it. */
function passedLimits(limit: RateLimitConfig | undefined, counts: RateEvidence["agent"], path: string, calls: string): string[] {
  return (Object.keys(RATE_WINDOWS) as (keyof typeof RATE_WINDOWS)[]).flatMap((w) => {
    const most = limit?.[w];
    const before = counts[w] - 1;
    return most !== undefined && counts[w] > most ? [`rate limit ${path}.${w} is ${most}: ${before} call${before === 1 ? "" : "s"} ${calls} in the last ${RATE_WINDOWS[w]}`] : [];
  });
}

const DAY_MINUTES = 24 * 60;
/**
 * Calls by source over the last 24 hours, kept as one count for each minute, so a source holds at most 1441 counts
 * however many calls it makes. A minute's count goes once the whole minute is more than 24 hours old: a call is counted
 * for at least 24 hours and for less than 24 hours and a minute, never for less than a day.
 */
function createDayCounter(now: () => number): { count(source: string): number; hit(source: string): void } {
  const seen = new Map<string, { minutes: number[]; counts: number[]; total: number }>();
  let last = -Infinity;
  let swept = -Infinity;
  const minuteNow = () => Math.floor((last = Math.max(last, now())) / RATE_MINUTE_MS);
  const advance = (s: { minutes: number[]; counts: number[]; total: number }, m: number) => {
    while (s.minutes.length && s.minutes[0]! < m - DAY_MINUTES) {
      s.minutes.shift();
      s.total -= s.counts.shift()!;
    }
  };
  return {
    count(source) {
      const s = seen.get(source);
      if (!s) return 0;
      advance(s, minuteNow());
      return s.total;
    },
    hit(source) {
      const m = minuteNow();
      if (m !== swept) {
        swept = m;
        for (const [k, s] of seen) {
          advance(s, m);
          if (!s.total) seen.delete(k);
        }
      }
      const s = seen.get(source) ?? { minutes: [], counts: [], total: 0 };
      advance(s, m);
      if (s.minutes.at(-1) === m) s.counts[s.counts.length - 1]! += 1;
      else {
        s.minutes.push(m);
        s.counts.push(1);
      }
      s.total += 1;
      seen.set(source, s);
    },
  };
}

/**
 * The environment a stdio upstream is started with: what a child process needs to run, plus what the config names.
 * Never the gateway's own environment, which holds the tokens other upstreams and the log are given. An explicit
 * `env` in the config is added to this base, not to the gateway's variables.
 */
export function upstreamEnv(extra?: Record<string, string>): Record<string, string> {
  const base: Record<string, string> = {};
  for (const k of ["PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "SystemRoot", "SYSTEMROOT", "USERPROFILE", "APPDATA", "NODE_OPTIONS"]) {
    const v = process.env[k];
    if (v !== undefined) base[k] = v;
  }
  return { ...base, ...(extra ?? {}) };
}

export interface GatewayOptions {
  /** the log to append to, in place of the one the config names; for embedding and tests */
  log?: LogSink;
  /** told about every receipt after it is written, in place of the exporter the config names */
  exporter?: ReceiptExporter;
  /** cancels the start while it is connecting to the upstreams: every upstream already started is closed and the call rejects */
  signal?: AbortSignal;
  /**
   * Appends the outbox at start and every 30 seconds. Only a gateway that serves sets it: `check` and `reconcile` open
   * a host too, and must not append to the log or touch the outbox of a gateway that runs.
   */
  autoFlush?: boolean;
  /** the clock that `rateLimits` counts by, in monotonic milliseconds; `performance.now` by default. For tests */
  now?: () => number;
  /** what reads the authorisation server's metadata and keys for `oauth`, asks its token endpoint for an upstream's credential, and asks an upstream's own token endpoint for the vault; default the global fetch */
  fetch?: typeof fetch;
}

/**
 * The shared part of a gateway: the key, the policy, the issuer, the log, the upstreams, and the fact lookups. One host
 * serves many sessions, each opened with its own grant; over stdio there is exactly one, over HTTP one per connection.
 */
export interface GatewayHost {
  keyid: string;
  /** a session for this grant: the grant is verified against the trusted principal keys and its validity window first */
  open(grantEnvelope: Envelope): Gateway;
  /** the authorisation server whose access tokens `openToken` accepts, from the config's `oauth`; absent when it accepts none */
  oauth: OAuthConfig | undefined;
  /** the check `openToken` runs, with the authorisation server's metadata it keeps (`metadata()`); absent without `oauth` */
  accessTokens: AccessTokenVerifier | undefined;
  /** a session for this JWT access token, checked against `oauth` first; rejects with `AccessTokenRejected`, never with the token in its message, when the token is refused or cannot be checked */
  openToken(accessToken: string): Promise<TokenGateway>;
  /** revokes a grant by its digest: every session under it refuses its next call, and no new session opens for it. Written to the config's revokedGrants file when there is one. */
  revoke(grantDigest: string): void;
  /** the digests revoked so far */
  revoked(): string[];
  /** sha256 of the policy in force: the one the next call is evaluated under */
  policyDigest(): string;
  /** the names of every tool the upstreams offer, before any grant narrows them; a tool that `toolPins` refuses is among them */
  tools(): string[];
  /** the definition of every tool the upstreams offer, as they gave it when the gateway started */
  offered(): OfferedTool[];
  /** what the tool checks found in each definition that an upstream wrote itself, and its state against `toolPins` */
  toolReports(): ToolReport[];
  /** Operator-only provider lookup. Never exposed as an agent tool. Unknown/pending reservations remain held until a terminal reconciliation receipt is committed. */
  reconcile(operationId: string): Promise<ReceiptBundle>;
  /** Appends the receipts in the outbox, whose log append failed. A host opened with `autoFlush` also runs it at start and every 30 seconds; `close()` waits for a flush that runs. */
  flushOutbox(): Promise<FlushResult>;
  /** the receipts in the outbox */
  pendingReceipts(): number;
  /** the receipts set aside because the log refused them; they are not in the log */
  refusedReceipts(): number;
  /** the redirect of the upstreams that take a user's consent into the vault, served by `serveHttp`; absent when none does */
  vaultConsent?: VaultConsent;
  /** closes the upstreams; every session opened from this host is finished with */
  close(): Promise<void>;
}

export async function createGatewayHost(cfg: GatewayConfig, options: GatewayOptions = {}): Promise<GatewayHost> {
  const gatewayKey = loadPrivateKey(cfg.identity.keyFile);
  const trusted = cfg.trustedPrincipalKeys.map(loadPublicKey);
  const approvalKeys = cfg.approvals?.trustedKeys.map(loadPublicKey) ?? [];
  const evaluatorKeys = cfg.testedBuilds?.evaluatorKeys.map(loadPublicKey) ?? [];
  const needsTestedBuild = (tool: string) => !!cfg.testedBuilds?.tools.some((t) => t === tool || t === "*");
  const approvalRule = (tool: string) => cfg.approvals?.tools.find((rule) => rule.tool === tool) ?? cfg.approvals?.tools.find((rule) => rule.tool === "*");
  // A call held for an approver is let go when the host closes.
  const closing = new AbortController();
  const idpSettings = cfg.approvals?.idp;
  const idpSecret = idpSettings ? process.env[idpSettings.clientSecretEnv] : undefined;
  if (idpSettings && !idpSecret) throw new Error(`approvals.idp: environment variable ${idpSettings.clientSecretEnv} is not set`);
  const channels = cfg.approvals?.channels && cfg.approvals.tools.some((t) => t.channel) ? createChannels(cfg.approvals, { ...(options.fetch ? { fetch: options.fetch } : {}), signal: closing.signal }) : undefined;
  const idpClient = idpSettings && idpSecret ? createIdpClient(idpSettings, idpSecret, { signal: closing.signal }) : undefined;
  // The policy file, Cedar or Rego, re-read whenever the file changes, like the revocation list. A Rego file is compiled
  // with the opa binary each time it changes, and a compile failure is refused like a Cedar file that does not parse.
  // A call is evaluated under the policy in force when it starts, and its receipt names that policy's digest. A changed
  // file that cannot be read or does not parse is refused and the policy in force stays: never an allow, and never a
  // fall back to no policy. Every change and every refusal is printed and appended to receiptsDir/policy-reloads.jsonl
  // with both digests and the time.
  // The bytes and the metadata come from one open file, so a rename between reading and stat'ing cannot pair them wrongly.
  // ctime is in the key because a program can set mtime back but not ctime, and every write moves it. A file written in
  // the last two seconds may still be being written within one timestamp tick, so its key is not kept: it is re-read on
  // each call until it settles, and a half-written file read meanwhile is replaced by the finished one.
  const keyOf = (st: { dev: number; ino: number; mtimeMs: number; ctimeMs: number; size: number }) => `${st.dev}:${st.ino}:${st.mtimeMs}:${st.ctimeMs}:${st.size}`;
  const settled = (st: { mtimeMs: number; ctimeMs: number }) => Date.now() - Math.max(st.mtimeMs, st.ctimeMs) >= 2000;
  const policyFile = cfg.policyFile ?? "";
  const rego = isRegoFile(policyFile);
  type Policy = { text: string; digest: string; rego?: RegoPolicy };
  const loadPolicy = (text: string): { policy: Policy; errors: [] } | { policy?: undefined; errors: string[] } => {
    const digest = policyDigest(text);
    if (!rego) {
      const errors = policyParseErrors(text);
      return errors.length ? { errors } : { policy: { text, digest }, errors: [] };
    }
    const compiled = compileRego(text);
    return compiled.policy ? { policy: { text, digest, rego: compiled.policy }, errors: [] } : { errors: compiled.errors };
  };
  const readPolicy = () => {
    const fd = openSync(policyFile, "r");
    try {
      const st = fstatSync(fd);
      const text = readFileSync(fd, "utf8");
      return { text, seen: settled(st) ? keyOf(st) : "" };
    } finally {
      closeSync(fd);
    }
  };
  const policyStat = () => keyOf(statSync(policyFile));
  const initialPolicy = cfg.policyFile ? readPolicy() : { text: "", seen: "" };
  let policyNow: Policy = { text: initialPolicy.text, digest: policyDigest(initialPolicy.text) };
  // A Cedar file that does not parse at start denies every call with the parse errors. A Rego file must compile: with
  // no wasm module there is nothing to evaluate, so the gateway does not start.
  if (rego) {
    const loaded = loadPolicy(initialPolicy.text);
    if (!loaded.policy) throw new Error(`agent-custody gateway: ${policyFile} does not compile: ${loaded.errors.join("; ")}`);
    policyNow = loaded.policy;
  }
  let policySeen = initialPolicy.seen;
  // A file that cannot be read is retried on every call, since restoring access changes none of its metadata; this
  // keeps the refusal from being printed and recorded on each of those calls.
  let unreadableSeen = "";
  // A file still settling is re-read on each call; a refusal is recorded once for the same bytes.
  let refusedDigest = "";
  const policyReloads = join(cfg.receiptsDir, "policy-reloads.jsonl");
  const recordReload = (entry: Record<string, unknown>) => {
    try {
      mkdirSync(cfg.receiptsDir, { recursive: true });
      appendFileSync(policyReloads, JSON.stringify({ at: new Date().toISOString(), ...(cfg.opa ? { opa: cfg.opa.url } : { file: policyFile }), ...entry }) + "\n");
    } catch (e) {
      console.error(`agent-custody gateway: cannot record the policy change in ${policyReloads}: ${e instanceof Error ? e.message : String(e)}`);
    }
  };
  const refuseReload = (to: string | null, errors: string[]) => {
    console.error(`agent-custody gateway: POLICY NOT RELOADED: ${policyFile} ${errors.join("; ")}; policy ${policyNow.digest} stays in force`);
    recordReload({ event: "refused", from: policyNow.digest, to, errors });
  };
  // An OPA server holds the policy itself. Every new provenance it reports is printed and recorded beside file reloads,
  // so each digest a receipt carries maps to the bundle revisions that decided it.
  const opaServer = cfg.opa ? createOpaServerPolicy(cfg.opa, (p) => {
    const warnings = p.bundles === null ? ["the OPA server did not answer: the calls it left undecided are denied under this digest"]
      : Object.keys(p.bundles).length ? [] : ["the OPA server reports no bundle revision, so receipts cannot name the policy that decided"];
    console.error(`agent-custody gateway: OPA policy ${p.digest} at ${p.decision}: ${JSON.stringify(p.bundles)}${warnings.length ? `; WARNING: ${warnings.join("; ")}` : ""}`);
    recordReload({ event: "opa-provenance", to: p.digest, decision: p.decision, bundles: p.bundles, ...(warnings.length ? { warnings } : {}) });
  }) : undefined;
  if (opaServer) await opaServer.probe();
  // An AuthZEN service is not probed at start: a question to it is a decision about a call. A call it does not answer is denied.
  const authzen = cfg.authzen ? createAuthzenPolicy(cfg.authzen) : undefined;
  // on unless the config turns them off; an engine's key is loaded here, so a missing key stops the start
  const contentChecks = createContentChecks(cfg, options.fetch ?? fetch);
  const currentPolicy = (): Policy => {
    if (opaServer) return { text: "", digest: opaServer.digest() };
    if (authzen) return { text: "", digest: authzen.digest };
    const unreadable = (seen: string, e: unknown) => {
      if (unreadableSeen !== seen) refuseReload(null, [`cannot be read (${e instanceof Error ? e.message : String(e)})`]);
      unreadableSeen = seen;
      return policyNow;
    };
    let seen: string;
    try {
      seen = policyStat();
    } catch (e) {
      return unreadable("missing", e);
    }
    if (seen === policySeen) return policyNow;
    let read: { text: string; seen: string };
    try {
      read = readPolicy();
    } catch (e) {
      return unreadable(seen, e);
    }
    unreadableSeen = "";
    policySeen = read.seen;
    const text = read.text;
    const digest = policyDigest(text);
    if (digest === policyNow.digest) return policyNow;
    if (digest === refusedDigest) return policyNow;
    const loaded = loadPolicy(text);
    if (!loaded.policy) {
      refusedDigest = digest;
      refuseReload(digest, [`does not ${rego ? "compile" : "parse"}: ${loaded.errors.join("; ")}`]);
      return policyNow;
    }
    refusedDigest = "";
    // a policy with no permit rule parses and denies every call: fail-closed, but never a reload to pass over quietly
    const warnings = rego || hasPermitRule(text) ? [] : ["no permit rule: every call is denied"];
    console.error(`agent-custody gateway: policy reloaded from ${policyFile}: ${policyNow.digest} -> ${digest}${warnings.length ? `; WARNING: ${warnings.join("; ")}` : ""}`);
    recordReload({ event: "reloaded", from: policyNow.digest, to: digest, ...(warnings.length ? { warnings } : {}) });
    policyNow = loaded.policy;
    return policyNow;
  };
  // Private evidence: the key that encrypts withheld fields, read once; a rule in mode encrypted without it is a config error.
  const captureKey = cfg.captureKeyEnv ? captureKeyFrom(process.env[cfg.captureKeyEnv] ?? (() => { throw new Error(`capture key: environment variable ${cfg.captureKeyEnv} is not set`); })()) : undefined;
  for (const [tool, rule] of Object.entries(cfg.capture ?? {})) {
    for (const side of [rule.args, rule.result, rule.facts]) if (side?.mode === "encrypted" && !captureKey) throw new Error(`capture for ${tool} uses mode encrypted, which needs captureKeyEnv`);
  }
  // The rules are applied by the issuer to every statement it signs, the authorization included: the gateway hands it the call in full.
  if (cfg.strict) {
    const refused = strictRefusals(cfg);
    if (refused.length) throw new Error(`agent-custody gateway: ${refused.join("; ")}`);
  }
  const sink = options.log ?? openLog(cfg, gatewayKey);
  if (cfg.strict && sink.kind !== "http") throw new Error(`agent-custody gateway: strict mode needs a remote log, and ${sink.where} is a file`);
  const issuer = createIssuer(gatewayKey, cfg.receiptsDir, sink, { exporter: options.exporter ?? openExporter(cfg), capture: { rules: cfg.capture, key: captureKey } });
  const issuedBy = { kind: "gateway" as const, keyid: issuer.keyid, version: GATEWAY_VERSION, ...(cfg.strict ? { strict: true } : {}) };
  const precommit = new Set(cfg.precommit);
  const operationRule = (tool: string) => cfg.operations?.tools.find((rule) => rule.tool === tool);
  const resultRule = (tool: string) => (cfg.resultPolicy && Object.hasOwn(cfg.resultPolicy, tool) ? cfg.resultPolicy[tool] : undefined);
  const consequential = (tool: string) => !!cfg.strict || !!operationRule(tool) || precommit.has("*") || precommit.has(tool);
  // A fact lookup runs before the policy can decide, because the policy decides on it. It is therefore a read the
  // gateway makes on the agent's request, never a consequential call: a fact tool named in precommit is a config error.
  // "*" covers the tools the agent calls; a lookup is the gateway's own read, so only an explicit name makes it consequential.
  for (const f of cfg.facts) {
    if (precommit.has(f.tool) || operationRule(f.tool)) throw new Error(`fact "${f.name}" uses tool ${f.tool}, which ${precommit.has(f.tool) ? "precommit" : "operations"} names as consequential; a fact lookup runs before the policy decides and must be a read`);
    if (cfg.approvals?.tools.some((rule) => rule.tool === f.tool)) throw new Error(`fact "${f.name}" uses tool ${f.tool}, which requires approval; a fact lookup must be a read that does not require approval`);
  }

  // Revoked grants, re-read whenever the file changes. Checked when a session opens and again on every call, so
  // revocation takes effect on the next call of a running session, without a key rotation.
  const revocations = createRevocationList(cfg.revokedGrants);
  const revoke = (digest: string) => revocations.add(digest);
  const stops = createStops(stopsFile(cfg.receiptsDir));

  // One host, as many upstreams as the agents' jobs need. Each tool name belongs to exactly one upstream, decided at
  // startup, so a receipt's tool is unambiguous and consumed facts flow across them.
  const upstreamConfigs: { name: string; cfg: UpstreamConfig }[] = cfg.upstreams ? cfg.upstreams.map((u) => ({ name: u.name, cfg: u })) : [{ name: "upstream", cfg: cfg.upstream! }];
  const upstreams = new Map<string, UpstreamClient>();
  /** the upstreams that take a credential for each caller, by exchange of the caller's access token */
  const exchanges = new Map<string, TokenExchange>();
  /** the upstreams that take the caller's own credential from the vault, and the OAuth clients of those that take a user's consent */
  const vaulted = new Set<string>();
  const vaultClients = new Map<string, UpstreamOAuth>();
  /** the MCP servers over HTTP that take the caller's credential: each session connects to them itself */
  const mcpUrls = new Map<string, string>();
  const liveConnections = new Set<McpCallerUpstream>();
  if (cfg.vault) {
    const away = relative(cfg.receiptsDir, cfg.vault.dir);
    const back = relative(cfg.vault.dir, cfg.receiptsDir);
    if (away === "" || !away.startsWith("..")) throw new Error(`vault: the directory ${cfg.vault.dir} is inside receiptsDir, which is shared with reviewers and exports; keep the vault apart`);
    if (!back.startsWith("..")) throw new Error(`vault: receiptsDir ${cfg.receiptsDir} is inside the vault directory ${cfg.vault.dir}; keep the vault apart`);
  }
  const vault = cfg.vault ? openVault(cfg.vault) : undefined;
  const owner = new Map<string, string>();
  /** the tools that send a task to a remote agent, whose arguments are read from the message they carry */
  const a2aSends = new Set<string>();
  const offered: OfferedTool[] = [];
  let reports: ToolReport[] = [];
  /** the tools that `toolPins` refuses, and why */
  const unpinned = new Map<string, string>();
  const cancelled = options.signal
    ? new Promise<never>((_, reject) => {
        const stop = () => reject(new Error("the gateway start was cancelled"));
        if (options.signal!.aborted) stop();
        else options.signal!.addEventListener("abort", stop, { once: true });
      })
    : null;
  cancelled?.catch(() => {});
  /** a connection that hangs must not hold the start: it loses the race to a cancel */
  const guard = <T,>(p: Promise<T>): Promise<T> => (cancelled ? Promise.race([p, cancelled]) : p);
  try {
    for (const { name, cfg: u } of upstreamConfigs) {
      options.signal?.throwIfAborted();
      let client: UpstreamClient;
      const credential = "rest" in u ? u.rest.credential : "a2a" in u ? u.a2a.credential : "url" in u ? u.credential : undefined;
      if (credential?.exchange && !cfg.oauth) throw new Error(`upstream ${name}: credential.exchange needs oauth in the config: the caller's access token is exchanged at that issuer's token endpoint`);
      if (credential?.vault && !cfg.oauth) throw new Error(`upstream ${name}: credential.vault needs oauth in the config: the vault keeps a credential for the subject of the caller's access token`);
      if (credential?.vault && !vault) throw new Error(`upstream ${name}: credential.vault needs vault in the config`);
      if (credential?.exchange) exchanges.set(name, createTokenExchange(name, credential.exchange, () => tokenEndpointOf(tokens!, cfg.oauth!.issuer), options.fetch ?? fetch));
      if (credential?.vault) {
        vaulted.add(name);
        const oauth = credential.vault.oauth;
        if (oauth) vaultClients.set(name, upstreamOAuth(name, oauth, oauth.resource ?? ("url" in u ? u.url : undefined), options.fetch ?? fetch));
      }
      if ("rest" in u) {
        client = restUpstream(name, { ...u.rest, tools: u.rest.tools.map((tool) => {
          const rule = operationRule(tool.name);
          return rule ? { ...tool, idempotencyHeader: rule.idempotencyHeader } : tool;
        }) });
        upstreams.set(name, client);
      } else if ("a2a" in u) {
        client = a2aUpstream(name, u.a2a);
        a2aSends.add(`${u.a2a.prefix}.send`);
        upstreams.set(name, client);
      } else if ("url" in u && credential) {
        // not connected, and not asked for its tools: there is no caller yet. Each session connects with its caller's credential
        mcpUrls.set(name, u.url);
        const declared = u.tools!;
        client = {
          async listTools() {
            return { tools: declared.map((t) => ({ name: t.name, description: t.description ?? `a tool of upstream ${name}, sent with the caller's own credential`, inputSchema: t.inputSchema as Tool["inputSchema"] })) };
          },
          async callTool() {
            throw new RestRequestRefused(`upstream ${name} takes the caller's own credential, and this call has none`);
          },
          async close() {},
        };
        upstreams.set(name, client);
      } else if ("url" in u) {
        client = new Client({ name: "agent-custody-gateway", version: GATEWAY_VERSION });
        upstreams.set(name, client);
        const token = u.tokenEnv ? process.env[u.tokenEnv] : undefined;
        if (u.tokenEnv && !token) throw new Error(`upstream ${name}: environment variable ${u.tokenEnv} is not set`);
        await guard((client as Client).connect(new StreamableHTTPClientTransport(new URL(u.url), token ? { requestInit: { headers: { authorization: `Bearer ${token}` } } } : {})));
      } else {
        client = new Client({ name: "agent-custody-gateway", version: GATEWAY_VERSION });
        upstreams.set(name, client);
        await guard((client as Client).connect(new StdioClientTransport({ command: u.command, args: u.args, env: upstreamEnv(u.env), stderr: "inherit" })));
      }
      const { tools } = await guard(client.listTools());
      for (const t of tools) {
        const other = owner.get(t.name);
        if (other) throw new Error(`tool "${t.name}" is offered by both upstream "${other}" and upstream "${name}"; a gateway needs one owner per tool`);
        owner.set(t.name, name);
        offered.push({ upstream: name, definition: t, remote: !("rest" in u) && !mcpUrls.has(name) });
      }
    }
    reports = reportTools(offered, cfg.toolPins);
    for (const r of reports) {
      const refused = pinProblem(r);
      if (refused) unpinned.set(r.name, refused);
      const line = toolLine(r);
      if (line) console.error(`agent-custody gateway: ${refused ? "tool not offered" : "warning"}: ${line}`);
    }
    for (const name of cfg.testedBuilds?.tools ?? []) if (name !== "*" && !owner.has(name)) throw new Error(`testedBuilds.tools names "${name}", which no upstream offers, so it protects nothing`);
    for (const name of Object.keys(cfg.rateLimits?.tools ?? {})) if (name !== "*" && !owner.has(name)) throw new Error(`rateLimits.tools names "${name}", which no upstream offers, so its limit would limit nothing`);
    // a name no upstream offers protects nothing: the tool it was meant for would answer with no decision on its result
    const unoffered = Object.keys(cfg.resultPolicy ?? {}).filter((tool) => !owner.has(tool));
    if (unoffered.length) throw new Error(`resultPolicy names ${unoffered.map((t) => `"${t}"`).join(", ")}, which no upstream offers`);
  } catch (e) {
    // an upstream that was started stays running unless it is closed here: a failed or cancelled start leaves nothing behind
    for (const c of upstreams.values()) await c.close().catch(() => {});
    throw e;
  }

  let vaultCredentials: ReturnType<typeof createVaultCredentials> | undefined;
  let vaultConsent: ReturnType<typeof createVaultConsent> | undefined;
  try {
    for (const rule of cfg.operations?.tools ?? []) {
      const via = upstreamConfigs.find((u) => u.name === owner.get(rule.tool));
      const readVia = upstreamConfigs.find((u) => u.name === owner.get(rule.reconcile.tool));
      // A REST read makes the provider lookup contract explicit. MCP payment providers must honor the operation
      // metadata; A2A has no payment idempotency contract and cannot be used here.
      if (!via || "a2a" in via.cfg) throw new Error(`operation tool ${rule.tool} needs an MCP or REST upstream`);
      if (!readVia || operationRule(rule.reconcile.tool) || precommit.has(rule.reconcile.tool)) throw new Error(`operation ${rule.tool}: reconciliation must name an advertised read tool`);
      if (exchanges.has(readVia.name) || vaulted.has(readVia.name)) throw new Error(`operation ${rule.tool}: reconciliation tool ${rule.reconcile.tool} is on upstream ${readVia.name}, which takes the caller's ${exchanges.has(readVia.name) ? "exchanged credential" : "credential from the vault"}, and a reconciliation runs with no caller`);
      if ("rest" in readVia.cfg && readVia.cfg.rest.tools.find((t) => t.name === rule.reconcile.tool)?.method !== "GET") throw new Error(`operation ${rule.tool}: REST reconciliation must use GET`);
    }
    vaultCredentials = vault && vaulted.size ? createVaultCredentials(vault, vaultClients) : undefined;
    vaultConsent = vault && vaultClients.size ? createVaultConsent(vault, vaultClients) : undefined;
  } catch (e) {
    for (const c of upstreams.values()) await c.close().catch(() => {});
    throw e;
  }
  const operations = cfg.operations ? new OperationStore(cfg.operations.database) : undefined;
  const providerDigest = (tool: string) => digestOf({ upstream: upstreamConfigs.find((u) => u.name === owner.get(tool)), reconciliationUpstream: upstreamConfigs.find((u) => u.name === owner.get(operationRule(tool)!.reconcile.tool)), rule: operationRule(tool) });
  const lookupFor = (op: OperationRecord) => {
    const rule = operationRule(op.tool)!;
    return { tool: rule.reconcile.tool, args: Object.fromEntries(Object.entries(rule.reconcile.args).map(([key, value]) => [key, value === "$operation.idempotencyKey" ? op.idempotencyKey : value])), statusPath: rule.reconcile.statusPath, identityPath: rule.reconcile.identityPath, confirmed: rule.reconcile.confirmed, failed: rule.reconcile.failed };
  };
  const operationEvidence = (op: OperationRecord, status = op.status): OperationEvidence => ({ id: op.id, idempotencyKey: op.idempotencyKey, status, originalReceiptId: op.originalReceiptId, budget: { id: op.budget, currency: op.currency, period: op.period }, lookupDigest: digestOf(lookupFor(op)), provenance: "observed" });
  /**
   * Set the terminal status of an operation whose closing receipt is in the log. The record then keeps only the bundle
   * and its receipt id: the call's values, the salts, and the signed view are not needed any more.
   */
  const finishOperation = (id: string, bundle: ReceiptBundle): void => {
    const intent = operations!.get(id)!.reconciliation as OperationClosing;
    if (!intent.predicate) return;
    operations!.update(id, { status: intent.predicate.operation!.status, reconciliation: { bundle, receiptId: intent.predicate.receiptId }, result: (intent.predicate.execution as { result?: unknown }).result, unsent: undefined });
  };
  /**
   * Append an operation's closing receipt, then set its terminal status. The receipt is the persisted intent, signed
   * once (`prepareReconciliation`), so a crash or a log outage retains the amount, and the next attempt appends the
   * same bytes. A receipt for an unsent call holds the call's own values, so the issuer applies the capture rule of its tool.
   */
  const closeOperation = async (id: string, intent: OperationClosing): Promise<ReceiptBundle> => {
    if (intent.bundle) return intent.bundle;
    const ctx = intent.predicate!.reconciliation ? undefined : { unknownTool: !owner.has(intent.predicate!.tool.name) };
    try {
      const bundle = await issuer.issue(intent.predicate!, ctx, (prepared) => operations!.prepareReconciliation(id, prepared) as PreparedReceipt);
      finishOperation(id, bundle);
      return bundle;
    } catch (e) {
      // another process closed the operation after this one read it: its receipt is the one in the log
      if (e instanceof OperationClosed) return e.bundle as ReceiptBundle;
      throw e;
    }
  };
  const outcome = (op: OperationRecord, result: CallToolResult): OperationStatus => {
    if (result.isError) return "unknown";
    const rule = operationRule(op.tool)!;
    const value = providerField(result, rule.reconcile.statusPath);
    if (typeof value !== "string") return "pending";
    // Even a provider's initial failure response retains the reservation: only the authoritative reconciliation
    // read releases it. A response can be an error after the provider accepted the transfer.
    if (rule.reconcile.confirmed.includes(value)) return "pending";
    if (rule.reconcile.pending?.includes(value)) return "pending";
    return "unknown";
  };

  /** `caller` gives the caller's own credential for an upstream that takes one; only such an upstream is handed it, and without `caller` nothing is sent to it. */
  const callUpstream = async (name: string, args: Record<string, unknown>, meta?: Record<string, unknown>, caller?: CallerCredential): Promise<CallToolResult> => {
    const via = owner.get(name);
    if (!via) throw new Error(`no upstream offers tool "${name}"`);
    const refused = unpinned.get(name);
    if (refused) throw new Error(refused);
    const params = { name, arguments: args, ...(meta ? { _meta: meta } : {}) };
    const takes = exchanges.has(via) ? "exchange" : vaulted.has(via) ? "vault" : null;
    if (!takes) return (await upstreams.get(via)!.callTool(params)) as CallToolResult;
    if (!caller) throw new RestRequestRefused(takes === "exchange" ? `upstream ${via} takes a credential exchanged for the caller's access token, and this call has no access token to exchange` : `upstream ${via} takes the caller's own credential from the vault, and this call has no access token that names the caller`);
    const credential = () => caller.token(via);
    if (mcpUrls.has(via)) return caller.connection(via).callTool(params, credential);
    return (await (upstreams.get(via) as CallerClient).callTool(params, credential)) as CallToolResult;
  };

  /** The facts for a call, the argument template of the fact config each one came from (two configs may share a name), and each lookup's full result. */
  async function gatherFacts(tool: string, args: Record<string, unknown>, meta: Record<string, unknown>, caller?: CallerCredential): Promise<{ facts: Record<string, FactRecord>; templates: Record<string, Record<string, string>>; results: Record<string, unknown> }> {
    // null-prototype, so a fact named __proto__ or constructor is a fact and not a prototype
    const facts: Record<string, FactRecord> = Object.create(null);
    const templates: Record<string, Record<string, string>> = Object.create(null);
    const results: Record<string, unknown> = Object.create(null);
    for (const f of cfg.facts.filter((f: FactConfig) => f.forTools.includes(tool))) {
      const fargs = resolveFactArgs(f.args, args, f.optional);
      if (fargs === null) continue;
      // Lookups carry the same metadata as the forwarded call: they are the gateway acting for this receipt. A failed
      // lookup, answered isError or thrown, denies the call with the answer in policy.errors; the issuer withholds it
      // under a private rule.
      let result: CallToolResult;
      try {
        result = await callUpstream(f.tool, fargs, meta, caller);
      } catch (e) {
        throw new Error(`fact "${f.name}" lookup via ${f.tool} failed: ${String(e instanceof Error ? e.message : e)}`);
      }
      if (result.isError) throw new Error(`fact "${f.name}" lookup via ${f.tool} failed: ${JSON.stringify(extractValue(result))}`);
      facts[f.name] = { tool: f.tool, args: fargs, value: extractValue(result), resultDigest: digestOf(result), provenance: "observed" };
      templates[f.name] = f.args;
      results[f.name] = result;
    }
    return { facts, templates, results };
  }

  // Calls in the last 10 seconds, 60 seconds, and day, by agent and by tool, in this process's memory. A key is an agent
  // a principal signed a grant for, or a tool in a grant's scopes, so the keys are bounded and none is forgotten while
  // calls go on.
  const rates = cfg.rateLimits ? createRateTracker(options.now, { maxSources: Infinity }) : undefined;
  const days = cfg.rateLimits ? createDayCounter(options.now ?? (() => performance.now())) : undefined;
  /**
   * The counts a call makes, this call included, and the limits it would take a count past. A call that passes no limit
   * is counted. One that would pass a limit is not, so that an agent refused at its own limit takes no share of a tool's.
   */
  const admit = (agent: string, tool: string): { counts: Omit<RateEvidence, "provenance">; over: string[] } => {
    const limits = cfg.rateLimits!;
    const named = limits.tools && Object.hasOwn(limits.tools, tool) ? tool : "*";
    const toolLimit = limits.tools && Object.hasOwn(limits.tools, named) ? limits.tools[named] : undefined;
    const keys = { agent: `agent:${agent}`, tool: `tool:${tool}` };
    const next = (key: string) => {
      const c = rates!.count(key);
      return { burst: c.burst + 1, minute: c.minute + 1, day: days!.count(key) + 1 };
    };
    const counts = { agent: next(keys.agent), tool: next(keys.tool) };
    const over = [...passedLimits(limits.agent, counts.agent, "rateLimits.agent", `by agent ${JSON.stringify(agent)}`), ...passedLimits(toolLimit, counts.tool, `rateLimits.tools[${JSON.stringify(named)}]`, `to tool ${JSON.stringify(tool)}`)];
    if (!over.length) {
      for (const key of [keys.agent, keys.tool]) {
        rates!.hit(key);
        days!.hit(key);
      }
    }
    return { counts, over };
  };

  function open(grantEnvelope: Envelope): Gateway {
    const grant = verifyDelegation(grantEnvelope, trusted);
    if (!grant.ok) throw new Error(`delegation grant rejected: ${grant.error}`);
    if (!delegationValidAt(grant.delegation, new Date().toISOString())) throw new Error("delegation grant is outside its validity window");
    const delegation = grant.delegation;
    // The principal's signature attests only the first agent of a chain. Each agent below is named by the agent above it.
    const chainAgents = grant.chain.map((d) => d.agent);
    if ([delegation.principal, ...chainAgents].some((id) => id.startsWith(OAUTH_ID_PREFIX))) throw new Error(`delegation grant rejected: it names an id that starts with ${OAUTH_ID_PREFIX}, which is kept for the clients and subjects of access tokens`);
    const delegated = chainAgents.length > 1;
    // A did:key names a key. Over this transport no caller shows that it holds one, and for a delegated grant no principal says so.
    if (delegated && delegation.agent.startsWith(DID_KEY_PREFIX)) throw new Error("delegation grant rejected: the grant is delegated and names its agent by a did:key, and the gateway cannot check that the caller holds that key");
    const principalKeyid = grant.keyid;
    const chainDigests = grantChainDigests(grantEnvelope);
    const grantDigest = chainDigests[0]!;
    revocations.reload();
    if (revocations.has(chainDigests)) throw new Error("delegation grant has been revoked");
    /** Why the grant is not in force at `at`, or null. Asked on every call, and again just before a forward. */
    const grantProblem = (at: string = new Date().toISOString()): string | null => {
      try {
        revocations.reload();
      } catch (e) {
        // fail closed: a revocation list that cannot be read revokes everything until it can
        return `cannot be checked against the revocation list (${e instanceof Error ? e.message : String(e)})`;
      }
      if (revocations.has(chainDigests)) return "has been revoked";
      if (!delegationValidAt(delegation, at)) return Date.parse(at) < Date.parse(delegation.issuedAt) ? "is not yet valid" : "has expired";
      return null;
    };
    return {
      ...session({
        kind: "grant",
        name: "delegation grant",
        scopesName: "delegation scopes",
        principal: delegation.principal,
        agent: delegation.agent,
        scopes: delegation.scopes,
        chain: chainAgents,
        delegated,
        problem: grantProblem,
        validAt: (at) => delegationValidAt(delegation, at),
        ...(delegation.build ? { build: delegation.build } : {}),
        head: {
          principal: { id: delegation.principal, keyid: principalKeyid, provenance: "attested" },
          agent: { id: delegation.agent, provenance: "attested" },
          delegation: { envelope: grantEnvelope, provenance: "attested" },
        },
        context: { grant: { principal: delegation.principal, scopes: delegation.scopes, chain: chainAgents } },
      }),
      kind: "grant",
      delegation,
      grantDigest,
    };
  }

  const tokens = cfg.oauth ? createAccessTokenVerifier(cfg.oauth, options.fetch ?? fetch) : undefined;
  async function openToken(presented: string): Promise<TokenGateway> {
    if (!tokens) throw new AccessTokenRejected("invalid", "this gateway's config has no oauth, so it accepts no access tokens");
    const checked = await tokens.verify(presented);
    // why the authorisation server could not be used is the operator's to read, not the caller's
    if (!checked.ok) throw new AccessTokenRejected(checked.outcome, checked.error, checked.detail ? { cause: checked.detail } : undefined);
    const token = checked.token;
    const agent = `${OAUTH_ID_PREFIX}${token.clientId}`;
    const problem = (at: string = new Date().toISOString()) => accessTokenProblem(token, at);
    let held: string | undefined = presented;
    const exchanged = exchanges.size ? sessionCredentials(() => held, token, exchanges) : undefined;
    const credential: Authority["credential"] | undefined = exchanged || vaultCredentials ? {
      token: (upstream, note) => {
        if (exchanges.has(upstream)) {
          note(exchanged!.record(upstream));
          return exchanged!.token(upstream);
        }
        return vaultCredentials!.token({ upstream, issuer: token.issuer, subject: token.subject }, note, () => held !== undefined);
      },
    } : undefined;
    const s = session({
      kind: "token",
      name: "access token",
      scopesName: "access token's scopes",
      principal: `${OAUTH_ID_PREFIX}${token.subject}`,
      agent,
      scopes: token.scopes.map((scope) => toolOf(scope, cfg.oauth!.scopePrefix)).filter((t): t is string => t !== null),
      chain: [agent],
      delegated: false,
      problem,
      validAt: (at) => problem(at) === null,
      // the authorisation server's signature vouched for the subject and the client; the receipt cannot repeat that check
      head: {
        principal: { id: `${OAUTH_ID_PREFIX}${token.subject}`, provenance: "observed" },
        agent: { id: agent, provenance: "observed" },
        token: { ...token, provenance: "observed" },
      },
      context: { token: { issuer: token.issuer, subject: token.subject, clientId: token.clientId, scopes: token.scopes } },
      ...(credential ? { credential } : {}),
    });
    return {
      ...s,
      kind: "token",
      token,
      accessToken() {
        if (held === undefined) throw new Error("the session is closed, and its access token is gone");
        return held;
      },
      async close() {
        held = undefined;
        // the caller's exchanged tokens end with the session
        exchanged?.clear();
        await s.close();
      },
    };
  }

  /** The calls of one session, under one grant or one access token. */
  function session(a: Authority): Omit<Gateway, "kind" | "delegation" | "grantDigest"> {
    const { chain: chainAgents, delegated, problem: grantProblem } = a;
    /**
     * Why the session may make no call at `at`, or null. A stop is apart from `problem`, which ends an HTTP session: a
     * stopped agent keeps its session, so that each call it tries gets a receipt, and a resume needs no new session.
     */
    const refusal = (at?: string): string | null => {
      const p = grantProblem(at);
      return p ? `${a.name} ${p}` : stops.problem(chainAgents);
    };
    /** Every fact id an upstream has declared it served to this session, in order of first sight. A session is one agent under one grant. */
    const consumed: string[] = [];
    const noteServedFacts = (result: CallToolResult) => {
      const ids = result._meta?.[FACTS_META_KEY];
      if (!Array.isArray(ids)) return;
      for (const id of ids) if (typeof id === "string" && !consumed.includes(id)) consumed.push(id);
    };

    /** this session's own MCP sessions with the upstreams that take the caller's credential; no two sessions share one */
    const connections = new Map<string, McpCallerUpstream>();
    const connectionFor = (upstream: string): McpCallerUpstream => {
      let c = connections.get(upstream);
      if (!c) {
        c = mcpCallerUpstream(upstream, mcpUrls.get(upstream)!, { version: GATEWAY_VERSION, ...(options.fetch ? { fetch: options.fetch } : {}) });
        connections.set(upstream, c);
        liveConnections.add(c);
      }
      return c;
    };

    async function handleCall(params: CallParams): Promise<CallToolResult> {
      const tool = params.name;
      const { text: policyText, digest: pDigest, rego: regoPolicy } = currentPolicy();
      // An embedding caller can mutate its objects while a lookup or log append is awaited. Snapshot the call and
      // approval before the first await, so the approved bytes are the bytes evaluated, logged, and forwarded. A caller
      // also cannot change the payment after its reservation was bound.
      const given = structuredClone(params.arguments ?? {});
      const send = a2aSends.has(tool) ? sendArguments(given) : { args: given };
      const args = "args" in send ? send.args : given;
      const operationId = params._meta?.[OPERATION_META_KEY];
      const suppliedApproval = params._meta?.[APPROVAL_META_KEY];
      let approvalEnvelope: unknown;
      try { approvalEnvelope = structuredClone(suppliedApproval); } catch { approvalEnvelope = undefined; }
      const receiptId = randomUUID();
      const timestamp = new Date().toISOString();
      const modelClaim = params._meta?.[MODEL_META_KEY];
      // What the agent had been shown before this call; recorded before this call's own result is seen.
      const consumedNow = [...consumed];
      const upstreamMeta = { [RECEIPT_META_KEY]: receiptId, [AGENT_META_KEY]: a.agent, [PRINCIPAL_META_KEY]: a.principal, [CHAIN_META_KEY]: chainAgents, ...(a.kind === "token" ? { [AUTHORITY_META_KEY]: "token" } : {}) };
      /** the upstreams this call asked for a credential of the caller's for, in place of the gateway's own, for the receipt */
      const credentials: CredentialRecord[] = [];
      const credentialOf = a.credential;
      const caller: CallerCredential | undefined = credentialOf && {
        token: (upstream) => credentialOf.token(upstream, (record) => {
          // noted before the credential is asked for, so the receipt of a failed one names it; a later note for the upstream replaces it
          const at = credentials.findIndex((r) => r.upstream === upstream);
          if (at < 0) credentials.push(record);
          else credentials[at] = record;
        }),
        connection: connectionFor,
      };

      let facts: Record<string, FactRecord> = {};
      let argsUnchecked: string | undefined;
      let factTemplates: Record<string, Record<string, string>> = {};
      let factResults: Record<string, unknown> = {};
      let policy: PolicyDecision;
      let execution: ReceiptPredicate["execution"] | undefined;
      /** what the upstream answered, in full: the agent gets this; the receipt gets the captured view */
      let forwarded: CallToolResult | undefined;
      let authorization: AuthorizationBundle | undefined;
      let approval: ApprovalRecord | undefined;
      let approvedWindow: { issuedAt: number; expiresAt: number } | undefined;
      const problem = refusal(timestamp);
      const inScope = a.scopes.includes(tool);
      // Only a call the grant allows is counted. One over a rate limit is refused before it can open an approval request
      // or start a fact lookup. The principal attests only the first agent of a chain, so the agents below count as it.
      const rate = rates && !problem && inScope ? admit(chainAgents[0]!, tool) : undefined;
      // Only the principal's own word for the build counts: an agent that delegates would choose the one it names below it.
      const checkBuild = (at: string) => checkTestedBuild(a.build, a.kind === "token" ? "an access token names no build" : delegated ? "the grant is delegated, and the principal signs only the first agent's build" : undefined, cfg.testedBuilds!.dir, evaluatorKeys, at);
      let build = needsTestedBuild(tool) && !problem && inScope ? checkBuild(timestamp) : undefined;
      const refusedTool = unpinned.get(tool) ?? (build?.status === "refused" ? `tested build required: ${build.reason}` : undefined) ?? ("problem" in send ? `the call was not forwarded: ${send.problem}` : undefined);
      const rule = approvalRule(tool);
      const approvalBinding = { principal: a.principal, agent: a.agent, tool, args, ...(rule?.fields ? { fields: rule.fields } : {}) };
      // Under an approval through the IdP, only the IdP's answer to the gateway's own request counts.
      const channelRule = rule?.channel;
      const answered = channelRule?.mode === "answer";
      const channelVia = channelRule?.slack ? "slack" as const : channelRule?.jira ? "jira" as const : "servicenow" as const;
      const channelName = { slack: "Slack", jira: "Jira", servicenow: "ServiceNow" }[channelVia];
      // A rule answered in a channel takes no signed approval from the call, and the IdP's rule takes none either.
      if (rule?.idp || answered) approvalEnvelope = undefined;
      // Human in the loop: a protected call without an approval either takes the envelope an approver signed for
      // this exact call, or leaves a request for one. The envelope is then checked below like one sent in `_meta`.
      let requested: Exclude<ApprovalPickup, { envelope: unknown }> | undefined;
      // Only for a call the grant and the rate limits allow: nobody is asked to approve a call that would be refused regardless.
      const askable = !delegated && !problem && inScope && !rate?.over.length && !refusedTool;
      // Through the IdP, the call is held while the configured approver is asked, once the grant and the policy allow it.
      let idp: { record?: IdpApprovalRecord; keys: IdpKey[]; problem?: string } | undefined;
      const idpRule = rule?.idp;
      const askIdp = idpRule && idpClient && idpSettings && askable ? async () => {
        try {
          const record: IdpApprovalRecord = { attestedBy: "idp-key", issuer: idpSettings.issuer, clientId: idpSettings.clientId, approver: idpRule.approver, ...(idpRule.subject !== undefined ? { subject: idpRule.subject } : {}), binding: idpSettings.binding, actionDigest: approvalActionDigest(approvalBinding) };
          // the caller is never asked to approve its own call
          const answer = approverIsCaller(idpRule.approver, undefined, approvalBinding) ? { approved: false as const, reason: "the approver is the caller" } : await idpClient.ask(idpRule.approver, approvalBinding);
          idp = answer.approved ? { record: { ...record, token: answer.token }, keys: answer.keys } : { record, keys: [], problem: answer.reason };
        } catch (e) {
          idp = { keys: [], problem: `the approver was not asked: ${e instanceof Error ? e.message : String(e)}` };
        }
      } : undefined;
      // Through a channel in answer mode, the request names a round, and the gateway asks it once the policy allows the call.
      let round: string | undefined;
      let chan: { result?: ChannelResult; text?: string } = {};
      if (answered && channels && cfg.approvals?.requests && askable) {
        try {
          const pickup = pickupChannelRound(cfg.approvals.requests.dir, approvalBinding, rule!.minApprovers, receiptId, timestamp, (r) => channels.over(r, channelVia, timestamp));
          requested = pickup;
          if (pickup.status === "pending") round = pickup.round;
        } catch (e) {
          console.error(`agent-custody gateway: approval request not recorded: ${e instanceof Error ? e.message : String(e)}`);
        }
      }
      const askAnswer = answered && channels && round !== undefined && askable;
      const askChannel = async () => {
        const r = rule!;
        const result = await channels!.run({ rule: r, binding: approvalBinding, round: round!, minApprovers: r.minApprovers, toolKnown: owner.has(tool), clear: argsInClear(effectiveRule(cfg.capture, tool, !owner.has(tool))), at: timestamp });
        const id = requested?.requestId ?? "";
        // the agent's view of the request follows the answer: a denied call is not waiting, and an approved one is forwarded
        if (requested && result.state === "denied") requested = { ...requested, status: "denied" };
        else if (result.state === "approved") requested = undefined;
        if (result.state === "denied") {
          try { denyApprovalRequest(cfg.approvals!.requests!.dir, id); } catch (e) { console.error(`agent-custody gateway: denial not recorded: ${e instanceof Error ? e.message : String(e)}`); }
        }
        const previous = requested && "previous" in requested && requested.previous ? ` (the last approval for this call ${requested.previous})` : "";
        chan = {
          result,
          ...(result.state === "waiting" ? { text: `approval required: request ${id} is waiting for an approver in ${channelName}${previous}; send the same call again once it is approved` }
            : result.state === "denied" ? { text: `an approver denied request ${id}` }
            : result.state === "failed" ? { text: result.problem } : {}),
        };
      };
      // In link mode the approver signs in the console, so the call is checked as a signed one; the message is posted after the policy.
      const linked = !!channelRule && !answered && !!channels;
      if (rule && !rule.idp && !answered && cfg.approvals?.requests && approvalEnvelope === undefined && askable) {
        try {
          const maxLifetimeSeconds = cfg.approvals.maxLifetimeSeconds ?? DEFAULT_APPROVAL_LIFETIME_SECONDS;
          const pickup = pickupApproval(cfg.approvals.requests.dir, cfg.approvals.usedDir, approvalBinding, rule.minApprovers, receiptId, timestamp, (env) => verifyApproval(env, approvalKeys, approvalBinding, { at: timestamp, minApprovers: rule.minApprovers, maxLifetimeSeconds }), { nonce: !!channelRule });
          if ("envelope" in pickup) approvalEnvelope = pickup.envelope;
          else {
            requested = pickup;
            if (channelRule && pickup.status === "pending" && pickup.nonce) round = channelRound(pickup.requestId, pickup.nonce);
          }
        } catch (e) {
          console.error(`agent-custody gateway: approval request not recorded: ${e instanceof Error ? e.message : String(e)}`);
        }
      }
      // Only an authenticated statement is embedded in the approval record. Untrusted or malformed metadata is never
      // copied there: it could carry arbitrary text from withheld arguments. Under a private rule the issuer then
      // withholds the embedded envelope as a commitment (see CLEAR_IN.approval in capture.ts), because even an
      // authentic one carries the action fields and an unsalted digest of the arguments.
      const signedApproval = rule ? verifyApprovalStatement(approvalEnvelope, approvalKeys) : undefined;
      // Signatures lie outside the signed payload. Keep only entries that independently verify: an attacker can
      // append an untrusted signature, or a forged duplicate of a trusted key id, without invalidating the approval.
      const rawEnvelope = signedApproval?.ok ? approvalEnvelope as Envelope : undefined;
      const envelope = rawEnvelope ? { ...rawEnvelope, signatures: rawEnvelope.signatures.filter((signature) => dsseVerifiers({ ...rawEnvelope, signatures: [signature] }, approvalKeys).length > 0) } : undefined;
      const checkApproval = (at: string) => {
        if (!rule) return undefined;
        // An approval names one agent, and the approver reads that id. A delegated grant gets its agent id from the agent
        // above it, not from the principal, so no approval can count for it.
        const checked = delegated
          ? { ok: false as const, error: "the grant is delegated, and a tool under an approval rule needs a grant that the principal signed" }
          : rule.idp
            ? idp?.problem !== undefined ? { ok: false as const, error: idp.problem } : idp ? verifyIdpApproval(idp.record, idp.keys, approvalBinding, at) : { ok: false as const, error: "the approver was not asked: the call is denied" }
            : answered
              ? chan.text !== undefined ? { ok: false as const, error: chan.text }
                : round !== undefined && chan.result?.state === "approved" ? verifyChannelApproval(chan.result.record, round, rule.minApprovers, at)
                : { ok: false as const, error: "the approver was not asked: the call is denied" }
              : verifyApproval(approvalEnvelope, approvalKeys, approvalBinding, { at, minApprovers: rule.minApprovers, maxLifetimeSeconds: cfg.approvals!.maxLifetimeSeconds ?? DEFAULT_APPROVAL_LIFETIME_SECONDS });
        const channelRecord = chan.result && "record" in chan.result ? chan.result.record : undefined;
        approval = { ...(envelope ? { envelope } : {}), ...(idp?.record ? { idp: idp.record } : {}), ...(channelRecord ? { channel: channelRecord } : {}), requiredApprovers: rule.minApprovers, ...(rule.fields ? { fields: rule.fields } : {}), checkedAt: at, status: checked.ok ? "approved" : "denied", approverKeyids: checked.ok ? checked.approverKeyids : [], ...(!checked.ok ? { reason: envelope || delegated || rule.idp || answered ? checked.error : "approval rejected: malformed or untrusted statement" } : {}), provenance: "observed" };
        return checked;
      };
      // an approval through the IdP is checked below, after the policy
      const initialApproval = askIdp || askAnswer ? undefined : checkApproval(timestamp);
      const approvalProblem = !initialApproval || initialApproval.ok ? undefined
        : requested?.status === "denied" ? `an approver denied request ${requested.requestId}`
        : requested ? `approval required: request ${requested.requestId} is waiting for an approver${requested.previous ? ` (the last approval for this call ${requested.previous})` : ""}; send the same call again once it is approved`
        : initialApproval.error;
      // A signed approval that is not there yet does not stop the facts and the policy: nobody is asked about a call they refuse.
      const deferred = linked && requested?.status === "pending" && !!approvalProblem;
      let operation: OperationRecord | undefined;
      let createdOperation = false;
      let attemptedOperation = false;

      // The grant is enforced in every mode: a call outside its scopes, or after it expired or was revoked, is denied
      // and never forwarded, observe mode or not. So are the rate limits. Observe mode suspends the Cedar policy, nothing else.
      if (problem) {
        policy = { decision: "deny", reasons: [], errors: [problem], policyDigest: pDigest };
      } else if (!inScope) {
        policy = { decision: "deny", reasons: [], errors: [`tool "${tool}" is not in the ${a.scopesName}`], policyDigest: pDigest };
      } else if (rate?.over.length) {
        policy = { decision: "deny", reasons: [], errors: rate.over, policyDigest: pDigest };
      } else if (refusedTool) {
        policy = { decision: "deny", reasons: [], errors: [refusedTool], policyDigest: pDigest };
      } else if (approvalProblem && !deferred) {
        policy = { decision: "deny", reasons: [], errors: [requested ? approvalProblem : `approval rejected: ${approvalProblem}`], policyDigest: pDigest };
      } else {
        try {
          ({ facts, templates: factTemplates, results: factResults } = await gatherFacts(tool, args, upstreamMeta, caller));
          if (contentChecks) {
            const checked = await contentChecks.check({ receiptId, tool, side: "args", content: args });
            if ("fact" in checked) facts = { ...facts, [ARGS_FINDINGS]: checked.fact };
            else argsUnchecked = engineFailed(contentChecks, "arguments", checked, receiptId);
          }
          const factValues = Object.fromEntries(Object.entries(facts).map(([k, f]) => [k, f.value]));
          const context = { args, facts: factValues, ...a.context, ...(rate ? { rate: rate.counts } : {}) };
          const decisions: PolicyDecision[] = [];
          for (const agentId of chainAgents) {
            const request = { agentId, tool, context };
            decisions.push(opaServer ? await opaServer.decide(request) : authzen ? await authzen.decide(request, receiptId) : regoPolicy ? evaluateRego(regoPolicy, pDigest, request) : evaluate(policyText, request));
          }
          policy = chainDecision(chainAgents, decisions);
        } catch (e) {
          policy = { decision: "deny", reasons: [], errors: [String(e instanceof Error ? e.message : e)], policyDigest: pDigest };
        }
      }
      // Observe mode: the decision is recorded, never enforced. The receipt says so on every call, so a verifier can
      // tell a policy that was being tested from one that was in force.
      if (cfg.mode === "observe" && !problem && inScope && !rate?.over.length && !refusedTool && (!approvalProblem || deferred)) policy = { ...policy, enforced: false };
      let forward = policy.decision === "allow" || policy.enforced === false;
      if (argsUnchecked && forward && cfg.mode !== "observe") {
        execution = { status: "withheld", reason: `${argsUnchecked}, so the call was not forwarded`, provenance: "observed" };
        forward = false;
      }
      if (askIdp) {
        // Nobody is asked to approve a call that the policy denies. The facts and the decision are the ones from before the hold.
        if (forward) await askIdp();
        else idp = { keys: [], problem: "the approver was not asked: the call is denied" };
        // a held call is checked when the approver has answered, inside the token's window
        const checked = checkApproval(new Date().toISOString())!;
        if (!checked.ok && forward) {
          policy = { decision: "deny", reasons: [], errors: [`approval rejected: ${checked.error}`], policyDigest: pDigest };
          forward = false;
        }
      }
      if (askAnswer) {
        // Nobody is asked about a call that the policy denies.
        if (forward) await askChannel();
        else chan = { text: "approval rejected: the approver was not asked: the call is denied" };
        const checked = checkApproval(new Date().toISOString())!;
        if (!checked.ok && forward) {
          policy = { decision: "deny", reasons: [], errors: [chan.text ?? `approval rejected: ${checked.error}`], policyDigest: pDigest };
          forward = false;
        }
      } else if (deferred && forward) {
        if (round !== undefined) await askChannel();
        if (chan.result?.state === "failed") console.error(`agent-custody gateway: ${chan.result.problem}`);
        policy = { decision: "deny", reasons: [], errors: [approvalProblem!], policyDigest: pDigest };
        forward = false;
      }
      // attested only when the AuthZEN service signed its answer for this call, and the signature held under authzen.keyFile
      const recordedPolicy = { ...policy, provenance: policy.authzen?.attestation ? "attested" as const : "observed" as const };

      // Private evidence is applied by the issuer to the whole statement. What it cannot know by itself: a fact's lookup
      // arguments are copied from the call, so a fact argument may stay in clear only when its template is a constant or
      // copies a call argument the args rule keeps in clear (the rule's `clear` names call arguments, and a fact argument
      // may carry one under another name); the template is the one of the fact config that was used, since fact names
      // are not unique across tools. And the lookups' full results, behind the facts' digests.
      // the same rule the issuer will apply: for a name no upstream offers that may be the wildcard, not the name's own
      const argsClear = new Set(effectiveRule(cfg.capture, tool, !owner.has(tool))?.args?.clear ?? []);
      const clearFactArgs = Object.fromEntries(Object.entries(factTemplates).map(([name, template]) => [name, Object.entries(template).filter(([, v]) => !v.startsWith("$args.") || argsClear.has(v.slice("$args.".length))).map(([k]) => k)]));
      // a name no upstream offers is text the agent chose: the issuer selects the rule by it and masks it in the view
      const captureCtx = { clearFactArgs, factResults, unknownTool: !owner.has(tool) };
      const head = {
        receiptId,
        timestamp,
        issuer: issuedBy,
        ...a.head,
        tool: { name: tool, provenance: "observed" as const, ...(owner.has(tool) && upstreamConfigs.length > 1 ? { upstream: owner.get(tool)! } : {}) },
        request: { args, argsDigest: digestOf(args), provenance: "claimed" as const },
        facts,
        consumed: { factIds: consumedNow, provenance: "observed" as const },
        ...(rate ? { rate: { ...rate.counts, provenance: "observed" as const } } : {}),
        ...(build ? { build } : {}),
        ...(approval ? { approval } : {}),
        operation: undefined as OperationEvidence | undefined,
      };

      const financial = operationRule(tool);
      if (forward && financial) {
        try {
          if (typeof operationId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(operationId)) throw new Error(`financial calls require a stable UUID in _meta["${OPERATION_META_KEY}"]`);
          const budget = cfg.operations!.budgets.find((b) => b.id === financial.budget)!;
          if (args[financial.currencyField] !== budget.currency) throw new Error(`operation currency must match budget ${budget.id}`);
          const amount = args[financial.amountField];
          if (typeof amount !== "number" || !Number.isSafeInteger(amount) || amount <= 0) throw new Error("operation amount must be a positive safe integer in minor units");
          const reserved = operations!.reserve({ id: operationId, issuerKeyid: issuer.keyid, providerDigest: providerDigest(tool), principal: a.principal, agent: a.agent, tool, argsDigest: digestOf(args), budget: budget.id, currency: budget.currency, amount, limit: budget.limit, originalReceiptId: receiptId, unsent: { ...head, policy: recordedPolicy } });
          operation = reserved.operation;
          createdOperation = reserved.created;
          head.operation = operationEvidence(operation, operation.status === "submitted" && !createdOperation ? "unknown" : operation.status);
        } catch (e) {
          execution = { status: "withheld", reason: `operation not forwarded: ${e instanceof Error ? e.message : String(e)}`, provenance: "observed" };
        }
      }

      /** The answer to a retry of an existing operation: the stored outcome, which the retry receipt below records as withheld. */
      let cached: CallToolResult | undefined;
      if (!execution && operation && !createdOperation) {
        // An existing reservation can mean another process is still forwarding, or died immediately afterwards.
        // Never repeat the side effect. Reconciliation is the only path from an uncertain operation to closure.
        // The retry gets a receipt of its own, so that the log shows the agent asked again and what it was told.
        const settled = operation.reconciliation as OperationClosing | undefined;
        // a closed operation keeps the provider's result in `result`, and the closing receipt's id beside its bundle
        const result = operation.result as CallToolResult | undefined;
        const receipt = settled?.bundle ? settled.receiptId ?? settled.predicate!.receiptId : operation.originalReceiptId;
        cached = { ...(result ?? { isError: true, content: [{ type: "text" as const, text: head.operation!.status === "failed" ? "Operation failed and the call was not sent; use a new operation id to try again" : `Operation outcome is ${head.operation!.status}; reconcile with the provider before taking further action` }] }), _meta: { ...result?._meta, [RECEIPT_META_KEY]: receipt, ...(operation.original && !existsSync(`${cfg.receiptsDir}/${operation.originalReceiptId}.json`) ? { "agent-custody/authorization": operation.original } : {}) } };
        execution = { status: "withheld", reason: `existing operation: not forwarded again; the stored outcome is ${head.operation!.status}`, provenance: "observed" };
      }

      if (!execution && forward && consequential(tool)) {
        // A consequential call is committed to the log before it goes out, so that evidence of the side effect exists
        // before the side effect does, whatever the policy decided: an observe-mode deny is forwarded too. If the log
        // will not take the authorization, the call is not forwarded; in observe mode nothing is withheld, and the
        // missing authorization is printed instead, unless the call is financial or the mode is strict.
        try {
          authorization = await issuer.authorize({ ...head, policy: recordedPolicy }, captureCtx);
        } catch (e) {
          if (cfg.mode === "observe" && !financial && !cfg.strict) console.error(`agent-custody gateway (observe mode): the log did not commit the authorization for ${tool}, receipt ${receiptId}; the call was forwarded without it: ${String(e instanceof Error ? e.message : e)}`);
          else execution = { status: "withheld", reason: `the log did not commit the authorization, so the call was not forwarded: ${String(e instanceof Error ? e.message : e)}`, provenance: "observed" };
        }
        if (authorization && operation) {
          try {
            operation = operations!.saveAuthorization(operation.id, authorization);
          } catch (e) {
            // Recovery closed this operation as "not forwarded" while the log held the authorization. Its closing receipt
            // has this receipt id, so no second receipt is issued. The call is not forwarded.
            return { isError: true, content: [{ type: "text", text: `Not executed: ${String(e instanceof Error ? e.message : e)} (receipt ${receiptId})` }], _meta: { [RECEIPT_META_KEY]: receiptId, [OPERATION_META_KEY]: operationEvidence(operations!.get(operation.id) ?? operation) } };
          }
        }
      }

      let late = execution ? null : forward ? refusal() : null;
      if (!execution && !late && forward && build) {
        // the call may have waited for an approver: the result may have expired, or a later test run failed
        build = checkBuild(new Date().toISOString());
        if (build.status === "refused") execution = { status: "withheld", reason: `tested build required before the call was forwarded: ${build.reason}`, provenance: "observed" };
      }
      if (!execution && !late && forward && rule) {
        // No awaits between this fresh check, the persistent atomic claim, and entering the upstream call. The
        // claim is shared across sessions and processes, and a storage error withholds the side effect.
        const at = new Date().toISOString();
        const checked = checkApproval(at)!;
        if (!checked.ok) {
          execution = { status: "withheld", reason: `approval rejected before the call was forwarded: ${checked.error}`, provenance: "observed" };
        } else {
          try {
            consumeApproval(cfg.approvals!.usedDir, checked.approval.approvalId, receiptId, at);
            // A synchronous durable claim can block on storage. Recheck after it returns, because the grant or
            // approval may have expired (or the grant been revoked) during that wait. A refusal keeps the claim.
            const afterConsume = new Date().toISOString();
            const finalCheck = checkApproval(afterConsume)!;
            // Signature verification can be slow too. Read revocations after it, immediately before the cheap
            // final window check, so a revocation made during that work still withholds this call.
            late = refusal();
            approval = { ...approval!, consumedAt: afterConsume };
            if (!finalCheck.ok) execution = { status: "withheld", reason: `approval rejected before the call was forwarded: ${finalCheck.error}`, provenance: "observed" };
            else approvedWindow = { issuedAt: Date.parse(finalCheck.approval.issuedAt), expiresAt: Date.parse(finalCheck.approval.expiresAt) };
          } catch (e) {
            const reason = `approval could not be consumed: ${String(e instanceof Error ? e.message : e)}`;
            approval = { ...approval!, status: "denied", reason };
            execution = { status: "withheld", reason, provenance: "observed" };
          }
        }
      }
      if (execution) {
        // withheld: nothing was forwarded
      } else if (late) {
        // the grant ran out or was revoked, or the agent was stopped, while the facts were gathered or the authorization logged
        execution = { status: "withheld", reason: `the ${late} before the call was forwarded`, provenance: "observed" };
      } else if (forward) {
        try {
          // The upstream learns which receipt this call is, and who the grant says is calling. An upstream that keeps
          // state, such as the memory server, cites the receipt as the source of what it stores.
          // the findings come from what the agent wrote: an upstream must not take them for what the gateway saw
          const observed = Object.fromEntries(Object.entries(facts).filter(([k]) => k !== ARGS_FINDINGS).map(([k, f]) => [k, f.value]));
          // Signature checks and revocation-file I/O can themselves take time. Sample once more after all of them,
          // using the authenticated window directly, so this last check does no crypto or storage before forwarding.
          const forwardAt = new Date().toISOString();
          const forwardMs = Date.parse(forwardAt);
          if (approval) approval = { ...approval, checkedAt: forwardAt, ...(approval.consumedAt ? { consumedAt: forwardAt } : {}) };
          if (rule && (!approvedWindow || forwardMs < approvedWindow.issuedAt || forwardMs >= approvedWindow.expiresAt)) {
            const reason = approvedWindow && forwardMs < approvedWindow.issuedAt ? "approval is not yet valid" : "approval has expired";
            approval = { ...approval!, status: "denied", reason, approverKeyids: [] };
            execution = { status: "withheld", reason: `approval rejected before the call was forwarded: ${reason}`, provenance: "observed" };
          } else if (!a.validAt(forwardAt)) {
            execution = { status: "withheld", reason: `the ${a.name} is outside its validity window before the call was forwarded`, provenance: "observed" };
          } else {
            attemptedOperation = !!operation;
            const result = await callUpstream(tool, args, { ...upstreamMeta, [OBSERVED_META_KEY]: observed, ...(operation ? { [OPERATION_META_KEY]: { id: operation.id, idempotencyKey: operation.idempotencyKey } } : {}) }, caller);
            const evidence = upstreamEvidenceOf(result);
            forwarded = result;
            execution = { status: result.isError ? "failed" : "executed", result, resultDigest: digestOf(result), provenance: "observed", ...(evidence ? { upstream: evidence } : {}) };
            if (operation) operation = operations!.update(operation.id, { status: outcome(operation, result), result });
          }
        } catch (e) {
          if (e instanceof RestRequestRefused) {
            // The REST connector sent nothing: the call is withheld, and an operation closes as failed, below.
            attemptedOperation = false;
            execution = { status: "withheld", reason: `the call was not forwarded: ${e.message}`, provenance: "observed" };
          } else {
            execution = { status: "error", error: String(e instanceof Error ? e.message : e), provenance: "observed" };
            if (operation) operation = operations!.update(operation.id, { status: "unknown" });
          }
        }
      } else {
        execution = { status: "denied", reason: [...policy.reasons, ...policy.errors].join("; ") || "no permit policy matched", provenance: "observed" };
      }

      // The decision on the result, for a tool the config names: the same policy decides again, for every agent of the
      // chain, with the upstream's answer in the context, before the agent gets any of it. A deny withholds the result,
      // or, with redact, delivers it without those fields once the policy allows what is left.
      let resultPolicy: ReceiptPredicate["resultPolicy"];
      /** what the agent gets in place of the upstream's answer */
      let answer: CallToolResult | undefined;
      let withheldBecause: string | undefined;
      const onResult = resultRule(tool);
      if (onResult && forwarded) {
        const upstreamAnswer = forwarded;
        const denied = (e: unknown): PolicyDecision => ({ decision: "deny", reasons: [], errors: [String(e instanceof Error ? e.message : e)], policyDigest: pDigest });
        const decideOn = async (result: { isError: boolean; value: unknown }, findings?: ContentFindings): Promise<PolicyDecision> => {
          try {
            // the call's context, the same counts included, so that a rule on the call reads the same on the result
            const context = { args, facts: { ...Object.fromEntries(Object.entries(facts).map(([k, f]) => [k, f.value])), ...(findings ? { [RESULT_FINDINGS]: findings } : {}) }, ...a.context, ...(rate ? { rate: rate.counts } : {}), result };
            const decisions: PolicyDecision[] = [];
            for (const agentId of chainAgents) {
              const request = { agentId, tool, context };
              decisions.push(opaServer ? await opaServer.decide(request) : regoPolicy ? evaluateRego(regoPolicy, pDigest, request) : evaluate(policyText, request));
            }
            return chainDecision(chainAgents, decisions);
          } catch (e) {
            return denied(e);
          }
        };
        let decision: PolicyDecision;
        let outcome: "delivered" | "withheld" | "redacted" = "withheld";
        let redaction: NonNullable<ReceiptPredicate["resultPolicy"]>["redaction"];
        let found: FactRecord | undefined;
        // an answer the policy cannot read, or a step that throws, is a deny
        try {
          const read = resultInput(upstreamAnswer);
          let unchecked: string | undefined;
          if (!("error" in read) && contentChecks) {
            const checked = await contentChecks.check({ receiptId, tool, side: "result", content: read.value });
            if ("fact" in checked) found = checked.fact;
            else unchecked = engineFailed(contentChecks, "result", checked, receiptId);
          }
          const findings = found?.value as ContentFindings | undefined;
          decision = "error" in read ? denied(read.error) : unchecked ? denied(unchecked) : await decideOn(read, findings);
          if (!("error" in read) && !unchecked && cfg.mode !== "observe") {
            // what the policy read and nothing else: the text, the structured content, and the error flag, never the upstream's _meta
            const first = Array.isArray(upstreamAnswer.content) ? upstreamAnswer.content[0] : undefined;
            const text = first?.type === "text" ? first.text : undefined;
            const rebuilt = (value: unknown, body: string | undefined): CallToolResult => ({ content: body === undefined ? [] : [{ type: "text", text: body }], ...(upstreamAnswer.structuredContent !== undefined ? { structuredContent: value as Record<string, unknown> } : {}), ...(upstreamAnswer.isError ? { isError: true } : {}) });
            if (decision.decision === "allow") {
              outcome = "delivered";
              answer = rebuilt(read.value, text);
            } else if (onResult.redact) {
              const cut = redactFields(read.value, onResult.redact);
              const again = Object.keys(cut.removed).length ? await decideOn({ isError: read.isError, value: cut.value }, findings && withoutRemoved(findings, Object.keys(cut.removed))) : undefined;
              if (again?.decision === "allow") {
                outcome = "redacted";
                redaction = { fields: cut.removed, decision: "allow", reasons: again.reasons, policyDigest: again.policyDigest };
                // no number in the text was rounded (resultInput), so writing it again changes no value, only how one is written
                answer = rebuilt(cut.value, text === undefined ? undefined : JSON.stringify(cut.value));
              }
            }
          }
        } catch (e) {
          decision = denied(e);
          outcome = "withheld";
          answer = undefined;
          redaction = undefined;
        }
        if (cfg.mode === "observe") {
          decision = { ...decision, enforced: false };
          outcome = "delivered";
        }
        // the policy ids only: an error message can quote the result the agent does not get
        if (outcome === "withheld") withheldBecause = decision.reasons.join("; ") || (decision.errors.length ? "the policy could not decide on the result" : "no permit policy matched");
        resultPolicy = { ...decision, provenance: "observed", outcome, ...(redaction ? { redaction } : {}), ...(found ? { facts: { [RESULT_FINDINGS]: found } } : {}) };
      }
      // the facts an upstream says it served reach the agent with the result: none with a withheld result, and none with
      // a redacted one, since the gateway cannot tell which of them the redaction removed
      if (forwarded && (!resultPolicy || resultPolicy.outcome === "delivered")) noteServedFacts(forwarded);
      // an upstream error stands in for the result, and can carry what a decision on the result would keep from the agent
      const errorKept = execution.status === "error" && !!onResult && cfg.mode !== "observe";
      const receiptCtx = errorKept ? { ...captureCtx, errorKept: true } : captureCtx;

      // Only a call known never to have been forwarded may release a reservation without a provider record, and only
      // after its receipt is in the log. That receipt is kept as the operation's closing intent first, so that
      // `reconcile` appends the same receipt when this append fails.
      const unsent = operation && createdOperation && !attemptedOperation ? operation : undefined;
      if (operation) head.operation = operationEvidence(operation, unsent ? "failed" : operation.status === "submitted" && !createdOperation ? "unknown" : operation.status);
      // The call is done, so a log outage now must not tell the agent it failed: the receipt waits in the outbox. An
      // operation keeps the old order, because its record holds the bundle and its retry is idempotent. Strict mode
      // keeps no outbox: the authorization is in the log, and a receipt the log refuses leaves the call incomplete.
      let issued: ReceiptBundle | undefined;
      let logPending = false;
      const predicate: ReceiptPredicate = {
        ...head,
        ...(build ? { build } : {}),
        ...(approval ? { approval } : {}),
        session: { id: null, toolUseId: null, provenance: "claimed" },
        model: { id: typeof modelClaim === "string" ? modelClaim : null, provenance: "claimed" },
        policy: recordedPolicy,
        ...(authorization ? { authorization } : {}),
        ...(credentials.length ? { credentials } : {}),
        execution,
        ...(resultPolicy ? { resultPolicy } : {}),
      };
      try {
        if (unsent) {
          // The claim and the signed bytes are stored in one transaction, with the salts of the authorization's view,
          // so that `reconcile` appends exactly this receipt when the append below fails.
          const earlier = (operations!.get(unsent.id)!.reconciliation as OperationClosing | undefined)?.bundle;
          try {
            issued = earlier ?? await issuer.issue(predicate, receiptCtx, (prepared) => operations!.claimPrepared(unsent.id, predicate, prepared) as PreparedReceipt);
            finishOperation(unsent.id, issued);
          } catch (e) {
            if (!(e instanceof OperationClosed)) throw e;
            issued = e.bundle as ReceiptBundle;
          }
        } else issued = await issuer.issue(predicate, receiptCtx, undefined, { deferLog: !operation && !cfg.strict });
      } catch (e) {
        if (!(e instanceof ReceiptPending)) {
          // an agent told only that the gateway failed would send again a call that went upstream
          const sent = execution.status === "executed" || execution.status === "failed" ? "the call ran" : execution.status === "error" ? "the call was sent upstream" : undefined;
          if (sent) throw new Error(`${sent}, and its receipt could not be issued: ${e instanceof Error ? e.message : String(e)}`, { cause: e });
          throw e;
        }
        console.error(`agent-custody gateway: ${e.message}`);
        logPending = true;
      }
      if (operation && createdOperation && attemptedOperation) operations!.update(operation.id, { original: issued! });

      const meta = { [RECEIPT_META_KEY]: receiptId, ...(head.operation ? { [OPERATION_META_KEY]: head.operation } : {}), ...(logPending ? { [LOG_PENDING_META_KEY]: true } : {}), ...(requested ? { [APPROVAL_REQUEST_META_KEY]: { requestId: requested.requestId, status: requested.status } } : {}) };
      const refuse = (text: string): CallToolResult => ({ isError: true, content: [{ type: "text", text: `${text} (receipt ${receiptId})` }], _meta: meta });
      switch (execution.status) {
        // the agent gets the real result, the real reason, and the real error, but for what a decision on the result keeps
        // from it: what a capture rule withholds is withheld from the receipt only
        case "denied":
          return refuse(`Denied by policy: ${execution.reason as string}`);
        case "error":
          if (errorKept) return refuse("Upstream error: see the receipt");
          return refuse(`Upstream error: ${execution.error as string}`);
        case "withheld":
          if (cached) return { ...cached, _meta: { ...cached._meta, [OPERATION_META_KEY]: head.operation, [RETRY_RECEIPT_META_KEY]: receiptId } };
          return refuse(`Not executed: ${execution.reason as string}`);
        default: {
          // the call ran: the agent is told so, so that it does not send it again
          if (withheldBecause !== undefined) return refuse(`Denied by policy: the call ran, and its result is withheld: ${withheldBecause}`);
          const result = answer ?? forwarded ?? (execution.result as CallToolResult);
          return { ...result, _meta: { ...result._meta, ...meta } };
        }
      }
    }

    return {
      agentId: a.agent,
      problem: grantProblem,
      grantProblem,
      async listTools() {
        const problem = refusal();
        if (problem) throw new Error(problem);
        const inScope = offered.map((o) => o.definition).filter((t) => a.scopes.includes(t.name) && !unpinned.has(t.name));
        // Rego, an OPA server, and an AuthZEN service cannot decide with the arguments unknown, and observe mode forwards what the policy denies.
        if (rego || opaServer || authzen || cfg.mode === "observe") return inScope;
        const { text } = currentPolicy();
        const unknownKeys = rates ? ["args", "facts", "rate"] : ["args", "facts"];
        return inScope.filter((t) => chainAgents.every((agentId) => couldAllow(text, { agentId, tool: t.name, context: a.context }, unknownKeys)));
      },
      handleCall,
      async close() {
        // a session holds what it consumed, and its own MCP sessions with the upstreams that take the caller's credential; the host owns the upstreams
        for (const c of connections.values()) {
          liveConnections.delete(c);
          await c.close().catch(() => undefined);
        }
        connections.clear();
      },
    };
  }

  if (cfg.log && !cfg.precommit.length && !cfg.strict) console.error("agent-custody gateway: a remote log is set and precommit is empty: every call is forwarded before its receipt is logged. Name the consequential tools in precommit, or [\"*\"]; requirePrecommit makes this an error");
  let flushing: Promise<FlushResult> | undefined;
  const flushOutbox = () => flushing ??= (async () => {
    const r = await issuer.flushOutbox();
    if (r.setAside) console.error(`agent-custody gateway: ${r.setAside} outbox entr${r.setAside === 1 ? "y is" : "ies are"} damaged, or not signed under its file name; renamed to .bad and not appended`);
    if (r.foreign) console.error(`agent-custody gateway: ${r.foreign} outbox entr${r.foreign === 1 ? "y is" : "ies are"} signed by a key other than ${issuer.keyid.slice(0, 12)}; left in the outbox and not appended. Restore the key that signed them, or move them away`);
    for (const line of refusedLines(r)) console.error(`agent-custody gateway: ${line}`);
    if (r.error) console.error(`agent-custody gateway: ${r.pending} receipt(s) wait in the outbox: ${r.error}`);
    return r;
  })().finally(() => { flushing = undefined; });
  const autoFlush = () => void flushOutbox().catch((e) => console.error(`agent-custody gateway: the outbox flush failed: ${e instanceof Error ? e.message : String(e)}`));
  // strict mode never adds to the outbox; receipts left there from before it was turned on are appended once, at start
  const outboxTimer = options.autoFlush && !cfg.strict ? setInterval(autoFlush, 30_000).unref() : undefined;
  if (options.autoFlush) autoFlush();

  return {
    keyid: issuer.keyid,
    open,
    oauth: cfg.oauth,
    accessTokens: tokens,
    openToken,
    revoke,
    policyDigest: () => currentPolicy().digest,
    tools: () => offered.map((o) => o.definition.name),
    offered: () => [...offered],
    toolReports: () => reports,
    revoked: () => revocations.list(),
    async reconcile(operationId) {
      if (!operations) throw new Error("gateway has no financial operations configured");
      const op = operations.get(operationId);
      if (!op) throw new Error("operation not found");
      if (op.issuerKeyid !== issuer.keyid || op.providerDigest !== providerDigest(op.tool)) throw new Error("operation provider or gateway identity changed; use the original configuration");
      let intent = op.reconciliation as OperationClosing | undefined;
      if (intent?.bundle) return intent.bundle;
      if (!intent) {
        if (op.status === "failed") throw new Error("operation was never forwarded and needs no provider reconciliation");
        // SQLite is shared on this machine. A live creator may still be about to send, or awaiting its response;
        // reconciliation cannot release its budget underneath that forward. A process with the same PID but another
        // start time is not the creator. A start time that cannot be read fails closed.
        if (op.status === "submitted" && ownerAlive(op)) throw new Error("operation is still submitted by a live process; wait for its outcome before reconciling");
        const original = op.original as ReceiptBundle | AuthorizationBundle | undefined;
        if (!original) {
          // The authorization is saved before the forward. A dead creator and no authorization prove that the call was
          // never sent. Close it with a receipt that says so, then release the reservation.
          const unsent = op.unsent as AuthorizationPredicate | undefined;
          if (!unsent) throw new Error("operation has no committed authorization and no record of the call; it was not forwarded");
          const predicate: ReceiptPredicate = {
            ...unsent, receiptId: op.originalReceiptId, timestamp: new Date().toISOString(),
            session: { id: null, toolUseId: null, provenance: "claimed" }, model: { id: null, provenance: "claimed" },
            operation: operationEvidence(op, "failed"),
            execution: { status: "withheld", reason: "the gateway stopped before it forwarded the call; the call was not forwarded", provenance: "observed" },
          };
          intent = operations.claimReconciliation(op.id, { predicate }, true) as OperationClosing;
        }
      }
      if (!intent) {
        const original = op.original as ReceiptBundle | AuthorizationBundle;
        const checked = dsseVerify(original.envelope, [gatewayKey]);
        if (!checked.ok) throw new Error("stored original operation signature is invalid");
        const initial = (checked.payload as ReceiptStatement).predicate;
        const lookup = lookupFor(op);
        const result = await callUpstream(lookup.tool, lookup.args);
        const identity = providerField(result, lookup.identityPath);
        if (identity !== op.idempotencyKey) throw new Error("provider record does not bind this operation's idempotency key; the reservation is retained");
        const value = providerField(result, lookup.statusPath);
        const status = typeof value === "string" && !result.isError ? lookup.confirmed.includes(value) ? "confirmed" : lookup.failed.includes(value) ? "failed" : null : null;
        if (!status) throw new Error("provider outcome remains pending or unknown; the reservation is retained");
        const predicate: ReceiptPredicate = {
          receiptId: randomUUID(), timestamp: new Date().toISOString(),
          issuer: issuedBy,
          principal: initial.principal, agent: initial.agent, delegation: initial.delegation, ...(initial.token ? { token: initial.token } : {}),
          session: { id: null, toolUseId: null, provenance: "claimed" }, model: { id: null, provenance: "claimed" },
          tool: initial.tool, request: { args: lookup.args, argsDigest: digestOf(lookup.args), provenance: "claimed" },
          facts: {}, policy: { decision: "allow", reasons: ["reconciliation: the gateway read the provider record and evaluated no policy"], errors: [], policyDigest: currentPolicy().digest, provenance: "observed" },
          operation: operationEvidence(op, status), reconciliation: { original, lookup },
          execution: { status: "executed", result, resultDigest: digestOf(result), provenance: "observed" },
        };
        intent = operations.claimReconciliation(op.id, { predicate }) as OperationClosing;
      }
      return closeOperation(op.id, intent);
    },
    flushOutbox,
    pendingReceipts: () => issuer.pending(),
    refusedReceipts: () => issuer.refused(),
    async close() {
      closing.abort();
      if (outboxTimer) clearInterval(outboxTimer);
      rates?.close();
      await flushing?.catch(() => {});
      for (const c of liveConnections) await c.close().catch(() => undefined);
      liveConnections.clear();
      for (const c of upstreams.values()) await c.close();
      operations?.close();
    },
    ...(vaultConsent ? { vaultConsent } : {}),
  };
}

/** The receipt that closes an operation: the predicate and its signed bytes before the log append, and only the bundle and its receipt id after it. */
type OperationClosing = { predicate?: ReceiptPredicate; prepared?: PreparedReceipt; bundle?: ReceiptBundle; receiptId?: string };

/** One gateway for the grant the config names: what `agent-custody gateway` serves over stdio. Closing it closes the host. */
export async function createGateway(cfg: GatewayConfig, options: GatewayOptions = {}): Promise<Gateway> {
  if (!cfg.grantFile) throw new Error("config needs grantFile for a single-grant gateway; over HTTP each connection presents its own grant");
  const host = await createGatewayHost(cfg, options);
  let session: Gateway;
  try {
    session = host.open(JSON.parse(readFileSync(cfg.grantFile, "utf8")) as Envelope);
  } catch (e) {
    await host.close();
    throw e;
  }
  return {
    ...session,
    async close() {
      await session.close();
      await host.close();
    },
  };
}

/** Exposes the gateway as an MCP server over stdio. Everything diagnostic must go to stderr. */
export async function serveStdio(gw: Gateway): Promise<void> {
  const server = new Server({ name: "agent-custody-gateway", version: GATEWAY_VERSION }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: await gw.listTools() }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => gw.handleCall(req.params as CallParams));
  await server.connect(new StdioServerTransport());
  await new Promise<void>((resolve) => {
    server.onclose = resolve;
  });
}
