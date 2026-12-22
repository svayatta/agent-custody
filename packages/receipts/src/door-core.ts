// The door's decision, apart from where it runs. Classify an arrival, read its body, run the policy, commit the
// authorization of a request that can change something, relay it to an origin with fetch, and write the receipt once
// the outcome is known. Nothing here reads a file, the environment, or a socket: the key, the trusted keys, the policy
// text, the revocation list, the secrets, and the receipt issuer come in a `DoorIO`. The Node door (door.ts) builds one
// from its files; a Worker builds one from its bindings. Both decide with this code, so their receipts are the same.
import type { IncomingHttpHeaders } from "node:http";
import type { CaptureConfig } from "./capture.ts";
import { scanProblem } from "./request-body.ts";
import type { DoorConfig, DoorRouteConfig } from "./config.ts";
import { captureKeyFrom } from "./capture.ts";
import { digestOf, sha256Hex, type Envelope, type KeyPair, type PublicKeyRef } from "./crypto.ts";
import { DID_KEY_PREFIX } from "./did-key.ts";
import { decodeDelegation, delegationValidAt, grantChainDigests, verifyDelegation, type Delegation } from "./delegation.ts";
import { parseGrantHeader, GRANT_HEADER } from "./grant-header.ts";
import { accessTokenIssuer, bearerAccessToken, bearerChallenge, createAccessTokenVerifier, OAUTH_ID_PREFIX, resourceMetadata, scopeOf, type AccessTokenCheck, type AccessTokenRecord, type AccessTokenVerifier, type ResourceMetadata } from "./access-token.ts";
import { MAX_PASSPORT_HEADER, PASSPORT_HEADER, parsePassportHeader, passportSignedBy, verifyPassport } from "./passport.ts";
import { canonicalRegistry, compileAdmissionLists, type AdmissionLists } from "./admission.ts";
import type { Issuer } from "./issue.ts";
import { ReceiptPending, refusedLines, type FlushResult } from "./receipt-pending.ts";
import { contentDigestMatches, createWebBotAuthVerifier, normalizeAuthority, type NonceStore, type SignatureCheck, type SignedRequest } from "./web-bot-auth.ts";
import { createHistoryTracker, createSeenCounter, fingerprintKey, FORM_REPORT_HEADER, historySource, observationOf, signalsOf, type ArrivalBehaviour, type ArrivalFingerprint, type TlsObservation } from "./door-signals.ts";
import { createPartnerEngine, PARTNER_FACT, PARTNER_TOOL, type ArrivalPartner, type PartnerVerdict } from "./door-partner.ts";
import { chainDecision, evaluate, hasPermitRule, policyDigest, policyParseErrors, policyReadsBody, type PolicyDecision } from "./policy.ts";
import type { AuthorizationBundle, FactRecord, ReceiptPredicate } from "./receipt.ts";

export const DOOR_VERSION = "0.1.0";
/** on every answer the door gives: the receipt that records the decision */
export const RECEIPT_HEADER = "x-agent-custody-receipt";
/** on every answer: `verified`, `claimed`, or `unknown`, what the door made of the arrival */
export const CLASS_HEADER = "x-agent-custody-class";
/** the fact the door records for every arrival, and the policy reads as `context.facts.arrival` */
export const ARRIVAL_FACT = "arrival";
/** the header an agent may use to name itself without a grant; recorded as claimed, never checked */
export const AGENT_HEADER = "x-agent-custody-agent";
/** in authz mode: the original request's method and target, as nginx `auth_request` and Envoy `ext_authz` are configured to send them */
export const ORIGINAL_METHOD_HEADER = "x-original-method";
export const ORIGINAL_URI_HEADER = "x-original-uri";
/** the reason an allowed authz receipt carries: the door decided, and the proxy, not the door, relays */
export const AUTHZ_ALLOWED_REASON = "allowed; the door answered the proxy's authz check and relays nothing: the proxy relays the request, and the door sees neither its body nor the origin's answer";

export type ArrivalClass = "verified" | "claimed" | "unknown";

/** What the door observed about one arrival. Every field is the door's own observation; none is the caller's claim about itself except `declared`, which says so. */
export interface Arrival {
  class: ArrivalClass;
  /** the agent named in a verified grant, else `oauth:<client_id>` of a verified access token, else the signature agent of a verified signature, else the name the caller declared, else "unknown" */
  subject: string;
  /**
   * What became of the grant header: a trusted grant in scope for this route, one out of scope, one that did not verify,
   * one revoked (`revoked`: it, or a grant above it in its chain, is in `revokedGrants`, or that file cannot be read),
   * one presented by another agent (`wrong-sender`: the request is signed by a signature agent, or a did:key, the grant does not name),
   * or none.
   */
  grant: "verified" | "out-of-scope" | "invalid" | "revoked" | "wrong-sender" | "absent";
  grantError?: string;
  /**
   * What became of an OAuth access token in `Authorization: Bearer` that names the configured issuer, when the door has
   * `oauth` and no grant was presented: one in scope for this route, one out of scope, one that did not verify, or one
   * the door could not check because the authorisation server's metadata or keys could not be read. Absent when no such
   * token was presented; a JWT from another issuer is the origin's, and is relayed untouched.
   */
  token?: "verified" | "out-of-scope" | "invalid" | "unavailable";
  tokenError?: string;
  /** What became of an RFC 9421 signature tagged `web-bot-auth`: see `SignatureCheck`. `unchecked` when the door has no `webBotAuth` config */
  signature: SignatureCheck["outcome"];
  /** the `Signature-Agent` origin, or the did:key that is the signature's keyid; checked only when `signature` is `verified` */
  signatureAgent?: string;
  /** the signature's keyid, the RFC 7638 thumbprint of the agent's key, or a did:key; checked only when `signature` is `verified` */
  signatureKeyid?: string;
  signatureError?: string;
  /** the agent name from the `x-agent-custody-agent` header, when sent; a claim */
  declared?: string;
  /** what became of an agent registry passport; absent when none was presented */
  passport?: ArrivalPassport;
  /** the site's admission lists this arrival's agent is on, when the door has lists; absent otherwise, and from `classifyArrival` alone */
  admission?: ArrivalAdmission;
  remote: string;
  method: string;
  path: string;
  route: string;
  /** how often this source has arrived lately, counted by this door process; set by the door, absent from `classifyArrival` alone */
  rate?: ArrivalRate;
  /** what became of the challenge token, when the door is configured to challenge; absent otherwise, and from `classifyArrival` alone */
  challenge?: ArrivalChallenge;
  /** what became of the question to the partner engine, when the door asks one about this route; absent otherwise, and from `classifyArrival` alone. The verdict itself is the `partner` fact, present only when `outcome` is `verified` */
  partner?: ArrivalPartner;
  /** what the request and its connection look like, when the door has `behaviour` configured; absent otherwise, and from `classifyArrival` alone. Signals, never a verdict (door-signals.ts) */
  fingerprint?: ArrivalFingerprint;
  /** how the source acts over time, when the door has `behaviour` configured; absent otherwise, and from `classifyArrival` alone */
  behaviour?: ArrivalBehaviour;
}

/**
 * The outcome of a human challenge. `passed`: the provider confirmed the token, so the provider judged a person present
 * at the time it was solved. `failed`: the provider refused it, with its error codes. `unavailable`: the provider did
 * not answer in time. `absent`: no token was sent. A passed challenge does not change `class`: it says nothing about who
 * the arrival is, only that a provider's test was passed in front of it.
 */
export interface ArrivalChallenge {
  provider: "turnstile" | "hcaptcha";
  outcome: "passed" | "failed" | "unavailable" | "absent";
  error?: string;
}

const CHALLENGE_VERIFY_URL = { turnstile: "https://challenges.cloudflare.com/turnstile/v0/siteverify", hcaptcha: "https://api.hcaptcha.com/siteverify" } as const;
/** a provider token is about 2 KB; a longer value is refused as failed without calling the provider */
export const MAX_CHALLENGE_TOKEN = 4096;
/**
 * Error codes that are the provider's or the operator's fault, not the token's: a rotated secret, a site key that does not
 * match it, an outage. Every person would get one, so they are `unavailable`, which a policy handles as the provider's
 * state, and never `failed`, which a policy may treat as an attack. Token faults (`invalid-input-response`,
 * `timeout-or-duplicate`, `expired-input-response`, `already-seen-response`, `missing-input-response`) stay `failed`.
 */
const PROVIDER_FAULT_CODES = new Set(["internal-error", "missing-input-secret", "invalid-input-secret", "bad-request", "sitekey-secret-mismatch", "invalid-sitekey", "missing-sitekey", "invalid-remoteip"]);

export interface ChallengeCheck {
  provider: "turnstile" | "hcaptcha";
  secret: string;
  token: string;
  /** the client's address, sent as `remoteip` only when the door knows it is the client's and not a proxy's */
  remoteIp?: string;
  /** the hostnames of the pages that render the widget, lowercase */
  hostnames: string[];
  /** the widget's action, when one is required (Turnstile) */
  action?: string;
  /** the public site key; sent to hCaptcha, whose secret belongs to the account, so a token from another of its site keys is refused */
  siteKey?: string;
  timeoutMs: number;
}

/**
 * Asks the provider whether the token is good. The token and the secret go to the provider only; neither is recorded,
 * and a redirect is never followed, since it would resend both to the Location's host. `success` is not enough: the
 * token must have been issued on one of the site's own hostnames, and for the configured action, or a token solved on
 * another site with this site key, or for another widget, would pass.
 */
export async function verifyChallengeToken(check: ChallengeCheck, f: typeof fetch): Promise<ArrivalChallenge> {
  const { provider } = check;
  // any client can send a value in the header: one no provider would issue costs no call
  if (check.token.length > MAX_CHALLENGE_TOKEN) return { provider, outcome: "failed", error: `the token is longer than ${MAX_CHALLENGE_TOKEN} characters and was not sent to the provider` };
  const body = new URLSearchParams({ secret: check.secret, response: check.token, ...(check.remoteIp ? { remoteip: check.remoteIp } : {}), ...(provider === "hcaptcha" && check.siteKey ? { sitekey: check.siteKey } : {}) });
  try {
    const res = await f(CHALLENGE_VERIFY_URL[provider], { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body, redirect: "manual", signal: AbortSignal.timeout(check.timeoutMs) });
    if (res.status >= 300 && res.status < 400) return { provider, outcome: "unavailable", error: `the provider answered a redirect (${res.status}); the secret is not resent` };
    if (!res.ok) return { provider, outcome: "unavailable", error: `the provider answered ${res.status}` };
    const answer = (await res.json()) as { success?: boolean; "error-codes"?: string[]; hostname?: unknown; action?: unknown };
    if (answer.success !== true) {
      const codes = Array.isArray(answer["error-codes"]) ? answer["error-codes"].filter((c): c is string => typeof c === "string") : [];
      if (codes.some((c) => PROVIDER_FAULT_CODES.has(c))) return { provider, outcome: "unavailable", error: `the provider could not check the token: ${codes.join(", ")}` };
      return { provider, outcome: "failed", error: codes.join(", ") || "the provider refused the token" };
    }
    const host = typeof answer.hostname === "string" ? answer.hostname.toLowerCase() : undefined;
    if (!host || !check.hostnames.includes(host)) return { provider, outcome: "failed", error: `the token was issued on ${host ?? "no hostname"}, not a hostname this door serves` };
    if (check.action !== undefined && answer.action !== check.action) return { provider, outcome: "failed", error: `the token was issued for action ${typeof answer.action === "string" ? answer.action : "(none)"}, not ${check.action}` };
    return { provider, outcome: "passed" };
  } catch (e) {
    return { provider, outcome: "unavailable", error: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Arrivals from one source in the last 10 seconds (`burst`) and 60 seconds (`minute`), this one included, whatever the
 * policy decided about them. The source is the agent a verified grant names, else the arrival's address. One process's
 * memory: the count starts at one when the door starts, and two doors do not share it.
 */
export interface ArrivalRate {
  by: "agent" | "remote";
  burst: number;
  minute: number;
}

export const RATE_BURST_MS = 10_000;
export const RATE_MINUTE_MS = 60_000;

export interface RateTrackerLimits {
  /** sources kept at once; past this the least recently seen is forgotten. Default 10000 */
  maxSources?: number;
  /** a source key longer than this is kept as its sha256. Default 256 */
  maxKeyLength?: number;
  /** false where a process-wide timer cannot run (a Worker): the sweep then runs from `hit`, at most once a minute. Default true */
  sweepTimer?: boolean;
}

export interface RateTracker {
  hit(source: string): { burst: number; minute: number };
  /** the arrivals from `source` in each window now, recording none: what `hit` would return, less the arrival it records */
  count(source: string): { burst: number; minute: number };
  /** sources kept now */
  size(): number;
  /** stops the sweep */
  close(): void;
}

/** One source's arrival times, oldest first, with the index of the first inside each window: both only move forward. */
interface SourceTimes {
  times: number[];
  minuteHead: number;
  burstHead: number;
}

/**
 * Counts arrivals per source over the two windows. Each source keeps its arrival times in order with two heads that only
 * move forward, so one arrival costs the same however many came before it in the window; the array is compacted once
 * half of it is behind the minute head. The source key comes from the arrival, and with `trustProxy` the client may
 * choose it, so the map bounds itself: at most `maxSources` keys, none longer than `maxKeyLength`, and a source with no
 * arrival in the last minute is dropped every minute whether or not traffic goes on. A source forgotten early counts
 * again from 1, which only lowers what a pace rule sees for a client that floods the map. The clock is monotonic
 * (`performance.now`), so a step of the wall clock (an NTP correction, a VM resume) neither keeps old arrivals inside
 * the windows nor drops new ones; an injected clock that goes back is held at the last time seen. `now` is for tests.
 */
export function createRateTracker(now: () => number = () => performance.now(), limits: RateTrackerLimits = {}): RateTracker {
  const maxSources = limits.maxSources ?? 10_000;
  const maxKeyLength = limits.maxKeyLength ?? 256;
  // least recently seen first: a hit moves its key to the end
  const seen = new Map<string, SourceTimes>();
  let last = -Infinity;
  const clock = () => (last = Math.max(last, now()));
  let swept = -Infinity;
  const sweep = () => {
    const cutoff = clock() - RATE_MINUTE_MS;
    swept = cutoff + RATE_MINUTE_MS;
    for (const [k, v] of seen) if (v.times[v.times.length - 1]! <= cutoff) seen.delete(k);
  };
  const timer = limits.sweepTimer === false ? undefined : setInterval(sweep, RATE_MINUTE_MS);
  timer?.unref();
  const keyOf = (source: string) => (source.length > maxKeyLength ? `sha256:${sha256Hex(source)}` : source);
  const advance = (s: SourceTimes, t: number) => {
    while (s.times[s.minuteHead]! <= t - RATE_MINUTE_MS) s.minuteHead += 1;
    if (s.burstHead < s.minuteHead) s.burstHead = s.minuteHead;
    while (s.times[s.burstHead]! <= t - RATE_BURST_MS) s.burstHead += 1;
  };
  return {
    hit(source) {
      const key = keyOf(source);
      const t = clock();
      if (!timer && t - swept >= RATE_MINUTE_MS) sweep();
      const s = seen.get(key) ?? { times: [], minuteHead: 0, burstHead: 0 };
      s.times.push(t);
      advance(s, t);
      if (s.minuteHead > 64 && s.minuteHead * 2 > s.times.length) {
        s.times = s.times.slice(s.minuteHead);
        s.burstHead -= s.minuteHead;
        s.minuteHead = 0;
      }
      seen.delete(key);
      seen.set(key, s);
      if (seen.size > maxSources) sweep();
      while (seen.size > maxSources) seen.delete(seen.keys().next().value!);
      return { burst: s.times.length - s.burstHead, minute: s.times.length - s.minuteHead };
    },
    count(source) {
      const s = seen.get(keyOf(source));
      if (!s) return { burst: 0, minute: 0 };
      advance(s, clock());
      return { burst: s.times.length - s.burstHead, minute: s.times.length - s.minuteHead };
    },
    size: () => seen.size,
    close: () => { if (timer) clearInterval(timer); },
  };
}

/**
 * What became of the passport an arrival presented. `verified`: a trusted registry key signed it, it is in its window,
 * and the request is signed by the did:key it names, with a signature that covers the passport, `@method`, `@path`,
 * `@query`, and, on a method that can change something, a `Content-Digest` that matches the body; that alone makes an arrival
 * without a grant `verified`. `unbound`: it verified and the request is signed by its key, but the signature does not
 * cover all of that, so it could be a signature made for another request with a public passport attached.
 * `wrong-sender`: it verified, and the request is not signed by its key. `invalid`: it did not verify, or the header is
 * not a passport. `unchecked`: the door trusts no registry key. Only a `verified` passport puts the registry's entry in
 * the fact: a passport is public, and an entry the signer is not bound to would let anyone carry another agent's
 * capabilities into the policy. The passport itself is recorded too, so a reader with the registry's key can check it again.
 */
export interface ArrivalPassport {
  outcome: "verified" | "unbound" | "wrong-sender" | "invalid" | "unchecked";
  error?: string;
  /** the registry that signed it, when it verified */
  registry?: string;
  /** the did:key it names, when it verified */
  agent?: string;
  registryKeyid?: string;
  agentId?: string;
  name?: string;
  owner?: string;
  capabilities?: string[];
  /** the agent's version, as its owner registered it */
  agentVersion?: string;
  /** the tool endpoints its owner says it calls: a claim the registry passed on, not a fact the door checked */
  endpoints?: string[];
  /** the agent's ERC-8004 identity, as the registry checked it against the chain */
  erc8004?: { agentRegistry: string; agentId: string; owner: string; block: number };
  expiresAt?: string;
  /** sha256 over the passport's signed payload */
  digest?: string;
  envelope?: Envelope;
}

/**
 * The admission lists an arrival's agent is on, by name, sorted, and the sha256 of the lists file in force. Only a
 * `verified` arrival is on any list: by its subject, or by the registry entry or ERC-8004 identity of its verified
 * passport. The names mean what the policy makes of them.
 */
export interface ArrivalAdmission {
  lists: string[];
  digest: string;
}

/** Trusted registry keys for the door's IO: the keys, and the URL that each bound key's passports may name, by keyid. */
export function registryKeysOf(keys: { ref: PublicKeyRef; registry?: string }[]): { trustedRegistryKeys: PublicKeyRef[]; registryUrls: Record<string, string> } {
  // one key listed twice must say one thing: two registries, or bound and also bare, cannot both hold
  const seen = new Map<string, string | undefined>();
  for (const k of keys) {
    if (seen.has(k.ref.keyid) && seen.get(k.ref.keyid) !== k.registry) throw new Error(`the registry key ${k.ref.keyid} is listed twice, for ${seen.get(k.ref.keyid) ?? "any registry"} and for ${k.registry ?? "any registry"}; list it once, bound to its one registry`);
    seen.set(k.ref.keyid, k.registry);
  }
  return { trustedRegistryKeys: keys.map((k) => k.ref), registryUrls: Object.fromEntries(keys.filter((k) => k.registry !== undefined).map((k) => [k.ref.keyid, k.registry!])) };
}

/** The components a signature must cover for the passport it carries to admit its agent. */
export const PASSPORT_COVERED = ["@method", "@path", "@query", PASSPORT_HEADER] as const;

/**
 * The passport check for an arrival. `signer` is the did:key whose signature on this request the door verified, with
 * the components it covered; `contentDigest` is true when a `Content-Digest` field matched the body the door read.
 */
function checkPassport(req: DoorRequest, method: string, registry: PublicKeyRef[] | undefined, at: string, signer: { agent: string; covered?: string[]; nonce?: boolean; digestFault?: boolean } | undefined, contentDigest: boolean | undefined, registryUrls: Record<string, string> = {}): ArrivalPassport | undefined {
  const raw = req.headers[PASSPORT_HEADER];
  if (raw === undefined) return undefined;
  const env = parsePassportHeader(req.headers);
  if (!env) return { outcome: "invalid", error: `the ${PASSPORT_HEADER} header is not a base64url DSSE envelope of at most ${MAX_PASSPORT_HEADER} characters` };
  if (!registry?.length) return { outcome: "unchecked" };
  const v = verifyPassport(env, registry, at);
  if (!v.ok) return { outcome: "invalid", error: v.error };
  const p = v.passport;
  // a registry writes its own URL into the passports it signs; a key bound to one URL must not vouch for another registry's agents
  const bound = registryUrls[v.keyid];
  if (bound !== undefined && canonicalRegistry(p.registry) !== canonicalRegistry(bound)) return { outcome: "invalid", error: `the passport names the registry ${p.registry}, and the key ${v.keyid} that signed it is trusted for ${bound} only` };
  const named = { registry: p.registry, agent: p.agent };
  if (signer?.agent !== p.agent) return { outcome: "wrong-sender", error: signer ? `the passport names ${p.agent}, and the request is signed by ${signer.agent}` : `the passport names ${p.agent}, and the request carries no signature by that key that the door verified`, ...named };
  const writes = !SAFE_METHODS.has(method);
  const missing = [...PASSPORT_COVERED, ...(writes ? ["content-digest"] : [])].filter((c) => !signer.covered?.includes(c));
  if (missing.length) return { outcome: "unbound", error: `the signature does not cover ${missing.join(", ")}, which bind the passport to this request`, ...named };
  // a passport is public, so a signature without a nonce could be sent again with it until it expires
  if (!signer.nonce) return { outcome: "unbound", error: "the signature carries no nonce, so the door cannot refuse it a second time", ...named };
  if ((writes && !contentDigest) || signer.digestFault) return { outcome: "unbound", error: "the Content-Digest the signature covers does not match the body the door read, or the door did not read the body", ...named };
  return { outcome: "verified", ...named, registryKeyid: v.keyid, agentId: p.agentId, name: p.name, owner: p.owner, capabilities: p.capabilities, ...(p.agentVersion ? { agentVersion: p.agentVersion } : {}), ...(p.endpoints ? { endpoints: p.endpoints } : {}), ...(p.erc8004 ? { erc8004: p.erc8004 } : {}), expiresAt: p.expiresAt, digest: v.digest, envelope: env };
}

export interface Classified {
  arrival: Arrival;
  /** set when the arrival is verified by a grant: the grant, as presented */
  delegation?: { envelope: Envelope; grant: Delegation; principalKeyid: string; /** the agent of every grant in the chain, root first; the principal attests only the first */ chain: string[] };
  /** set when the arrival is verified by an access token: what the door checked of it */
  token?: AccessTokenRecord;
  /** set when a verified signature names the arrival's agent: alone, or bound to the grant that names the same agent */
  signer?: { agent: string; keyid: string };
}

const HOP_BY_HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection"]);
/** request headers the receipt records in clear; everything else is relayed and not recorded */
const RECORDED_HEADERS = ["user-agent", "content-type", "accept", "host"];
/** a JSON body up to this size is recorded in the receipt's arguments; a larger or non-JSON body is recorded by digest and size only */
const RECORDED_BODY_BYTES = 64 * 1024;
/**
 * Headers that name the client's address or the scheme and host it used. Without trustProxy the client wrote them, and an
 * origin that reads one (an allowlist on `X-Real-IP`, a rate limit on `Forwarded`) would trust the client's word: they
 * are dropped, and the door sets `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, and `X-Real-IP` itself.
 */
const CLIENT_ADDRESS_HEADERS = new Set(["forwarded", "x-real-ip", "true-client-ip", "cf-connecting-ip", "x-client-ip", "x-cluster-client-ip", "fastly-client-ip"]);
/**
 * Headers in which a client can ask the origin for another method or path than the request line's. The door decides on
 * the request line, so none of them is passed on, whatever `trustProxy` says.
 */
const OVERRIDE_HEADERS = new Set(["x-http-method-override", "x-http-method", "x-method-override", "x-original-url", "x-rewrite-url"]);
/** the deepest JSON body that is given to the policy and recorded: the digest and the policy's copy are made by recursion */
const RECORDED_BODY_DEPTH = 64;
/** connection failures in which the request never left the door: the origin cannot have acted on it */
const UNREACHED_CODES = new Set(["ECONNREFUSED", "ENOTFOUND", "EHOSTUNREACH", "ENETUNREACH", "EAI_AGAIN"]);

/**
 * The record of the call keeps what arrived; the policy reads a copy Cedar accepts. Cedar has no `null` and no
 * non-integer number, and refuses the whole request on either, so a body with `"coupon": null` or `"price": 9.99` would
 * be denied whatever the policy says. In the copy a `null` is dropped and a number that is not a safe integer becomes its
 * string; a rule that compares `price` as a number then errors, and the call is denied by that rule rather than by Cedar.
 */
export function cedarArgs(value: unknown): unknown {
  if (Array.isArray(value)) return value.filter((v) => v !== null).map(cedarArgs);
  if (typeof value === "number") return Number.isSafeInteger(value) ? value : String(value);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) if (v !== null) Object.defineProperty(out, k, { value: cedarArgs(v), enumerable: true, writable: true, configurable: true });
    return out;
  }
  return value;
}

/**
 * What a receipt records of an arrival when the config gives its route no capture rule: the method, the path, the
 * recorded headers, and the body's size in clear; the query and the body withheld, each a salted commitment. A query can
 * carry an API key and a form body a password. Set a rule for the route (or `"*"`) to record more in clear.
 */
export const DOOR_DEFAULT_CAPTURE = { args: { mode: "digest" as const, clear: ["method", "path", "headers", "bodyBytes", "bodyOversized", "bodyIncomplete"] }, result: { mode: "clear" as const }, facts: { mode: "clear" as const } };

/**
 * The path as the origin will read it: each segment percent-decoded once, so that `/%61dmin` falls under `/admin/*`, and
 * empty segments merged, so that `//admin/users` and `/admin//users` fall under it too (nginx, Apache, and many
 * frameworks merge them, and the origin would serve the admin page to an arrival the door matched as something else).
 * A trailing slash is kept. Refused when a segment does not decode, has a number sign, or decodes to a slash, a
 * backslash, a semicolon, a dot segment, or a control character: the origin would then read a path the door did not
 * match. `relay` is the merged, decoded path encoded once more, the form the origin is sent, so the door and the origin
 * read one path.
 */
export function normalizePath(pathname: string): { path: string; relay: string } | { problem: string } {
  const segments: string[] = [];
  for (const raw of pathname.split("/")) {
    if (raw === "") continue;
    // a request target has no fragment, and origins do not agree on where a path with a number sign ends
    if (raw.includes("#")) return { problem: `the path segment "${raw}" has a number sign` };
    let segment: string;
    try {
      segment = decodeURIComponent(raw);
    } catch {
      return { problem: `the path segment "${raw}" does not percent-decode` };
    }
    if (segment.includes("/") || segment.includes("\\")) return { problem: `the path segment "${raw}" decodes to a slash` };
    if (segment === "." || segment === "..") return { problem: `the path segment "${raw}" decodes to a dot segment` };
    if (segment === "") return { problem: `the path segment "${raw}" decodes to nothing` };
    // some origins cut a segment at a semicolon before they resolve dot segments
    if (segment.includes(";")) return { problem: `the path segment "${raw}" has a semicolon` };
    if (/[\u0000-\u001f\u007f]/.test(segment)) return { problem: "a path segment has a control character" };
    segments.push(segment);
  }
  const tail = segments.length > 0 && pathname.endsWith("/") ? "/" : "";
  return { path: `/${segments.join("/")}${tail}`, relay: `/${segments.map(encodeSegment).join("/")}${tail}` };
}

/**
 * The path of the request target as the client wrote it, or null when the target is not a path or an absolute URL that
 * parses. The door reads the path here, not from a URL parser: a parser turns a backslash into a slash, resolves a dot
 * segment, and ends the path at a number sign, so the route would be matched on a path that the client did not send and
 * that an origin can read in another way. The path ends at the first question mark, as it does in `signatureBase`.
 */
function targetPath(raw: string): string | null {
  const rest = raw.startsWith("/") ? raw : URL.canParse(raw) ? /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#\\]*(.*)$/s.exec(raw)?.[1] : undefined;
  if (rest === undefined) return null;
  const path = rest.split("?", 1)[0]!;
  return path === "" ? "/" : path.startsWith("/") ? path : null;
}

/** The target's path, normalised, and the path that the receipt records: the normalised path, else the path as sent. */
function pathOf(req: DoorRequest): { norm: ReturnType<typeof normalizePath>; path: string } {
  const sent = targetPath(req.url ?? "/");
  const norm = sent === null ? { problem: "the request target is not a path" } : normalizePath(sent);
  return { norm, path: "path" in norm ? norm.path : (sent ?? req.url ?? "/") };
}

/** A path segment encoded once: what `encodeURIComponent` does, except that the characters a path segment may carry in clear stay in clear. */
function encodeSegment(segment: string): string {
  return encodeURIComponent(segment).replace(/%(3A|40|24|26|2B|2C|3D)/gi, (m) => decodeURIComponent(m));
}

/** What the door reads of a request: its method, its target, its headers, and the socket's address. A Node `IncomingMessage` is one; the in-process door builds one from a fetch `Request`. */
export interface DoorRequest {
  method?: string | undefined;
  url?: string | undefined;
  headers: IncomingHttpHeaders;
  /** every value of each field, as Node keeps them; read for an HTTP message signature */
  headersDistinct?: Record<string, string[] | undefined>;
  /** names and values in turn, in the order received, as Node keeps them; read for the header fingerprint */
  rawHeaders?: string[] | undefined;
  /** what the host knows of the client's connection (a Worker reads it from `request.cf`); never read from a header */
  transport?: { secure?: boolean; tls?: TlsObservation } | undefined;
  socket: { remoteAddress?: string | undefined };
}

/**
 * The request target as a URL whose host is the door's own: an origin-form target `//x/y` is a path, never a scheme-relative URL.
 * A target that does not parse reads as `/`: `targetPath` gives no path for it, so the door relays nothing of it.
 */
function requestUrl(req: DoorRequest): URL {
  const raw = req.url ?? "/";
  return raw.startsWith("/") ? new URL(`http://door${raw}`) : new URL(URL.canParse(raw, "http://door") ? raw : "/", "http://door");
}

/**
 * The original request an authz check asks about, from `X-Original-Method` and `X-Original-URI`, with the check's own
 * headers and address. The check request's own method and path are the proxy's (nginx sends GET to a fixed location),
 * so both headers are required, and a check without them is refused rather than decided on the proxy's request.
 */
export function authzTarget(req: DoorRequest): DoorRequest | { problem: string } {
  const method = req.headers[ORIGINAL_METHOD_HEADER];
  const uri = req.headers[ORIGINAL_URI_HEADER];
  if (typeof method !== "string" || !/^[A-Za-z]+$/.test(method)) return { problem: `an authz check needs ${ORIGINAL_METHOD_HEADER}, the original request's method` };
  if (typeof uri !== "string" || !uri.startsWith("/")) return { problem: `an authz check needs ${ORIGINAL_URI_HEADER}, the original request's path and query` };
  return { method: method.toUpperCase(), url: uri, headers: req.headers, ...(req.headersDistinct ? { headersDistinct: req.headersDistinct } : {}), socket: req.socket };
}

/** A path without its trailing slash: `/refunds/` and `/refunds` are one route. */
const bare = (p: string) => (p.length > 1 && p.endsWith("/") ? p.slice(0, -1) : p);

/** The route an arrival falls under: the first configured route whose methods and decoded path match, else the unmatched name. A trailing slash matches as no trailing slash. */
export function matchRoute(routes: DoorRouteConfig[], unmatched: string, method: string, pathname: string): string {
  const path = bare(pathname);
  for (const r of routes) {
    if (r.methods && !(r.methods as string[]).includes(method)) continue;
    if (r.path === "*") return r.name;
    if (r.path.endsWith("/*")) {
      const prefix = bare(r.path.slice(0, -2)) || "/";
      if (path === prefix || path.startsWith(prefix === "/" ? "/" : `${prefix}/`)) return r.name;
    } else if (bare(r.path) === path) return r.name;
  }
  return unmatched;
}

/**
 * The arrival's address: the socket's, or with trustProxy the last address in `X-Forwarded-For`, the one the proxy in
 * front of the door appended. Everything before it was sent by the client, which may write what it likes there.
 */
export function remoteOf(req: DoorRequest, trustProxy: boolean): string {
  if (trustProxy) {
    const xff = req.headers["x-forwarded-for"];
    const last = (Array.isArray(xff) ? xff.join(",") : xff)?.split(",").map((a) => a.trim()).filter(Boolean).pop();
    if (last) return last;
  }
  return req.socket.remoteAddress ?? "unknown";
}

/**
 * The request as RFC 9421 reads it: the target as received, the `Host` as the authority, and every value of each field.
 * A request without `headersDistinct` (a fetch request, which joins repeated fields with ", ") gives each field's value as
 * it holds it.
 */
export function signedRequestOf(req: DoorRequest): SignedRequest {
  const distinct: Record<string, string[] | undefined> = req.headersDistinct ?? Object.fromEntries(Object.entries(req.headers).filter((e): e is [string, string | string[]] => e[1] !== undefined).map(([k, v]) => [k, Array.isArray(v) ? v : [v]]));
  return {
    method: (req.method ?? "GET").toUpperCase(),
    target: req.url ?? "/",
    authority: normalizeAuthority(typeof req.headers.host === "string" ? req.headers.host : ""),
    header: (name) => (Object.hasOwn(distinct, name) ? distinct[name] : undefined),
  };
}

/**
 * What the arrival presented, checked where it can be. A grant signed by a trusted principal, in its window, naming this
 * route among its scopes, makes the arrival `verified` and its principal attested. A grant that is out of scope, expired,
 * or signed by a stranger leaves the arrival `claimed`: it asserted an identity the door could not accept for this route.
 * Without a grant, a Web Bot Auth signature the door verified (`signature`, from `createWebBotAuthVerifier`) makes the
 * arrival `verified` as its signature agent. With both, the signature binds the grant to its sender when the grant names
 * that signature agent; a grant presented under another agent's signature is `wrong-sender` and the arrival `claimed`.
 * A signature by a did:key's own key binds a grant that names that did:key in the same way. Without a grant, it binds a
 * passport from a trusted registry (`registry`) that names that did:key, and the arrival is `verified` as the did:key;
 * a request that presents a grant is judged by its grant, and its passport is only recorded. Otherwise a did:key
 * signature counts for nothing.
 * An `x-agent-custody-agent` header or a signature that did not verify alone is `claimed`. Nothing at all is `unknown`.
 * Without `signature`, a `Signature-Input` header is recorded as `unchecked`. `revoked`, when given, says why a grant
 * that verified is revoked (from its chain's digests, leaf first), or null when it is not; a revoked grant is `claimed`.
 */
export function classifyArrival(req: DoorRequest, trusted: PublicKeyRef[], route: string, trustProxy: boolean, at: string, signature?: SignatureCheck, revoked?: (chainDigests: string[]) => string | null, registry?: PublicKeyRef[], contentDigest?: boolean, registryUrls?: Record<string, string>, token?: AccessTokenCheck): Classified {
  const method = (req.method ?? "GET").toUpperCase();
  const declaredRaw = req.headers[AGENT_HEADER];
  const declared = typeof declaredRaw === "string" && declaredRaw.trim() ? declaredRaw.trim().slice(0, 200) : undefined;
  const given: SignatureCheck = signature ?? (req.headers["signature-input"] !== undefined ? { outcome: "unchecked" } : { outcome: "absent" });
  // A signature that covers Content-Digest vouches for the body. It counts as verified only when that field matches
  // the body the door read, whatever the arrival presents with it: a directory key, a grant, or a passport.
  const digestFault = given.outcome === "verified" && given.digestCovered !== undefined && contentDigest !== true;
  const sig: SignatureCheck = digestFault ? { outcome: "invalid", error: `${given.label} covers content-digest, and the Content-Digest field does not match the body the door read, or the door did not read the body`, agent: given.agent, keyid: given.keyid } : given;
  const signer = sig.outcome === "verified" ? { agent: sig.agent, keyid: sig.keyid } : undefined;
  // A did:key signature proves only that the signer holds a key, and anyone can make a key. It is recorded as verified
  // only on the last line, with a verified grant for that did:key. Everywhere else it is invalid, so that no policy
  // takes it for a checked identity.
  const didSigner = signer?.agent.startsWith(DID_KEY_PREFIX) ? signer : undefined;
  // the passport check gets the signature as it verified, so that it names the digest as the reason and not the sender
  const passportSigner = given.outcome === "verified" && given.agent.startsWith(DID_KEY_PREFIX) ? { agent: given.agent, nonce: given.nonce === true, ...(given.covered ? { covered: given.covered } : {}), ...(digestFault ? { digestFault } : {}) } : undefined;
  const passport = checkPassport(req, method, registry, at, passportSigner, contentDigest, registryUrls);
  const admitted = passport?.outcome === "verified";
  const { path } = pathOf(req);
  const baseOf = (s: SignatureCheck) => ({
    signature: s.outcome,
    ...("agent" in s && s.agent ? { signatureAgent: s.agent } : {}),
    ...("keyid" in s && s.keyid ? { signatureKeyid: s.keyid } : {}),
    ...("error" in s ? { signatureError: s.error } : {}),
    ...(declared ? { declared } : {}),
    ...(passport ? { passport } : {}),
    remote: remoteOf(req, trustProxy),
    method,
    path,
    route,
  });
  const envelope = parseGrantHeader(req);
  const base = baseOf(didSigner && !(admitted && !envelope) ? { outcome: "invalid", error: `the request is signed by the key of ${didSigner.agent}, and no verified grant in the request names that did:key${admitted ? "" : ", nor a passport from a trusted registry"}`, ...didSigner } : sig);
  if (!envelope) {
    // a request that presents an access token is judged by its token, as one that presents a grant is by its grant
    if (token && !token.ok) return { arrival: { class: "claimed", subject: declared ?? "unknown", grant: "absent", token: token.outcome, tokenError: token.detail ? `${token.error}: ${token.detail}` : token.error, ...base } };
    const client = token?.ok ? `${OAUTH_ID_PREFIX}${token.token.clientId}` : "";
    if (token?.ok && !token.token.scopes.includes(scopeOf(route, token.token.scopePrefix ?? ""))) return { arrival: { class: "claimed", subject: client, grant: "absent", token: "out-of-scope", tokenError: `route "${route}" is not in the access token's scopes`, ...base } };
    if (token?.ok) return { arrival: { class: "verified", subject: client, grant: "absent", token: "verified", ...base }, token: token.token };
    if (signer && (!didSigner || admitted)) return { arrival: { class: "verified", subject: signer.agent, grant: "absent", ...base }, signer };
    const claimed = !!declared || sig.outcome !== "absent" || !!passport;
    return { arrival: { class: claimed ? "claimed" : "unknown", subject: declared ?? passport?.agent ?? "unknown", grant: "absent", ...base } };
  }
  const checked = verifyDelegation(envelope, trusted);
  const asserted = decodeDelegation(envelope)?.agent;
  const subject = declared ?? asserted ?? "unknown";
  if (!checked.ok) return { arrival: { class: "claimed", subject, grant: "invalid", grantError: checked.error, ...base } };
  const grant = checked.delegation;
  if ([grant.principal, ...checked.chain.map((d) => d.agent)].some((id) => id.startsWith(OAUTH_ID_PREFIX))) return { arrival: { class: "claimed", subject: grant.agent, grant: "invalid", grantError: `the grant names an id that starts with ${OAUTH_ID_PREFIX}, which is kept for the clients and subjects of access tokens`, ...base } };
  const revocation = revoked?.(grantChainDigests(envelope));
  if (revocation) return { arrival: { class: "claimed", subject: grant.agent, grant: "revoked", grantError: revocation, ...base } };
  if (!delegationValidAt(grant, at)) return { arrival: { class: "claimed", subject: grant.agent, grant: "invalid", grantError: "the grant is outside its validity window", ...base } };
  if (!grant.scopes.includes(route)) return { arrival: { class: "claimed", subject: grant.agent, grant: "out-of-scope", grantError: `route "${route}" is not in the grant's scopes`, ...base } };
  // The signature proves who sent the request. A grant for one agent in a request another agent signed was handed on or taken.
  if (signer && signer.agent !== grant.agent) return { arrival: { class: "claimed", subject: grant.agent, grant: "wrong-sender", grantError: `the grant names agent "${grant.agent}", and the request is signed by ${signer.agent}`, ...base } };
  // A delegated grant gets its agent id from the agent above it. A did:key names a key, so only that key's signature shows it.
  if (checked.chain.length > 1 && grant.agent.startsWith(DID_KEY_PREFIX) && !signer) return { arrival: { class: "claimed", subject: grant.agent, grant: "invalid", grantError: "the grant is delegated and names its agent by a did:key, and the request is not signed by that key", ...base } };
  return { arrival: { class: "verified", subject: grant.agent, grant: "verified", ...baseOf(sig) }, delegation: { envelope, grant, principalKeyid: checked.keyid, chain: checked.chain.map((d) => d.agent) }, ...(signer ? { signer } : {}) };
}

/** methods that must not change anything at the origin; every other method is relayed only after its receipt is committed to the log */
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/** The body as the door read it: whole, or how many bytes had arrived when it passed the limit. */
export type BodyRead = { body: Buffer } | { oversized: true; bytes: number };

/** A fetch body, or how many bytes had arrived when it passed the limit; the rest is not read. */
export async function readStream(stream: ReadableStream<Uint8Array> | null, max: number): Promise<BodyRead> {
  if (!stream) return { body: Buffer.alloc(0) };
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return { body: Buffer.concat(chunks) };
    size += value.length;
    if (size > max) {
      await reader.cancel().catch(() => undefined);
      return { oversized: true, bytes: size };
    }
    chunks.push(value);
  }
}

/** The query as own properties: a parameter named `constructor` or `__proto__` is a parameter, never an inherited member or the prototype. */
export function queryOf(url: URL): Record<string, string | string[]> {
  const pairs = new Map<string, string | string[]>();
  for (const [k, v] of url.searchParams) {
    const prior = pairs.get(k);
    pairs.set(k, prior === undefined ? v : Array.isArray(prior) ? [...prior, v] : [prior, v]);
  }
  return Object.fromEntries(pairs);
}

/** Whether a failed fetch never left the door: a refused or unresolved connection. Anything else (a timeout, a reset) may have reached the origin. */
function unreached(e: unknown): boolean {
  const cause = (e as { cause?: { code?: unknown; message?: unknown; errors?: { code?: unknown }[] } } | undefined)?.cause;
  if (!cause) return false;
  if (typeof cause.code === "string") return UNREACHED_CODES.has(cause.code);
  // fetch refuses a port on its blocked list before it connects
  if (cause.message === "bad port") return true;
  return Array.isArray(cause.errors) && cause.errors.length > 0 && cause.errors.every((x) => typeof x?.code === "string" && UNREACHED_CODES.has(x.code));
}

export type Execution = ReceiptPredicate["execution"];
type ReceiptHead = Omit<ReceiptPredicate, "session" | "model" | "execution" | "authorization">;

/** A fact the runtime observed for itself: the tool the receipt names as its source, and the value. Not signed by anyone: the door's own observation. */
export interface ObservedFact {
  tool: string;
  value: unknown;
}

/** One arrival as the door decided it, before anything was relayed or passed on. */
export interface DoorDecision {
  receiptId: string;
  arrival: Arrival;
  method: string;
  url: URL;
  route: string;
  /** the path decoded and encoded once, the form the origin is sent; absent when the path did not decode cleanly */
  relay?: string;
  /** the body, or null when it passed `maxBodyBytes` */
  body: Buffer | null;
  /** set when the door refuses the arrival: what the receipt records, the status the arrival is answered, and with `oauth` the `WWW-Authenticate` of a denial that a token could change */
  refused?: { execution: Execution; status: number; challenge?: string };
  head: ReceiptHead;
  authorization?: AuthorizationBundle;
}

/** An answer the door gives itself, in place of the origin's or the app's. */
export interface DoorAnswer {
  status: number;
  headers: Record<string, string>;
  body: string;
}

/**
 * The door's decision loop, shared by the proxy and the in-process door: classify the arrival, read its body, run the
 * policy, commit the authorization of a request that can change something, and write the receipt once the outcome is
 * known. What happens between the decision and the receipt, relaying to an origin or passing the request to the app in
 * the same process, is the caller's.
 */
export interface DoorCore {
  keyid: string;
  policyDigest(): string;
  /** the check of an access token, with the authorisation server's metadata it keeps (`metadata()`); absent without `oauth` */
  accessTokens: AccessTokenVerifier | undefined;
  /**
   * false when `maxInFlight` arrivals are already being handled, or when the arrival has a body and the door already waits
   * for the bodies of `maxBodiesPerAddress` others from its address: answer `busy()` before the body is read. Every
   * admitted arrival is released, with the same `req` that `decide` gets.
   */
  admit(req: DoorRequest): boolean;
  release(req: DoorRequest): void;
  busy(): DoorAnswer;
  /**
   * `framework`, when given, is the receipt's `issuer.framework` in place of the core's. `read` is null when the door never
   * sees the body (an authz check): the receipt then records none. `observed` are facts the runtime saw for itself (a
   * Worker's Cloudflare Bot Management score), by name: each enters the receipt labelled `observed` and the policy as
   * `context.facts.<name>`. A name the door uses itself (`arrival`, `partner`) is refused.
   */
  decide(req: DoorRequest, receiptId: string, read: ((max: number) => Promise<BodyRead>) | null, framework?: string, observed?: Record<string, ObservedFact>): Promise<DoorDecision>;
  /** a header the door never passes on: the grant (and `Authorization` when it holds a grant), the declared agent, the challenge token, with `behaviour` the form report, and one that asks the origin for another method or path */
  consumed(name: string, req: DoorRequest, arrival: Arrival): boolean;
  /** writes the receipt; null when it could not be written, after saying why on stderr */
  record(d: DoorDecision, execution: Execution): Promise<{ logPending: boolean } | null>;
  /** the door's headers on every answer */
  mark(d: DoorDecision, logPending: boolean): Record<string, string>;
  /** the answer to an arrival the door refused */
  refusal(d: DoorDecision, logPending: boolean): DoorAnswer;
  /** with `oauth`: the RFC 9728 metadata, which the runtime serves at `path` to anyone, without deciding or receipting; null without `oauth` */
  resourceMetadata(): { url: string; path: string; metadata: ResourceMetadata } | null;
  /** the answer when the receipt could not be written: what happened, so that nobody retries a refund that went through */
  unrecorded(d: DoorDecision, execution: Execution, notSent: boolean): DoorAnswer;
  flushOutbox(): Promise<FlushResult>;
  pendingReceipts(): number;
  /** the receipts set aside because the log refused them; they are not in the log */
  refusedReceipts(): number;
  close(): void;
}

/** A JSON answer the door gives itself, with the headers every such answer carries. */
export const jsonAnswer = (status: number, headers: Record<string, string>, body: unknown): DoorAnswer => ({ status, headers: { "content-type": "application/json", "cache-control": "no-store", ...headers }, body: JSON.stringify(body) });
const json = jsonAnswer;

/**
 * The OAuth challenge on a policy refusal at a door with `oauth` (RFC 6750, RFC 9728): 401 for an arrival that sent no
 * credential, and for a token from the configured issuer that failed its check; 403 with `insufficient_scope` for a
 * token without the route's scope. A credential that was sent and could not be used (a grant, any other `Authorization`,
 * a signature, a passport, a challenge token) keeps its plain 403. A name declared in a header is no credential.
 */
function tokenChallenge(a: Arrival, headers: IncomingHttpHeaders, scope: string, metadataUrl: string): { status: 401 | 403; header: string } | undefined {
  if (a.token === "invalid") return { status: 401, header: bearerChallenge(metadataUrl, "invalid_token") };
  if (a.token === "out-of-scope") return { status: 403, header: bearerChallenge(metadataUrl, "insufficient_scope", scope) };
  const nothing = headers.authorization === undefined && headers[GRANT_HEADER] === undefined && a.signature === "absent" && a.passport === undefined && (a.challenge === undefined || a.challenge.outcome === "absent");
  return nothing ? { status: 401, header: bearerChallenge(metadataUrl) } : undefined;
}

/** What the door core needs from where it runs. The Node door reads its files and environment; a Worker reads its bindings. */
export interface DoorIO {
  /** the key that signs the door's receipts */
  key: KeyPair;
  /** principal keys whose grants are a passport */
  trustedPrincipalKeys: PublicKeyRef[];
  /** agent registry keys whose passports admit the did:key they name */
  trustedRegistryKeys?: PublicKeyRef[];
  /** the one registry URL a registry key's passports may name, by the key's keyid; a key absent here may name any */
  registryUrls?: Record<string, string>;
  /** the policy text, and a value that changes whenever the text may have; read on every arrival. Throws when it cannot be read: the policy in force stays */
  readPolicy(): { text: string; key: string };
  /** names the policy in messages: its file, or the variable it came from */
  policySource: string;
  /**
   * a value that changes whenever the admission lists file may have, and its text, which may be left out when the key
   * is `known`, the key of the lists in force; asked on every arrival. Absent when the door has no lists. Throws when it
   * cannot be read: the lists in force stay
   */
  readAdmission?(known?: string): { text?: string; key: string };
  /** names the admission lists in messages */
  admissionSource?: string;
  /** why a grant with these chain digests (leaf first) is revoked, or null when it is not. A list that cannot be read must revoke: return the reason */
  revoked(chainDigests: string[]): string | null;
  /** a secret by the name the config gives it (`captureKeyEnv`, `challenge.secretEnv`), or undefined when it is not set */
  secret(name: string): string | undefined;
  /** the receipt issuer, given the capture rules the core settled and the capture key */
  issuer(capture: { rules: CaptureConfig; key: Buffer | undefined }): Issuer;
  fetch: typeof fetch;
  /** false where a process-wide timer cannot run (a Worker) */
  timers: boolean;
  /** where Web Bot Auth nonces are kept; this process's memory when absent */
  nonceStore?: NonceStore;
  /** true where the platform, not the client, sets the socket's address to the client's (a Worker: `CF-Connecting-IP`); the door then sends it to the challenge provider */
  clientAddress?: boolean;
}

/** The decision loop for a door config over the given I/O; `framework` is the receipt's `issuer.framework`. Throws when the config cannot be served. */
export function createDoorCoreWith(cfg: DoorConfig, io: DoorIO, framework: string, opts: { autoFlush?: boolean | undefined } = {}): DoorCore {
  const trusted = io.trustedPrincipalKeys;
  const registry = io.trustedRegistryKeys ?? [];
  if (registry.length && !cfg.webBotAuth) throw new Error("trustedRegistryKeys needs webBotAuth: a passport admits an agent only on a request its did:key signed, and webBotAuth checks that signature");
  const revoked = io.revoked;
  const captureSecret = cfg.captureKeyEnv ? io.secret(cfg.captureKeyEnv) : undefined;
  if (cfg.captureKeyEnv && captureSecret === undefined) throw new Error(`capture key: environment variable ${cfg.captureKeyEnv} is not set`);
  const captureKey = cfg.captureKeyEnv ? captureKeyFrom(captureSecret!) : undefined;
  for (const [route, rule] of Object.entries(cfg.capture ?? {})) {
    for (const side of [rule.args, rule.result, rule.facts]) if (side?.mode === "encrypted" && !captureKey) throw new Error(`capture for ${route} uses mode encrypted, which needs captureKeyEnv`);
  }
  const f = io.fetch;
  const challengeSecret = cfg.challenge ? io.secret(cfg.challenge.secretEnv) : undefined;
  if (cfg.challenge && !challengeSecret) throw new Error(`challenge: environment variable ${cfg.challenge.secretEnv} is not set`);
  const challengeHeader = cfg.challenge?.header.toLowerCase();
  let challengesInFlight = 0;
  // a route the config gives no rule falls to "*", and without a "*" rule of the config's own, to the door's default
  const rules = cfg.capture && Object.hasOwn(cfg.capture, "*") ? cfg.capture : { ...(cfg.capture ?? {}), "*": DOOR_DEFAULT_CAPTURE };
  const issuer = io.issuer({ rules, key: captureKey });
  const issuedBy = { kind: "door" as const, keyid: issuer.keyid, version: DOOR_VERSION, framework };
  const precommit = new Set(cfg.precommit);
  const rates = createRateTracker(undefined, { sweepTimer: io.timers });
  // one process's memory, like the rate counts
  const history = cfg.behaviour ? createHistoryTracker() : undefined;
  const fingerprints = createSeenCounter();
  const webBotAuth = cfg.webBotAuth ? createWebBotAuthVerifier(cfg.webBotAuth, f, undefined, io.nonceStore) : undefined;
  const tokens = cfg.oauth ? createAccessTokenVerifier(cfg.oauth, f) : undefined;
  /** a Bearer JWT that says it is from the configured issuer: the door's credential. Another issuer's token is the origin's. */
  const ourToken = (authorization: string | undefined): string | null => {
    const bearer = cfg.oauth ? bearerAccessToken(authorization) : null;
    return bearer !== null && accessTokenIssuer(bearer) === cfg.oauth!.issuer ? bearer : null;
  };
  // a token's scopes name routes: those of the config, and the unmatched route
  const discovery = cfg.oauth ? resourceMetadata(cfg.oauth, [...cfg.routes.map((r) => r.name), cfg.unmatchedRoute]) : null;
  const partner = cfg.partner ? createPartnerEngine(cfg.partner, f) : undefined;

  // The policy, re-read on every arrival, as the gateway does; a text that does not parse is refused and the policy in
  // force stays.
  const readPolicy = io.readPolicy;
  const first = readPolicy();
  const errors = policyParseErrors(first.text);
  if (errors.length) throw new Error(`policy ${io.policySource} does not parse: ${errors.join("; ")}`);
  if (!hasPermitRule(first.text)) console.error(`agent-custody door: ${io.policySource} has no permit rule, so every arrival is refused`);
  let policyNow = { text: first.text, digest: policyDigest(first.text), key: first.key, readsBody: policyReadsBody(first.text) };
  // The admission lists, re-read like the policy: a file that cannot be read or is not valid leaves the lists in force,
  // because emptying them would drop every agent from a block list as well as from an allow list.
  let admissionNow: { lists: AdmissionLists; key: string } | undefined;
  if (io.readAdmission) {
    const a = io.readAdmission();
    if (a.text === undefined) throw new Error(`${io.admissionSource}: the admission lists were not read`);
    admissionNow = { lists: compileAdmissionLists(a.text), key: a.key };
  }
  const currentAdmission = (): AdmissionLists | undefined => {
    if (!io.readAdmission || !admissionNow) return undefined;
    try {
      const next = io.readAdmission(admissionNow.key);
      if (next.key !== admissionNow.key) {
        try {
          if (next.text === undefined) throw new Error("the file changed and its text was not read");
          admissionNow = { lists: compileAdmissionLists(next.text), key: next.key };
        } catch (e) {
          console.error(`agent-custody door: ADMISSION LISTS NOT RELOADED: ${io.admissionSource}: ${e instanceof Error ? e.message : String(e)}; lists ${admissionNow.lists.digest} stay in force`);
          admissionNow = { ...admissionNow, key: next.key };
        }
      }
    } catch (e) {
      console.error(`agent-custody door: cannot read ${io.admissionSource}: ${e instanceof Error ? e.message : String(e)}; lists ${admissionNow.lists.digest} stay in force`);
    }
    return admissionNow.lists;
  };
  const currentPolicy = () => {
    try {
      const next = readPolicy();
      if (next.key !== policyNow.key) {
        const problems = policyParseErrors(next.text);
        if (problems.length) console.error(`agent-custody door: POLICY NOT RELOADED: ${io.policySource} ${problems.join("; ")}; policy ${policyNow.digest} stays in force`);
        else policyNow = { text: next.text, digest: policyDigest(next.text), key: next.key, readsBody: policyReadsBody(next.text) };
      }
    } catch (e) {
      console.error(`agent-custody door: cannot read ${io.policySource}: ${e instanceof Error ? e.message : String(e)}; policy ${policyNow.digest} stays in force`);
    }
    return policyNow;
  };

  async function decide(req: DoorRequest, receiptId: string, readArrivalBody: ((max: number) => Promise<BodyRead>) | null, framework?: string, observed: Record<string, ObservedFact> = {}): Promise<DoorDecision> {
    for (const name of Object.keys(observed)) if (name === ARRIVAL_FACT || name === PARTNER_FACT) throw new Error(`an observed fact cannot be named ${name}: the door records that fact itself`);
    const timestamp = new Date().toISOString();
    const url = requestUrl(req);
    const method = (req.method ?? "GET").toUpperCase();
    // A path that does not decode cleanly is never relayed; it falls under the unmatched route for the receipt.
    const { norm, path } = pathOf(req);
    const route = "path" in norm ? matchRoute(cfg.routes, cfg.unmatchedRoute, method, path) : cfg.unmatchedRoute;
    const presented = webBotAuth && req.headers["signature-input"] !== undefined ? parseGrantHeader(req) : null;
    const trustedGrant = presented ? verifyDelegation(presented, trusted) : undefined;
    // a did:key signature keeps its nonce only for an agent that a trusted grant or a trusted passport names; both are
    // given, so that a grant header, trusted or not, cannot stop the nonce of a signature that a passport is checked against
    const passportEnv = webBotAuth && registry.length && req.headers["signature-input"] !== undefined ? parsePassportHeader(req.headers) : null;
    // a passport not yet valid at this door (its registry's clock is ahead) still keeps the nonce, or the same request
    // could be sent again, and admitted, once the passport's window opens
    const signedPassport = passportEnv ? passportSignedBy(passportEnv, registry) : undefined;
    const passportAgent = signedPassport?.ok && Date.parse(timestamp) < Date.parse(signedPassport.passport.expiresAt) ? signedPassport.passport.agent : undefined;
    // a grant that is expired or revoked admits no signature again, so it keeps no nonce; one not yet valid keeps it, as a passport does
    const grantAgent = trustedGrant?.ok && Date.parse(timestamp) < Date.parse(trustedGrant.delegation.expiresAt) && !revoked(grantChainDigests(presented!)) ? trustedGrant.delegation.agent : undefined;
    const keyAgents = [...(grantAgent ? [grantAgent] : []), ...(passportAgent ? [passportAgent] : [])];
    const signature = webBotAuth ? await webBotAuth.verify(signedRequestOf(req), keyAgents) : undefined;
    // the body is read before the arrival is classified: a passport on a write binds to it through Content-Digest
    const read = readArrivalBody ? await arrivalBody(req, readArrivalBody) : null;
    const body = read === null ? Buffer.alloc(0) : "body" in read ? read.body : null;
    // every value of the field, joined as `signedRequestOf` gives it to the signature base
    const digestField = [req.headers["content-digest"] ?? []].flat().join(", ");
    // a member that the signature covers by name must be one of the digests that the door checked
    const contentDigest = read !== null && body !== null && contentDigestMatches(digestField, body, signature?.outcome === "verified" ? signature.digestCovered : undefined);
    const bearer = tokens && !parseGrantHeader(req) ? ourToken(req.headers.authorization) : null;
    const tokenCheck = bearer ? await tokens!.verify(bearer) : undefined;
    const { arrival, delegation, signer, token } = classifyArrival(req, trusted, route, !!cfg.trustProxy, timestamp, signature, revoked, registry, contentDigest, io.registryUrls, tokenCheck);
    const admission = currentAdmission();
    // The principal attests only the first agent of a chain, so that agent's lists and rate count apply to the agents below it.
    const attested = delegation?.chain[0] ?? arrival.subject;
    if (admission) {
      // A signature proves the key of the last agent, so the entries that name that agent apply as well.
      const own = signer && attested !== arrival.subject ? admission.match(arrival) : [];
      arrival.admission = { lists: [...new Set([...admission.match({ ...arrival, subject: attested }), ...own])].sort(), digest: admission.digest };
    }
    const checkedAgent = arrival.class === "verified";
    const by = checkedAgent ? "agent" : "remote";
    const source = `${by}:${checkedAgent ? attested : arrival.remote}`;
    arrival.rate = { by, ...rates.hit(source) };
    if (history) {
      // in authz mode the proxy selects the headers of a check, so the header set is not the client's
      const seen = observationOf(req, performance.now(), method, arrival.path, { trustProxy: !!cfg.trustProxy, ...(cfg.behaviour?.tlsHeader ? { tlsHeader: cfg.behaviour.tlsHeader } : {}), own: challengeHeader ? [challengeHeader] : [], partialHeaders: !!cfg.authz });
      const signals = signalsOf(seen, history.record(checkedAgent ? source : `remote:${historySource(arrival.remote)}`, seen));
      const key = fingerprintKey(signals.fingerprint);
      if (key !== undefined) signals.fingerprint.seen = fingerprints.hit(key, seen.at);
      Object.assign(arrival, signals);
    }
    if (cfg.challenge && challengeHeader) {
      const c = cfg.challenge;
      const token = req.headers[challengeHeader];
      if (typeof token !== "string" || !token.trim()) arrival.challenge = { provider: c.provider, outcome: "absent" };
      // every arrival with a token waits on the provider, so the checks at once are bounded; past that, unavailable
      else if (challengesInFlight >= c.maxInFlight) arrival.challenge = { provider: c.provider, outcome: "unavailable", error: `${c.maxInFlight} challenge checks are already waiting on the provider` };
      else {
        challengesInFlight++;
        try {
          // without trustProxy the socket's address may be a proxy's, and the provider would refuse the client's token on it
          const remoteIp = (cfg.trustProxy || io.clientAddress) && arrival.remote !== "unknown" ? arrival.remote : undefined;
          arrival.challenge = await verifyChallengeToken({ provider: c.provider, secret: challengeSecret!, token: token.trim(), ...(remoteIp ? { remoteIp } : {}), hostnames: c.hostnames, ...(c.action ? { action: c.action } : {}), siteKey: c.siteKey, timeoutMs: c.timeoutMs }, f);
        } finally {
          challengesInFlight--;
        }
      }
    }
    const { text: policyText, digest: pDigest, readsBody } = currentPolicy();

    const headers: Record<string, string> = {};
    for (const name of RECORDED_HEADERS) {
      const v = req.headers[name];
      if (typeof v === "string") headers[name] = v;
    }
    // A verdict reaches the policy and the receipt only when its signature verified for this receipt and route. Without
    // one, onFailure "deny" refuses the arrival whatever the policy says, and "absent" leaves the policy without the fact.
    let verdict: { value: PartnerVerdict; signature: Envelope } | undefined;
    let partnerRefusal: string | undefined;
    if (partner && cfg.partner && partner.applies(route)) {
      const asked = await partner.ask({ receiptId, route, method, path, remote: arrival.remote, class: arrival.class, headers });
      arrival.partner = asked.check;
      if (asked.verdict) verdict = { value: asked.verdict, signature: asked.signature };
      else if (cfg.partner.onFailure === "deny") partnerRefusal = `the partner engine ${cfg.partner.engine} gave no verified verdict (${asked.check.outcome}: ${asked.check.error ?? "no detail"}), and partner.onFailure is deny`;
    }
    const contentType = req.headers["content-type"] ?? "";
    const jsonBody = /^application\/json\b/i.test(contentType);
    let recordedBody: unknown;
    let tooDeep = false;
    if (body && body.length > 0 && body.length <= RECORDED_BODY_BYTES && jsonBody) {
      const text = body.toString("utf8");
      tooDeep = scanProblem(text, Infinity, RECORDED_BODY_DEPTH) !== null;
      if (!tooDeep) try { recordedBody = JSON.parse(text); } catch { recordedBody = undefined; }
    }
    // A policy that reads the body decides only on a body that it is given, whatever the client's Content-Type says: a
    // body too large for the policy, one that is not JSON, or one the door never sees (authz mode, where the door does
    // not know whether the request has a body) would pass a rule on the body as if there were no body.
    let unreadBody: string | undefined;
    if (recordedBody === undefined && readsBody(route)) {
      if (read === null) unreadBody = "in authz mode the door does not see the body";
      else if (body && body.length > RECORDED_BODY_BYTES) unreadBody = `the body is larger than ${RECORDED_BODY_BYTES} bytes, the most the door gives the policy`;
      else if (body && body.length > 0) unreadBody = tooDeep ? `the JSON body nests deeper than ${RECORDED_BODY_DEPTH} levels, the most the door gives the policy` : jsonBody ? "the JSON body does not parse" : "the door gives the policy only an application/json body";
    }
    // An oversized body is dropped before anything is decided, and one that did not arrive in time is not waited for: the
    // receipt says so, and that there is no digest of it, rather than a digest of nothing.
    const args: Record<string, unknown> = {
      method,
      path,
      query: queryOf(url),
      headers,
      ...(recordedBody !== undefined ? { body: recordedBody } : {}),
      ...(read === null ? {} : body ? { bodyBytes: body.length, bodyDigest: sha256Hex(body) } : "bytes" in read ? { bodyBytes: read.bytes, bodyOversized: true } : { bodyIncomplete: true }),
    };
    const facts: Record<string, FactRecord> = {
      ...Object.fromEntries(Object.entries(observed).map(([name, o]) => [name, { tool: o.tool, args: {}, value: o.value, resultDigest: digestOf(o.value), provenance: "observed" as const }])),
      [ARRIVAL_FACT]: { tool: "door.arrival", args: {}, value: arrival, resultDigest: digestOf(arrival), provenance: "observed" },
      ...(verdict ? { [PARTNER_FACT]: { tool: PARTNER_TOOL, args: {}, value: verdict.value, resultDigest: digestOf(verdict.value), provenance: "attested" as const, attestation: verdict.signature } } : {}),
    };

    // The Cedar principal is an agent the door checked: the one a verified grant names, or the signature agent of a
    // verified signature. A declared name, or the agent a rejected grant names, stays in the arrival fact as a claim, so
    // a permit on `principal == Agent::"x"` cannot be satisfied by sending a header.
    // A delegated grant is decided for every agent in its chain, as the gateway does.
    let policy: PolicyDecision;
    try {
      const context = { args: cedarArgs(args), facts: { ...Object.fromEntries(Object.entries(observed).map(([name, o]) => [name, o.value])), [ARRIVAL_FACT]: arrival, ...(verdict ? { [PARTNER_FACT]: verdict.value } : {}) }, ...(delegation ? { grant: { principal: delegation.grant.principal, scopes: delegation.grant.scopes, chain: delegation.chain } } : token ? { token: { issuer: token.issuer, subject: token.subject, clientId: token.clientId, scopes: token.scopes } } : {}) };
      const agents = delegation?.chain ?? [checkedAgent ? arrival.subject : "unknown"];
      policy = chainDecision(agents, agents.map((agentId) => evaluate(policyText, { agentId, tool: route, context })));
    } catch (e) {
      policy = { decision: "deny", reasons: [], errors: [String(e instanceof Error ? e.message : e)], policyDigest: pDigest };
    }
    if (cfg.mode === "observe") policy = { ...policy, enforced: false };
    const forward = policy.decision === "allow" || policy.enforced === false;

    const head: ReceiptHead = {
      receiptId,
      timestamp,
      issuer: framework ? { ...issuedBy, framework } : issuedBy,
      principal: delegation ? { id: delegation.grant.principal, keyid: delegation.principalKeyid, provenance: "attested" as const } : token ? { id: `${OAUTH_ID_PREFIX}${token.subject}`, provenance: "observed" as const } : { id: null, provenance: "claimed" as const },
      // a signature alone, or an access token, is the door's own check against keys it fetched, which a reader of the receipt cannot repeat
      agent: { id: arrival.subject, provenance: delegation ? "attested" as const : token || signer ? "observed" as const : "claimed" as const },
      ...(delegation ? { delegation: { envelope: delegation.envelope, provenance: "attested" as const } } : {}),
      ...(token ? { token: { ...token, provenance: "observed" as const } } : {}),
      tool: { name: route, provenance: "observed" as const },
      request: { args, argsDigest: digestOf(args), provenance: "claimed" as const },
      facts,
      policy: { ...policy, provenance: "observed" as const },
    };
    const decision: DoorDecision = { receiptId, arrival, method, url, route, ...("relay" in norm ? { relay: norm.relay } : {}), body, head };
    // observe mode records the missing verdict in the arrival fact and relays, as it does a deny
    if (partnerRefusal && cfg.mode === "observe") console.error(`agent-custody door (observe mode): ${partnerRefusal}; not enforced, receipt ${receiptId}`);
    if (unreadBody && cfg.mode === "observe") console.error(`agent-custody door (observe mode): the policy reads the body, and ${unreadBody}; not enforced, receipt ${receiptId}`);

    if (!forward) {
      const asked = discovery ? tokenChallenge(arrival, req.headers, scopeOf(route, cfg.oauth!.scopePrefix), discovery.url) : undefined;
      decision.refused = { status: asked?.status ?? 403, ...(asked ? { challenge: asked.header } : {}), execution: { status: "denied", reason: [...policy.reasons, ...policy.errors].join("; ") || "no permit policy matched", provenance: "observed" } };
    } else if (partnerRefusal && cfg.mode !== "observe") {
      decision.refused = { status: 503, execution: { status: "withheld", reason: `not relayed: ${partnerRefusal}`, provenance: "observed" } };
    } else if ("problem" in norm) {
      decision.refused = { status: 400, execution: { status: "withheld", reason: `the path was not relayed: ${norm.problem}`, provenance: "observed" } };
    } else if (read && "incomplete" in read) {
      decision.refused = { status: 408, execution: { status: "withheld", reason: `the request body did not arrive within ${bodyTimeoutMs} ms, so the request was not relayed`, provenance: "observed" } };
    } else if (body === null) {
      decision.refused = { status: 413, execution: { status: "withheld", reason: `the request body is larger than ${cfg.maxBodyBytes} bytes and was not relayed`, provenance: "observed" } };
    } else if (unreadBody && cfg.mode !== "observe") {
      decision.refused = { status: body.length > RECORDED_BODY_BYTES ? 413 : 403, execution: { status: "withheld", reason: `the policy reads the body, and ${unreadBody}, so the door did not allow the request`, provenance: "observed" } };
    } else if (!SAFE_METHODS.has(method) || precommit.has("*") || precommit.has(route)) {
      // A request that can change something is committed to the log before it goes on, so that evidence of the side
      // effect exists before the side effect does. If the log will not take it, the request does not go on; in observe
      // mode it goes on and the missing authorization is printed.
      try {
        decision.authorization = await issuer.authorize(head);
      } catch (e) {
        if (cfg.mode === "observe") console.error(`agent-custody door (observe mode): the log did not commit the authorization for ${route}, receipt ${receiptId}; the request was relayed without it: ${String(e instanceof Error ? e.message : e)}`);
        else decision.refused = { status: 503, execution: { status: "withheld", reason: `the log did not commit the authorization, so the request was not relayed: ${String(e instanceof Error ? e.message : e)}`, provenance: "observed" } };
      }
    }
    return decision;
  }

  const mark = (d: DoorDecision, logPending: boolean): Record<string, string> => ({ [RECEIPT_HEADER]: d.receiptId, [CLASS_HEADER]: d.arrival.class, ...(logPending ? { "x-agent-custody-log-pending": "true" } : {}) });

  let inFlight = 0;
  // A client that holds back its body holds a slot at no cost to itself, so one address may do it only a few times.
  const maxBodiesPerAddress = cfg.maxBodiesPerAddress ?? Math.max(1, Math.floor(cfg.maxInFlight / 4));
  const bodyTimeoutMs = cfg.bodyTimeoutMs ?? Math.min(2_147_483_647, 30_000 * Math.ceil(cfg.maxBodyBytes / (1024 * 1024)));
  const awaited = new Map<string, number>();
  const awaiting = new WeakMap<DoorRequest, string>();
  const bodySettled = (req: DoorRequest): void => {
    const source = awaiting.get(req);
    if (source === undefined) return;
    awaiting.delete(req);
    const left = awaited.get(source)! - 1;
    if (left > 0) awaited.set(source, left);
    else awaited.delete(source);
  };
  /** the body, or `incomplete` when it has not all arrived in `bodyTimeoutMs` */
  async function arrivalBody(req: DoorRequest, read: (max: number) => Promise<BodyRead>): Promise<BodyRead | { incomplete: true }> {
    let deadline: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([read(cfg.maxBodyBytes), new Promise<{ incomplete: true }>((resolve) => { deadline = setTimeout(() => resolve({ incomplete: true }), bodyTimeoutMs); })]);
    } finally {
      clearTimeout(deadline);
      bodySettled(req);
    }
  }
  let timer: ReturnType<typeof setInterval> | undefined;
  if (opts.autoFlush) {
    const flush = () => void issuer.flushOutbox().then((r) => { for (const line of refusedLines(r)) console.error(`agent-custody door: ${line}`); }).catch((e: unknown) => console.error(`agent-custody door: outbox flush failed: ${e instanceof Error ? e.message : String(e)}`));
    flush();
    timer = setInterval(flush, 30_000);
    timer.unref?.();
  }

  return {
    keyid: issuer.keyid,
    policyDigest: () => currentPolicy().digest,
    accessTokens: tokens,
    // Each arrival holds its body (up to maxBodyBytes) in memory until it is decided. Past maxInFlight arrivals at once,
    // the next is answered 503 before its body is read: it is not decided, passed on, or receipted.
    admit(req) {
      if (inFlight >= cfg.maxInFlight) return false;
      // in authz mode the proxy holds the body; a fetch handler without trustProxy does not know the address
      const remote = cfg.authz || !(Number(req.headers["content-length"]) > 0 || req.headers["transfer-encoding"] !== undefined) ? "unknown" : remoteOf(req, !!cfg.trustProxy);
      if (remote !== "unknown") {
        const source = historySource(remote);
        const waiting = awaited.get(source) ?? 0;
        if (waiting >= maxBodiesPerAddress) return false;
        awaited.set(source, waiting + 1);
        awaiting.set(req, source);
      }
      inFlight += 1;
      return true;
    },
    release(req) {
      bodySettled(req);
      inFlight -= 1;
    },
    busy: () => json(503, { "retry-after": "1" }, { error: `the door is handling ${cfg.maxInFlight} requests, or waits for ${maxBodiesPerAddress} bodies from this address; this one was not read, decided, or relayed. Retry` }),
    decide,
    consumed: (name, req) =>
      OVERRIDE_HEADERS.has(name.replaceAll("_", "-")) ||
      name === GRANT_HEADER || name === AGENT_HEADER || name === PASSPORT_HEADER || name === challengeHeader || (!!history && name === FORM_REPORT_HEADER) ||
      // a grant in Authorization is the door's credential, not the origin's, also when another header carried a grant,
      // and in any of the Authorization lines (Node keeps only the first in `headers`; fetch joins them with ", "); so is
      // a Bearer JWT that names the configured issuer, verified or not
      (name === "authorization" && (req.headersDistinct?.authorization ?? [req.headers.authorization ?? ""]).some((line) => line.split(",").some((value) => parseGrantHeader({ headers: { authorization: value.trim() } }) !== null || ourToken(value.trim()) !== null))),
    async record(d, execution) {
      try {
        await issuer.issue({
          ...d.head,
          session: { id: null, toolUseId: null, provenance: "claimed" },
          model: { id: null, provenance: "claimed" },
          ...(d.authorization ? { authorization: d.authorization } : {}),
          execution,
        }, undefined, undefined, { deferLog: true });
        return { logPending: false };
      } catch (e) {
        if (e instanceof ReceiptPending) {
          console.error(`agent-custody door: ${e.message}`);
          return { logPending: true };
        }
        console.error(`agent-custody door: receipt ${d.receiptId} was not written: ${e instanceof Error ? e.message : String(e)}`);
        return null;
      }
    },
    mark,
    refusal(d, logPending) {
      const execution = d.refused!.execution as { status: "denied" | "withheld"; reason: string };
      // A refused arrival that could have passed a challenge is told how: the provider, the public site key, and the header
      if (execution.status === "denied") return json(d.refused!.status, { ...mark(d, logPending), ...(d.refused!.challenge ? { "www-authenticate": d.refused!.challenge } : {}) }, { error: "refused by the door's policy", reason: execution.reason, receipt: d.receiptId, ...(cfg.challenge && d.arrival.challenge?.outcome !== "passed" ? { challenge: { provider: cfg.challenge.provider, siteKey: cfg.challenge.siteKey, header: cfg.challenge.header } } : {}) });
      // the rest of a body that came too late is still on its way, so the connection is of no more use
      return json(d.refused!.status, { ...mark(d, logPending), ...(d.refused!.status === 408 ? { connection: "close" } : {}) }, { error: "not relayed", reason: execution.reason, receipt: d.receiptId });
    },
    resourceMetadata: () => discovery,
    unrecorded(d, execution, notSent) {
      // The decision was carried out and the receipt of it could not be written. The client is told what happened
      // rather than "not relayed", which would invite a retry of a refund that went through.
      const outcome = execution.status === "executed" || execution.status === "failed" ? "the origin acted on the request; its answer is not relayed because there is no receipt of it. Do not retry" : execution.status === "error" ? (notSent ? "the origin could not be reached" : "the origin may have acted on the request. Do not retry") : "nothing was relayed";
      return json(500, { [CLASS_HEADER]: d.arrival.class }, { error: "the door could not record this request", outcome, receipt: d.receiptId });
    },
    flushOutbox: () => issuer.flushOutbox(),
    pendingReceipts: () => issuer.pending(),
    refusedReceipts: () => issuer.refused(),
    close() {
      if (timer) clearInterval(timer);
      rates.close();
    },
  };
}

/** Where the door relays an allowed arrival: the origin, the headers that are its credentials, and how long it may take. */
export interface OriginTarget {
  url: URL;
  headers: Record<string, string>;
  timeoutMs: number;
  /** `X-Forwarded-Proto` for an arrival not behind a trusted proxy: the scheme the door itself serves */
  proto: string;
}

/** What became of the relay: the execution the receipt records, the origin's answer when it arrived whole, and whether the request never left the door. */
export interface Relayed {
  execution: Execution;
  answer?: { status: number; headers: Record<string, string | string[]>; body: Buffer };
  notSent: boolean;
}

/**
 * Relays a decided arrival to the origin with fetch, unless the door refused it, and says what happened. Each arrival
 * also holds the origin's answer (up to `maxResponseBytes`) in memory until it is answered.
 */
export async function relayToOrigin(core: DoorCore, cfg: DoorConfig, d: DoorDecision, req: DoorRequest, origin: OriginTarget, f: typeof fetch): Promise<Relayed> {
  const { arrival, method, url } = d;
  const originPath = origin.url.pathname.replace(/\/$/, "");
  let execution: Execution | undefined = d.refused?.execution;
  let answer: { status: number; headers: Record<string, string | string[]>; body: Buffer } | undefined;
  // set when the relay failed before the request left the door; any other relay failure leaves the outcome unknown
  let notSent = false;
  if (!execution) {
    let upstream: Response | undefined;
    try {
      // The path is set on a copy of the origin's URL, never resolved against it: resolving `//evil.example/x` would
      // move the relay, with the origin's credentials, to another host.
      const target = new URL(origin.url);
      target.pathname = originPath + d.relay!;
      target.search = url.search;
      const out = new Headers();
      for (const [name, value] of Object.entries(req.headers)) {
        // `expect` is the client's conversation with the door, which Node answered; fetch refuses to carry it
        // a server such as Rack or PHP reads `_` in a name as `-`, so the door decides on the name as that server reads it
        const dashed = name.replaceAll("_", "-");
        if (value === undefined || HOP_BY_HOP.has(name) || name === "host" || name === "expect" || name === "accept-encoding" || core.consumed(dashed, req, arrival)) continue;
        // the door's own headers under a name that the door does not set
        if (dashed !== name && dashed.startsWith("x-agent-custody-")) continue;
        if (!cfg.trustProxy && (CLIENT_ADDRESS_HEADERS.has(dashed) || dashed.startsWith("x-forwarded-"))) continue;
        out.set(name, Array.isArray(value) ? value.join(", ") : value);
      }
      out.set("accept-encoding", "identity");
      // Behind a trusted proxy the chain it sent is kept and the socket's address appended, as any proxy does; otherwise
      // whatever the client wrote in these headers is replaced.
      const inbound = (name: string) => (cfg.trustProxy ? (Array.isArray(req.headers[name]) ? (req.headers[name] as string[]).join(", ") : req.headers[name] as string | undefined) : undefined);
      const socketAddress = req.socket.remoteAddress ?? "unknown";
      const chain = inbound("x-forwarded-for");
      out.set("x-forwarded-for", chain ? `${chain}, ${socketAddress}` : socketAddress);
      out.set("x-forwarded-host", inbound("x-forwarded-host") || req.headers.host || "");
      out.set("x-forwarded-proto", inbound("x-forwarded-proto") || origin.proto);
      if (!cfg.trustProxy) out.set("x-real-ip", socketAddress);
      out.set(RECEIPT_HEADER, d.receiptId);
      out.set(CLASS_HEADER, arrival.class);
      for (const [h, v] of Object.entries(origin.headers)) out.set(h, v);
      upstream = await f(target, { method, headers: out, ...(method === "GET" || method === "HEAD" ? {} : { body: new Uint8Array(d.body!) }), redirect: "manual", signal: AbortSignal.timeout(origin.timeoutMs) });
      const got = await readStream(upstream.body, cfg.maxResponseBytes);
      const back: Record<string, string | string[]> = {};
      upstream.headers.forEach((v, k) => { if (!HOP_BY_HOP.has(k) && k !== "content-length" && k !== "content-encoding" && k !== "set-cookie") back[k] = v; });
      // every cookie the origin set, not the last one: `forEach` gives them one at a time under the same name
      const cookies = upstream.headers.getSetCookie();
      if (cookies.length) back["set-cookie"] = cookies;
      // A redirect to the origin's own host would take the client's next request around the door: it is rewritten to a
      // path on the door, which the client follows back through it, whatever the scheme or port. A path under the
      // origin's path loses that prefix; any other path, including one the parser normalised out of it (`/shop/../admin`),
      // is kept as it is, so the request still arrives at the door and meets its route and policy there.
      if (typeof back.location === "string") {
        try {
          const loc = new URL(back.location, target);
          if (loc.hostname === origin.url.hostname) {
            const inside = loc.pathname === originPath || loc.pathname.startsWith(`${originPath}/`);
            back.location = (inside ? loc.pathname.slice(originPath.length) || "/" : loc.pathname) + loc.search + loc.hash;
          }
        } catch { /* not a URL: relayed as the origin sent it */ }
      }
      const contentType = typeof back["content-type"] === "string" ? { contentType: back["content-type"] } : {};
      // The origin has answered either way, so the request happened: a response too large to relay is still recorded
      // as executed, by its size, so that nobody retries a refund on the strength of the 502 the client gets.
      const result = "body" in got
        ? { status: upstream.status, ...contentType, bodyBytes: got.body.length, bodyDigest: sha256Hex(got.body) }
        : { status: upstream.status, ...contentType, bodyBytes: got.bytes, bodyOversized: true };
      if ("body" in got) answer = { status: upstream.status, headers: back, body: got.body };
      execution = { status: upstream.status >= 500 ? "failed" : "executed", result, resultDigest: digestOf(result), provenance: "observed" };
    } catch (e) {
      // The request may have reached the origin unless the connection was refused or the host did not resolve: a
      // timeout while the origin works, a reset, or a body that stops after the headers all leave the outcome unknown,
      // and the client is told not to retry rather than that the origin could not be reached.
      const message = String(e instanceof Error ? e.message : e);
      notSent = !upstream && unreached(e);
      execution = { status: "error", error: notSent ? `the origin could not be reached: ${message}` : `the origin may have acted on the request${upstream ? ` (it answered ${upstream.status} and its body did not arrive)` : ""}: ${message}`, provenance: "observed" };
    }
  }

  return { execution, ...(answer ? { answer } : {}), notSent };
}

/** The answer to a relayed arrival once its receipt is written: the refusal, the relay's failure, or the origin's answer with the door's headers. */
export function relayedAnswer(core: DoorCore, cfg: DoorConfig, d: DoorDecision, r: Relayed, logPending: boolean): { status: number; headers: Record<string, string | string[]>; body: Buffer | string } {
  const { execution, answer, notSent } = r;
  const mark = core.mark(d, logPending);
  switch (execution.status) {
    case "denied":
    case "withheld":
      return core.refusal(d, logPending);
    case "error":
      return notSent
        ? json(502, mark, { error: "the origin could not be reached", detail: execution.error, receipt: d.receiptId })
        : json(504, mark, { error: "the origin may have acted on the request; its answer did not arrive. Do not retry", detail: execution.error, receipt: d.receiptId });
    default:
      if (!answer) return json(502, mark, { error: `the origin answered, but its response is larger than ${cfg.maxResponseBytes} bytes and was not relayed. Do not retry`, receipt: d.receiptId });
      return { status: answer.status, headers: { ...answer.headers, ...mark }, body: answer.body };
  }
}
