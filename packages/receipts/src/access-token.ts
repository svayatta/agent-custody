// An OAuth 2.0 access token as the authority for a call, in place of a grant: a JWT access token in the profile of
// RFC 9068, signed by an authorisation server whose key set its metadata names (RFC 8414, else OpenID Connect
// discovery). The token is checked and held in memory only; what a receipt records of it is `AccessTokenRecord`.
import { constants, createPublicKey, verify as cryptoVerify, type JsonWebKeyInput, type KeyObject } from "node:crypto";
import { keyidOf } from "./crypto.ts";
import { readCapped } from "./web-bot-auth.ts";

/** The signature algorithms a config may allow. `none` and the HMAC algorithms are not among them. */
export const ACCESS_TOKEN_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"] as const;
export type AccessTokenAlgorithm = (typeof ACCESS_TOKEN_ALGORITHMS)[number];

const ALGORITHMS: Record<AccessTokenAlgorithm, { kty: "RSA" | "EC" | "OKP"; hash: string | null; crv?: string; pss?: true }> = {
  RS256: { kty: "RSA", hash: "sha256" },
  RS384: { kty: "RSA", hash: "sha384" },
  RS512: { kty: "RSA", hash: "sha512" },
  PS256: { kty: "RSA", hash: "sha256", pss: true },
  PS384: { kty: "RSA", hash: "sha384", pss: true },
  PS512: { kty: "RSA", hash: "sha512", pss: true },
  ES256: { kty: "EC", hash: "sha256", crv: "P-256" },
  ES384: { kty: "EC", hash: "sha384", crv: "P-384" },
  ES512: { kty: "EC", hash: "sha512", crv: "P-521" },
  EdDSA: { kty: "OKP", hash: null, crv: "Ed25519" },
};

/** The authorisation server whose tokens are accepted, and how its metadata and keys are fetched: the `oauth` block of a gateway or door config. */
export interface AccessTokenOptions {
  issuer: string;
  audience: string;
  algorithms: readonly AccessTokenAlgorithm[];
  clockSkewSeconds: number;
  timeoutMs: number;
  cacheSeconds: number;
  /** what a scope that names a tool or a route starts with, such as `tools:`; empty, every scope names one */
  scopePrefix: string;
}

/**
 * Token identities are kept apart from grant identities: the agent of a token is `oauth:<client_id>` and its principal
 * `oauth:<sub>`, and a grant that names an id in this namespace is refused. So a token whose client has the name of a
 * grant's agent gets none of that agent's permits, approvals, lists, budgets, or rate counts.
 */
export const OAUTH_ID_PREFIX = "oauth:";

/** The scope that names `tool` (a tool at the gateway, a route at the door) under `prefix`. */
export const scopeOf = (tool: string, prefix: string): string => `${prefix}${tool}`;
/** The tool or route a scope names under `prefix`, or null when it names none. */
export const toolOf = (scope: string, prefix: string): string | null => (scope.length > prefix.length && scope.startsWith(prefix) ? scope.slice(prefix.length) : null);

/** What a receipt records of a checked access token. Never the token itself. */
export interface AccessTokenRecord {
  /** the authorisation server that signed the token: its `iss`, the configured issuer */
  issuer: string;
  /** the token's `sub`: whom the token acts for, the receipt's principal */
  subject: string;
  /** the token's `client_id`: the OAuth client that holds it, the receipt's agent */
  clientId: string;
  /** the token's `scope`, split on spaces, as the token has them */
  scopes: string[];
  /** the resource the token is for: the configured audience, which its `aud` names */
  audience: string;
  /** the token's `exp` */
  expiresAt: string;
  /** the token's `nbf`, when it has one */
  notBefore?: string;
  /** the token's `iat` */
  issuedAt: string;
  /** the token's `jti`, when it has one: what ties the receipt to the authorisation server's own records */
  jti?: string;
  /** the configured `scopePrefix`, when it is not empty: a scope names the tool or route after it */
  scopePrefix?: string;
  /** the allowance for clock skew the issuer applied to `expiresAt` and `notBefore` */
  clockSkewSeconds: number;
  /** sha256 of the SPKI DER of the authorisation server's key that signed the token */
  keyid: string;
}

/** `error` is fit for an answer to the caller; `detail`, when present, is why the authorisation server could not be used, for the operator's log. */
export type AccessTokenCheck = { ok: true; token: AccessTokenRecord } | { ok: false; outcome: "invalid" | "unavailable"; error: string; detail?: string };

export interface AccessTokenVerifier {
  /** Checks a token. A token that cannot be checked, because the authorisation server's metadata or keys cannot be read, is `unavailable`: never accepted. */
  verify(token: string): Promise<AccessTokenCheck>;
  /** The authorisation server's metadata document, as last read with its keys; read now when nothing is kept. A copy. `error` is for the operator's log. */
  metadata(): Promise<{ ok: true; doc: Record<string, unknown> } | { ok: false; error: string }>;
}

const MAX_TOKEN_CHARS = 16 * 1024;
const MAX_DOCUMENT_BYTES = 256 * 1024;
const RETRY_MS = 30_000;
const LOOPBACK = /^(localhost|127(\.\d{1,3}){3}|\[::1\])$/i;
const MIN_RSA_EXPONENT = 65537n;
const B64URL = /^[A-Za-z0-9_-]+$/;

/** Why an authorisation server's URL cannot be fetched, or null: https anywhere, http only to a loopback address. */
export function authorizationServerUrlProblem(url: string): string | null {
  if (!URL.canParse(url)) return `${url} is not a URL`;
  const u = new URL(url);
  if (u.username || u.password) return `${u.origin} carries credentials`;
  if (u.protocol === "https:" || (u.protocol === "http:" && LOOPBACK.test(u.hostname))) return null;
  return `${u.origin} is not https or a loopback address`;
}

/** The metadata addresses of an issuer, in the order they are tried: RFC 8414 puts the well-known path before the issuer's path, OpenID Connect after it. */
function metadataUrls(issuer: string): string[] {
  const u = new URL(issuer);
  const path = u.pathname.replace(/\/$/, "");
  return [`${u.origin}/.well-known/oauth-authorization-server${path}`, `${u.origin}${path}/.well-known/openid-configuration`];
}

/** The token in `Authorization: Bearer`, or null. A grant sent there is base64url, which has no dot; a JWT has two or more. */
export function bearerAccessToken(authorization: string | undefined): string | null {
  const value = /^bearer[ \t]+([^ \t]+)/i.exec(authorization ?? "")?.[1];
  return value && value.includes(".") ? value : null;
}

/** The `iss` a JWT claims, unchecked, or null. Only says whose token it says it is, so the door leaves another issuer's tokens to the origin. */
export function accessTokenIssuer(token: string): string | null {
  const claims = token.length <= MAX_TOKEN_CHARS ? token.split(".")[1] : undefined;
  if (!claims || !B64URL.test(claims)) return null;
  try {
    const iss = (JSON.parse(Buffer.from(claims, "base64url").toString("utf8")) as { iss?: unknown } | null)?.iss;
    return typeof iss === "string" ? iss : null;
  } catch {
    return null;
  }
}

/** RFC 9728 metadata: what a gateway or door with `oauth` tells anyone who asks about the resource it protects. */
export interface ResourceMetadata {
  resource: string;
  authorization_servers: string[];
  scopes_supported: string[];
}

/** a value a token's `scope` can carry (RFC 6749 section 3.3): no space, quote, or backslash */
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

/**
 * The metadata of the resource an `oauth` block protects, its `resource` or else its `audience` (the config check makes
 * sure one of them is a URL), with the scope that names each of `names` (tools, or routes), and where RFC 9728 puts it:
 * the well-known suffix between the host and the path.
 */
export function resourceMetadata(oauth: { issuer: string; audience: string; resource?: string | undefined; scopePrefix: string }, names: readonly string[]): { url: string; path: string; metadata: ResourceMetadata } {
  const resource = oauth.resource ?? oauth.audience;
  const u = new URL(resource);
  const at = new URL(`/.well-known/oauth-protected-resource${u.pathname === "/" ? "" : u.pathname}`, u.origin);
  const scopes = [...new Set(names.map((n) => scopeOf(n, oauth.scopePrefix)))].filter((s) => SCOPE_TOKEN.test(s));
  return { url: at.href, path: at.pathname, metadata: { resource, authorization_servers: [oauth.issuer], scopes_supported: scopes } };
}

/** `WWW-Authenticate` for a refusal that a token from the authorisation server could change (RFC 6750, RFC 9728) */
export function bearerChallenge(metadataUrl: string, error?: "invalid_token" | "insufficient_scope", scope?: string): string {
  // the URL is a quoted-string (RFC 9110): a quote or a backslash in it is escaped
  const quoted = metadataUrl.replace(/["\\]/g, "\\$&");
  return `Bearer ${error ? `error="${error}", ` : ""}${scope && SCOPE_TOKEN.test(scope) ? `scope="${scope}", ` : ""}resource_metadata="${quoted}"`;
}

/** Why a checked token is not in force at `at`, or null. The same rule at the gateway, the door, and each verifier. */
export function accessTokenProblem(t: Pick<AccessTokenRecord, "expiresAt" | "notBefore" | "clockSkewSeconds">, at: string): "is not yet valid" | "has expired" | null {
  const ms = Date.parse(at);
  const skew = t.clockSkewSeconds * 1000;
  if (t.notBefore !== undefined && ms < Date.parse(t.notBefore) - skew) return "is not yet valid";
  // written so that a time that does not parse is never in force
  if (!(ms < Date.parse(t.expiresAt) + skew)) return "has expired";
  return null;
}

interface Key {
  kid: string | undefined;
  kty: string;
  crv: string | undefined;
  alg: string | undefined;
  key: KeyObject;
}

type KeySet = { ok: true; doc: Record<string, unknown>; keys: Key[] } | { ok: false; error: string };

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
/** a NumericDate as a time a Date can hold, or null */
const numericDate = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && Math.abs(v) <= 8.64e12 ? v : null);
const iso = (seconds: number) => new Date(seconds * 1000).toISOString();

/** The keys of a JWKS that can check a signature: RSA of 2048 bits or more with an exponent of at least 65537, EC on P-256, P-384, or P-521, and Ed25519. */
function usableKeys(doc: unknown): Key[] {
  if (!isObject(doc) || !Array.isArray(doc.keys)) throw new Error("it is not a JWKS: no keys array");
  const keys: Key[] = [];
  for (const k of doc.keys) {
    if (!isObject(k) || (k.use !== undefined && k.use !== "sig") || (k.key_ops !== undefined && !(Array.isArray(k.key_ops) && k.key_ops.includes("verify")))) continue;
    if (k.kty !== "RSA" && k.kty !== "EC" && k.kty !== "OKP") continue;
    let key: KeyObject;
    try {
      key = createPublicKey({ key: k as JsonWebKeyInput["key"], format: "jwk" });
    } catch {
      continue;
    }
    if (k.kty === "RSA" && ((key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048 || (key.asymmetricKeyDetails?.publicExponent ?? 0n) < MIN_RSA_EXPONENT)) continue;
    keys.push({ kid: typeof k.kid === "string" ? k.kid : undefined, kty: k.kty, crv: typeof k.crv === "string" ? k.crv : undefined, alg: typeof k.alg === "string" ? k.alg : undefined, key });
  }
  if (!keys.length) throw new Error("it has no key that can check a signature");
  return keys;
}

/**
 * Checks JWT access tokens (RFC 9068) from one authorisation server. Its metadata is read from the RFC 8414 address, or
 * else the OpenID Connect one, and must name the configured issuer; the key set is read from its `jwks_uri`, which is
 * https unless the issuer is itself on a loopback address. Each fetch follows no redirect, is cut off after `timeoutMs`
 * and 256 KiB, and is kept for `cacheSeconds`; a failure is kept for 30 seconds. A token whose key is not in the set has
 * the set read again, at most once in 30 seconds, and a read that fails leaves the set in force. `now` is for tests.
 */
export function createAccessTokenVerifier(opts: AccessTokenOptions, f: typeof fetch, now: () => number = () => Date.now()): AccessTokenVerifier {
  let cached: { at: number; set: KeySet } | undefined;
  let loadedAt = -Infinity;
  let inflight: Promise<KeySet> | undefined;

  const fetchJson = async (url: string, what: string): Promise<unknown> => {
    const problem = authorizationServerUrlProblem(url);
    if (problem) throw new Error(`${what} ${problem}`);
    const res = await f(url, { headers: { accept: "application/json" }, redirect: "manual", signal: AbortSignal.timeout(opts.timeoutMs) });
    if (!res.ok) {
      await res.body?.cancel().catch(() => undefined);
      throw new Error(`${what} at ${url} answered ${res.status}`);
    }
    const body = await readCapped(res, MAX_DOCUMENT_BYTES);
    if (!body) throw new Error(`${what} at ${url} is larger than ${MAX_DOCUMENT_BYTES} bytes`);
    try {
      return JSON.parse(body.toString("utf8"));
    } catch {
      throw new Error(`${what} at ${url} is not JSON`);
    }
  };

  const issuerOnLoopback = LOOPBACK.test(new URL(opts.issuer).hostname);
  const load = async (): Promise<KeySet> => {
    const errors: string[] = [];
    for (const url of metadataUrls(opts.issuer)) {
      let doc: unknown;
      try {
        doc = await fetchJson(url, "the metadata");
        if (!isObject(doc) || doc.issuer !== opts.issuer) throw new Error(`the metadata at ${url} does not name the issuer ${opts.issuer}`);
      } catch (e) {
        errors.push(message(e));
        continue;
      }
      try {
        const jwksUri = doc.jwks_uri;
        if (typeof jwksUri !== "string") throw new Error(`the metadata at ${url} has no jwks_uri`);
        if (!issuerOnLoopback && !(URL.canParse(jwksUri) && new URL(jwksUri).protocol === "https:")) throw new Error(`the metadata at ${url} names a jwks_uri that is not https`);
        return { ok: true, doc, keys: usableKeys(await fetchJson(jwksUri, "the key set")) };
      } catch (e) {
        return { ok: false, error: message(e) };
      }
    }
    return { ok: false, error: errors.join("; ") };
  };

  /** The key set, from the cache unless `fresh`; a fresh read happens at most once in RETRY_MS. */
  const keySet = (fresh: boolean): Promise<KeySet> => {
    const t = now();
    const live = !!cached && t - cached.at < (cached.set.ok ? opts.cacheSeconds * 1000 : Math.min(RETRY_MS, opts.cacheSeconds * 1000));
    if (live && (!fresh || t - loadedAt < RETRY_MS)) return Promise.resolve(cached!.set);
    if (!inflight) {
      loadedAt = t;
      inflight = load().then((set) => {
        // a read for an unknown key that fails leaves the key set in force for the other tokens
        if (set.ok || !live) cached = { at: now(), set };
        return set;
      }).finally(() => {
        inflight = undefined;
      });
    }
    return inflight;
  };

  return {
    async metadata() {
      const set = await keySet(false);
      return set.ok ? { ok: true, doc: structuredClone(set.doc) } : { ok: false, error: set.error };
    },
    async verify(token) {
      const invalid = (error: string): AccessTokenCheck => ({ ok: false, outcome: "invalid", error });
      if (token.length > MAX_TOKEN_CHARS) return invalid(`the access token is longer than ${MAX_TOKEN_CHARS} characters`);
      const parts = token.split(".");
      if (parts.length === 5) return invalid("the access token is encrypted (JWE), which is not supported");
      if (parts.length !== 3 || !parts.every((s) => B64URL.test(s))) return invalid("the access token is not a signed JWT");
      const [h, p, s] = parts as [string, string, string];
      let header: unknown;
      let claims: unknown;
      try {
        header = JSON.parse(Buffer.from(h, "base64url").toString("utf8"));
        claims = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
      } catch {
        return invalid("the access token's header or claims are not JSON");
      }
      if (!isObject(header) || !isObject(claims)) return invalid("the access token's header or claims are not JSON objects");
      if (header.alg === "none") return invalid("the access token is not signed (alg none)");
      const alg = opts.algorithms.find((a) => a === header.alg);
      if (!alg) return invalid(`the access token's algorithm is not one that this config allows (${opts.algorithms.join(", ")})`);
      if (typeof header.typ !== "string" || !["at+jwt", "application/at+jwt"].includes(header.typ.toLowerCase())) return invalid("the access token's typ is not at+jwt, so it is not an RFC 9068 access token");
      if (header.crit !== undefined) return invalid("the access token's header has crit, and no extension is understood here");
      if (header.kid !== undefined && typeof header.kid !== "string") return invalid("the access token's kid is not a string");

      const spec = ALGORITHMS[alg];
      const fits = (k: Key) => k.kty === spec.kty && (spec.crv === undefined || k.crv === spec.crv) && (k.alg === undefined || k.alg === alg) && (header.kid === undefined || k.kid === header.kid);
      let set = await keySet(false);
      if (set.ok && !set.keys.some(fits)) set = await keySet(true);
      if (!set.ok) return { ok: false, outcome: "unavailable", error: `the authorisation server ${opts.issuer} cannot be used`, detail: set.error };
      const data = Buffer.from(`${h}.${p}`);
      const signature = Buffer.from(s, "base64url");
      const signer = set.keys.filter(fits).find((k) => {
        try {
          if (spec.hash === null) return cryptoVerify(null, data, k.key, signature);
          if (spec.kty === "EC") return cryptoVerify(spec.hash, data, { key: k.key, dsaEncoding: "ieee-p1363" }, signature);
          if (spec.pss) return cryptoVerify(spec.hash, data, { key: k.key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST }, signature);
          return cryptoVerify(spec.hash, data, k.key, signature);
        } catch {
          return false;
        }
      });
      if (!signer) return invalid(set.keys.some(fits) ? "the access token's signature does not verify" : `no key of ${opts.issuer} matches the access token`);

      if (claims.iss !== opts.issuer) return invalid(`the access token's issuer is not ${opts.issuer}`);
      const aud = typeof claims.aud === "string" ? [claims.aud] : Array.isArray(claims.aud) ? claims.aud : [];
      if (!aud.includes(opts.audience)) return invalid(`the access token's audience does not include ${opts.audience}`);
      const exp = numericDate(claims.exp);
      const iat = numericDate(claims.iat);
      const nbf = claims.nbf === undefined ? undefined : numericDate(claims.nbf);
      if (exp === null || iat === null || nbf === null) return invalid("the access token's exp, iat, or nbf is missing or not a time");
      if (typeof claims.sub !== "string" || !claims.sub) return invalid("the access token has no sub");
      if (typeof claims.client_id !== "string" || !claims.client_id) return invalid("the access token has no client_id");
      if (claims.scope !== undefined && typeof claims.scope !== "string") return invalid("the access token's scope is not a string");
      if (claims.jti !== undefined && (typeof claims.jti !== "string" || !claims.jti)) return invalid("the access token's jti is not a string");
      const record: AccessTokenRecord = {
        issuer: opts.issuer,
        subject: claims.sub,
        clientId: claims.client_id,
        scopes: [...new Set((claims.scope ?? "").split(" ").filter(Boolean))],
        audience: opts.audience,
        expiresAt: iso(exp),
        ...(nbf !== undefined ? { notBefore: iso(nbf) } : {}),
        issuedAt: iso(iat),
        ...(claims.jti !== undefined ? { jti: claims.jti } : {}),
        ...(opts.scopePrefix ? { scopePrefix: opts.scopePrefix } : {}),
        clockSkewSeconds: opts.clockSkewSeconds,
        keyid: keyidOf(signer.key),
      };
      const at = new Date(now()).toISOString();
      const problem = accessTokenProblem(record, at);
      if (problem) return invalid(`the access token ${problem} (exp ${record.expiresAt}${record.notBefore ? `, nbf ${record.notBefore}` : ""}, ${opts.clockSkewSeconds} s allowed for clock skew)`);
      if (Date.parse(at) < (iat - opts.clockSkewSeconds) * 1000) return invalid("the access token was issued in the future");
      return { ok: true, token: record };
    },
  };
}
