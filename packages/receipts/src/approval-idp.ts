// Approvals through the enterprise IdP, by OpenID CIBA (Client-Initiated Backchannel Authentication) in poll mode. The
// gateway holds a protected call, asks the approver that the config names, and takes the IdP's signed ID token as the
// approval: the IdP's key attests it, not the approver's own. The request carries the digest of the exact action, in RFC
// 9396 authorization_details or in binding_message; only a token that carries the digest itself shows what was
// approved. The access token is never kept, because it is a credential and receipts are read by others.
import { createPublicKey, verify as cryptoVerify, type JsonWebKeyInput } from "node:crypto";
import { approvalAction, approvalActionDigest, type ApprovalBinding, type IdpApprovalRecord } from "./approval.ts";
import { sha256Hex } from "./crypto.ts";

/** How far an IdP's clock may run ahead of the clock that checks its token. */
export const IDP_CLOCK_SKEW_SECONDS = 60;
/** Below the 60-second request timeout of most MCP clients. */
export const DEFAULT_IDP_HOLD_SECONDS = 50;
export const DEFAULT_AUTHORIZATION_DETAILS_TYPE = "agent_custody_action";
const CIBA_GRANT = "urn:openid:params:grant-type:ciba";
const FETCH_MS = 10_000;
const KEYS_MS = 3_600_000;
/** The latest NumericDate accepted: the end of the year 9999. */
const LAST_TIME = 253_402_300_799;

/** A public key of the IdP, as its JWKS lists it. Only RSA keys (RS256) and P-256 keys (ES256) are used. */
export interface IdpKey { kty?: unknown; kid?: unknown; use?: unknown; alg?: unknown; n?: unknown; e?: unknown; crv?: unknown; x?: unknown; y?: unknown }

/** `approvals.idp` of the gateway config, without the secret. */
export interface IdpSettings {
  issuer: string;
  backchannelEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  clientId: string;
  binding: "authorization_details" | "binding_message";
  authorizationDetailsType?: string;
  holdSeconds?: number;
}

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const segment = (s: unknown): s is string => typeof s === "string" && /^[A-Za-z0-9_-]+$/.test(s) && s.length % 4 !== 1;
const bytes = (s: string) => Buffer.from(s, "base64url");

// A key with a small RSA exponent or modulus, or off the P-256 curve, would let a forger sign.
function usable(k: IdpKey, alg: "RS256" | "ES256", kid: string | undefined): boolean {
  if (!isObject(k) || (k.use !== undefined && k.use !== "sig") || (k.alg !== undefined && k.alg !== alg)) return false;
  if (kid !== undefined && k.kid !== kid) return false;
  if (alg === "RS256") return k.kty === "RSA" && k.e === "AQAB" && segment(k.n) && bytes(k.n).subarray(bytes(k.n).findIndex((b) => b !== 0)).length >= 256;
  return k.kty === "EC" && k.crv === "P-256" && segment(k.x) && segment(k.y) && bytes(k.x).length === 32 && bytes(k.y).length === 32;
}

function verifies(k: IdpKey, alg: "RS256" | "ES256", input: Buffer, signature: Buffer): boolean {
  try {
    const jwk = alg === "RS256" ? { kty: "RSA", n: k.n, e: k.e } : { kty: "EC", crv: "P-256", x: k.x, y: k.y };
    const key = createPublicKey({ key: jwk as JsonWebKeyInput["key"], format: "jwk" });
    if (alg === "ES256") return signature.length === 64 && cryptoVerify("sha256", input, { key, dsaEncoding: "ieee-p1363" }, signature);
    return cryptoVerify("sha256", input, key, signature);
  } catch {
    return false;
  }
}

export type IdpTokenCheck =
  | { ok: true; claims: Record<string, unknown>; kid?: string; tokenId: string; issuedAt: string; expiresAt: string }
  | { ok: false; error: string };

/**
 * Check an IdP's ID token: its signature under one of the IdP's keys (RS256 or ES256 only), its issuer, its audience,
 * its subject, and its times. `tokenId` is the sha256 of the signed bytes, the id an approval is consumed under. The
 * token is valid from `issuedAt` (its `iat`, less the clock skew) until `expiresAt`. Never throws.
 */
export function verifyIdpToken(token: unknown, keys: readonly IdpKey[], expect: { issuer: string; clientId: string }): IdpTokenCheck {
  try {
    if (typeof token !== "string") return { ok: false, error: "the IdP approval carries no token" };
    const parts = token.split(".");
    if (parts.length !== 3 || !parts.every(segment)) return { ok: false, error: "the IdP token is not a compact JWS" };
    const [h, p, s] = parts as [string, string, string];
    const header = JSON.parse(bytes(h).toString("utf8")) as unknown;
    if (!isObject(header) || (header.alg !== "RS256" && header.alg !== "ES256")) return { ok: false, error: "the IdP token is not signed with RS256 or ES256" };
    if (header.crit !== undefined) return { ok: false, error: "the IdP token names critical header parameters" };
    if (header.kid !== undefined && typeof header.kid !== "string") return { ok: false, error: "the IdP token's kid is not a string" };
    const alg = header.alg;
    const kid = header.kid as string | undefined;
    const input = Buffer.from(`${h}.${p}`, "ascii");
    if (!keys.some((k) => usable(k, alg, kid) && verifies(k, alg, input, bytes(s)))) return { ok: false, error: keys.length ? "no key of the IdP verifies the token" : "no key of the IdP was given" };
    const claims = JSON.parse(bytes(p).toString("utf8")) as unknown;
    if (!isObject(claims)) return { ok: false, error: "the IdP token's claims are not an object" };
    if (claims.iss !== expect.issuer) return { ok: false, error: "the IdP token names another issuer" };
    const aud = typeof claims.aud === "string" ? [claims.aud] : claims.aud;
    if (!Array.isArray(aud) || !aud.includes(expect.clientId)) return { ok: false, error: "the IdP token's audience is not the gateway's client" };
    if (aud.length > 1 && claims.azp !== expect.clientId) return { ok: false, error: "the IdP token has several audiences, and its azp is not the gateway's client" };
    if (typeof claims.sub !== "string" || !claims.sub) return { ok: false, error: "the IdP token has no subject" };
    const { iat, exp } = claims;
    if (typeof iat !== "number" || typeof exp !== "number" || !(iat >= 0) || !(exp > iat) || !(exp <= LAST_TIME)) return { ok: false, error: "the IdP token has no valid iat and exp" };
    return { ok: true, claims, ...(kid !== undefined ? { kid } : {}), tokenId: sha256Hex(input), issuedAt: new Date((iat - IDP_CLOCK_SKEW_SECONDS) * 1000).toISOString(), expiresAt: new Date(exp * 1000).toISOString() };
  } catch {
    return { ok: false, error: "the IdP token is malformed" };
  }
}

const carriesDigest = (details: unknown, actionDigest: string) => Array.isArray(details) && details.some((d) => isObject(d) && d.actionDigest === actionDigest);

/**
 * What an IdP token shows of the action: `carried` when its `authorization_details` carry this action's digest,
 * `absent` when it has none, so it cannot show what was approved, and `other` when it names another action.
 */
export function idpTokenBinding(claims: Record<string, unknown>, actionDigest: string): "carried" | "absent" | "other" {
  if (!Object.hasOwn(claims, "authorization_details")) return "absent";
  return carriesDigest(claims.authorization_details, actionDigest) ? "carried" : "other";
}

/** The approver is never the caller: neither whom the gateway asked nor the token's subject is the call's principal or agent. */
export function approverIsCaller(approver: unknown, subject: unknown, caller: { principal: string; agent: string }): boolean {
  const names = [caller.principal, caller.agent].map((x) => x.toLowerCase());
  return [approver, subject].some((x) => typeof x === "string" && names.includes(x.toLowerCase()));
}

/**
 * The gateway's check of an IdP approval for this call at `at`: the token verifies under the IdP's keys, the record is
 * for this action, the token names no other action, the approver is not the caller, and `at` is inside the token's
 * window. The answer has the shape of `verifyApproval`'s, with the token's digest as the id to consume.
 */
export function verifyIdpApproval(record: IdpApprovalRecord | undefined, keys: readonly IdpKey[], binding: ApprovalBinding, at: string): { ok: true; approval: { approvalId: string; issuedAt: string; expiresAt: string }; approverKeyids: string[] } | { ok: false; error: string } {
  try {
    if (!record) return { ok: false, error: "no approval from the IdP" };
    const checked = verifyIdpToken(record.token, keys, record);
    if (!checked.ok) return checked;
    if (record.actionDigest !== approvalActionDigest(binding)) return { ok: false, error: "the IdP approval is for another action" };
    if (idpTokenBinding(checked.claims, record.actionDigest) === "other") return { ok: false, error: "the IdP's token names another action" };
    if (approverIsCaller(record.approver, checked.claims.sub, binding)) return { ok: false, error: "the approver is the caller" };
    const t = Date.parse(at);
    if (!(t >= Date.parse(checked.issuedAt))) return { ok: false, error: "approval is not yet valid" };
    if (t >= Date.parse(checked.expiresAt)) return { ok: false, error: "approval has expired" };
    return { ok: true, approval: { approvalId: checked.tokenId, issuedAt: checked.issuedAt, expiresAt: checked.expiresAt }, approverKeyids: [] };
  } catch (error) {
    return { ok: false, error: `invalid IdP approval: ${error instanceof Error ? error.message : "could not verify"}` };
  }
}

export type IdpAnswer = { approved: true; token: string; keys: IdpKey[] } | { approved: false; reason: string };

const closing = () => new Error("the gateway is closing");
function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(closing());
    const stop = () => {
      clearTimeout(timer);
      reject(closing());
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", stop);
      resolve();
    }, ms);
    signal?.addEventListener("abort", stop, { once: true });
  });
}

/** An IdP's error code, or the HTTP status: the free text an IdP adds never reaches a receipt. */
const errorOf = (answer: { status: number; body: Record<string, unknown> }) => typeof answer.body.error === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(answer.body.error) ? answer.body.error : `HTTP ${answer.status}`;

/**
 * The gateway's client at the IdP. `ask` starts a CIBA request for `approver` and holds until the approver answers, the
 * request expires, or `holdSeconds` pass. It never throws: every failure is a refusal with its reason. An approval is
 * the ID token, with the IdP's keys to check it; the caller checks it with `verifyIdpApproval`.
 */
export function createIdpClient(settings: IdpSettings, clientSecret: string, options: { fetch?: typeof fetch; signal?: AbortSignal } = {}) {
  const f = options.fetch ?? fetch;
  const authorization = `Basic ${Buffer.from(`${encodeURIComponent(settings.clientId)}:${encodeURIComponent(clientSecret)}`).toString("base64")}`;
  const signal = () => (options.signal ? AbortSignal.any([AbortSignal.timeout(FETCH_MS), options.signal]) : AbortSignal.timeout(FETCH_MS));
  const post = async (url: string, form: Record<string, string>) => {
    const r = await f(url, { method: "POST", headers: { authorization, accept: "application/json", "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(form), redirect: "error", signal: signal() });
    const body = (await r.json().catch(() => undefined)) as unknown;
    return { status: r.status, body: isObject(body) ? body : {} };
  };
  let keySet: { at: number; keys: IdpKey[] } | undefined;
  const keysFor = async (token: string): Promise<IdpKey[]> => {
    let kid: unknown;
    try {
      kid = (JSON.parse(bytes(token.split(".")[0] ?? "").toString("utf8")) as { kid?: unknown }).kid;
    } catch {
      kid = undefined;
    }
    if (keySet && Date.now() - keySet.at < KEYS_MS && (kid === undefined || keySet.keys.some((k) => k.kid === kid))) return keySet.keys;
    const r = await f(settings.jwksUri, { headers: { accept: "application/json" }, redirect: "error", signal: signal() });
    if (!r.ok) throw new Error(`the IdP's key set answered HTTP ${r.status}`);
    const keys = ((await r.json()) as { keys?: unknown }).keys;
    if (!Array.isArray(keys)) throw new Error("the IdP's key set has no keys");
    keySet = { at: Date.now(), keys: keys.filter(isObject) as IdpKey[] };
    return keySet.keys;
  };

  return {
    async ask(approver: string, binding: ApprovalBinding): Promise<IdpAnswer> {
      const refused = (reason: string): IdpAnswer => ({ approved: false, reason });
      const hold = settings.holdSeconds ?? DEFAULT_IDP_HOLD_SECONDS;
      const started = Date.now();
      try {
        const actionDigest = approvalActionDigest(binding);
        const form: Record<string, string> = { scope: "openid", login_hint: approver, requested_expiry: String(hold) };
        if (settings.binding === "binding_message") form.binding_message = actionDigest;
        else form.authorization_details = JSON.stringify([{ type: settings.authorizationDetailsType ?? DEFAULT_AUTHORIZATION_DETAILS_TYPE, actionDigest, ...approvalAction(binding) }]);
        const ack = await post(settings.backchannelEndpoint, form);
        const authReqId = ack.body.auth_req_id;
        if (ack.status !== 200 || typeof authReqId !== "string" || !authReqId) return refused(`the IdP refused the request: ${errorOf(ack)}`);
        const expiresIn = typeof ack.body.expires_in === "number" && ack.body.expires_in > 0 ? ack.body.expires_in : hold;
        const seconds = Math.min(hold, expiresIn);
        const deadline = started + seconds * 1000;
        let interval = typeof ack.body.interval === "number" && Number.isFinite(ack.body.interval) ? Math.max(1, ack.body.interval) : 5;
        for (;;) {
          if (Date.now() + interval * 1000 >= deadline) return refused(`the approver did not answer within ${Math.round(seconds)} seconds`);
          await sleep(interval * 1000, options.signal);
          const answer = await post(settings.tokenEndpoint, { grant_type: CIBA_GRANT, auth_req_id: authReqId });
          if (answer.status === 200) {
            const token = answer.body.id_token;
            if (typeof token !== "string") return refused("the IdP's answer carries no ID token");
            if (settings.binding === "authorization_details" && !carriesDigest(answer.body.authorization_details, actionDigest)) return refused("the IdP's answer does not carry the action digest it was asked about");
            return { approved: true, token, keys: await keysFor(token) };
          }
          const error = answer.body.error;
          if (error === "authorization_pending") continue;
          if (error === "slow_down") {
            interval += 5;
            continue;
          }
          if (error === "access_denied") return refused("the approver refused the request at the IdP");
          if (error === "expired_token") return refused("the request expired at the IdP before the approver answered");
          return refused(`the IdP answered ${errorOf(answer)}`);
        }
      } catch (e) {
        return refused(`the IdP could not be asked: ${e instanceof Error ? e.message : String(e)}`);
      }
    },
  };
}
