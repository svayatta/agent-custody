// A credential per caller for an upstream (a REST API, an MCP server over HTTP, or an A2A agent), by OAuth 2.0 token
// exchange (RFC 8693): the gateway trades the caller's access token, at the token endpoint of the authorisation server
// that issued it, for a token whose audience is the upstream.
// The upstream then sees the person the agent acts for, not the gateway. The gateway asks as an OAuth client of its own,
// with a secret from the environment. An exchanged token is held in the memory of one session only, and what a receipt
// records of it is a `CredentialRecord`.
import { authorizationServerUrlProblem, type AccessTokenRecord, type AccessTokenVerifier } from "./access-token.ts";
import { readCapped } from "./web-bot-auth.ts";

export const TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
export const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

/** How the gateway asks for one upstream's token: the `credential.exchange` block of an upstream. */
export interface TokenExchangeOptions {
  /** the upstream's identifier at the authorisation server: the exchanged token's audience */
  audience: string;
  /** the scope to ask for, space-separated; absent leaves it to the authorisation server */
  scope?: string | undefined;
  /** the gateway's client id at the authorisation server */
  clientId: string;
  /** the environment variable that holds the gateway's client secret */
  clientSecretEnv: string;
  /** how long one exchange may take */
  timeoutMs: number;
}

/**
 * What a receipt records of a credential the gateway asked for, for the caller, to send an upstream in place of its own.
 * It is recorded before the credential is asked for, so a failed one is named too; whether anything was sent is the
 * execution's to say. Never the credential.
 */
export interface CredentialRecord {
  /** the upstream it was for */
  upstream: string;
  /** how it was made: "exchange", the caller's access token exchanged under RFC 8693; "vault", kept for the caller in the gateway's vault */
  kind: "exchange" | "vault";
  /** the authorisation server that issued the caller's token; for an exchange, its token endpoint also issued this credential */
  issuer: string;
  /** an exchange's audience: the upstream's identifier at that server */
  audience?: string;
  /** whom the caller's token named as its subject, and so whom the credential was asked for */
  subject: string;
  /** a vault entry's id, the same across refreshes; absent when the vault held none for the caller */
  id?: string;
  /** how a vault entry got there: the user's own consent at the upstream, or an operator */
  source?: "consent" | "operator";
  /** the gateway's own account: the receipt holds no token, so a reader cannot check what was issued */
  provenance: "observed";
}

/** One upstream's exchange. `exchange` throws when it gets no token, with a message that holds no token and no secret. */
export interface TokenExchange {
  audience: string;
  /** a bearer token for the upstream, for the subject of `subjectToken`, and when it expires (epoch ms; null when the answer did not say) */
  exchange(subjectToken: string): Promise<{ token: string; expiresAt: number | null }>;
}

const MAX_ANSWER_BYTES = 64 * 1024;
/** RFC 6750's b64token: what goes into `Authorization: Bearer` as it is */
export const BEARER = /^[A-Za-z0-9\-._~+/]+=*$/;
/** the error codes of RFC 6749 and RFC 8693; any other `error` in an answer is not repeated */
export const OAUTH_ERRORS = new Set(["invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope", "invalid_target", "access_denied", "server_error", "temporarily_unavailable"]);
/** a kept token is exchanged again this long before it, or the caller's token, expires, so that none expires on its way to the upstream */
export const EARLY_MS = 30_000;

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const isTimeout = (e: unknown) => e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError");
/** a value as application/x-www-form-urlencoded writes it, for HTTP Basic client authentication (RFC 6749, section 2.3.1) */
export const formEncoded = (v: string) => new URLSearchParams([["", v]]).toString().slice(1);

/** The token endpoint that the authorisation server's metadata names: https, or http to a loopback address when the issuer is http there too. */
export async function tokenEndpointOf(verifier: Pick<AccessTokenVerifier, "metadata">, issuer: string): Promise<string> {
  const m = await verifier.metadata();
  // the reason is for the operator's log, as when a session opens: the agent and the receipt get no more than this
  if (!m.ok) throw new Error(`the authorisation server ${issuer} cannot be used`, { cause: m.error });
  const url = m.doc.token_endpoint;
  if (typeof url !== "string") throw new Error(`the metadata of ${issuer} names no token_endpoint`);
  const problem = authorizationServerUrlProblem(url);
  if (problem) throw new Error(`the token_endpoint of ${issuer}: ${problem}`);
  if (new URL(url).protocol !== "https:" && new URL(issuer).protocol === "https:") throw new Error(`the token_endpoint of ${issuer} is not https`);
  return url;
}

/**
 * Posts a form to a token endpoint, follows no redirect, gives up after `timeoutMs`, reads at most 64 KiB, and returns
 * the JSON object of a 200 answer. Anything else throws `failed(reason)`, with a fixed reason and only a known OAuth
 * error code from the answer.
 */
export async function postTokenForm(f: typeof fetch, url: string, form: URLSearchParams, authorization: string | undefined, timeoutMs: number, failed: (why: string) => Error): Promise<Record<string, unknown>> {
  const slow = `the token endpoint did not answer within ${timeoutMs} ms`;
  let res: Response;
  try {
    res = await f(url, { method: "POST", headers: { accept: "application/json", "content-type": "application/x-www-form-urlencoded", ...(authorization ? { authorization } : {}) }, body: form, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
  } catch (e) {
    throw failed(isTimeout(e) ? slow : "the token endpoint could not be reached");
  }
  if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
    await res.body?.cancel().catch(() => undefined);
    throw failed(`the token endpoint answered ${res.status}, a redirect, which is not followed`);
  }
  let body: Buffer | null;
  try {
    body = await readCapped(res, MAX_ANSWER_BYTES);
  } catch (e) {
    throw failed(isTimeout(e) ? slow : "the answer could not be read");
  }
  let answer: unknown;
  try {
    answer = body ? JSON.parse(body.toString("utf8")) : undefined;
  } catch {
    answer = undefined;
  }
  if (res.status !== 200) {
    const code = isObject(answer) && typeof answer.error === "string" && OAUTH_ERRORS.has(answer.error) ? ` (${answer.error})` : "";
    throw failed(`the token endpoint answered ${res.status}${code}`);
  }
  if (!body) throw failed(`the answer is larger than ${MAX_ANSWER_BYTES} bytes`);
  if (!isObject(answer)) throw failed("the answer is not a JSON object");
  return answer;
}

/**
 * The exchange for one upstream. The client secret is read from the environment now, and a missing one throws. Each
 * exchange posts to the endpoint that `endpoint` names, authenticated with HTTP Basic, follows no redirect, and is cut
 * off after `timeoutMs` and 64 KiB. Anything but a 200 that holds a bearer access token of the type asked for is a
 * failure. `now` is for tests.
 */
export function createTokenExchange(upstream: string, opts: TokenExchangeOptions, endpoint: () => Promise<string>, f: typeof fetch, env: Record<string, string | undefined> = process.env, now: () => number = () => Date.now()): TokenExchange {
  const secret = env[opts.clientSecretEnv];
  if (!secret) throw new Error(`upstream ${upstream}: environment variable ${opts.clientSecretEnv} is not set`);
  const basic = `Basic ${Buffer.from(`${formEncoded(opts.clientId)}:${formEncoded(secret)}`).toString("base64")}`;
  const failed = (why: string) => new Error(`the token exchange for upstream ${upstream} failed: ${why}`);
  return {
    audience: opts.audience,
    async exchange(subjectToken) {
      let url: string;
      try {
        url = await endpoint();
      } catch (e) {
        throw failed(e instanceof Error ? e.message : String(e));
      }
      const form = new URLSearchParams({ grant_type: TOKEN_EXCHANGE_GRANT, subject_token: subjectToken, subject_token_type: ACCESS_TOKEN_TYPE, requested_token_type: ACCESS_TOKEN_TYPE, audience: opts.audience, ...(opts.scope ? { scope: opts.scope } : {}) });
      const answer = await postTokenForm(f, url, form, basic, opts.timeoutMs, failed);
      if (typeof answer.access_token !== "string" || !BEARER.test(answer.access_token)) throw failed("the answer holds no access token that can be sent as a bearer token");
      if (answer.issued_token_type !== ACCESS_TOKEN_TYPE) throw failed(`the issued token is not of the type asked for, ${ACCESS_TOKEN_TYPE}`);
      if (typeof answer.token_type !== "string" || answer.token_type.toLowerCase() !== "bearer") throw failed("the issued token is not a bearer token");
      const lifetime = answer.expires_in;
      if (lifetime !== undefined && !(typeof lifetime === "number" && Number.isFinite(lifetime) && lifetime > 0)) throw failed("expires_in is not a positive number of seconds");
      return { token: answer.access_token, expiresAt: lifetime === undefined ? null : now() + lifetime * 1000 };
    },
  };
}

/**
 * The exchanged tokens of one session, which holds one caller's access token: at most one per upstream, kept until 30
 * seconds before it or the caller's token expires, whichever is first, and dropped by `clear`, which the session's close
 * calls. A token whose answer gave no lifetime serves its own call only. `subjectToken` gives the caller's token, or
 * undefined once the session has closed, when nothing is exchanged. The tokens are held in this closure, never in a field.
 */
export function sessionCredentials(subjectToken: () => string | undefined, caller: Pick<AccessTokenRecord, "issuer" | "subject" | "expiresAt">, exchanges: ReadonlyMap<string, TokenExchange>, now: () => number = () => Date.now()) {
  const held = new Map<string, { token: string; until: number }>();
  const exchangeOf = (upstream: string) => {
    const exchange = exchanges.get(upstream);
    if (!exchange) throw new Error(`upstream ${upstream} takes no exchanged credential`);
    return exchange;
  };
  return {
    /** what the receipt records of the caller's credential for `upstream`: all of it is known before the exchange */
    record(upstream: string): CredentialRecord {
      return { upstream, kind: "exchange", issuer: caller.issuer, audience: exchangeOf(upstream).audience, subject: caller.subject, provenance: "observed" };
    },
    /** the caller's credential for `upstream`; throws when there is none */
    async token(upstream: string): Promise<string> {
      const exchange = exchangeOf(upstream);
      const kept = held.get(upstream);
      if (kept && now() < kept.until) return kept.token;
      held.delete(upstream);
      const subject = subjectToken();
      if (!subject) throw new Error(`the token exchange for upstream ${upstream} failed: the session has closed`);
      const got = await exchange.exchange(subject);
      const until = Math.min(got.expiresAt ?? -Infinity, Date.parse(caller.expiresAt)) - EARLY_MS;
      if (now() < until && subjectToken()) held.set(upstream, { token: got.token, until });
      return got.token;
    },
    clear(): void {
      held.clear();
    },
  };
}
