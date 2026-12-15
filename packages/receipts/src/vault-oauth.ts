// A user's consent at an upstream's own authorisation server (authorization code with PKCE) into the vault, and the
// use of a vaulted credential: read on every call, refreshed shortly before it expires. Every request to a token
// endpoint goes through `postTokenForm`: a timeout, no redirect, a capped answer, and only fixed reasons in an error.
import { createHash, randomBytes } from "node:crypto";
import type { VaultOAuthConfig } from "./config.ts";
import { BEARER, EARLY_MS, OAUTH_ERRORS, formEncoded, postTokenForm, type CredentialRecord } from "./token-exchange.ts";
import { VaultBusy, VaultEntryUnreadable, type Vault, type VaultOwner, type VaultSecret } from "./vault.ts";

/** A token endpoint's refusal or failure, with a fixed reason that holds nothing of the answer. */
class TokenFailure extends Error {}

export interface UpstreamOAuth {
  upstream: string;
  /** the path of the redirect URI, where the gateway over HTTP serves the callback */
  redirectPath: string;
  timeoutMs: number;
  redeem(code: string, verifier: string): Promise<VaultSecret>;
  refresh(refreshToken: string): Promise<VaultSecret>;
}

const REFRESH = /^[\x21-\x7e]{1,4096}$/;

/** One upstream's client at its authorisation server. The client secret is read from `env` now; a missing one throws. */
export function upstreamOAuth(upstream: string, cfg: VaultOAuthConfig, resource: string | undefined, f: typeof fetch, env: Record<string, string | undefined> = process.env, now: () => number = () => Date.now()): UpstreamOAuth {
  const secret = env[cfg.clientSecretEnv];
  if (!secret) throw new Error(`upstream ${upstream}: environment variable ${cfg.clientSecretEnv} is not set`);
  const failed = (why: string) => new TokenFailure(why);
  const ask = async (grant: Record<string, string>): Promise<VaultSecret> => {
    const form = new URLSearchParams({ ...grant, ...(resource ? { resource } : {}), ...(cfg.clientAuth === "post" ? { client_id: cfg.clientId, client_secret: secret } : {}) });
    const basic = cfg.clientAuth === "basic" ? `Basic ${Buffer.from(`${formEncoded(cfg.clientId)}:${formEncoded(secret)}`).toString("base64")}` : undefined;
    const answer = await postTokenForm(f, cfg.tokenEndpoint, form, basic, cfg.timeoutMs, failed);
    if (typeof answer.access_token !== "string" || !BEARER.test(answer.access_token)) throw failed("the answer holds no access token that can be sent as a bearer token");
    if (typeof answer.token_type !== "string" || answer.token_type.toLowerCase() !== "bearer") throw failed("the issued token is not a bearer token");
    const lifetime = answer.expires_in;
    if (lifetime !== undefined && !(typeof lifetime === "number" && Number.isFinite(lifetime) && lifetime > 0)) throw failed("expires_in is not a positive number of seconds");
    const refresh = answer.refresh_token;
    if (refresh !== undefined && !(typeof refresh === "string" && REFRESH.test(refresh))) throw failed("refresh_token is not a string of visible characters");
    return { accessToken: answer.access_token, ...(refresh !== undefined ? { refreshToken: refresh as string } : {}), ...(lifetime !== undefined ? { expiresAt: now() + (lifetime as number) * 1000 } : {}) };
  };
  return {
    upstream,
    redirectPath: new URL(cfg.redirectUri).pathname,
    timeoutMs: cfg.timeoutMs,
    redeem: (code, verifier) => ask({ grant_type: "authorization_code", code, redirect_uri: cfg.redirectUri, code_verifier: verifier }),
    refresh: (refreshToken) => ask({ grant_type: "refresh_token", refresh_token: refreshToken }),
  };
}

/** The consent URL for one link: the authorization endpoint with its own query kept, and the PKCE challenge and the state added. */
export function authorizationUrlFor(cfg: VaultOAuthConfig, state: string, challenge: string, resource: string | undefined): string {
  const url = new URL(cfg.authorizationEndpoint);
  const set = (k: string, v: string) => url.searchParams.set(k, v);
  set("response_type", "code");
  set("client_id", cfg.clientId);
  set("redirect_uri", cfg.redirectUri);
  set("state", state);
  set("code_challenge", challenge);
  set("code_challenge_method", "S256");
  if (cfg.scope) set("scope", cfg.scope);
  if (resource) set("resource", resource);
  return url.toString();
}

export function pkcePair(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

/** What the vault gives a call: the caller's own token for an upstream, or an error whose message is a fixed text. */
export function createVaultCredentials(vault: Vault, clients: ReadonlyMap<string, UpstreamOAuth>, now: () => number = () => Date.now()) {
  const inflight = new Map<string, Promise<string>>();
  const fresh = (s: VaultSecret) => s.expiresAt === undefined || now() < s.expiresAt - EARLY_MS;
  return {
    /**
     * The access token for `owner`, read from the vault now and refreshed when it is within 30 seconds of its expiry.
     * `note` is told what the receipt records of it, before anything can fail. `open` says whether the session is still open.
     */
    async token(owner: VaultOwner, note: (record: CredentialRecord) => void, open: () => boolean): Promise<string> {
      const { upstream } = owner;
      const record: CredentialRecord = { upstream, kind: "vault", issuer: owner.issuer, subject: owner.subject, provenance: "observed" };
      const fail = (why: string) => new Error(`the vaulted credential for upstream ${upstream} cannot be used: ${why}`);
      note(record);
      if (!open()) throw fail("the session has closed");
      let entry;
      try {
        entry = vault.read(owner);
      } catch (e) {
        throw fail(e instanceof VaultEntryUnreadable ? `its vault entry does not open: ${e.message}` : "its vault entry cannot be read");
      }
      if (!entry) throw fail("the vault holds none for this caller; an operator can add one with agent-custody vault connect or vault put");
      note({ ...record, id: entry.id, source: entry.source });
      if (fresh(entry.secret)) return entry.secret.accessToken;
      const client = clients.get(upstream);
      if (!entry.secret.refreshToken || !client) throw fail("it has expired, and the vault keeps no refresh token for it");
      const key = JSON.stringify([owner.upstream, owner.issuer, owner.subject]);
      let running = inflight.get(key);
      if (!running) {
        running = (async () => {
          try {
            return await vault.locked(owner, client.timeoutMs + 2_000, async () => {
              const again = vault.read(owner);
              if (!again) throw fail("it was removed");
              if (fresh(again.secret)) return again.secret.accessToken;
              if (!again.secret.refreshToken) throw fail("it has expired, and the vault keeps no refresh token for it");
              let got: VaultSecret;
              try {
                got = await client.refresh(again.secret.refreshToken);
              } catch (e) {
                throw fail(`the refresh failed: ${e instanceof TokenFailure ? e.message : "an error"}`);
              }
              vault.write(owner, again.source, { ...got, refreshToken: got.refreshToken ?? again.secret.refreshToken }, { id: again.id, createdAt: again.createdAt });
              return got.accessToken;
            });
          } catch (e) {
            if (e instanceof VaultBusy) throw fail("another process is refreshing it");
            if (e instanceof VaultEntryUnreadable) throw fail(`its vault entry does not open: ${e.message}`);
            if (e instanceof Error && e.message.startsWith("the vaulted credential for upstream")) throw e;
            throw fail("the entry could not be updated");
          } finally {
            inflight.delete(key);
          }
        })();
        inflight.set(key, running);
      }
      return running;
    },
  };
}

export interface VaultConsent {
  /** the paths of the callbacks: one for each upstream that takes a user's consent */
  paths: ReadonlySet<string>;
  /** completes a consent link; never throws. `text` is the page, `log` a line for the operator, and neither holds anything of the query */
  complete(path: string, query: URLSearchParams): Promise<{ status: number; text: string; log: string }>;
}

const STATE = /^[A-Za-z0-9_-]{43}$/;

export function createVaultConsent(vault: Vault, clients: ReadonlyMap<string, UpstreamOAuth>): VaultConsent {
  const paths = new Set<string>();
  for (const c of clients.values()) {
    if (paths.has(c.redirectPath)) throw new Error(`vault: two upstreams share the redirect path ${c.redirectPath}; each upstream needs its own`);
    paths.add(c.redirectPath);
  }
  const invalid = "This link is not valid, was used already, or has expired. Ask for a new one.";
  return {
    paths,
    async complete(path, query) {
      const state = query.get("state");
      const code = query.get("code");
      const error = query.get("error");
      if (!state || !STATE.test(state) || (code === null && error === null)) return { status: 400, text: "This link is not valid. Ask for a new one.", log: "vault consent refused: the request has no valid state" };
      const taken = vault.takeConsent(state);
      if (!taken.ok) return { status: 400, text: invalid, log: `vault consent refused: the link is ${taken.why}` };
      const { owner, verifier } = taken;
      const who = `upstream ${owner.upstream}, subject ${owner.subject}`;
      const client = clients.get(owner.upstream);
      if (!client || client.redirectPath !== path) return { status: 400, text: invalid, log: `vault consent refused: the link is for upstream ${owner.upstream}, whose redirect is another path` };
      if (error !== null || code === null) return { status: 400, text: "Consent was not given, so nothing was stored.", log: `vault consent for ${who}: the authorisation server answered ${error !== null && OAUTH_ERRORS.has(error) ? error : "an error"}` };
      let secret: VaultSecret;
      try {
        secret = await client.redeem(code, verifier);
      } catch (e) {
        return { status: 502, text: "The upstream did not issue a credential, so nothing was stored. Ask for a new link.", log: `vault consent for ${who} failed: ${e instanceof TokenFailure ? e.message : "an error"}` };
      }
      try {
        const entry = await vault.locked(owner, 10_000, () => vault.write(owner, "consent", secret));
        return { status: 200, text: `Done. Your credential for ${owner.upstream} is stored for ${owner.subject}. You can close this page.`, log: `vault: stored a credential for ${who}, by consent (entry ${entry.id})` };
      } catch {
        return { status: 500, text: "The credential could not be stored. Ask for a new link.", log: `vault consent for ${who} failed: the entry could not be written` };
      }
    },
  };
}
