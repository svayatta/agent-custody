// A user's consent at an upstream's own authorisation server (authorization code with PKCE) into the vault, and the
// use of a vaulted credential: read on every call, refreshed shortly before it expires. Every request to a token
// endpoint goes through `postTokenForm`: a timeout, no redirect, a capped answer, and only fixed reasons in an error.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { VaultOAuthConfig } from "./config.ts";
import { BEARER, EARLY_MS, OAUTH_ERRORS, formEncoded, postTokenForm, type CredentialRecord } from "./token-exchange.ts";
import { VaultBusy, VaultEntryUnreadable, type Vault, type VaultOwner, type VaultSecret } from "./vault.ts";

/** A token endpoint's refusal or failure, with a fixed reason that holds nothing of the answer. */
class TokenFailure extends Error {}

export interface UpstreamOAuth {
  upstream: string;
  /** the path of the redirect URI, where the gateway over HTTP serves the callback */
  redirectPath: string;
  /** the origin of the redirect URI: the origin of the gateway as the browser knows it, and of the page's form post */
  pageOrigin: string;
  /** the URL at the authorisation endpoint that a confirmed link goes to */
  authorizationUrl(state: string, verifier: string): string;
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
    pageOrigin: new URL(cfg.redirectUri).origin,
    authorizationUrl: (state, verifier) => authorizationUrlFor(cfg, state, challengeOf(verifier), resource),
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

export const newVerifier = (): string => randomBytes(32).toString("base64url");
const challengeOf = (verifier: string): string => createHash("sha256").update(verifier).digest("base64url");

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

export interface ConsentAnswer {
  status: number;
  /** the page: HTML when `html` is set, plain text otherwise */
  text: string;
  /** a line for the operator; it holds nothing of the query or the form */
  log: string;
  html?: true;
  /** where a confirmed link sends the browser */
  location?: string;
  /** a Set-Cookie value: the one that ties the callback to the browser that confirmed, or its removal */
  setCookie?: string;
}

export interface VaultConsent {
  /** the paths of the callbacks: one for each upstream that takes a user's consent */
  paths: ReadonlySet<string>;
  /** the origin that a confirmation of this path must come from: the origin of that upstream's redirect URI */
  originOf(path: string): string | undefined;
  /** the page that a link opens: it names the upstream and the person and asks for a confirmation, and spends nothing; never throws */
  page(path: string, query: URLSearchParams): ConsentAnswer;
  /** the confirmation: sends the browser to the upstream's authorisation server, and spends nothing either; never throws */
  confirm(path: string, form: URLSearchParams): ConsentAnswer;
  /** completes a consent link, for the browser that sent `cookies` (the Cookie header); never throws. `text` is the page, `log` a line for the operator, and neither holds anything of the query */
  complete(path: string, query: URLSearchParams, cookies: string | undefined): Promise<ConsentAnswer>;
}

const escapeHtml = (v: string) => v.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/** the confirmation page: no script, nothing from outside, and every value escaped */
function confirmationPage(upstream: string, subject: string, name: string | undefined, action: string, link: string): string {
  const u = escapeHtml(upstream);
  // <bdi>: a name that runs right to left must not change the order of the ID beside it
  const own = (v: string) => `<bdi>${escapeHtml(v)}</bdi>`;
  const who = name === undefined ? `<strong>${own(subject)}</strong>` : `<strong>${own(name)}</strong> (<code>${own(subject)}</code>)`;
  const heading = name === undefined ? own(subject) : `${own(name)} (${own(subject)})`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="strict-origin"><title>Give access to your account at ${u}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem}.warn{border-left:4px solid #b45309;padding:.5rem 1rem;background:#fef3c7;color:#1c1917}h1{overflow-wrap:anywhere}button{font:inherit;padding:.6rem 1.2rem}</style></head><body>
<h1>Give the AI agents of ${heading} access to your account at ${u}?</h1>
<p>This link was made for ${who}. If you go on and sign in at ${u}, the AI agents that act for ${who} through this gateway will be able to use the account you sign in with.</p>
<p>Go on only if you are ${who} and you asked for this link. If you do not recognise this name or ID as yours, stop.</p>
<p>Sign in in this same browser. The link works once.</p>
<p class="warn">Never open a link you did not ask for, and never forward this one. Someone who sends you a link may want their agents to act as you.</p>
<form method="post" action="${escapeHtml(action)}"><input type="hidden" name="link" value="${escapeHtml(link)}"><button type="submit">Continue to ${u}</button></form>
</body></html>
`;
}

const STATE = /^[A-Za-z0-9_-]{43}$/;

export function createVaultConsent(vault: Vault, clients: ReadonlyMap<string, UpstreamOAuth>): VaultConsent {
  const paths = new Set<string>();
  for (const c of clients.values()) {
    if (paths.has(c.redirectPath)) throw new Error(`vault: two upstreams share the redirect path ${c.redirectPath}; each upstream needs its own`);
    paths.add(c.redirectPath);
  }
  const invalid = "This link is not valid, was used already, or has expired. Ask for a new one.";
  const refused = (text: string, log: string): ConsentAnswer => ({ status: 400, text, log });
  /** the pending link that a request names, for an upstream whose redirect is this path */
  const linkFor = (path: string, state: string | null) => {
    if (!state || !STATE.test(state)) return refused("This link is not valid. Ask for a new one.", "vault consent refused: the request has no valid link");
    const found = vault.peekConsent(state);
    if (!found.ok) return refused(invalid, `vault consent refused: the link is ${found.why}`);
    const client = clients.get(found.owner.upstream);
    if (!client || client.redirectPath !== path) return refused(invalid, `vault consent refused: the link is for upstream ${found.owner.upstream}, whose redirect is another path`);
    return { found, client, state };
  };
  const secureOf = (c: UpstreamOAuth) => c.pageOrigin.startsWith("https:");
  /** one cookie for each link, so that two links confirmed in one browser do not meet. On https the browser keeps a sibling host from setting a name with the `__Host-` prefix, and the header is read as the browser wrote it: a pair starts after `; ` only, because `\s` would also match a raw 0xA0 byte that hides the prefix from the browser (see `sameBrowser` for quotes) */
  const cookieNameOf = (c: UpstreamOAuth, state: string) => `${secureOf(c) ? "__Host-" : ""}vault-consent-${createHash("sha256").update(state).digest("hex").slice(0, 16)}`;
  const cookie = (c: UpstreamOAuth, state: string, value: string, seconds: number) => `${cookieNameOf(c, state)}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${seconds}${secureOf(c) ? "; Secure" : ""}`;
  // The cookie counts only as a whole `; `-separated pair that the browser wrote. WebKit keeps a value in quotes whole, `; ` included, so a sibling host can set a cookie whose
  // value holds a pair like ours: it is refused when the same quote mark stands before and after the pair. A parser that follows the quotes is fooled; this rule is not.
  const sameBrowser = (c: UpstreamOAuth, state: string, cookies: string | undefined) => {
    const found = new RegExp(`(?:^|; *)${cookieNameOf(c, state)}=([^;]*)`).exec(cookies ?? "");
    // WebKit keeps a value in quotes whole, `; ` included: a pair between two quote marks can be part of another cookie, which a sibling host may set
    const [before, after] = found ? [cookies!.slice(0, found.index), cookies!.slice(found.index + found[0].length)] : ["", ""];
    if (['"', "'"].some((q) => before.includes(q) && after.includes(q))) return false;
    const want = Buffer.from(vault.consentProof(state));
    const got = Buffer.from(found?.[1] ?? "");
    return got.length === want.length && timingSafeEqual(got, want);
  };
  return {
    paths,
    originOf: (path) => [...clients.values()].find((c) => c.redirectPath === path)?.pageOrigin,
    page(path, query) {
      const l = linkFor(path, query.get("link"));
      if ("status" in l) return l;
      return { status: 200, html: true, text: confirmationPage(l.found.owner.upstream, l.found.owner.subject, l.found.name, path, l.state), log: `vault consent: showed the page for upstream ${l.found.owner.upstream}, subject ${l.found.owner.subject}` };
    },
    confirm(path, form) {
      const l = linkFor(path, form.get("link"));
      if ("status" in l) return l;
      const seconds = Math.max(1, Math.ceil((l.found.expiresAt - Date.now()) / 1000));
      return { status: 303, text: "", location: l.client.authorizationUrl(l.state, l.found.verifier), setCookie: cookie(l.client, l.state, vault.consentProof(l.state), seconds), log: `vault consent: upstream ${l.found.owner.upstream}, subject ${l.found.owner.subject} confirmed, sent to the authorisation server` };
    },
    async complete(path, query, cookies) {
      const state = query.get("state");
      const code = query.get("code");
      const error = query.get("error");
      if (!state || !STATE.test(state) || (code === null && error === null)) return { status: 400, text: "This link is not valid. Ask for a new one.", log: "vault consent refused: the request has no valid state" };
      // every callback spends the link: its address holds a live code, and it must not be opened again elsewhere
      const taken = vault.takeConsent(state);
      if (!taken.ok) return refused(invalid, `vault consent refused: the link is ${taken.why}`);
      const { owner, verifier } = taken;
      const who = `upstream ${owner.upstream}, subject ${owner.subject}`;
      const client = clients.get(owner.upstream);
      if (!client || client.redirectPath !== path) return refused(invalid, `vault consent refused: the link is for upstream ${owner.upstream}, whose redirect is another path; the link is spent`);
      // the link is spent: the cookie that tied it to this browser goes too
      const end = (a: ConsentAnswer): ConsentAnswer => ({ ...a, setCookie: cookie(client, state, "", 0) });
      // the browser that comes back must be the one that pressed the button on the page, or the page could be skipped
      if (!sameBrowser(client, state, cookies)) return end({ status: 400, text: "This sign-in did not start in this browser, so nothing was stored, and this link can no longer be used. Ask for a new link, and finish it in the one browser where you press its button. That browser must accept cookies from this site.", log: `vault consent refused: the browser that came back did not confirm the link for ${who}; the link is spent` });
      if (error !== null || code === null) return end({ status: 400, text: "Consent was not given, so nothing was stored. Ask for a new link if you want to try again.", log: `vault consent for ${who}: the authorisation server answered ${error !== null && OAUTH_ERRORS.has(error) ? error : "an error"}` });
      let secret: VaultSecret;
      try {
        secret = await client.redeem(code, verifier);
      } catch (e) {
        return end({ status: 502, text: "The upstream did not issue a credential, so nothing was stored. Ask for a new link.", log: `vault consent for ${who} failed: ${e instanceof TokenFailure ? e.message : "an error"}` });
      }
      try {
        const entry = await vault.locked(owner, 10_000, () => vault.write(owner, "consent", secret));
        return end({ status: 200, text: `Done. Your credential for ${owner.upstream} is stored for ${owner.subject}. You can close this page.`, log: `vault: stored a credential for ${who}, by consent (entry ${entry.id})` });
      } catch {
        return end({ status: 500, text: "The credential could not be stored. Ask for a new link.", log: `vault consent for ${who} failed: the entry could not be written` });
      }
    },
  };
}
