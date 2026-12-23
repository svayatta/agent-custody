// The tenant portal: where a team registers, gets its tenant on the hosted log and its first API key, watches its
// usage against its plan, mints and revokes keys, and pays. One process beside the log, on the same Postgres, with
// its own tables under `portal_`. Everything a tenant can do here they could also do by asking the operator; the
// portal removes the asking. It holds no receipts and never sees a receipt: the numbers it shows are the log's
// counts, the hashes it lists are the same hashes the export carries.
//
// Sessions are a signed cookie, passwords are scrypt, the page is one inline file with no framework and a strict
// content-security policy, and every API write requires a JSON body, which with a SameSite=Strict cookie is what
// keeps a cross-site page from acting as the user. Billing is Stripe Checkout for the team plan; the webhook moves
// the tenant's plan, and nothing about a card ever passes through here.
import { createHash, createHmac, randomBytes, randomUUID, scryptSync, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { postgresCheckpoints, type CheckpointStore } from "./checkpoints.ts";
import { DESIGN_CSS, LOGO_MARK as MARK } from "./design.ts";
import { welcomeSheet } from "./log-admin.ts";
import { addressKey, clientAddress } from "./log-sink.ts";
import { SITE_NAV, siteUrl } from "./site-links.ts";
import { PLAN_QUOTAS, RateLimiter, transaction, type AuditEntry, type Plan, type PostgresLike, type PostgresTenancy } from "./log-store.ts";
import type { Erc8004Resolver } from "./erc8004.ts";
import { agentStatus, closedEntry, freshErc8004, issuePassport, OwnerDisabled, publicEntry, type AgentEntry, type PublishedStatus, registryDocument, RegistryConflict, RegistryInputError, RegistryStore, DEFAULT_PASSPORT_SECONDS, MAX_PASSPORT_SECONDS, REGISTRY_DOCUMENT_PATH } from "./registry.ts";
import type { Signer } from "./signer.ts";
import { oidcAuthorizeUrl, oidcExchange, pkce, samlAuthorizeUrl, samlValidate, type OidcConfig, type SamlConfig, type SsoIdentity } from "./sso.ts";

export interface StripeOptions {
  secretKey: string;
  webhookSecret: string;
  /** the Stripe price id of the team plan's monthly subscription */
  priceTeam: string;
  fetch?: typeof fetch;
}

/** Outbound mail over an HTTP API in Resend's shape (`POST /emails` with a bearer key). One message at registration; never a secret. */
export interface MailOptions {
  apiKey: string;
  /** the sender, an address on a domain the provider has verified */
  from: string;
  /** an operator address that gets a note per registration, with the contact details */
  notify?: string;
  /** where a reply goes, when it is not the sender */
  replyTo?: string;
  /** the endpoint; Resend's by default */
  url?: string;
  fetch?: typeof fetch;
}

/** Sign in through GitHub or Google: the OAuth web flow over fetch, no library. The callback is `<portalUrl>auth/<provider>/callback`. */
export interface OAuthOptions {
  github?: { clientId: string; clientSecret: string };
  google?: { clientId: string; clientSecret: string };
  fetch?: typeof fetch;
}

export interface PortalOptions {
  tenancy: PostgresTenancy;
  /** the Postgres client the tenancy uses; the portal's own tables live beside the log's */
  client: PostgresLike;
  /** signs session cookies; rotate to sign everyone out */
  secret: string;
  /** the log's public base URL, for the welcome sheet and the export command */
  publicUrl: string;
  checkpointsUrl?: string;
  /** the log's current signing keyid, for the sheet */
  keyid?: string;
  /** the portal's own public URL, for Stripe's return addresses */
  portalUrl?: string;
  stripe?: StripeOptions;
  mail?: MailOptions;
  oauth?: OAuthOptions;
  /** the fetch for OIDC discovery, keys, and tokens; the global one by default */
  ssoFetch?: typeof fetch;
  /** key throttles by X-Forwarded-For; only behind a proxy you run. Also marks cookies Secure. */
  trustProxy?: boolean;
  /** table prefix; default portal_ */
  prefix?: string;
  /**
   * The agent registry: organisations register their agents, and the portal signs their passports with `signer`, a key
   * of its own (not the log's). Needs `portalUrl`, which names the registry in every passport. Off when absent.
   */
  registry?: {
    signer: Signer;
    passportSeconds?: number;
    /** links agents to ERC-8004 identities, checked against the chain; without it a link is refused */
    erc8004?: Erc8004Resolver;
    /** how old a link's last check may be for a passport to carry it; an older one is checked again first. Default 3600 */
    erc8004RecheckSeconds?: number;
  };
  log?: (message: string) => void;
}

export interface PortalUser {
  id: string;
  email: string;
  createdAt: string;
  /** when the address was confirmed: by a verification link, a password reset, or a provider that vouched for it; null until then */
  emailVerifiedAt?: string | null;
  /** a session or an MFA cookie signed before this time (ms) is not valid: set by a password reset or change */
  sessionsAfter?: number;
}

/** A provider sign-in whose verified email belongs to a password account that never verified its address: refused, never linked (issue #103). */
export class UnverifiedAccountError extends Error {
  email: string;
  constructor(email: string) {
    super(`an account with the address ${email} exists but has not verified it; sign in with its password, then link the provider from the account page`);
    this.email = email;
  }
}

/** A single sign-on identity that the tenant's rules refuse: another domain, or an account in another tenant. */
export class SsoRefusedError extends Error {}

/** A provider sign-in whose address belongs to an account that signs in with another identity of the same provider. */
export class IdentityConflictError extends Error {}

/** A request the client got wrong: answered with its status and message. Any other error is answered with a plain 500. */
class ClientError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/** One tenant's enterprise identity provider. Set by the operator only, because an IdP is trusted for the domains that the operator checked. */
export interface SsoSetting {
  tenant: string;
  protocol: "oidc" | "saml";
  config: OidcConfig | SamlConfig;
  domains: string[];
  defaultRole: Role;
  enforced: boolean;
}

const ident = (s: string) => {
  if (!/^[a-z_][a-z0-9_]*$/.test(s)) throw new Error(`prefix must be a plain identifier; got "${s}"`);
  return s;
};

/** Users, memberships, and billing records, beside the log's tables. */
/** What a registration says about the person and the organisation; every field optional in the store, the route decides what it requires. */
export interface Profile { name?: string | null; company?: string | null; role?: string | null; phone?: string | null; telegram?: string | null }
const PROFILE_COLUMNS = ["name", "company", "role", "phone", "telegram"] as const;
// The welcome mail and the founder's note repeat the name and the company, and a mail program turns an address in plain
// text into a link. A company may be called Booking.com, so only a person's name is refused for a bare domain.
const BREAK = /[\p{Cc}\u2028\u2029]/u;
const WEB_ADDRESS = /:\/\/|\bwww\.|[\p{L}\p{N}-]\.\p{L}[\p{L}\p{N}-]+(?:\/|:\d|[?#]\S)/iu;
const BARE_DOMAIN = /[\p{L}\p{N}-]{3,}\.\p{L}{2,}/u;

/** Lowest first. */
export const ROLES = ["readonly", "reviewer", "admin", "owner"] as const;
export type Role = (typeof ROLES)[number];

// ---- TOTP (RFC 6238) ----
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export const base32 = (b: Buffer): string => {
  const bits = [...b].map((x) => x.toString(2).padStart(8, "0")).join("");
  return (bits.match(/.{1,5}/g) ?? []).map((c) => B32[parseInt(c.padEnd(5, "0"), 2)]).join("");
};
export function totp(key: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", key).update(counter).digest();
  const at = mac[19]! & 15;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
/** The time step the code matches, one step either side of now allowed; null when none. */
export function totpStep(key: Buffer, code: string, now = Date.now()): number | null {
  const here = Math.floor(now / 30_000);
  for (const step of [here - 1, here, here + 1]) {
    const want = Buffer.from(totp(key, step));
    const got = Buffer.from(code);
    if (got.length === want.length && timingSafeEqual(got, want)) return step;
  }
  return null;
}

// ---- QR code (ISO/IEC 18004): byte mode, error correction level M, versions 1 to 40; for the two-step setup ----
// Level M per version: error correction codewords per block, and the number of blocks.
const QR_ECC = [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28];
const QR_BLOCKS = [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49];
const gfMul = (x: number, y: number) => {
  let z = 0;
  for (let i = 7; i >= 0; i--) z = ((z << 1) ^ ((z >>> 7) * 0x11d)) ^ (((y >>> i) & 1) * x);
  return z;
};
const qrRawModules = (v: number) => {
  let n = (16 * v + 128) * v + 64;
  if (v >= 2) {
    const a = Math.floor(v / 7) + 2;
    n -= (25 * a - 10) * a - 55;
    if (v >= 7) n -= 36;
  }
  return n;
};
/** The modules of the QR code for `text`, true for dark, without the quiet zone. */
export function qrMatrix(text: string): boolean[][] {
  const data = [...Buffer.from(text, "utf8")];
  let v = 1;
  const capacity = (v: number) => (Math.floor(qrRawModules(v) / 8) - QR_ECC[v]! * QR_BLOCKS[v]!) * 8;
  while (4 + (v < 10 ? 8 : 16) + data.length * 8 > capacity(v)) if (++v > 40) throw new Error("too long for a QR code");
  const bits: number[] = [];
  const put = (val: number, len: number) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  put(4, 4);
  put(data.length, v < 10 ? 8 : 16);
  for (const b of data) put(b, 8);
  const cap = capacity(v);
  put(0, Math.min(4, cap - bits.length));
  put(0, (8 - (bits.length % 8)) % 8);
  for (let pad = 0xec; bits.length < cap; pad ^= 0xec ^ 0x11) put(pad, 8);
  const words = Array.from({ length: bits.length / 8 }, (_, i) => parseInt(bits.slice(i * 8, i * 8 + 8).join(""), 2));
  // Reed-Solomon over GF(256), and the blocks interleaved
  const eccLen = QR_ECC[v]!;
  const nBlocks = QR_BLOCKS[v]!;
  const div = new Array<number>(eccLen).fill(0);
  div[eccLen - 1] = 1;
  for (let i = 0, root = 1; i < eccLen; i++, root = gfMul(root, 2)) for (let j = 0; j < eccLen; j++) div[j] = gfMul(div[j]!, root) ^ (div[j + 1] ?? 0);
  const raw = Math.floor(qrRawModules(v) / 8);
  const nShort = nBlocks - (raw % nBlocks);
  const shortLen = Math.floor(raw / nBlocks);
  const blocks: number[][] = [];
  for (let i = 0, k = 0; i < nBlocks; i++) {
    const dat = words.slice(k, k + shortLen - eccLen + (i < nShort ? 0 : 1));
    k += dat.length;
    const rem = new Array<number>(eccLen).fill(0);
    for (const b of dat) {
      const f = b ^ rem.shift()!;
      rem.push(0);
      div.forEach((c, j) => { rem[j]! ^= gfMul(c, f); });
    }
    if (i < nShort) dat.push(0);
    blocks.push([...dat, ...rem]);
  }
  const all: number[] = [];
  for (let i = 0; i < blocks[0]!.length; i++) blocks.forEach((b, j) => { if (i !== shortLen - eccLen || j >= nShort) all.push(b[i]!); });
  // function patterns
  const size = v * 4 + 17;
  const m = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const fixed = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const set = (x: number, y: number, dark: boolean) => { m[y]![x] = dark; fixed[y]![x] = true; };
  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]] as const) {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      if (cx + dx >= 0 && cx + dx < size && cy + dy >= 0 && cy + dy < size) set(cx + dx, cy + dy, d !== 2 && d !== 4);
    }
  }
  const align: number[] = [];
  if (v > 1) {
    const n = Math.floor(v / 7) + 2;
    const step = Math.floor((v * 8 + n * 3 + 5) / (n * 4 - 4)) * 2;
    align.push(6);
    for (let pos = size - 7; align.length < n; pos -= step) align.splice(1, 0, pos);
  }
  for (const [i, ax] of align.entries()) for (const [j, ay] of align.entries()) {
    if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }
  const format = (mask: number) => {
    const d = mask; // level M is 00
    let r = d;
    for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
    const f = ((d << 10) | r) ^ 0x5412;
    const bit = (i: number) => ((f >>> i) & 1) === 1;
    for (let i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    set(8, size - 8, true);
  };
  format(0);
  if (v >= 7) {
    let r = v;
    for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25);
    const f = (v << 12) | r;
    for (let i = 0; i < 18; i++) {
      const a = size - 11 + (i % 3), b = Math.floor(i / 3), dark = ((f >>> i) & 1) === 1;
      set(a, b, dark); set(b, a, dark);
    }
  }
  // the codewords, in the zigzag from the bottom right
  let i = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) for (let j = 0; j < 2; j++) {
      const x = right - j;
      const y = ((right + 1) & 2) === 0 ? size - 1 - vert : vert;
      if (!fixed[y]![x] && i < all.length * 8) { m[y]![x] = ((all[i >>> 3]! >>> (7 - (i & 7))) & 1) === 1; i++; }
    }
  }
  // the mask with the lowest penalty
  const MASKS = [(x: number, y: number) => (x + y) % 2 === 0, (_x: number, y: number) => y % 2 === 0, (x: number) => x % 3 === 0, (x: number, y: number) => (x + y) % 3 === 0, (x: number, y: number) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, (x: number, y: number) => ((x * y) % 2) + ((x * y) % 3) === 0, (x: number, y: number) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0, (x: number, y: number) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0];
  const apply = (k: number) => { for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (!fixed[y]![x] && MASKS[k]!(x, y)) m[y]![x] = !m[y]![x]; };
  const penalty = () => {
    let p = 0, dark = 0;
    const lines = [...m.map((r) => r.map(Number).join("")), ...m.map((_, x) => m.map((r) => Number(r[x])).join(""))];
    for (const l of lines) {
      for (const run of l.match(/0{5,}|1{5,}/g) ?? []) p += run.length - 2;
      p += 40 * ((l.match(/(?=10111010000|00001011101)/g) ?? []).length);
    }
    for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
      if (m[y]![x]) dark++;
      if (x < size - 1 && y < size - 1 && m[y]![x] === m[y]![x + 1] && m[y]![x] === m[y + 1]![x] && m[y]![x] === m[y + 1]![x + 1]) p += 3;
    }
    return p + 10 * (Math.ceil(Math.abs(dark * 20 - size * size * 10) / (size * size)) - 1);
  };
  let best = 0, least = Infinity;
  for (let k = 0; k < 8; k++) {
    apply(k); format(k);
    const p = penalty();
    if (p < least) { least = p; best = k; }
    apply(k);
  }
  apply(best); format(best);
  return m;
}
/** The QR code as an SVG, dark on white with a four-module quiet zone, whatever the page's theme. */
export function qrSvg(text: string): string {
  const m = qrMatrix(text);
  const n = m.length + 8;
  let d = "";
  m.forEach((row, y) => row.forEach((dark, x) => { if (dark) d += `M${x + 4} ${y + 4}h1v1h-1z`; }));
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n} ${n}" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect width="${n}" height="${n}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const recoveryHash = (code: string) => sha256(code.toLowerCase().replace(/[^a-z0-9]/g, ""));

export class PortalStore {
  private readonly client: PostgresLike;
  private readonly p: string;
  private ready: Promise<void> | null = null;
  // no parameter properties: the CLI runs on plain Node type stripping
  constructor(client: PostgresLike, prefix = "portal_") {
    this.client = client;
    this.p = ident(prefix);
  }
  private init(): Promise<void> {
    if (!this.ready) {
      const p = this.p;
      this.ready = (async () => {
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}members (user_id TEXT NOT NULL REFERENCES ${p}users(id), tenant_id TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'owner', created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (user_id, tenant_id))`);
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}billing (tenant_id TEXT PRIMARY KEY, customer_id TEXT, subscription_id TEXT, status TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
        // the Stripe `created` time (unix seconds) of the event that set the billing state; an older event does not move it back
        await this.client.query(`ALTER TABLE ${p}billing ADD COLUMN IF NOT EXISTS event_created BIGINT`);
        // the Stripe event ids already applied; a redelivery of one is ignored
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}stripe_events (id TEXT PRIMARY KEY, received_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
        // who the account belongs to: added after the first tenants registered, so the columns are optional
        for (const c of PROFILE_COLUMNS) await this.client.query(`ALTER TABLE ${p}users ADD COLUMN IF NOT EXISTS ${c} TEXT`);
        // when the founder's note went out, so it goes once
        await this.client.query(`ALTER TABLE ${p}users ADD COLUMN IF NOT EXISTS followed_up_at TIMESTAMPTZ`);
        // when the person asked for no more automatic mail about getting started
        await this.client.query(`ALTER TABLE ${p}users ADD COLUMN IF NOT EXISTS follow_up_opt_out_at TIMESTAMPTZ`);
        // when the address was confirmed; a provider sign-in links to a password account only once this is set
        await this.client.query(`ALTER TABLE ${p}users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ`);
        // a provider identity linked to an account: GitHub or Google's stable subject, and the verified email it gave
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}identities (provider TEXT NOT NULL, subject TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES ${p}users(id), email TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (provider, subject))`);
        await this.client.query(`ALTER TABLE ${p}users ADD COLUMN IF NOT EXISTS mfa_secret TEXT`);
        await this.client.query(`ALTER TABLE ${p}users ADD COLUMN IF NOT EXISTS mfa_enabled_at TIMESTAMPTZ`);
        await this.client.query(`ALTER TABLE ${p}users ADD COLUMN IF NOT EXISTS mfa_last_step BIGINT`);
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}invites (tenant_id TEXT NOT NULL, email TEXT NOT NULL, role TEXT NOT NULL, invited_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant_id, email))`);
        // who an admin removed from a tenant: single sign-on does not let them back in on its own
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}removed (tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, PRIMARY KEY (tenant_id, user_id))`);
        // the address too, so the removal holds after the account is made again under a new id
        await this.client.query(`ALTER TABLE ${p}removed ADD COLUMN IF NOT EXISTS email TEXT`);
        await this.client.query(`ALTER TABLE ${p}users ADD COLUMN IF NOT EXISTS mfa_recovery TEXT[]`);
        await this.client.query(`ALTER TABLE ${p}users ADD COLUMN IF NOT EXISTS sessions_after BIGINT`);
        // the SHA-256 of each password reset token; the token itself is only in the mail
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}resets (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES ${p}users(id), expires_at TIMESTAMPTZ NOT NULL)`);
        // values that work once: a signed-out session, a SAML assertion, and the request it answers. A row goes when its value would have expired anyway
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}spent (id TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL)`);
        await this.client.query(`CREATE INDEX IF NOT EXISTS ${p}spent_expires ON ${p}spent (expires_at)`);
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}sso (tenant_id TEXT PRIMARY KEY, protocol TEXT NOT NULL, config TEXT NOT NULL, domains TEXT[] NOT NULL, default_role TEXT NOT NULL, enforced BOOLEAN NOT NULL DEFAULT false, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
      })();
    }
    return this.ready;
  }
  static hashPassword(password: string): string {
    const salt = randomBytes(16);
    return `scrypt$${salt.toString("hex")}$${scryptSync(password, salt, 64).toString("hex")}`;
  }
  static checkPassword(password: string, stored: string): boolean {
    const [alg, saltHex, hashHex] = stored.split("$");
    if (alg !== "scrypt" || !saltHex || !hashHex) return false;
    const expected = Buffer.from(hashHex, "hex");
    const got = scryptSync(password, Buffer.from(saltHex, "hex"), expected.length);
    return got.length === expected.length && timingSafeEqual(got, expected);
  }
  async createUser(email: string, password: string, profile: Profile = {}): Promise<PortalUser> {
    await this.init();
    const id = randomUUID();
    const rows = (await this.client.query(`INSERT INTO ${this.p}users (id, email, password_hash, name, company, role, phone, telegram) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (email) DO NOTHING RETURNING id, email, created_at`, [id, email, PortalStore.hashPassword(password), profile.name ?? null, profile.company ?? null, profile.role ?? null, profile.phone ?? null, profile.telegram ?? null])).rows as Record<string, unknown>[];
    if (!rows[0]) throw new Error("an account with this email already exists");
    return { id, email, createdAt: new Date(rows[0].created_at as string).toISOString() };
  }
  async userByEmail(email: string): Promise<PortalUser | null> {
    await this.init();
    const rows = (await this.client.query(`SELECT id, email, created_at, email_verified_at FROM ${this.p}users WHERE email = $1`, [email])).rows as Record<string, unknown>[];
    return rows[0] ? PortalStore.asUser(rows[0]) : null;
  }
  private static asUser(r: Record<string, unknown>): PortalUser {
    return { id: String(r.id), email: String(r.email), createdAt: new Date(r.created_at as string).toISOString(), emailVerifiedAt: r.email_verified_at ? new Date(r.email_verified_at as string).toISOString() : null, ...(r.sessions_after != null ? { sessionsAfter: Number(r.sessions_after) } : {}) };
  }
  /** True when the address was not verified before. */
  async markEmailVerified(userId: string, at = new Date()): Promise<boolean> {
    await this.init();
    return (await this.client.query(`UPDATE ${this.p}users SET email_verified_at = $2 WHERE id = $1 AND email_verified_at IS NULL RETURNING id`, [userId, at.toISOString()])).rows.length > 0;
  }
  /**
   * Links a provider identity to a signed-in account: the account proved itself with its session, so the provider's
   * email need not match. An identity links to one account: false, and no change, when another account has it.
   */
  async linkIdentity(provider: string, subject: string, email: string, userId: string): Promise<boolean> {
    await this.init();
    return (await this.client.query(`INSERT INTO ${this.p}identities (provider, subject, user_id, email) VALUES ($1, $2, $3, $4) ON CONFLICT (provider, subject) DO UPDATE SET email = EXCLUDED.email WHERE ${this.p}identities.user_id = EXCLUDED.user_id RETURNING user_id`, [provider, subject, userId, email])).rows.length > 0;
  }
  async identities(userId: string): Promise<string[]> {
    await this.init();
    const rows = (await this.client.query(`SELECT DISTINCT provider FROM ${this.p}identities WHERE user_id = $1 ORDER BY provider`, [userId])).rows as { provider: string }[];
    return rows.map((r) => r.provider);
  }
  /** the account's profile, for the onboarding screen and the operator's note */
  async profile(userId: string): Promise<Profile> {
    await this.init();
    const rows = (await this.client.query(`SELECT name, company, role, phone, telegram FROM ${this.p}users WHERE id = $1`, [userId])).rows as Record<string, unknown>[];
    const r = rows[0] ?? {};
    const str = (v: unknown) => (v == null ? null : String(v));
    return { name: str(r.name), company: str(r.company), role: str(r.role), phone: str(r.phone), telegram: str(r.telegram) };
  }
  /** Accounts with a verified address, a tenant, a name, and no founder's note yet, registered inside the window: the hourly job's work list. */
  async pendingFollowUps(o: { now: Date; minAgeMs: number; maxAgeMs: number }): Promise<{ id: string; email: string; name: string; company: string | null; tenantId: string; createdAt: string }[]> {
    await this.init();
    const rows = (await this.client.query(
      `SELECT u.id, u.email, u.name, u.company, m.tenant_id, u.created_at FROM ${this.p}users u JOIN ${this.p}members m ON m.user_id = u.id
       WHERE u.email_verified_at IS NOT NULL AND u.followed_up_at IS NULL AND u.follow_up_opt_out_at IS NULL AND u.name IS NOT NULL AND u.created_at <= $1 AND u.created_at >= $2 ORDER BY u.created_at`,
      [new Date(o.now.getTime() - o.minAgeMs).toISOString(), new Date(o.now.getTime() - o.maxAgeMs).toISOString()],
    )).rows as Record<string, unknown>[];
    return rows.map((r) => ({ id: String(r.id), email: String(r.email), name: String(r.name), company: r.company == null ? null : String(r.company), tenantId: String(r.tenant_id), createdAt: new Date(r.created_at as string).toISOString() }));
  }
  async optOutOfFollowUps(userId: string): Promise<boolean> {
    await this.init();
    return (await this.client.query(`UPDATE ${this.p}users SET follow_up_opt_out_at = COALESCE(follow_up_opt_out_at, now()) WHERE id = $1 RETURNING id`, [userId])).rows.length > 0;
  }
  async markFollowedUp(userId: string, at = new Date()): Promise<void> {
    await this.init();
    await this.client.query(`UPDATE ${this.p}users SET followed_up_at = $2 WHERE id = $1`, [userId, at.toISOString()]);
  }
  async updateProfile(userId: string, profile: Profile): Promise<void> {
    await this.init();
    await this.client.query(`UPDATE ${this.p}users SET name = $2, company = $3, role = $4, phone = $5, telegram = $6 WHERE id = $1`, [userId, profile.name ?? null, profile.company ?? null, profile.role ?? null, profile.phone ?? null, profile.telegram ?? null]);
  }
  /**
   * The account behind a provider sign-in: the linked one; else the account with that email, linked from now on, but
   * only if that account has verified its address (otherwise anyone could register a victim's address with a
   * password, wait for the victim to sign in with Google, and keep password access to the merged account: issue
   * #103; the refusal is UnverifiedAccountError); else a new account with a random password nobody knows, its address
   * counted as verified because the provider vouched for it. The provider's email must be verified. An account that
   * has an identity of this provider already is not linked to a second one by its address, because a provider can give
   * an address to another person (IdentityConflictError).
   */
  async findOrCreateOAuthUser(provider: string, subject: string, email: string): Promise<PortalUser> {
    await this.init();
    const linked = (await this.client.query(`SELECT user_id FROM ${this.p}identities WHERE provider = $1 AND subject = $2`, [provider, subject])).rows as { user_id: string }[];
    if (linked[0]) {
      const u = await this.user(linked[0].user_id);
      if (u) return u;
    }
    let user = await this.userByEmail(email);
    if (user && !user.emailVerifiedAt) throw new UnverifiedAccountError(email);
    const conflict = new IdentityConflictError(`the address ${email} belongs to an account that signs in with another ${provider} identity`);
    if (user && (await this.identities(user.id)).includes(provider)) throw conflict;
    if (!user) {
      user = await this.createUser(email, randomBytes(32).toString("hex"));
      await this.markEmailVerified(user.id);
    }
    if (!(await this.linkIdentity(provider, subject, email, user.id))) throw conflict;
    return user;
  }
  async authenticate(email: string, password: string): Promise<PortalUser | null> {
    await this.init();
    const rows = (await this.client.query(`SELECT id, email, password_hash, created_at FROM ${this.p}users WHERE email = $1`, [email])).rows as Record<string, unknown>[];
    const r = rows[0];
    if (!r || !PortalStore.checkPassword(password, String(r.password_hash))) return null;
    return { id: String(r.id), email: String(r.email), createdAt: new Date(r.created_at as string).toISOString() };
  }
  /** A reset token for the account, good for `ttlMs` and once. Only its hash is stored. */
  async createPasswordReset(userId: string, ttlMs = 3_600_000): Promise<string> {
    await this.init();
    const token = randomBytes(32).toString("base64url");
    await this.client.query(`INSERT INTO ${this.p}resets (token_hash, user_id, expires_at) VALUES ($1, $2, $3)`, [sha256(token), userId, new Date(Date.now() + ttlMs).toISOString()]);
    return token;
  }
  /** The account of a reset token that has not expired, and the token is gone; null otherwise. */
  async takePasswordReset(token: string): Promise<string | null> {
    await this.init();
    const rows = (await this.client.query(`DELETE FROM ${this.p}resets WHERE token_hash = $1 RETURNING user_id, expires_at`, [sha256(token)])).rows as { user_id: string; expires_at: string }[];
    return rows[0] && new Date(rows[0].expires_at).getTime() > Date.now() ? rows[0].user_id : null;
  }
  /** Sets the password, ends every session and MFA cookie signed before `at`, and drops the account's reset tokens. */
  async setPassword(userId: string, password: string, at = Date.now()): Promise<void> {
    await this.init();
    await this.client.query(`UPDATE ${this.p}users SET password_hash = $2, sessions_after = $3 WHERE id = $1`, [userId, PortalStore.hashPassword(password), at]);
    await this.client.query(`DELETE FROM ${this.p}resets WHERE user_id = $1`, [userId]);
  }
  async unlinkIdentities(userId: string): Promise<void> {
    await this.init();
    await this.client.query(`DELETE FROM ${this.p}identities WHERE user_id = $1`, [userId]);
  }
  /** The account; with a session cookie, null once that session was signed out. */
  async user(id: string, session?: string): Promise<PortalUser | null> {
    await this.init();
    const rows = (await this.client.query(`SELECT id, email, created_at, email_verified_at, sessions_after FROM ${this.p}users WHERE id = $1 AND ($2::text IS NULL OR NOT EXISTS (SELECT 1 FROM ${this.p}spent WHERE id = $2))`, [id, session ? sessionKey(session) : null])).rows as Record<string, unknown>[];
    return rows[0] ? PortalStore.asUser(rows[0]) : null;
  }
  /** Marks each value used until `until` (ms). False when one of them was used already. */
  async spend(ids: string[], until: number): Promise<boolean> {
    await this.init();
    await this.client.query(`DELETE FROM ${this.p}spent WHERE expires_at < now()`);
    return (await this.client.query(`INSERT INTO ${this.p}spent (id, expires_at) SELECT unnest($1::text[]), $2 ON CONFLICT (id) DO NOTHING RETURNING id`, [ids, new Date(until).toISOString()])).rows.length === ids.length;
  }
  async addMember(userId: string, tenantId: string, role: Role = "owner"): Promise<void> {
    await this.init();
    await this.client.query(`INSERT INTO ${this.p}members (user_id, tenant_id, role) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, [userId, tenantId, role]);
  }
  async roleOf(userId: string, tenantId: string): Promise<Role | null> {
    await this.init();
    const rows = (await this.client.query(`SELECT role FROM ${this.p}members WHERE user_id = $1 AND tenant_id = $2`, [userId, tenantId])).rows as { role: Role }[];
    return rows[0]?.role ?? null;
  }
  async members(tenantId: string): Promise<{ id: string; email: string; role: Role; joinedAt: string; mfa: boolean }[]> {
    await this.init();
    const rows = (await this.client.query(`SELECT u.id, u.email, m.role, m.created_at, u.mfa_enabled_at FROM ${this.p}members m JOIN ${this.p}users u ON u.id = m.user_id WHERE m.tenant_id = $1 ORDER BY m.created_at, u.email`, [tenantId])).rows as Record<string, unknown>[];
    return rows.map((r) => ({ id: String(r.id), email: String(r.email), role: r.role as Role, joinedAt: new Date(r.created_at as string).toISOString(), mfa: !!r.mfa_enabled_at }));
  }
  // Both changes skip the row of the last owner, and return false then. Each locks the tenant's member rows first, so
  // two changes at the same moment cannot each count the other as the remaining owner. `then` runs in the same
  // transaction after a change, for its audit row.
  private changeMembers(tenantId: string, change: (q: PostgresLike["query"]) => Promise<boolean>, then?: (q: PostgresLike["query"]) => Promise<unknown>): Promise<boolean> {
    return transaction(this.client, async (q) => {
      await q(`SELECT 1 FROM ${this.p}members WHERE tenant_id = $1 FOR UPDATE`, [tenantId]);
      const done = await change(q);
      if (done) await then?.(q);
      return done;
    });
  }
  async setRole(tenantId: string, userId: string, role: Role, then?: (q: PostgresLike["query"]) => Promise<unknown>): Promise<boolean> {
    await this.init();
    return this.changeMembers(tenantId, async (q) => (await q(`UPDATE ${this.p}members SET role = $3 WHERE user_id = $1 AND tenant_id = $2 AND ($3 = 'owner' OR role <> 'owner' OR EXISTS (SELECT 1 FROM ${this.p}members o WHERE o.tenant_id = $2 AND o.role = 'owner' AND o.user_id <> $1)) RETURNING user_id`, [userId, tenantId, role])).rows.length > 0, then);
  }
  // The removal record stays after a rejoin by invite. It has no effect while the user is a member: only findOrCreateSsoUser reads it, and only when the home tenant differs.
  // The removed account's sessions end, and the tenant's IdP no longer names the account, so a rejoin by invite links the identity that the IdP gives then.
  async removeMember(tenantId: string, userId: string, then?: (q: PostgresLike["query"]) => Promise<unknown>): Promise<boolean> {
    await this.init();
    return this.changeMembers(tenantId, async (q) => {
      if (!(await q(`DELETE FROM ${this.p}members WHERE user_id = $1 AND tenant_id = $2 AND (role <> 'owner' OR EXISTS (SELECT 1 FROM ${this.p}members o WHERE o.tenant_id = $2 AND o.role = 'owner' AND o.user_id <> $1)) RETURNING user_id`, [userId, tenantId])).rows.length) return false;
      await q(`INSERT INTO ${this.p}removed (tenant_id, user_id, email) SELECT $1, id, email FROM ${this.p}users WHERE id = $2 ON CONFLICT DO NOTHING`, [tenantId, userId]);
      await q(`UPDATE ${this.p}users SET sessions_after = $2 WHERE id = $1`, [userId, Date.now()]);
      await q(`DELETE FROM ${this.p}identities WHERE user_id = $1 AND provider = $2`, [userId, `sso:${tenantId}`]);
      return true;
    }, then);
  }
  async invite(tenantId: string, email: string, role: Role, by: string): Promise<void> {
    await this.init();
    await this.client.query(`INSERT INTO ${this.p}invites (tenant_id, email, role, invited_by) VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, email) DO UPDATE SET role = EXCLUDED.role, invited_by = EXCLUDED.invited_by, created_at = now()`, [tenantId, email, role, by]);
  }
  async invitesOf(tenantId: string): Promise<{ email: string; role: Role; invitedBy: string; createdAt: string; valid: boolean }[]> {
    await this.init();
    const rows = (await this.client.query(`SELECT email, role, invited_by, created_at, ${this.counts} AS valid FROM ${this.p}invites WHERE tenant_id = $1 ORDER BY created_at`, [tenantId])).rows as Record<string, unknown>[];
    return rows.map((r) => ({ email: String(r.email), role: r.role as Role, invitedBy: String(r.invited_by), createdAt: new Date(r.created_at as string).toISOString(), valid: r.valid === true }));
  }
  // An invite counts for seven days, and only while its sender has a verified address and a role in the invite's tenant that may give the invited one. POST /api/members checks the same when it stores one.
  private get counts(): string {
    return `(created_at > now() - interval '7 days' AND EXISTS (SELECT 1 FROM ${this.p}users s JOIN ${this.p}members m ON m.user_id = s.id AND m.tenant_id = ${this.p}invites.tenant_id WHERE s.email = ${this.p}invites.invited_by AND s.email_verified_at IS NOT NULL AND (m.role = 'owner' OR (m.role = 'admin' AND ${this.p}invites.role <> 'owner'))))`;
  }
  async invitesFor(email: string): Promise<{ tenant: string; role: Role }[]> {
    await this.init();
    const rows = (await this.client.query(`SELECT tenant_id, role FROM ${this.p}invites WHERE email = $1 AND ${this.counts} ORDER BY created_at`, [email])).rows as { tenant_id: string; role: Role }[];
    return rows.map((r) => ({ tenant: r.tenant_id, role: r.role }));
  }
  async removeInvite(tenantId: string, email: string): Promise<boolean> {
    await this.init();
    return (await this.client.query(`DELETE FROM ${this.p}invites WHERE tenant_id = $1 AND email = $2 RETURNING email`, [tenantId, email])).rows.length > 0;
  }
  async takeInvite(tenantId: string, email: string): Promise<Role | null> {
    await this.init();
    const rows = (await this.client.query(`DELETE FROM ${this.p}invites WHERE tenant_id = $1 AND email = $2 AND ${this.counts} RETURNING role`, [tenantId, email])).rows as { role: Role }[];
    return rows[0]?.role ?? null;
  }
  async mfa(userId: string): Promise<{ secret: string | null; enabled: boolean; recoveryCodes: number }> {
    await this.init();
    const rows = (await this.client.query(`SELECT mfa_secret, mfa_enabled_at, mfa_recovery FROM ${this.p}users WHERE id = $1`, [userId])).rows as Record<string, unknown>[];
    return { secret: rows[0]?.mfa_secret ? String(rows[0].mfa_secret) : null, enabled: !!rows[0]?.mfa_enabled_at, recoveryCodes: ((rows[0]?.mfa_recovery as string[] | null) ?? []).length };
  }
  /** Replaces the account's recovery codes with ten new ones, returned once; only their hashes are stored. */
  async newRecoveryCodes(userId: string): Promise<string[]> {
    await this.init();
    const codes = Array.from({ length: 10 }, () => base32(randomBytes(8)).slice(0, 12).toLowerCase().replace(/(.{4})(?=.)/g, "$1-"));
    await this.client.query(`UPDATE ${this.p}users SET mfa_recovery = $2::text[] WHERE id = $1`, [userId, codes.map(recoveryHash)]);
    return codes;
  }
  /** False when the code is not one of the account's unused recovery codes. */
  async takeRecoveryCode(userId: string, code: string): Promise<boolean> {
    await this.init();
    const h = recoveryHash(code);
    return (await this.client.query(`UPDATE ${this.p}users SET mfa_recovery = array_remove(mfa_recovery, $2) WHERE id = $1 AND $2 = ANY(mfa_recovery) RETURNING id`, [userId, h])).rows.length > 0;
  }
  async setMfaSecret(userId: string, secretHex: string): Promise<boolean> {
    await this.init();
    return (await this.client.query(`UPDATE ${this.p}users SET mfa_secret = $2, mfa_last_step = NULL WHERE id = $1 AND mfa_enabled_at IS NULL RETURNING id`, [userId, secretHex])).rows.length > 0;
  }
  /** False when this step or a later one was used already. */
  async takeMfaStep(userId: string, step: number): Promise<boolean> {
    await this.init();
    return (await this.client.query(`UPDATE ${this.p}users SET mfa_last_step = $2 WHERE id = $1 AND (mfa_last_step IS NULL OR mfa_last_step < $2) RETURNING id`, [userId, step])).rows.length > 0;
  }
  /** Turns MFA on and ends every session of the account, in one statement. */
  async enableMfa(userId: string): Promise<void> {
    await this.init();
    await this.client.query(`UPDATE ${this.p}users SET mfa_enabled_at = now(), sessions_after = $2 WHERE id = $1`, [userId, Date.now()]);
  }
  /** Turns MFA off and ends every session of the account. */
  async resetMfa(email: string): Promise<boolean> {
    await this.init();
    return (await this.client.query(`UPDATE ${this.p}users SET mfa_secret = NULL, mfa_enabled_at = NULL, mfa_last_step = NULL, mfa_recovery = NULL, sessions_after = $2 WHERE email = $1 RETURNING id`, [email, Date.now()])).rows.length > 0;
  }
  /** Replaces the tenant's setting. A domain belongs to one tenant, so a domain that another tenant holds is refused. */
  async setSso(s: SsoSetting): Promise<void> {
    await this.init();
    const domains = [...new Set(s.domains.map((d) => d.trim().toLowerCase()))];
    if (!domains.length || domains.some((d) => !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$/.test(d))) throw new Error("SSO needs one or more email domains, such as acme.example");
    if (!ROLES.includes(s.defaultRole) || s.defaultRole === "owner") throw new Error("the default role of an SSO member is readonly, reviewer, or admin");
    const held = (await this.client.query(`SELECT tenant_id, domains FROM ${this.p}sso WHERE tenant_id <> $1 AND domains && $2::text[]`, [s.tenant, domains])).rows as { tenant_id: string; domains: string[] }[];
    if (held[0]) throw new Error(`the domain ${domains.find((d) => held[0]!.domains.includes(d))} belongs to tenant ${held[0].tenant_id} already`);
    // another IdP, another OIDC client (some IdPs give each app its own subjects), or another protocol names each
    // member with a new subject: the old subjects go with the old IdP
    const idp = (protocol: string, config: OidcConfig | SamlConfig) => (protocol === "oidc" ? `oidc ${(config as OidcConfig).issuer} ${(config as OidcConfig).clientId}` : `saml ${(config as SamlConfig).idpIssuer ?? (config as SamlConfig).entryPoint}`);
    await transaction(this.client, async (q) => {
      const before = (await q(`SELECT protocol, config FROM ${this.p}sso WHERE tenant_id = $1 FOR UPDATE`, [s.tenant])).rows[0] as { protocol: string; config: string } | undefined;
      if (before && idp(before.protocol, JSON.parse(before.config)) !== idp(s.protocol, s.config)) await q(`DELETE FROM ${this.p}identities WHERE provider = $1`, [`sso:${s.tenant}`]);
      await q(
        `INSERT INTO ${this.p}sso (tenant_id, protocol, config, domains, default_role, enforced, updated_at) VALUES ($1, $2, $3, $4::text[], $5, $6, now())
         ON CONFLICT (tenant_id) DO UPDATE SET protocol = EXCLUDED.protocol, config = EXCLUDED.config, domains = EXCLUDED.domains, default_role = EXCLUDED.default_role, enforced = EXCLUDED.enforced, updated_at = now()`,
        [s.tenant, s.protocol, JSON.stringify(s.config), domains, s.defaultRole, s.enforced],
      );
    });
  }
  private async ssoWhere(where: string, param: string): Promise<SsoSetting | null> {
    await this.init();
    const r = ((await this.client.query(`SELECT tenant_id, protocol, config, domains, default_role, enforced FROM ${this.p}sso WHERE ${where}`, [param])).rows as Record<string, unknown>[])[0];
    return r ? { tenant: String(r.tenant_id), protocol: r.protocol as "oidc" | "saml", config: JSON.parse(String(r.config)), domains: r.domains as string[], defaultRole: r.default_role as Role, enforced: !!r.enforced } : null;
  }
  ssoOf(tenant: string): Promise<SsoSetting | null> {
    return this.ssoWhere("tenant_id = $1", tenant);
  }
  ssoByDomain(domain: string): Promise<SsoSetting | null> {
    return this.ssoWhere("$1 = ANY(domains)", domain.toLowerCase());
  }
  async removeSso(tenant: string): Promise<boolean> {
    await this.init();
    return transaction(this.client, async (q) => {
      await q(`DELETE FROM ${this.p}identities WHERE provider = $1`, [`sso:${tenant}`]);
      return (await q(`DELETE FROM ${this.p}sso WHERE tenant_id = $1 RETURNING tenant_id`, [tenant])).rows.length > 0;
    });
  }
  /**
   * The account behind an identity that the tenant's IdP vouched for: the linked one; else the account with that
   * email, linked from now on, if it verified its address; else a new verified account with a random password.
   * The IdP proves the address, so an account that never verified it loses the address: the account goes, with its
   * password, its sessions, and its links. A tenant that it owned stays for the operator. There are two exceptions: an
   * unverified member of this same tenant, who verifies by password first (UnverifiedAccountError), and an
   * unverified member of another tenant that has other members, who is refused. An account with
   * no tenant joins with the role of an invite to the address, or else the default role. A member that an admin
   * removed joins again only through a new invite. An account that the IdP knows under another subject is refused:
   * the IdP can give an address to another person. A transient subject is new at each sign-in, so it is stored as
   * `transient:<email>`, and only a persistent subject refuses another. `joined` is the role when the account joined the tenant now.
   */
  async findOrCreateSsoUser(s: SsoSetting, id: SsoIdentity, closed = false): Promise<PortalUser & { joined?: Role }> {
    await this.init();
    const provider = `sso:${s.tenant}`;
    const parts = id.email.split("@");
    if (parts.length !== 2 || !s.domains.includes(parts[1]!)) throw new SsoRefusedError(`the address ${id.email} is not in a domain that signs in to ${s.tenant} through single sign-on`);
    // a transient subject is new at each sign-in, so the address stands for it, in one row per account
    if (!id.transient && id.subject.startsWith("transient:")) throw new SsoRefusedError("the identity provider gave a subject that this portal keeps for transient sign-ins");
    const subject = id.transient ? `transient:${id.email}` : id.subject;
    const linked = (await this.client.query(`SELECT user_id FROM ${this.p}identities WHERE provider = $1 AND subject = $2`, [provider, subject])).rows as { user_id: string }[];
    let user = linked[0] ? await this.user(linked[0].user_id) : null;
    const known = !!user;
    user ??= await this.userByEmail(id.email);
    const unverified = !!user && !known && !user.emailVerifiedAt;
    let home = user ? await this.tenantOf(user.id) : null;
    if (unverified && home === s.tenant) throw new UnverifiedAccountError(id.email);
    // a disabled tenant takes no new member; a member signs in as before
    if (closed && home !== s.tenant) throw new SsoRefusedError(`${s.tenant} is disabled; it takes no new member`);
    // deleting an unverified account would strand the other members of the tenant that it belongs to
    if (home && home !== s.tenant && (!unverified || (await this.client.query(`SELECT 1 FROM ${this.p}members WHERE tenant_id = $1 AND user_id <> $2 LIMIT 1`, [home, user!.id])).rows.length)) throw new SsoRefusedError(`the account ${id.email} belongs to another tenant`);
    // a transient sign-in is checked also when its row is linked: the account can have a persistent subject since
    if (user && (!known || id.transient) && !unverified && (await this.client.query(`SELECT 1 FROM ${this.p}identities WHERE user_id = $1 AND provider = $2 AND subject NOT LIKE 'transient:%' LIMIT 1`, [user.id, provider])).rows.length) throw new SsoRefusedError(`the address ${id.email} belongs to a member who signs in with another identity at this identity provider; an admin must remove that member first`);
    let role = s.defaultRole;
    if (home !== s.tenant) {
      const invited = await this.takeInvite(s.tenant, id.email);
      // the removal is looked up before an unverified account goes, or the person would rejoin as a new account; an account of another tenant is no way around it
      if (!invited && (await this.client.query(`SELECT 1 FROM ${this.p}removed WHERE tenant_id = $1 AND (email = $3 OR user_id = $2)`, [s.tenant, user?.id ?? "", id.email])).rows.length) throw new SsoRefusedError(`${id.email} was removed from ${s.tenant}; an admin must invite the address again`);
      role = invited ?? role;
    }
    if (unverified) {
      for (const t of ["members", "identities", "resets"]) await this.client.query(`DELETE FROM ${this.p}${t} WHERE user_id = $1`, [user!.id]);
      await this.client.query(`DELETE FROM ${this.p}users WHERE id = $1`, [user!.id]);
      user = null;
      home = null;
    }
    if (!user) {
      user = await this.createUser(id.email, randomBytes(32).toString("hex"));
      await this.markEmailVerified(user.id);
    }
    if (!known && !(await this.linkIdentity(provider, subject, id.email, user.id))) throw new SsoRefusedError("this identity was linked to another account at the same moment; try again");
    if (home) return user;
    await this.addMember(user.id, s.tenant, role);
    return { ...user, joined: role };
  }
  /** the user's tenant; one per account today */
  async tenantOf(userId: string): Promise<string | null> {
    await this.init();
    const rows = (await this.client.query(`SELECT tenant_id FROM ${this.p}members WHERE user_id = $1 ORDER BY created_at LIMIT 1`, [userId])).rows as { tenant_id: string }[];
    return rows[0]?.tenant_id ?? null;
  }
  async setBilling(tenantId: string, b: { customerId?: string | null; subscriptionId?: string | null; status: string; eventCreated?: number }): Promise<void> {
    await this.init();
    await this.client.query(
      `INSERT INTO ${this.p}billing (tenant_id, customer_id, subscription_id, status, event_created, updated_at) VALUES ($1, $2, $3, $4, $5, now())
       ON CONFLICT (tenant_id) DO UPDATE SET customer_id = COALESCE(EXCLUDED.customer_id, ${this.p}billing.customer_id), subscription_id = COALESCE(EXCLUDED.subscription_id, ${this.p}billing.subscription_id), status = EXCLUDED.status, event_created = COALESCE(EXCLUDED.event_created, ${this.p}billing.event_created), updated_at = now()`,
      [tenantId, b.customerId ?? null, b.subscriptionId ?? null, b.status, b.eventCreated ?? null],
    );
  }
  async billing(tenantId: string): Promise<{ customerId: string | null; subscriptionId: string | null; status: string; eventCreated: number | null } | null> {
    await this.init();
    const rows = (await this.client.query(`SELECT customer_id, subscription_id, status, event_created FROM ${this.p}billing WHERE tenant_id = $1`, [tenantId])).rows as Record<string, unknown>[];
    const r = rows[0];
    return r ? { customerId: r.customer_id ? String(r.customer_id) : null, subscriptionId: r.subscription_id ? String(r.subscription_id) : null, status: String(r.status), eventCreated: r.event_created == null ? null : Number(r.event_created) } : null;
  }
  /** Has this Stripe event id been applied already? */
  async stripeEventSeen(id: string): Promise<boolean> {
    await this.init();
    return (await this.client.query(`SELECT 1 FROM ${this.p}stripe_events WHERE id = $1`, [id])).rows.length > 0;
  }
  /** Records a Stripe event id as applied, after it was applied, so a failure before this point lets Stripe's retry through. */
  async noteStripeEvent(id: string): Promise<void> {
    await this.init();
    await this.client.query(`INSERT INTO ${this.p}stripe_events (id) VALUES ($1) ON CONFLICT (id) DO NOTHING`, [id]);
  }
  /** Every portal registration with its tenant and billing state, oldest first: what the operator's admin page lists. Owners only. */
  async registrations(): Promise<({ tenantId: string; email: string; registeredAt: string; billing: string | null } & Profile)[]> {
    await this.init();
    const rows = (await this.client.query(`SELECT m.tenant_id, u.email, u.created_at, u.name, u.company, u.role, u.phone, u.telegram, b.status FROM ${this.p}members m JOIN ${this.p}users u ON u.id = m.user_id LEFT JOIN ${this.p}billing b ON b.tenant_id = m.tenant_id WHERE m.role = 'owner' ORDER BY u.created_at, m.tenant_id`)).rows as Record<string, unknown>[];
    const str = (v: unknown) => (v == null ? null : String(v));
    return rows.map((r) => ({ tenantId: String(r.tenant_id), email: String(r.email), registeredAt: new Date(r.created_at as string).toISOString(), billing: str(r.status), name: str(r.name), company: str(r.company), role: str(r.role), phone: str(r.phone), telegram: str(r.telegram) }));
  }
  async tenantBySubscription(subscriptionId: string): Promise<string | null> {
    await this.init();
    const rows = (await this.client.query(`SELECT tenant_id FROM ${this.p}billing WHERE subscription_id = $1`, [subscriptionId])).rows as { tenant_id: string }[];
    return rows[0]?.tenant_id ?? null;
  }
}

// ---- sessions ----
const b64u = (b: Buffer) => b.toString("base64url");
/** The key of a signed-out session in the spent table: the hash of the cookie's signed body, never the cookie. */
const sessionKey = (cookie: string) => `session:${sha256(cookie.split(".")[0]!)}`;
/** `via` records how the user signed in, for example `sso:acme`. */
export function signSession(secret: string, userId: string, ttlMs = 14 * 86_400_000, via?: string): string {
  const body = b64u(Buffer.from(JSON.stringify({ u: userId, e: Date.now() + ttlMs, i: Date.now(), ...(via ? { a: via } : {}) })));
  return `${body}.${createHmac("sha256", secret).update(body).digest("base64url")}`;
}
function readClaims(secret: string, cookie: string | undefined): { u: string; a?: string; i: number; e: number } | null {
  if (!cookie) return null;
  // exactly the signed body and its MAC: an added part would make another cookie for the same session
  const parts = cookie.split(".");
  if (parts.length !== 2) return null;
  const [body, mac] = parts as [string, string];
  if (!body || !mac) return null;
  // compared as bytes: timingSafeEqual throws on two strings of equal length whose byte lengths differ
  const expected = Buffer.from(createHmac("sha256", secret).update(body).digest("base64url"));
  const given = Buffer.from(mac);
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  try {
    const { u, e, a, i } = JSON.parse(Buffer.from(body, "base64url").toString()) as { u: string; e: number; a?: string; i?: number };
    // a cookie from before the issue time was added counts as issued at 0, so a reset ends it too
    return typeof u === "string" && typeof e === "number" && e > Date.now() ? { u, e, i: typeof i === "number" ? i : 0, ...(typeof a === "string" ? { a } : {}) } : null;
  } catch {
    return null;
  }
}
export const readSession = (secret: string, cookie: string | undefined): string | null => readClaims(secret, cookie)?.u ?? null;
/** The `via` of a valid session, or null. */
export const readSessionVia = (secret: string, cookie: string | undefined): string | null => readClaims(secret, cookie)?.a ?? null;

// ---- Stripe, over its REST API; no SDK ----
const form = (o: Record<string, string>) => new URLSearchParams(o).toString();
export async function stripeRequest(s: StripeOptions, path: string, body: Record<string, string>): Promise<Record<string, unknown>> {
  const f = s.fetch ?? fetch;
  const res = await f(`https://api.stripe.com/v1/${path}`, { method: "POST", headers: { authorization: `Bearer ${s.secretKey}`, "content-type": "application/x-www-form-urlencoded" }, body: form(body), signal: AbortSignal.timeout(15_000) });
  const json = (await res.json()) as Record<string, unknown>;
  if (!res.ok) throw new Error(`stripe ${path}: ${(json.error as { message?: string })?.message ?? res.status}`);
  return json;
}
/** Stripe-Signature: t=<unix>,v1=<hmac>; the mac is over `${t}.${rawBody}` with the endpoint secret. */
export function verifyStripeSignature(header: string | undefined, rawBody: string, secret: string, now = Date.now(), toleranceMs = 5 * 60_000): boolean {
  if (!header) return false;
  const parts = Object.fromEntries(header.split(",").map((kv) => kv.split("=") as [string, string]));
  const t = Number(parts.t);
  if (!Number.isFinite(t) || Math.abs(now - t * 1000) > toleranceMs) return false;
  const expected = Buffer.from(createHmac("sha256", secret).update(`${parts.t}.${rawBody}`).digest("hex"));
  return header
    .split(",")
    .filter((kv) => kv.startsWith("v1="))
    .some((kv) => {
      const sig = Buffer.from(kv.slice(3));
      return sig.length === expected.length && timingSafeEqual(sig, expected);
    });
}

export interface RunningPortal {
  url: string;
  close(): Promise<void>;
}

const TENANT_ID = /^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/;
// no whitespace and no character that opens a tag or closes a quoted attribute; an apostrophe is a valid character of an address
const EMAIL = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;
// An address is at most 254 characters. The length is checked first, so the time that the pattern takes has a bound.
const isEmail = (v: string) => v.length <= 254 && EMAIL.test(v);
const ENFORCED = "Your organisation signs in through its identity provider. Use Sign in with single sign-on";
const RESERVED = new Set(["default", "admin", "api", "www", "log", "checkpoints", "app", "portal", "stripe", "health", "t"]);

const LOGO_URL = "https://agent-custody.dev/apple-touch-icon.png";
const escapeHtml = (v: string) => v.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export interface MailContent {
  heading: string;
  /** the line that an inbox shows beside the subject */
  preheader?: string;
  paragraphs: string[];
  /** a block that keeps its line breaks and uses a fixed-width font */
  code?: string;
  /** the one action of the message */
  button?: { label: string; url: string };
  footer?: (string | { label: string; url: string })[];
}

/** Builds the HTML part and the plain-text part of one message from the same fields. Every value in the HTML is escaped, and only an http or https URL becomes a link. */
export function renderMail(c: MailContent): { html: string; text: string } {
  const link = (url: string) => (/^https?:\/\//i.test(url) ? escapeHtml(url) : null);
  const button = c.button && link(c.button.url) ? c.button : undefined;
  const footer = (c.footer ?? []).filter((f) => typeof f === "string" || link(f.url));
  const text = [
    c.heading, "",
    ...c.paragraphs.flatMap((p) => [p, ""]),
    ...(c.code ? [c.code, ""] : []),
    ...(button ? [`${button.label}:`, button.url, ""] : []),
    ...footer.map((f) => (typeof f === "string" ? f : `${f.label}: ${f.url}`)),
    "agent-custody",
  ].join("\n");
  const font = `-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif`;
  const p = (v: string, style: string, cls = "ink") => `<p class="${cls}" style="margin:0 0 16px;font:15px/1.55 ${font};${style}">${escapeHtml(v)}</p>`;
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark"><title>${escapeHtml(c.heading)}</title>
<style>@media (prefers-color-scheme: dark) { .bg { background: #0c0a09 !important; } .card { background: #1c1917 !important; border-color: #292524 !important; } .ink { color: #fafaf9 !important; } .mute { color: #a8a29e !important; } .code { background: #0c0a09 !important; border-color: #292524 !important; color: #fafaf9 !important; } .btn { background: #f59e0b !important; } .btn a { color: #1c1917 !important; } .lnk { color: #f59e0b !important; } }</style></head>
<body class="bg" style="margin:0;padding:0;background:#fafaf9">
${c.preheader ? `<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;mso-hide:all">${escapeHtml(c.preheader)}</div>` : ""}
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="bg" style="background:#fafaf9"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="card" style="max-width:560px;background:#ffffff;border:1px solid #e7e5e4;border-radius:8px">
<tr><td style="padding:24px 28px 4px"><table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td style="padding-right:10px"><img src="${LOGO_URL}" width="32" height="32" alt="logo" style="display:block;border:0;border-radius:6px"></td><td class="ink" style="font:700 17px/1 ${font};letter-spacing:.02em;color:#1c1917">agent-custody</td></tr></table></td></tr>
<tr><td style="padding:20px 28px 8px"><h1 class="ink" style="margin:0 0 16px;font:700 22px/1.3 ${font};color:#1c1917">${escapeHtml(c.heading)}</h1>
${c.paragraphs.map((v) => p(v, "color:#1c1917")).join("\n")}
${c.code ? `<pre class="code ink" style="margin:0 0 16px;padding:12px;background:#fafaf9;border:1px solid #e7e5e4;border-radius:6px;font:12px/1.5 ui-monospace,Menlo,Consolas,monospace;color:#1c1917;white-space:pre-wrap;word-break:break-word">${escapeHtml(c.code)}</pre>` : ""}
${button ? `<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 16px"><tr><td class="btn" bgcolor="#b45309" style="background:#b45309;border-radius:6px"><a href="${link(button.url)}" style="display:inline-block;padding:12px 24px;font:600 15px/1 ${font};color:#ffffff;text-decoration:none">${escapeHtml(button.label)}</a></td></tr></table>
${p("The button does not work? Copy this link into your browser:", "font-size:13px;margin-bottom:4px;color:#57534e", "mute")}<p class="mute" style="margin:0 0 16px;font:13px/1.5 ${font};word-break:break-all"><a href="${link(button.url)}" class="lnk" style="color:#b45309">${escapeHtml(button.url)}</a></p>` : ""}
</td></tr>
<tr><td style="padding:8px 28px 24px;border-top:1px solid #e7e5e4">
${footer.map((f) => (typeof f === "string" ? `<p class="mute" style="margin:12px 0 0;font:13px/1.5 ${font};color:#57534e">${escapeHtml(f)}</p>` : `<p class="mute" style="margin:12px 0 0;font:13px/1.5 ${font};color:#57534e"><a href="${link(f.url)}" class="lnk" style="color:#b45309">${escapeHtml(f.label)}</a></p>`)).join("\n")}
</td></tr></table></td></tr></table></body></html>`;
  return { html, text };
}

/** One message through the provider. Best effort: a refusal or a failure is reported through `log`, never thrown. Returns whether it was accepted. */
export async function deliverMail(mail: MailOptions, m: { to: string; subject: string; text: string; html?: string; headers?: Record<string, string> }, log: (message: string) => void = console.error): Promise<boolean> {
  const f = mail.fetch ?? fetch;
  try {
    const body = { from: mail.from, to: [m.to], subject: m.subject, text: m.text, ...(m.html ? { html: m.html } : {}), ...(mail.replyTo ? { reply_to: mail.replyTo } : {}), ...(m.headers ? { headers: m.headers } : {}) };
    const r = await f(mail.url ?? "https://api.resend.com/emails", { method: "POST", headers: { authorization: `Bearer ${mail.apiKey}`, "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(10_000) });
    if (r.ok) return true;
    log(`agent-custody portal: mail to ${m.to} refused: ${r.status} ${(await r.text()).slice(0, 200)}`);
  } catch (e) {
    log(`agent-custody portal: mail to ${m.to} failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  return false;
}

const UNSUBSCRIBE_TTL_MS = 365 * 86_400_000;

/**
 * The founder's note, sent about an hour after a registration by `sendFollowUps`, once. Written to get the first
 * receipt appended: it asks which stack they are on, offers to do the integration, and says to start in observe mode.
 * The signer is a setting; the default is the team.
 */
export function founderNote(o: { name: string; tenant: string; company: string | null; portalUrl: string; unsubscribeUrl: string; signer?: string; signerRole?: string }): { subject: string; text: string; html: string; headers: Record<string, string> } {
  const first = o.name.trim().split(/\s+/)[0] || o.name;
  const subject = "Welcome to agent-custody, and one question";
  // A named signer writes as one person; the default team signature writes as "we".
  const [I, We, me, intro] = o.signer ? ["I", "I", "me", `I am ${o.signer}${o.signerRole ? `, the ${o.signerRole.toLowerCase()}` : ""}; you will get me, not a queue.`] : ["we", "We", "us", "You are writing to a person, not to a queue."];
  const mail = renderMail({
    heading: "One question about your agents",
    preheader: `Which stack are your agents on? ${We} send the exact config.`,
    paragraphs: [
      `Hi ${first},`,
      `Thanks for registering ${o.tenant} on agent-custody. ${intro}`,
      `One question so that ${I} can help rather than guess: which stack are your agents on, and what do they touch? Claude Code, the OpenAI Agents SDK, LangChain, OpenClaw, DeepSeek Harness, Hermes, plain Python, or an MCP host. If you tell ${me}, ${I} send the exact config for it. If it is quicker, ${I} do the integration with you on a call: twenty minutes gets a first receipt into your log and verified in the browser.`,
      'Two things to know from the start. Run it in observe mode first, "mode": "observe" in the config: nothing is blocked, and each receipt records what the policy would have denied, so you tune the policy against real traffic before you turn it on. And the log only receives a hash per receipt; the receipts stay on your machines.',
      `You are on the free plan: ten thousand appends a month, no card. If you hit that limit, tell ${me} and ${I} move you up while we talk.`,
      `What are you building${o.company ? ` at ${o.company}` : ""}? ${We} would like to know what you want the receipts to prove, and to whom. Reply to this email.`,
      `${o.signer ?? "The agent-custody team"}${o.signerRole ? `, ${o.signerRole}` : ""}`,
    ],
    button: { label: "Open the setup sheet", url: o.portalUrl },
    footer: ["You get this one note because you registered a tenant on agent-custody. We send no other automatic messages about getting started.", { label: "Do not send me these messages", url: o.unsubscribeUrl }],
  });
  return { subject, ...mail, headers: { "List-Unsubscribe": `<${o.unsubscribeUrl}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" } };
}

/**
 * Sends the founder's note to every account registered between an hour and a week ago that has not had it, and
 * marks each one. Accounts on the operator's own mail domains and accounts that opted out are skipped without a message.
 * `secret` is the portal's secret: it signs the opt-out link. Idempotent: run it hourly.
 */
export async function sendFollowUps(store: PortalStore, mail: MailOptions, o: { portalUrl: string; secret: string; signer?: string; signerRole?: string; now?: Date; minAgeMs?: number; maxAgeMs?: number; dryRun?: boolean; log?: (message: string) => void }): Promise<{ sent: string[]; skipped: string[]; failed: string[] }> {
  const log = o.log ?? console.error;
  const now = o.now ?? new Date();
  const own = new Set([mail.from, mail.notify ?? ""].map((a) => a.replace(/^.*<|>.*$/g, "").split("@")[1]?.toLowerCase()).filter(Boolean));
  const sent: string[] = [];
  const skipped: string[] = [];
  const failed: string[] = [];
  const portalUrl = o.portalUrl.replace(/\/?$/, "/");
  for (const u of await store.pendingFollowUps({ now, minAgeMs: o.minAgeMs ?? 3_600_000, maxAgeMs: o.maxAgeMs ?? 7 * 86_400_000 })) {
    if (own.has(u.email.split("@")[1]?.toLowerCase() ?? "")) {
      if (!o.dryRun) await store.markFollowedUp(u.id, now);
      skipped.push(u.email);
      continue;
    }
    const unsubscribeUrl = `${portalUrl}unsubscribe?token=${signSession(o.secret, `unsub:${u.id}`, UNSUBSCRIBE_TTL_MS)}`;
    const note = founderNote({ name: u.name, tenant: u.tenantId, company: u.company, portalUrl, unsubscribeUrl, ...(o.signer ? { signer: o.signer } : {}), ...(o.signerRole ? { signerRole: o.signerRole } : {}) });
    if (o.dryRun) { sent.push(u.email); continue; }
    if (await deliverMail(mail, { to: u.email, ...note }, log)) {
      await store.markFollowedUp(u.id, now);
      sent.push(u.email);
      log(`agent-custody portal: founder's note sent to ${u.email} for tenant ${u.tenantId}`);
    } else {
      failed.push(u.email); // left pending; the next run tries again
    }
  }
  return { sent, skipped, failed };
}

export function portalHandler(o: PortalOptions): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const store = new PortalStore(o.client, o.prefix);
  if (o.registry && !o.portalUrl) throw new Error("the agent registry needs portalUrl: it names the registry in every passport");
  const passportSeconds = o.registry?.passportSeconds ?? DEFAULT_PASSPORT_SECONDS;
  if (!Number.isInteger(passportSeconds) || passportSeconds < 60 || passportSeconds > MAX_PASSPORT_SECONDS) throw new Error(`a passport lives from 60 to ${MAX_PASSPORT_SECONDS} seconds; got ${passportSeconds}`);
  const agents = o.registry ? new RegistryStore(o.client, (o.portalUrl ?? "http://localhost/").replace(/\/?$/, "/"), o.prefix) : null;
  const recheckSeconds = o.registry?.erc8004RecheckSeconds ?? 3600;
  if (!Number.isInteger(recheckSeconds) || recheckSeconds < 60 || recheckSeconds > 86_400) throw new Error(`an ERC-8004 link is rechecked every 60 to 86400 seconds; got ${recheckSeconds}`);
  const resolver = o.registry?.erc8004;
  // the trust list decides which links a passport or an entry shows as good: a resolver without one is refused
  if (resolver && !Array.isArray(resolver.registries)) throw new Error("the ERC-8004 resolver names no trusted Identity Registry contracts (registries); make it with createErc8004Resolver");
  const trusted = resolver?.registries ?? [];
  const entryOf = (e: AgentEntry) => publicEntry(e, Date.now(), trusted);
  const checker = resolver ? (link: Parameters<Erc8004Resolver["check"]>[0], didKey: string) => resolver.check(link, didKey) : undefined;
  // a stale link is checked again at most once a minute per agent, so anonymous passport requests cannot drive the chain
  const lastRecheck = new Map<string, number>();
  const passportFor = async (entry: AgentEntry) => {
    let e = entry;
    if (resolver && agents && e.erc8004 && !freshErc8004(e, recheckSeconds) && Date.now() - (lastRecheck.get(e.id) ?? 0) >= 60_000) {
      lastRecheck.set(e.id, Date.now());
      if (lastRecheck.size > 10_000) lastRecheck.delete(lastRecheck.keys().next().value!);
      const checked = { agent: e.agent, link: { agentRegistry: e.erc8004.agentRegistry, agentId: e.erc8004.agentId } };
      // the result is stored with the time the check started, so it never replaces the result of a later check
      const started = Date.now();
      e = (await agents.recordErc8004(e.id, checked, await resolver.check(checked.link, checked.agent, new Date(started)), started)) ?? e;
    }
    // a link to a contract that the operator does not trust stays out, whenever it was checked
    const link = freshErc8004(e, recheckSeconds);
    const passport = await issuePassport(o.registry!.signer, portalBase, e, passportSeconds, Date.now(), link && trusted.includes(link.agentRegistry) ? link : null);
    // the owner and the agent are read again from the database after the last wait, so an owner disabled or an agent
    // revoked while the link was checked or the passport was signed gets no passport
    const [enabled, after] = await Promise.all([o.tenancy.enabled(e.owner), agents!.get(e.id)]);
    if (!enabled) throw new OwnerDisabled("the agent's owner is disabled; the registry issues it no passport");
    if (!after || agentStatus(after) !== "active" || after.agent !== e.agent) throw new RegistryConflict("the agent changed while its passport was signed; ask again");
    return passport;
  };
  // A disabled tenant's agents are out of the registry. The tenant is read from the tenancy's cache, so an operator's
  // disable reaches every instance within ten seconds; a tenant that cannot be found counts as disabled.
  const publishedStatus = async (e: AgentEntry): Promise<PublishedStatus> => {
    const t = await o.tenancy.tenant(e.owner);
    return !t || t.disabledAt ? "disabled" : agentStatus(e);
  };
  const heads: CheckpointStore = postgresCheckpoints(o.client);
  const log = o.log ?? ((m) => console.error(m));
  const loginFailures = new RateLimiter({ perSecond: 1 / 30, burst: 8 });
  const registrations = new RateLimiter({ perSecond: 1 / 600, burst: 5 });
  // per account, whatever the address
  const mfaFailures = new RateLimiter({ perSecond: 1 / 120, burst: 5 });
  const resetsByClient = new RateLimiter({ perSecond: 1 / 600, burst: 5 });
  const resetsByEmail = new RateLimiter({ perSecond: 1 / 900, burst: 3 });
  // the mail that a signed-in account sends, invites and verification links: per account, and per address that gets it
  const mailsBy = new RateLimiter({ perSecond: 1 / 60, burst: 20 });
  const mailsTo = new RateLimiter({ perSecond: 1 / 600, burst: 3 });
  // the registry's public reads need no session; per address, so one client cannot walk every entry at once
  const registryReads = new RateLimiter({ perSecond: 1 / 2, burst: 120 });
  const base = o.publicUrl.endsWith("/") ? o.publicUrl : `${o.publicUrl}/`;
  const cookieName = "custody_session";

  const sheet = (tenant: string, logId: string) => welcomeSheet({ tenant, logId, publicUrl: base, ...(o.checkpointsUrl ? { checkpointsUrl: o.checkpointsUrl } : {}), ...(o.keyid ? { keyid: o.keyid } : {}) });
  const portalBase = (o.portalUrl ?? "http://localhost/").replace(/\/?$/, "/");
  // Mail is best effort and off the request path: a provider outage is logged, never a failed registration.
  const send = async (m: { to: string; subject: string; text: string; html: string }) => (o.mail ? deliverMail(o.mail, m, log) : false);
  /** The verification link: a signed, single-purpose token good for a day. Until it is used, a provider sign-in for this address will not link to the account. */
  const verificationMail = (u: PortalUser) => {
    const subject = "Verify your email address for agent-custody";
    return { to: u.email, subject, ...renderMail({
      heading: "Confirm your email address",
      preheader: "Confirm this address for your agent-custody account. The link is good for 24 hours.",
      paragraphs: ["Hello,", "Confirm this address for your agent-custody account. The link is good for 24 hours."],
      button: { label: "Confirm email address", url: `${portalBase}verify-email?token=${signSession(o.secret, `verify:${u.id}`, 86_400_000)}` },
      footer: ["If you did not create an account, ignore this email. Nothing that works without this step was created in your name."],
    }) };
  };

  const resetMail = (to: string, token: string) => ({ to, subject: "Reset your agent-custody password", ...renderMail({
    heading: "Reset your password",
    preheader: "The link works one time, for one hour.",
    paragraphs: ["Hello,", "Someone asked to reset the password of your agent-custody account. Use the button below to set a new password. The link works one time, for one hour."],
    button: { label: "Set a new password", url: `${portalBase}reset-password?token=${token}` },
    footer: ["If you did not ask for this, ignore this email. Your password stays the same."],
  }) });

  const welcomeMail = (to: string, name: string, tenant: string, logId: string) => send({ to, subject: `Your agent-custody log "${tenant}" is ready`, ...renderMail({
    heading: `Your log "${tenant}" is ready`,
    preheader: "Your tenant is live on the hosted log. The setup sheet is below.",
    paragraphs: [
      `Hello ${name},`,
      `Your tenant "${tenant}" is live on the hosted log. Your API key was shown once when you registered and is not in this email. If it is gone, create another under API keys in the dashboard.`,
      "The setup sheet is below. It is also under Setup in the dashboard.",
    ],
    code: sheet(tenant, logId),
    button: { label: "Open the dashboard", url: portalBase },
    footer: ["Getting started: https://agent-custody.dev/guide/getting-started", "Questions? Reply to this email."],
  }) });
  /** Sent when the account proves its address with the link or a provider. Before that the mail would carry the registrant's words to an address that may not be theirs. */
  const welcomeVerified = async (u: PortalUser) => {
    const tenant = await store.tenantOf(u.id);
    const t = tenant ? await o.tenancy.tenant(tenant) : null;
    if (t) await welcomeMail(u.email, (await store.profile(u.id)).name ?? u.email, t.id, t.logId);
  };
  const removedMail = (to: string, removed: string[]) => ({ to, subject: "Your agent-custody password was reset", ...renderMail({
    heading: "Your password was reset",
    preheader: "The reset also removed what was set up before this address was confirmed.",
    paragraphs: ["Hello,", `The password of your agent-custody account was reset with a link sent to this address. Nobody had confirmed the address before, so the reset also removed what somebody else could have set up: ${removed.join(", and ")}.`, "If you set these up yourself, sign in and set them up again."],
    button: { label: "Open the dashboard", url: portalBase },
    footer: ["Questions? Reply to this email."],
  }) });
  const notifyMail = (p: Profile & { email: string; tenant: string }) => o.mail?.notify ? send({ to: o.mail.notify, subject: `New registration: ${p.company} (${p.tenant})`, ...renderMail({
    heading: `New registration: ${p.company}`,
    paragraphs: [`${p.name}${p.role ? `, ${p.role}` : ""} at ${p.company} registered tenant "${p.tenant}".`, "The Registrations section of the admin page has the same, with their usage."],
    code: [`email     ${p.email}`, `phone     ${p.phone ?? "-"}`, `telegram  ${p.telegram ? `@${p.telegram}` : "-"}`].join("\n"),
  }) }) : Promise.resolve(false);
  const exportCommand = (tenant: string) => `npx @agent-custody/receipts log-export --log-url ${base} --tenant ${tenant} --token-env AGENT_CUSTODY_LOG_TOKEN --out custody-export/`;
  // The welcome sheet as data: what the page renders as numbered steps, at registration and again under Setup.
  const setupFor = (tenant: string, logId: string) => {
    const url = `${base}t/${tenant}/`;
    return {
      log: url,
      logId,
      checkpoints: o.checkpointsUrl ? `${o.checkpointsUrl.replace(/\/?$/, "/")}${tenant}/latest.json` : null,
      keys: `${base}.well-known/agent-custody-log.json`,
      keyid: o.keyid ?? null,
      env: "export AGENT_CUSTODY_LOG_TOKEN=<the key shown at registration>",
      config: `"log": { "url": "${url}", "tokenEnv": "AGENT_CUSTODY_LOG_TOKEN", "hashOnly": true }`,
      verify: `npx @agent-custody/receipts verify receipts/<id>.json --issuer-key <your gateway.pub> --principal-key <your principal.pub> --log-url ${url} --log-id ${logId}`,
      audit: `npx @agent-custody/receipts audit --older receipts/<earlier>.json --newer receipts/<later>.json --log-url ${url} --log-id ${logId}`,
      export: exportCommand(tenant),
    };
  };

  const keyList = async (tenantId: string) => (await o.tenancy.listTokens(tenantId)).map((k) => ({ label: k.label, hash: k.tokenHash.slice(0, 12), createdAt: k.createdAt, revokedAt: k.revokedAt, lastUsedAt: k.lastUsedAt }));

  return async (req, res) => {
    // a request target that is not a path is answered here: the lines before the try below must not throw
    const url = URL.canParse(req.url ?? "/", "http://localhost") ? new URL(req.url ?? "/", "http://localhost") : null; // URL.parse needs Node 22.1
    if (!url) {
      res.writeHead(400, { "content-type": "application/json", "cache-control": "no-store" });
      return void res.end(JSON.stringify({ error: "the request target is not a path" }));
    }
    const addr = addressKey(clientAddress(req, o.trustProxy));
    const json = (status: number, body: unknown, headers: Record<string, string | string[]> = {}) => {
      res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...headers });
      res.end(JSON.stringify(body));
    };
    const page = (status: number, title: string, body: string, headers: Record<string, string | string[]> = {}) => {
      res.writeHead(status, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'", ...headers });
      res.end(resultPage(title, `<p>${body}</p>`));
    };
    const esc = escapeHtml;
    const setCookie = (value: string | null) => `${cookieName}=${value ?? ""}; Path=/; HttpOnly; SameSite=Strict${o.trustProxy ? "; Secure" : ""}; Max-Age=${value ? 14 * 86_400 : 0}`;
    // the state between the first step and the code; never a session
    const mfaCookie = (id: string | null) => `custody_mfa=${id ? signSession(o.secret, `mfa:${id}`, 300_000) : ""}; Path=/api/login; HttpOnly; SameSite=Strict${o.trustProxy ? "; Secure" : ""}; Max-Age=${id ? 300 : 0}`;
    const cookies = Object.fromEntries((req.headers.cookie ?? "").split(";").map((c) => c.trim().split("=") as [string, string]).filter(([k]) => k));
    const claims = readClaims(o.secret, cookies[cookieName]);
    const userId = claims?.u ?? null;
    const via = claims?.a ?? null;
    // a password reset or change, an MFA change, and a removal from the tenant end every session and MFA cookie signed before it
    const fresh = (u: PortalUser | null, c: { i: number } | null) => (u && c && c.i >= (u.sessionsAfter ?? 0) ? u : null);
    // the account of a valid session cookie that was not signed out
    const sessionUser = async () => (claims ? fresh(await store.user(claims.u, cookies[cookieName]), claims) : null);
    // A page, not a redirect: the session cookie is SameSite=Strict, and a redirect that started at the provider
    // would not carry it. The page's own navigation to / does.
    const signedInPage = (who: string, next: string, setCookies: string[], lead: string) => {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "set-cookie": setCookies, "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'" });
      res.end(resultPage("Signed in", `<p>${lead} ${esc(who)}. <a href="${next}">Continue</a>.</p>`, `<meta http-equiv="refresh" content="0;url=${next}">`));
    };
    const enforcedFor = async (id: string) => {
      const t = await store.tenantOf(id);
      return t && (await store.ssoOf(t))?.enforced;
    };
    const rawBody = async (): Promise<string> => {
      let text = "";
      for await (const chunk of req) {
        text += chunk;
        if (text.length > 65_536) throw new ClientError(413, "body too large");
      }
      return text;
    };
    const jsonBody = async (): Promise<Record<string, unknown>> => {
      if (!(req.headers["content-type"] ?? "").startsWith("application/json")) throw new ClientError(400, "expected a JSON body");
      const t = await rawBody();
      if (!t) return {};
      let b: unknown;
      try {
        b = JSON.parse(t);
      } catch {
        throw new ClientError(400, "the body is not valid JSON");
      }
      if (!b || typeof b !== "object" || Array.isArray(b)) throw new ClientError(400, "the body is not a JSON object");
      return b as Record<string, unknown>;
    };

    try {
      if (req.method === "GET" && url.pathname === "/health") return json(200, { ok: true, stripe: !!o.stripe });
      if (req.method === "GET" && url.pathname === "/favicon.svg") { res.writeHead(200, { "content-type": "image/svg+xml", "cache-control": "public, max-age=86400" }); return void res.end(FAVICON); }
      // ---- the agent registry's public side: its keys, each agent's entry, and passports, for anyone ----
      if (o.registry && agents && req.method === "GET" && url.pathname === REGISTRY_DOCUMENT_PATH) return json(200, await registryDocument(o.registry.signer, portalBase, passportSeconds, resolver?.chains ?? []));
      const agentPath = /^\/registry\/agents\/([^/]+)(\/passport)?$/.exec(url.pathname);
      if (o.registry && agents && req.method === "GET" && (url.pathname === "/registry/agents" || agentPath) && !registryReads.take(`registry:${addr}`)) {
        return json(429, { error: "too many registry reads from this address; slow down" }, { "retry-after": "2" });
      }
      if (o.registry && agents && req.method === "GET" && url.pathname === "/registry/agents") {
        const q = (k: string) => url.searchParams.get(k) ?? undefined;
        const limit = q("limit");
        if (limit !== undefined && !(/^[1-9][0-9]{0,2}$/.test(limit) && Number(limit) <= 100)) return json(400, { error: "limit is 1 to 100" });
        try {
          // read uncached, so that a page holds no agent of a disabled tenant and still has `limit` entries when there are as many
          const owners = (await o.tenancy.listTenants()).filter((t) => !t.disabledAt).map((t) => t.id);
          const page = await agents.search({ ...(q("capability") !== undefined ? { capability: q("capability")! } : {}), ...(q("owner") !== undefined ? { owner: q("owner")! } : {}), owners, ...(q("after") !== undefined ? { after: q("after")! } : {}), ...(limit !== undefined ? { limit: Number(limit) } : {}) });
          // a search finds agents; it is not a directory of contacts, nor of each agent's history, which each agent's own entry carries
          return json(200, { registry: portalBase, agents: page.agents.map((e) => { const { contact: _contact, history: _history, ...listed } = entryOf(e); return listed; }), next: page.next });
        } catch (e) {
          if (e instanceof RegistryInputError) return json(400, { error: e.message });
          throw e;
        }
      }
      if (o.registry && agents && req.method === "GET" && agentPath) {
        const entry = await agents.get(agentPath[1]!);
        if (!entry) return json(404, { error: "no agent with this id is registered" });
        const status = await publishedStatus(entry);
        if (!agentPath[2]) return json(200, status === "active" ? entryOf(entry) : closedEntry(entry, status));
        if (status === "disabled") return json(410, { error: "the agent's owner is disabled; the registry issues it no passport", status });
        if (status !== "active") return json(410, { error: `the agent is ${status}; the registry issues it no passport`, status });
        try {
          return json(200, await passportFor(entry));
        } catch (e) {
          if (e instanceof OwnerDisabled) return json(410, { error: e.message, status: "disabled" });
          if (e instanceof RegistryInputError) return json(e instanceof RegistryConflict ? 409 : 400, { error: e.message });
          throw e;
        }
      }
      if (req.method === "GET" && url.pathname === "/") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY", "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'" });
        const providers = JSON.stringify((["github", "google"] as const).filter((p) => !!o.oauth?.[p]));
        return void res.end(PORTAL_PAGE.replace("__LOG_BASE__", base.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!)).replace("__PROVIDERS__", providers).replace("__MAIL__", String(!!o.mail)).replace("__PLANS__", PLANS_JSON));
      }

      // ---- Stripe's webhook: the only caller that is not a browser with a session ----
      if (req.method === "POST" && url.pathname === "/stripe/webhook") {
        if (!o.stripe) return json(503, { error: "billing is not configured" });
        const raw = await rawBody();
        if (!verifyStripeSignature(req.headers["stripe-signature"] as string | undefined, raw, o.stripe.webhookSecret)) return json(400, { error: "bad signature" });
        const event = JSON.parse(raw) as { id?: unknown; created?: unknown; type: string; data: { object: Record<string, unknown> } };
        if (typeof event.id !== "string" || !event.id || typeof event.created !== "number") return json(400, { error: "an event needs an id and a created time" });
        // Stripe delivers at least once and in no set order: a repeat is ignored by its id, and an event older than the
        // one that set the stored state is ignored by its created time, so neither moves the plan back (issue #105)
        if (await store.stripeEventSeen(event.id)) return json(200, { received: true, duplicate: true });
        const obj = event.data.object;
        // A checkout's events name the tenant as the client reference. A subscription's events carry the subscription
        // id that the billing record holds, or, when they arrive before the checkout's, the tenant in the metadata that
        // the checkout gave the subscription. The metadata counts only while the tenant has no live subscription on record:
        // a live status is one that keeps the team plan.
        const live = (status: string | undefined) => status === "active" || status === "trialing" || status === "past_due";
        const checkout = ["checkout.session.completed", "checkout.session.async_payment_succeeded", "checkout.session.async_payment_failed"].includes(event.type);
        const subscription = event.type === "customer.subscription.deleted" || event.type === "customer.subscription.updated";
        const known = async (id: unknown) => (typeof id === "string" && id && (await o.tenancy.tenant(id)) ? id : null);
        const early = async (id: unknown) => { const t = await known(id); const b = t ? await store.billing(t) : null; return t && (!b?.subscriptionId || !live(b.status)) ? t : null; };
        const tenant = checkout ? await known(obj.client_reference_id) : subscription ? ((await store.tenantBySubscription(String(obj.id ?? ""))) ?? (await early((obj.metadata as Record<string, unknown> | undefined)?.tenant))) : null;
        const prior = tenant ? await store.billing(tenant) : null;
        const customerId = obj.customer ? String(obj.customer) : null;
        // a checkout for a subscription that is already canceled is older than the cancellation, in the same second too
        const canceled = checkout && prior?.status === "canceled" && prior.subscriptionId != null && prior.subscriptionId === String(obj.subscription ?? "");
        if (tenant && prior?.eventCreated != null && (event.created < prior.eventCreated || canceled)) {
          log(`agent-custody portal: ignored ${event.type} ${event.id} for tenant ${tenant}: older than the stored billing state`);
        } else if (tenant && checkout) {
          // the plan moves only on a paid payment: a bank debit completes the checkout unpaid, and pays or fails later
          const paid = obj.payment_status === "paid";
          await store.setBilling(tenant, { customerId, subscriptionId: obj.subscription ? String(obj.subscription) : null, status: paid ? "active" : event.type === "checkout.session.async_payment_failed" ? "payment_failed" : "incomplete", eventCreated: event.created });
          // a checkout raises the free plan only, so a plan that the operator set higher stays; checked under the tenant's lock
          if (paid) await o.tenancy.setPlan(tenant, "team", "stripe:checkout", (current) => {
            log(current === "free" ? `agent-custody portal: tenant ${tenant} moved to team by checkout ${String(obj.id ?? "")}` : `agent-custody portal: checkout ${String(obj.id ?? "")} left tenant ${tenant} on ${current}: a checkout raises only the free plan`);
            return current === "free";
          });
        } else if (tenant) {
          const status = event.type === "customer.subscription.deleted" ? "canceled" : String(obj.status ?? "unknown");
          await store.setBilling(tenant, { customerId, subscriptionId: String(obj.id), status, eventCreated: event.created });
          const plan: Plan = live(status) ? "team" : "free";
          // a webhook moves a tenant between free and team only, and never undoes the operator's last change of the plan
          await o.tenancy.setPlan(tenant, plan, `stripe:${event.type}`, (current, lastBy) => {
            if (current === plan || (current !== "free" && current !== "team")) return false;
            if (!lastBy || lastBy.startsWith("stripe:")) return true;
            log(`agent-custody portal: ${event.type} ${event.id} left tenant ${tenant} on ${current}: an operator set the plan last (${lastBy})`);
            return false;
          });
        }
        await store.noteStripeEvent(event.id);
        return json(200, { received: true });
      }

      // ---- registration and login ----
      // The tenant and its first key, from the profile and tenant id given: the second step of registration, or the
      // whole of it when a script sends everything at once.
      type Refusal = { status: number; body: Record<string, unknown> };
      // What the tenant setup needs, checked before anything is created: a mistyped form leaves nothing behind.
      const parseOnboarding = async (b: Record<string, unknown>): Promise<Refusal | { tenant: string; profile: Profile }> => {
        const tenant = String(b.tenant ?? "").trim().toLowerCase();
        if (!TENANT_ID.test(tenant) || RESERVED.has(tenant)) return { status: 400, body: { error: "the tenant id is the name in your log's URL: three to forty lowercase letters, digits, or hyphens, and not a reserved word" } };
        const text = (k: string, max: number) => String(b[k] ?? "").trim().slice(0, max);
        const profile: Profile = { name: text("name", 120), company: text("company", 160), role: text("role", 120) || null, phone: text("phone", 40) || null, telegram: text("telegram", 40).replace(/^@/, "") || null };
        if (!profile.name) return { status: 400, body: { error: "your name is needed, so we know who to write to" } };
        if (!profile.company) return { status: 400, body: { error: "the company or organisation the tenant is for is needed" } };
        if ([profile.name, profile.company].some((v) => BREAK.test(v) || WEB_ADDRESS.test(v))) return { status: 400, body: { error: "a name or a company is one line of text, without a web address" } };
        if (BARE_DOMAIN.test(profile.name)) return { status: 400, body: { error: "your name reads as a web address; put a space after the full stop" } };
        if (profile.telegram && !/^[A-Za-z0-9_]{5,32}$/.test(profile.telegram)) return { status: 400, body: { error: "a Telegram username is five to thirty-two letters, digits, or underscores, with or without the @" } };
        if (profile.phone && !/^[+0-9 ()./-]{6,40}$/.test(profile.phone)) return { status: 400, body: { error: "a phone number is digits, with an optional + and spaces" } };
        if (await o.tenancy.tenant(tenant)) return { status: 409, body: { error: "that tenant id is taken" } };
        return { tenant, profile };
      };
      const onboard = async (user: PortalUser, parsed: { tenant: string; profile: Profile }): Promise<Refusal> => {
        const { tenant, profile } = parsed;
        if (await store.tenantOf(user.id)) return { status: 409, body: { error: "this account already has a tenant" } };
        // The insert decides whether the id is free. The check in parseOnboarding reads a cache, so it only saves work.
        const t = await o.tenancy.createTenant(tenant, tenant, `portal:${user.email}`);
        if (!t) return { status: 409, body: { error: "that tenant id is taken" } };
        await store.updateProfile(user.id, profile);
        await store.addMember(user.id, tenant);
        const minted = await o.tenancy.addToken(tenant, "first key", `portal:${user.email}`);
        log(`agent-custody portal: ${user.email} registered tenant ${tenant}`);
        if (user.emailVerifiedAt) void welcomeMail(user.email, profile.name!, t.id, t.logId);
        void notifyMail({ ...profile, email: user.email, tenant: t.id });
        return { status: 200, body: { tenant: t.id, logId: t.logId, plan: t.plan, token: minted.token, tokenHash: minted.tokenHash.slice(0, 12), welcome: sheet(t.id, t.logId), setup: setupFor(t.id, t.logId), exportCommand: exportCommand(t.id) } };
      };
      // `on` is the state the account must be in: true to sign in or turn MFA off, false to turn it on.
      // With MFA on, a recovery code works once in place of a code.
      const checkCode = async (id: string, code: unknown, on: boolean): Promise<Refusal | null> => {
        if (!mfaFailures.take(id)) return { status: 429, body: { error: "too many codes tried for this account; wait a few minutes" } };
        const m = await store.mfa(id);
        if (!m.secret || m.enabled !== on) return { status: 409, body: { error: on ? "MFA is not on for this account" : "start the MFA setup first" } };
        const given = String(code ?? "").trim();
        if (on && !/^[0-9]{6}$/.test(given)) return (await store.takeRecoveryCode(id, given)) ? null : { status: 401, body: { error: "that code is not valid, or was used already" } };
        const step = totpStep(Buffer.from(m.secret, "hex"), given);
        if (step === null || !(await store.takeMfaStep(id, step))) return { status: 401, body: { error: "that code is not valid, or was used already" } };
        if (!on) await store.enableMfa(id);
        return null;
      };
      if (req.method === "POST" && url.pathname === "/api/register") {
        const b = await jsonBody();
        const email = String(b.email ?? "").trim().toLowerCase();
        const password = String(b.password ?? "");
        if (!isEmail(email)) return json(400, { error: "a valid email address is needed" });
        if (password.length < 10) return json(400, { error: "the password needs at least ten characters" });
        const oneStep = "tenant" in b || "company" in b || "name" in b;
        let parsed: { tenant: string; profile: Profile } | null = null;
        if (oneStep) {
          const p = await parseOnboarding(b);
          if ("status" in p) return json(p.status, p.body);
          parsed = p;
        }
        // throttled once the request is well formed: a mistyped form costs nothing, five real registrations from one address, then one every ten minutes
        if (!registrations.take(`reg:${addr}`)) return json(429, { error: "too many registrations from this address; try again later" });
        let user: PortalUser;
        try {
          user = await store.createUser(email, password);
        } catch (e) {
          return json(409, { error: e instanceof Error ? e.message : String(e) });
        }
        const cookie = { "set-cookie": setCookie(signSession(o.secret, user.id)) };
        if (!parsed) { log(`agent-custody portal: ${email} created an account`); void send(verificationMail(user)); return json(200, { email, tenant: null, emailVerified: false }, cookie); }
        const r = await onboard(user, parsed);
        void send(verificationMail(user));
        return json(r.status, r.body, cookie);
      }
      // A GET changes nothing: a mail scanner opens the link before the person does. The opt-out is the POST, from the form below or from a mail provider's one-click request. The body of that request is not read.
      if ((req.method === "GET" || req.method === "POST") && url.pathname === "/unsubscribe") {
        const token = url.searchParams.get("token") ?? "";
        const who = readSession(o.secret, token);
        const userId = who?.startsWith("unsub:") ? who.slice("unsub:".length) : null;
        if (!userId || !(await store.user(userId))) return page(400, "Link not valid", "This link is not valid or has expired. Reply to the email and we stop the messages by hand.");
        if (req.method === "GET") {
          res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'" });
          return void res.end(resultPage("Stop these emails?", `<p>Press the button to stop the automatic messages about getting started that agent-custody sends to this account.</p><form method="post" action="/unsubscribe?token=${encodeURIComponent(token)}" style="margin-top:1.25rem"><button type="submit" style="font:inherit;font-weight:600;padding:.6rem 1.2rem;border:0;border-radius:8px;background:var(--accent);color:var(--panel);cursor:pointer">Stop these emails</button></form>`));
        }
        await store.optOutOfFollowUps(userId);
        return page(200, "You are unsubscribed", "You get no more automatic messages about getting started from agent-custody. Messages about your account, such as a sign-in or invite email, still arrive.");
      }
      if (req.method === "GET" && url.pathname === "/verify-email") {
        const who = readSession(o.secret, url.searchParams.get("token") ?? undefined);
        if (!who?.startsWith("verify:")) return page(400, "Link not valid", "This verification link is not valid or has expired. Sign in and ask for a new one from the account page.");
        const u = await store.user(who.slice("verify:".length));
        if (!u) return page(400, "Link not valid", "This verification link belongs to no account.");
        // Opening the link proves nothing: an attacker may have registered the address, and its owner may click the link. Only the account's own session confirms it, through POST /api/verify-email.
        const token = url.searchParams.get("token")!;
        res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'" });
        return void res.end(`${resultPage("Confirm your address", `<p id="m" aria-live="polite">Confirming ${esc(u.email)}...</p>`)}<script>
fetch("/api/verify-email", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ token: ${JSON.stringify(token).replace(/</g, "\\u003c")} }) }).then(async (r) => {
  const b = await r.json().catch(() => ({}));
  const m = document.getElementById("m");
  if (r.ok) m.innerHTML = "Your address is confirmed. <a href='/'>Continue to your account</a>.";
  else if (r.status === 401) m.innerHTML = "Sign in to this account with its password first, then open the link again. <a href='/'>Sign in</a>.";
  else m.textContent = b.error || "The address was not confirmed.";
});
</script>`);
      }
      // ---- enterprise sign-in through the tenant's own identity provider, which only the operator sets ----
      const sso = /^\/auth\/sso(?:\/([a-z0-9-]+)(\/callback|\/saml|\/saml\/acs)?)?$/.exec(url.pathname);
      if (sso && req.method === (sso[2] === "/saml/acs" ? "POST" : "GET")) {
        const [, t, tail] = sso;
        if (!t) {
          const domain = (url.searchParams.get("email") ?? "").split("@")[1]?.trim().toLowerCase() ?? "";
          const found = domain ? await store.ssoByDomain(domain) : null;
          if (!found) return page(404, "No single sign-on", `No single sign-on is set up for ${esc(domain || "that address")}. <a href="/">Sign in another way</a>.`);
          res.writeHead(302, { location: `/auth/sso/${found.tenant}`, "cache-control": "no-store" });
          return void res.end();
        }
        const conf = await store.ssoOf(t);
        const oidcCookie = (v: string | null) => `custody_sso=${v ?? ""}; Path=/auth; HttpOnly; SameSite=Lax${o.trustProxy ? "; Secure" : ""}; Max-Age=${v ? 600 : 0}`;
        // the IdP posts to the ACS from another site, and only SameSite=None comes back with that post
        const samlCookie = (v: string | null) => `custody_saml=${v ?? ""}; Path=/auth/sso; HttpOnly; SameSite=None; Secure; Max-Age=${v ? 600 : 0}`;
        const flowCookie = conf?.protocol === "saml" ? samlCookie : oidcCookie;
        const refuse = (status: number, text: string) => page(status, "Single sign-on", esc(text), { "set-cookie": flowCookie(null) });
        if (!conf) return refuse(404, "No single sign-on is set up for that organisation.");
        const at = `${portalBase}auth/sso/${t}`;
        const sp = { spEntityId: `${at}/saml`, acsUrl: `${at}/saml/acs` };
        const sayFailed = (what: string, e: unknown) => {
          log(`agent-custody portal: ${what} for ${t} failed: ${e instanceof Error ? e.message : String(e)}`);
          return `${what} failed. Ask your administrator to check the identity provider settings.`;
        };
        if (tail === "/saml") {
          if (conf.protocol !== "saml") return refuse(404, "This organisation does not use SAML.");
          res.writeHead(200, { "content-type": "application/samlmetadata+xml", "cache-control": "no-store" });
          return void res.end(`<?xml version="1.0"?><EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${esc(sp.spEntityId)}"><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAssertionsSigned="true"><NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat><AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${esc(sp.acsUrl)}" index="0"/></SPSSODescriptor></EntityDescriptor>`);
        }
        const ssoFetch = o.ssoFetch ? { fetch: o.ssoFetch } : {};
        if (!tail) {
          try {
            if (conf.protocol === "oidc") {
              const { verifier, challenge } = pkce();
              const state = randomBytes(16).toString("hex");
              const nonce = randomBytes(16).toString("hex");
              const to = await oidcAuthorizeUrl(conf.config as OidcConfig, { redirectUri: `${at}/callback`, state, nonce, codeChallenge: challenge, ...ssoFetch });
              res.writeHead(302, { location: to, "set-cookie": oidcCookie(signSession(o.secret, `oidc:${t}:${state}:${verifier}:${nonce}`, 600_000)), "cache-control": "no-store" });
            } else {
              const { url: to, requestId } = await samlAuthorizeUrl(conf.config as SamlConfig, sp);
              res.writeHead(302, { location: to, "set-cookie": samlCookie(signSession(o.secret, `saml:${t}:${requestId}`, 600_000)), "cache-control": "no-store" });
            }
            return void res.end();
          } catch (e) {
            return refuse(502, sayFailed("Single sign-on start", e));
          }
        }
        let id: SsoIdentity;
        try {
          if (tail === "/callback" && conf.protocol === "oidc") {
            const [kind, flowTenant, state, verifier, nonce] = (readSession(o.secret, cookies.custody_sso) ?? "").split(":");
            const code = url.searchParams.get("code") ?? "";
            if (kind !== "oidc" || flowTenant !== t || !code || !state || state !== url.searchParams.get("state")) return refuse(400, "The sign-in did not start here, or took too long. Go back and try again.");
            id = await oidcExchange(conf.config as OidcConfig, { code, redirectUri: `${at}/callback`, codeVerifier: verifier!, nonce: nonce!, ...ssoFetch });
          } else if (tail === "/saml/acs" && conf.protocol === "saml") {
            const [kind, flowTenant, requestId] = (readSession(o.secret, cookies.custody_saml) ?? "").split(":");
            const samlResponse = new URLSearchParams(await rawBody()).get("SAMLResponse") ?? "";
            if (kind !== "saml" || flowTenant !== t || !samlResponse) return refuse(400, "The sign-in did not start here, or took too long. Go back and try again.");
            const saml = await samlValidate(conf.config as SamlConfig, { ...sp, samlResponse, requestId: requestId! });
            // an assertion signs in once, and so does the request that it answers
            if (!(await store.spend([`saml:${t}:${saml.assertionId}`, `saml-request:${requestId}`], Math.min(Math.max(saml.validUntil, Date.now() + 600_000), Date.now() + 86_400_000)))) throw new Error("the SAML assertion was used already");
            id = saml;
          } else {
            return refuse(404, "Not found.");
          }
        } catch (e) {
          return refuse(401, sayFailed("Single sign-on", e));
        }
        let user: PortalUser & { joined?: Role };
        try {
          user = await store.findOrCreateSsoUser(conf, id, !!(await o.tenancy.tenant(t))?.disabledAt);
        } catch (e) {
          if (e instanceof UnverifiedAccountError) return refuse(409, e.message);
          if (e instanceof SsoRefusedError) {
            log(`agent-custody portal: single sign-on for ${t} refused: ${e.message}`);
            return refuse(403, e.message);
          }
          throw e;
        }
        if (user.joined) await o.tenancy.record(`portal:${user.email}`, "member.join", t, { email: user.email, role: user.joined, by: "single sign-on" });
        log(`agent-custody portal: ${id.email} signed in through single sign-on for ${t}`);
        return signedInPage(id.email, "/", [setCookie(signSession(o.secret, user.id, undefined, `sso:${t}`)), flowCookie(null)], "Signed in as");
      }
      // ---- sign in through a provider: the OAuth web flow, state in a short-lived signed cookie ----
      const provider = /^\/auth\/(github|google)(\/callback)?$/.exec(url.pathname);
      if (req.method === "GET" && provider && o.oauth?.[provider[1] as "github" | "google"]) {
        const name = provider[1] as "github" | "google";
        const conf = o.oauth[name]!;
        const redirectUri = `${portalBase}auth/${name}/callback`;
        const stateCookie = (value: string | null) => `custody_oauth=${value ?? ""}; Path=/auth; HttpOnly; SameSite=Lax${o.trustProxy ? "; Secure" : ""}; Max-Age=${value ? 600 : 0}`;
        if (!provider[2]) {
          // ?link=1 from a signed-in session links the provider to that account instead of signing in; the state says so
          const linking = url.searchParams.get("link") === "1";
          if (linking && !(await sessionUser())) return json(401, { error: "sign in first, then link a provider from the account page" });
          const state = signSession(o.secret, `oauth:${name}:${linking ? `link:${userId}:` : ""}${randomBytes(16).toString("hex")}`, 600_000);
          const authorize = name === "github"
            ? `https://github.com/login/oauth/authorize?${new URLSearchParams({ client_id: conf.clientId, redirect_uri: redirectUri, scope: "user:email", state })}`
            : `https://accounts.google.com/o/oauth2/v2/auth?${new URLSearchParams({ client_id: conf.clientId, redirect_uri: redirectUri, response_type: "code", scope: "openid email", state, prompt: "select_account" })}`;
          res.writeHead(302, { location: authorize, "set-cookie": stateCookie(state), "cache-control": "no-store" });
          return void res.end();
        }
        const state = url.searchParams.get("state") ?? "";
        const code = url.searchParams.get("code") ?? "";
        const expected = cookies.custody_oauth;
        const stateUser = readSession(o.secret, state);
        if (!code || !state || state !== expected || !stateUser?.startsWith(`oauth:${name}:`)) return json(400, { error: "the sign-in did not start here, or took too long; go back and try again" }, { "set-cookie": stateCookie(null) });
        const f = o.oauth.fetch ?? fetch;
        let subject = "";
        let email = "";
        try {
          if (name === "github") {
            const tok = (await (await f("https://github.com/login/oauth/access_token", { method: "POST", headers: { accept: "application/json", "content-type": "application/json" }, body: JSON.stringify({ client_id: conf.clientId, client_secret: conf.clientSecret, code, redirect_uri: redirectUri }), signal: AbortSignal.timeout(10_000) })).json()) as { access_token?: string; error?: string };
            if (!tok.access_token) throw new Error(tok.error ?? "no access token");
            const gh = { authorization: `Bearer ${tok.access_token}`, accept: "application/vnd.github+json", "user-agent": "agent-custody-portal" };
            const me = (await (await f("https://api.github.com/user", { headers: gh, signal: AbortSignal.timeout(10_000) })).json()) as { id?: number | string };
            const emails = (await (await f("https://api.github.com/user/emails", { headers: gh, signal: AbortSignal.timeout(10_000) })).json()) as { email: string; primary: boolean; verified: boolean }[];
            const primary = emails.find((e) => e.primary && e.verified) ?? emails.find((e) => e.verified);
            if (me.id === undefined || !primary) throw new Error("GitHub gave no verified email; add one to your GitHub account or use email and password");
            subject = String(me.id);
            email = primary.email.toLowerCase();
          } else {
            const tok = (await (await f("https://oauth2.googleapis.com/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ client_id: conf.clientId, client_secret: conf.clientSecret, code, redirect_uri: redirectUri, grant_type: "authorization_code" }), signal: AbortSignal.timeout(10_000) })).json()) as { id_token?: string; error?: string };
            if (!tok.id_token) throw new Error(tok.error ?? "no id token");
            // the id token came straight from Google's token endpoint over TLS in this exchange, so its claims are read without a second signature check
            const claims = JSON.parse(Buffer.from(tok.id_token.split(".")[1] ?? "", "base64url").toString()) as { sub?: string; email?: string; email_verified?: boolean };
            if (!claims.sub || !claims.email || claims.email_verified !== true) throw new Error("Google gave no verified email");
            subject = claims.sub;
            email = claims.email.toLowerCase();
          }
        } catch (e) {
          log(`agent-custody portal: ${name} sign-in failed: ${e instanceof Error ? e.message : String(e)}`);
          return json(502, { error: `${name === "github" ? "GitHub" : "Google"} sign-in failed: ${e instanceof Error ? e.message : String(e)}` }, { "set-cookie": stateCookie(null) });
        }
        const linkTo = /^oauth:[a-z]+:link:([^:]+):/.exec(stateUser)?.[1];
        let user: PortalUser;
        if (linkTo) {
          // linking: the signed state records the session that started it (the Strict cookie does not come back from the provider), so the provider's email need not match; when it does, it also confirms the address
          const owner = fresh(await store.user(linkTo), readClaims(o.secret, state));
          if (!owner) return json(401, { error: "the account that started the link no longer exists" }, { "set-cookie": stateCookie(null) });
          const Name = name === "github" ? "GitHub" : "Google";
          if (!(await store.linkIdentity(name, subject, email, owner.id))) return page(409, "Linked to another account", `This ${Name} account is linked to another agent-custody account. <a href="/">Continue</a>.`, { "set-cookie": stateCookie(null) });
          if (email === owner.email && (await store.markEmailVerified(owner.id))) void welcomeVerified(owner);
          log(`agent-custody portal: ${owner.email} linked ${name}`);
          return page(200, "Linked", `${Name} is linked to ${esc(owner.email)}. <a href="/">Continue</a>.`, { "set-cookie": stateCookie(null) });
        }
        try {
          user = await store.findOrCreateOAuthUser(name, subject, email);
        } catch (e) {
          if (e instanceof IdentityConflictError) return page(409, "Sign in another way", `An account with the address ${esc(email)} signs in with another ${name === "github" ? "GitHub" : "Google"} account. <a href="/">Sign in another way</a>.`, { "set-cookie": stateCookie(null) });
          if (!(e instanceof UnverifiedAccountError)) throw e;
          log(`agent-custody portal: ${name} sign-in for ${email} refused: the password account has not verified its address`);
          return page(409, "Sign in with your password", `An account with the address ${esc(email)} already exists. <a href="/">Sign in with its password</a>, then link ${name === "github" ? "GitHub" : "Google"} from the account page.`, { "set-cookie": stateCookie(null) });
        }
        if (await enforcedFor(user.id)) return page(403, "Single sign-on required", `${esc(ENFORCED)}.`, { "set-cookie": stateCookie(null) });
        const mfa = (await store.mfa(user.id)).enabled;
        log(`agent-custody portal: ${email} signed in with ${name}${mfa ? ", MFA code needed" : ""}`);
        return signedInPage(email, mfa ? "/?mfa=1" : "/", [mfa ? mfaCookie(user.id) : setCookie(signSession(o.secret, user.id)), stateCookie(null)], mfa ? "One more step for" : "Signed in as");
      }
      if (req.method === "POST" && url.pathname === "/api/login") {
        if (!loginFailures.take(`login:${addr}`)) return json(429, { error: "too many attempts; wait a minute" });
        const b = await jsonBody();
        const user = await store.authenticate(String(b.email ?? "").trim().toLowerCase(), String(b.password ?? ""));
        if (!user) return json(401, { error: "email or password not recognised" });
        if (await enforcedFor(user.id)) return json(403, { error: ENFORCED });
        if ((await store.mfa(user.id)).enabled) return json(200, { mfa: true }, { "set-cookie": mfaCookie(user.id) });
        return json(200, { email: user.email }, { "set-cookie": setCookie(signSession(o.secret, user.id)) });
      }
      if (req.method === "POST" && url.pathname === "/api/login/mfa") {
        if (!loginFailures.take(`login:${addr}`)) return json(429, { error: "too many attempts; wait a minute" });
        const b = await jsonBody();
        const half_ = readClaims(o.secret, cookies.custody_mfa);
        const half = half_?.u.startsWith("mfa:") ? fresh(await store.user(half_.u.slice(4)), half_) : null;
        if (!half) return json(401, { error: "the password step expired; sign in again" });
        const refused = await checkCode(half.id, b.code, true);
        if (refused) return json(refused.status, refused.body);
        return json(200, { email: half.email }, { "set-cookie": [setCookie(signSession(o.secret, half.id)), mfaCookie(null)] });
      }
      // ---- password reset by mail: the same answer for every address, and the token proves the mailbox ----
      if (req.method === "POST" && url.pathname === "/api/password/forgot") {
        const email = String((await jsonBody()).email ?? "").trim().toLowerCase();
        if (!o.mail) return json(503, { error: "mail is not configured on this portal" });
        if (!isEmail(email)) return json(400, { error: "a valid email address is needed" });
        if (!resetsByClient.take(`reset:${addr}`)) return json(429, { error: "too many reset requests from this address; try again later" });
        // the lookup runs after the answer, so the time to answer does not tell whether the address has an account
        if (resetsByEmail.take(email)) void (async () => {
          const u = await store.userByEmail(email);
          // a member of a tenant that enforces single sign-on gets no password
          if (!u || (await enforcedFor(u.id))) return;
          await send(resetMail(u.email, await store.createPasswordReset(u.id)));
          log(`agent-custody portal: ${u.email} asked for a password reset`);
        })().catch((e) => log(`agent-custody portal: a password reset failed: ${e instanceof Error ? e.message : String(e)}`));
        return json(200, { ok: true });
      }
      if (req.method === "GET" && url.pathname === "/reset-password") {
        const token = url.searchParams.get("token") ?? "";
        res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer", "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; base-uri 'none'" });
        return void res.end(`${resultPage("Set a new password", `<style>form { display: grid; gap: .75rem; margin-top: 1rem; } [hidden] { display: none; } label { display: grid; gap: .35rem; font-weight: 600; font-size: .9rem; } label span { font-weight: 400; color: var(--ink2); font-size: .82rem; } input { font: inherit; padding: .6rem .8rem; border: 1px solid var(--line); border-radius: 8px; background: var(--bg); color: var(--ink); } button { font: inherit; font-weight: 600; padding: .6rem .9rem; border-radius: 8px; border: 1px solid var(--accent); background: var(--accent); color: #fff; cursor: pointer; }</style>
<form id="f"><label>New password<input id="pw" type="password" autocomplete="new-password" minlength="10" required><span>At least ten characters.</span></label><button type="submit">Set the password</button></form><p id="m" aria-live="polite"></p>`)}<script>
document.getElementById("f").onsubmit = async (e) => {
  e.preventDefault();
  const m = document.getElementById("m");
  const r = await fetch("/api/password/reset", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ token: ${JSON.stringify(token).replace(/</g, "\\u003c")}, password: document.getElementById("pw").value }) });
  const b = await r.json().catch(() => ({}));
  if (r.ok) { document.getElementById("f").hidden = true; m.innerHTML = "Your password is set. Other sessions of this account are signed out." + (b.mfaOff ? " Two-step sign-in is off, because it was set up before this address was confirmed." : "") + (b.keysRevoked ? " The API keys made before this address was confirmed no longer work. Create a new one under API keys." : "") + " <a href='/'>Sign in</a>."; }
  else m.textContent = b.error || "The password was not set.";
};
</script>`);
      }
      if (req.method === "POST" && url.pathname === "/api/password/reset") {
        const b = await jsonBody();
        const password = String(b.password ?? "");
        // checked before the token is used, so a short password does not spend the link
        if (password.length < 10) return json(400, { error: "the password needs at least ten characters" });
        const id = await store.takePasswordReset(String(b.token ?? ""));
        const u = id ? await store.user(id) : null;
        if (!u) return json(400, { error: "this reset link is not valid, was used already, or is older than one hour; ask for a new one" });
        if (await enforcedFor(u.id)) return json(403, { error: ENFORCED });
        await store.setPassword(u.id, password);
        // The link proves the mailbox, and the new password replaces any password set before that proof. A provider
        // linked before the address was proved was linked by whoever held that password, so it goes. So do two-step
        // sign-in, which would lock the mailbox's owner out, and the keys of a tenant that nobody else is a member of.
        // The profile is that person's text too, so no mail repeats it.
        let mfaOff = false;
        let keysRevoked = 0;
        if (!u.emailVerifiedAt) {
          mfaOff = (await store.mfa(u.id)).enabled;
          await store.resetMfa(u.email);
          await store.unlinkIdentities(u.id);
          await store.optOutOfFollowUps(u.id);
          const own = await store.tenantOf(u.id);
          if (own && (await store.members(own)).length === 1) for (const k of await o.tenancy.listTokens(own)) if (!k.revokedAt) keysRevoked += await o.tenancy.revokeToken(own, k.tokenHash, `portal:${u.email}`);
          await store.markEmailVerified(u.id);
          const removed = [...(mfaOff ? ["two-step sign-in"] : []), ...(keysRevoked ? [`${keysRevoked} API key${keysRevoked === 1 ? "" : "s"}`] : [])];
          if (removed.length) void send(removedMail(u.email, removed));
        }
        log(`agent-custody portal: ${u.email} reset their password`);
        // no session here: the user signs in with the new password, and two-step sign-in still applies
        return json(200, { ok: true, mfaOff, keysRevoked });
      }
      if (req.method === "POST" && url.pathname === "/api/logout") {
        // the cross-site guard of every write: a page on another site cannot send this content type without the browser asking first
        if (!(req.headers["content-type"] ?? "").startsWith("application/json")) return json(415, { error: "expected a JSON body" });
        // the session ends on the server too, so a copy of the cookie stops working
        // an hour past the cookie's end, so a clock of the database that is behind the portal's does not free it early
        if (claims) await store.spend([sessionKey(cookies[cookieName]!)], claims.e + 3_600_000);
        return json(200, { ok: true }, { "set-cookie": setCookie(null) });
      }

      // ---- everything below needs a session ----
      if (!url.pathname.startsWith("/api/")) return json(404, { error: "not found" });
      const user = await sessionUser();
      if (!user) return json(401, { error: "sign in first" });
      if (req.method !== "GET" && !(req.headers["content-type"] ?? "").startsWith("application/json")) return json(415, { error: "expected a JSON body" });
      const tenantId = await store.tenantOf(user.id);
      const ssoConf = tenantId ? await store.ssoOf(tenantId) : null;
      const record = (action: AuditEntry["action"], detail: Record<string, unknown>, tenant = tenantId, q?: PostgresLike["query"]) => o.tenancy.record(`portal:${user.email}`, action, tenant, detail, q);
      // a new session cookie for this browser, after a change that ended the account's other sessions
      const renewed = () => ({ "set-cookie": setCookie(signSession(o.secret, user.id, undefined, via ?? undefined)) });
      if (ssoConf?.enforced && via !== `sso:${tenantId}`) return json(401, { error: ENFORCED });
      const account = async () => { const m = await store.mfa(user.id); return { emailVerified: !!user.emailVerifiedAt, identities: await store.identities(user.id), providers: (["github", "google"] as const).filter((p) => !!o.oauth?.[p]), mail: !!o.mail, mfa: m.enabled, recoveryCodes: m.recoveryCodes }; };
      if (req.method === "POST" && url.pathname === "/api/verify-email") {
        const who = readSession(o.secret, String((await jsonBody()).token ?? ""));
        if (!who?.startsWith("verify:")) return json(400, { error: "this verification link is not valid or has expired" });
        if (who.slice("verify:".length) !== user.id) return json(403, { error: "this link belongs to another account; sign in to the account it was sent for" });
        if (await store.markEmailVerified(user.id)) void welcomeVerified(user);
        log(`agent-custody portal: ${user.email} verified their address`);
        return json(200, { ok: true, emailVerified: true });
      }
      if (req.method === "POST" && url.pathname === "/api/verify-email/resend") {
        if (user.emailVerifiedAt) return json(200, { ok: true, emailVerified: true });
        if (!o.mail) return json(503, { error: "mail is not configured on this portal" });
        if (!mailsBy.take(user.id) || !mailsTo.take(`verify:${user.email}`)) return json(429, { error: "too many emails from this account or to this address; try again later" });
        void send(verificationMail(user));
        return json(200, { ok: true, emailVerified: false });
      }
      if (req.method === "GET" && url.pathname === "/api/me" && !tenantId) return json(200, { email: user.email, tenant: null, profile: await store.profile(user.id), invites: await store.invitesFor(user.email), billing: !!o.stripe, ...(await account()) });
      if (req.method === "POST" && url.pathname === "/api/mfa/setup") {
        await jsonBody();
        const secret = randomBytes(20);
        if (!(await store.setMfaSecret(user.id, secret.toString("hex")))) return json(409, { error: "MFA is on already; turn it off first" });
        const b32 = base32(secret);
        const uri = `otpauth://totp/agent-custody:${encodeURIComponent(user.email)}?secret=${b32}&issuer=agent-custody`;
        return json(200, { secret: b32, uri, qr: qrSvg(uri) });
      }
      if (req.method === "POST" && (url.pathname === "/api/mfa/enable" || url.pathname === "/api/mfa/disable")) {
        const on = url.pathname.endsWith("/disable");
        const refused = await checkCode(user.id, (await jsonBody()).code, on);
        if (refused) return json(refused.status, refused.body);
        // a change of MFA ends every other session of the account
        if (on) await store.resetMfa(user.email);
        await record(on ? "user.mfa-off" : "user.mfa-on", { email: user.email });
        log(`agent-custody portal: ${user.email} turned MFA ${on ? "off" : "on"}`);
        return json(200, { mfa: !on, ...(on ? {} : { recoveryCodes: await store.newRecoveryCodes(user.id) }) }, renewed());
      }
      // a code is needed, so a stolen session cannot take the codes
      if (req.method === "POST" && url.pathname === "/api/mfa/recovery") {
        const refused = await checkCode(user.id, (await jsonBody()).code, true);
        if (refused) return json(refused.status, refused.body);
        await record("user.mfa-recovery", { email: user.email });
        log(`agent-custody portal: ${user.email} made new recovery codes`);
        return json(200, { recoveryCodes: await store.newRecoveryCodes(user.id) });
      }
      if (req.method === "POST" && url.pathname === "/api/password/change") {
        const b = await jsonBody();
        const password = String(b.password ?? "");
        if (ssoConf?.enforced) return json(409, { error: "this tenant signs in through its identity provider; its members have no password here" });
        if (password.length < 10) return json(400, { error: "the new password needs at least ten characters" });
        if (!loginFailures.take(`password:${user.id}`)) return json(429, { error: "too many attempts; wait a minute" });
        if (!(await store.authenticate(user.email, String(b.current ?? "")))) return json(401, { error: "the current password is not correct" });
        await store.setPassword(user.id, password);
        log(`agent-custody portal: ${user.email} changed their password`);
        // this browser stays signed in; every other session ends
        return json(200, { ok: true }, renewed());
      }
      // The address must be verified: otherwise anyone who registers the invited address with a password gets in.
      if (req.method === "POST" && url.pathname === "/api/invites/accept") {
        const tenant = String((await jsonBody()).tenant ?? "");
        if (tenantId) return json(409, { error: "this account has a tenant already; one tenant per account" });
        if (!user.emailVerifiedAt) return json(403, { error: "verify your email address first, then accept the invite" });
        if ((await store.ssoOf(tenant))?.enforced) return json(409, { error: "members of this tenant join through its identity provider" });
        if ((await o.tenancy.tenant(tenant))?.disabledAt) return json(403, { error: "this tenant is disabled; it takes no new member" });
        const role = await store.takeInvite(tenant, user.email);
        if (!role) return json(404, { error: "no invite to this address for that tenant, or it is older than seven days" });
        await store.addMember(user.id, tenant, role);
        await record("member.join", { email: user.email, role, by: "invite" }, tenant);
        log(`agent-custody portal: ${user.email} joined tenant ${tenant} as ${role}`);
        return json(200, { tenant, role });
      }
      if (req.method === "POST" && url.pathname === "/api/onboard") {
        const p = await parseOnboarding(await jsonBody());
        if ("status" in p) return json(p.status, p.body);
        const r = await onboard(user, p);
        return json(r.status, r.body);
      }
      if (!tenantId) return json(409, { error: "this account has no tenant yet; finish setting it up" });
      const tenant = await o.tenancy.tenant(tenantId);
      if (!tenant) return json(409, { error: "the tenant no longer exists" });

      // The lowest role a route needs; an unlisted write needs admin.
      const myRole = (await store.roleOf(user.id, tenantId))!;
      const needs: [RegExp, Role][] = [[/^\/api\/(checkout|billing-portal)$/, "owner"], [/^\/api\/policies(\/|$)/, "reviewer"]];
      const least: Role = req.method === "GET" ? "readonly" : needs.find(([re]) => re.test(url.pathname))?.[1] ?? "admin";
      if (ROLES.indexOf(myRole) < ROLES.indexOf(least)) return json(403, { error: `this needs the ${least} role or higher; you are ${myRole}` });
      // A disabled tenant gets nothing new: no key, invite, policy change, or checkout. It keeps its reads, and the
      // writes that take access away or that end its billing. The agent routes refuse it below.
      if (tenant.disabledAt && req.method === "POST" && /^\/api\/(keys|checkout|members|policies(\/[^/]+\/remove)?)$/.test(url.pathname)) return json(403, { error: "this tenant is disabled; it cannot change its keys, invites, policies, or plan. It still reads and exports its log" });

      if (req.method === "GET" && url.pathname === "/api/me") {
        const q = await o.tenancy.quota(tenantId);
        return json(200, { email: user.email, tenant: tenantId, role: myRole, logId: tenant.logId, plan: q.plan, used: q.used, quota: q.quota, disabled: !!tenant.disabledAt, billing: !!o.stripe, sso: ssoConf && { protocol: ssoConf.protocol, enforced: ssoConf.enforced }, ...(await account()) });
      }
      if (req.method === "GET" && url.pathname === "/api/overview") {
        const q = await o.tenancy.quota(tenantId);
        const backend = await o.tenancy.log(tenantId);
        const size = await backend.size();
        const latest = await heads.latest(tenantId);
        const months: { month: string; appends: number }[] = [];
        for (let i = 5; i >= 0; i--) {
          const d = new Date();
          const month = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - i, 1)).toISOString().slice(0, 7);
          months.push({ month, appends: (await o.tenancy.usage(month, tenantId)).tenants[0]?.appends ?? 0 });
        }
        const keys = await keyList(tenantId);
        const audit = await o.tenancy.audit({ tenant: tenantId, limit: 50 });
        const billing = await store.billing(tenantId);
        return json(200, { tenant: tenantId, logId: tenant.logId, plan: q.plan, used: q.used, quota: q.quota, treeSize: size, rootHash: size ? await backend.root(size) : null, latestCheckpoint: latest ? { treeSize: latest.treeSize, signedAt: latest.signedAt } : null, months, keys, audit, billing: billing ? { status: billing.status } : null, urls: { log: `${base}t/${tenantId}/`, keys: `${base}.well-known/agent-custody-log.json`, checkpoints: o.checkpointsUrl ? `${o.checkpointsUrl.replace(/\/?$/, "/")}${tenantId}/latest.json` : null }, exportCommand: exportCommand(tenantId), welcome: sheet(tenantId, tenant.logId), setup: setupFor(tenantId, tenant.logId), stripe: !!o.stripe });
      }
      if (req.method === "GET" && url.pathname === "/api/audit") {
        const limit = url.searchParams.get("limit") ?? "25";
        const before = url.searchParams.get("before");
        if (!/^\d{1,3}$/.test(limit) || +limit < 1 || +limit > 100) return json(400, { error: "limit is a whole number from 1 to 100" });
        if (before !== null && !/^[1-9]\d{0,15}$/.test(before)) return json(400, { error: "before is the id of an entry, a positive whole number" });
        const entries = await o.tenancy.audit({ tenant: tenantId, limit: +limit + 1, ...(before ? { before: +before } : {}) });
        const more = entries.length > +limit;
        return json(200, { entries: entries.slice(0, +limit), next: more ? entries[+limit - 1]!.id : null });
      }
      if (req.method === "GET" && url.pathname === "/api/members") return json(200, { members: await store.members(tenantId), invites: await store.invitesOf(tenantId) });
      const ownerOnly = (...roles: string[]) => myRole !== "owner" && roles.includes("owner");
      const OWNER_ONLY = { error: "this needs the owner role: only an owner changes an owner or grants owner" };
      // In a tenant that enforces single sign-on, an invite takes effect when the person signs in through the IdP: it
      // gives the role, and it lets a removed member back in.
      if (req.method === "POST" && url.pathname === "/api/members") {
        const b = await jsonBody();
        const email = String(b.email ?? "").trim().toLowerCase();
        const role = String(b.role ?? "");
        if (!isEmail(email)) return json(400, { error: "a valid email address is needed" });
        if (!(ROLES as readonly string[]).includes(role)) return json(400, { error: `role must be one of ${ROLES.join(", ")}` });
        // in an enforced tenant the invitee joins through the IdP, which signs in only the tenant's domains
        if (ssoConf?.enforced && !ssoConf.domains.includes(email.split("@")[1]!)) return json(400, { error: `this tenant signs in through its identity provider, which covers ${ssoConf.domains.join(", ")}; invite an address in one of those domains` });
        // A tenant gets a second member only from an account that proved its address. An account that did not prove it
        // stays the only member of its tenant, so findOrCreateSsoUser can give the address to the person the IdP names.
        if (!user.emailVerifiedAt) return json(403, { error: "verify your email address first, then invite members" });
        if (ownerOnly(role, ...(await store.invitesOf(tenantId)).filter((i) => i.email === email).map((i) => i.role))) return json(403, OWNER_ONLY);
        // to an address, per tenant, so that the invites of one tenant do not use the mails that another sends
        if (!mailsBy.take(user.id) || !mailsTo.take(`invite:${tenantId}:${email}`)) return json(429, { error: "too many emails from this account or to this address; try again later" });
        await store.invite(tenantId, email, role as Role, user.email);
        await record("member.invite", { email, role });
        log(`agent-custody portal: ${user.email} invited ${email} to tenant ${tenantId} as ${role}`);
        const emailSent = await send({ to: email, subject: `You are invited to ${tenantId} on agent-custody`, ...renderMail({
          heading: `Join "${tenantId}" on agent-custody`,
          preheader: `${user.email} invited you as ${role}. The invite is good for seven days.`,
          paragraphs: [`${user.email} invited you to the agent-custody tenant "${tenantId}" as ${role}.`, ssoConf?.enforced ? `Sign in with single sign-on, with this address: ${email}. The invite is good for seven days.` : `Sign in, or create an account, with this address: ${email}. Verify the address. The first screen then shows the invite with an Accept button. The invite is good for seven days.`],
          button: { label: "Accept the invite", url: portalBase },
          footer: ["If you do not know the person who invited you, ignore this email."],
        }) });
        return json(200, { invited: email, role, emailSent });
      }
      if (req.method === "POST" && url.pathname === "/api/invites/remove") {
        const email = String((await jsonBody()).email ?? "").trim().toLowerCase();
        const invited = (await store.invitesOf(tenantId)).find((i) => i.email === email);
        if (invited && ownerOnly(invited.role)) return json(403, OWNER_ONLY);
        const removed = await store.removeInvite(tenantId, email);
        if (removed) await record("member.uninvite", { email });
        log(`agent-custody portal: ${user.email} cancelled the invite of ${email} to tenant ${tenantId}`);
        return json(200, { removed });
      }
      const member = /^\/api\/members\/([0-9a-f-]{36})\/(role|remove)$/.exec(url.pathname);
      if (req.method === "POST" && member) {
        const b = await jsonBody();
        const target = await store.roleOf(member[1]!, tenantId);
        if (!target) return json(404, { error: "no such member" });
        const email = (await store.user(member[1]!))?.email;
        if (member[2] === "role") {
          const role = String(b.role ?? "");
          if (!(ROLES as readonly string[]).includes(role)) return json(400, { error: `role must be one of ${ROLES.join(", ")}` });
          if (ownerOnly(target, role)) return json(403, OWNER_ONLY);
          if (!(await store.setRole(tenantId, member[1]!, role as Role, (q) => record("member.role", { member: member[1], email, from: target, to: role }, tenantId, q)))) return json(409, { error: "the last owner cannot be demoted; make another member an owner first" });
          log(`agent-custody portal: ${user.email} made ${member[1]} ${role} in tenant ${tenantId}`);
          return json(200, { role });
        }
        if (ownerOnly(target)) return json(403, OWNER_ONLY);
        if (!(await store.removeMember(tenantId, member[1]!, (q) => record("member.remove", { member: member[1], email, role: target }, tenantId, q)))) return json(409, { error: "the last owner cannot be removed; make another member an owner first" });
        log(`agent-custody portal: ${user.email} removed ${member[1]} from tenant ${tenantId}`);
        // the removal ends the removed account's sessions; a member who leaves keeps this browser's session
        return json(200, { removed: true }, member[1] === user.id ? renewed() : {});
      }
      if (req.method === "GET" && url.pathname === "/api/keys") {
        return json(200, { keys: await keyList(tenantId) });
      }
      if (req.method === "POST" && url.pathname === "/api/keys") {
        const b = await jsonBody();
        const label = String(b.label ?? "").trim().slice(0, 64) || "key";
        const minted = await o.tenancy.addToken(tenantId, label, `portal:${user.email}`);
        return json(200, { token: minted.token, tokenHash: minted.tokenHash.slice(0, 12), label });
      }
      const revoke = /^\/api\/keys\/([0-9a-f]{8,64})\/revoke$/.exec(url.pathname);
      if (req.method === "POST" && revoke) {
        await jsonBody();
        return json(200, { revoked: await o.tenancy.revokeToken(tenantId, revoke[1]!, `portal:${user.email}`) });
      }
      // The tenant's agents in the registry. Writes need admin, like keys.
      const agentRoute = /^\/api\/agents(?:\/([^/]+)(\/revoke)?)?$/.exec(url.pathname);
      if (agentRoute) {
        if (!o.registry || !agents) return json(404, { error: "this portal runs no agent registry" });
        const [, id, revokeAgent] = agentRoute;
        const actor = `portal:${user.email}`;
        const disabled = { error: "this tenant is disabled; its agents cannot be registered, changed, or revoked" };
        // the tenant is read again in the transaction of the write, after the link check: its row stays locked to the
        // commit, so a disable that lands during the check stops the write
        const stillEnabled = async (q: PostgresLike["query"]) => {
          if (!(await o.tenancy.enabled(tenantId, q))) throw new OwnerDisabled(disabled.error);
        };
        // the write has committed: a passport refused after it (a disable, or another change, while it was signed) leaves
        // the answer without a passport, never an error for a write that was done
        const withPassport = async (entry: AgentEntry) => {
          try {
            return { passport: await passportFor(entry) };
          } catch (e) {
            if (e instanceof OwnerDisabled || e instanceof RegistryConflict) return {};
            throw e;
          }
        };
        try {
          if (req.method === "GET" && !id) return json(200, { agents: (await agents.list(tenantId)).map((e) => entryOf(e)) });
          if (req.method === "POST" && tenant.disabledAt) return json(403, disabled);
          // each audit row is written in the transaction of the change it records
          if (req.method === "POST" && !id) {
            const entry = await agents.register(tenantId, await jsonBody(), Date.now(), checker, async (q, e) => { await stillEnabled(q); await o.tenancy.record(actor, "agent.register", tenantId, { agent: e.id, key: e.agent, capabilities: e.capabilities, expiresAt: e.expiresAt, ...(e.version ? { version: e.version } : {}), ...(e.erc8004 ? { erc8004: `${e.erc8004.agentRegistry}:${e.erc8004.agentId}` } : {}) }, q); });
            return json(200, { agent: entryOf(entry), ...(await withPassport(entry)) });
          }
          if (req.method === "POST" && id && revokeAgent) {
            await jsonBody();
            const revoked = await agents.revoke(tenantId, id, Date.now(), (q) => o.tenancy.record(actor, "agent.revoke", tenantId, { agent: id }, q));
            return json(revoked ? 200 : 404, revoked ? { revoked: true } : { error: "no active agent with this id belongs to this tenant" });
          }
          if (req.method === "POST" && id) {
            const b = await jsonBody();
            const entry = await agents.update(tenantId, id, b, Date.now(), checker, async (q, e) => { await stillEnabled(q); await o.tenancy.record(actor, "agent.update", tenantId, { agent: e.id, changed: Object.keys(b).sort(), key: e.agent, capabilities: e.capabilities, ...(e.version ? { version: e.version } : {}), expiresAt: e.expiresAt, erc8004: e.erc8004 ? `${e.erc8004.agentRegistry}:${e.erc8004.agentId}` : null }, q); });
            if (!entry) return json(404, { error: "no active agent with this id belongs to this tenant" });
            return json(200, { agent: entryOf(entry), ...(agentStatus(entry) === "active" ? await withPassport(entry) : {}) });
          }
        } catch (e) {
          if (e instanceof OwnerDisabled) return json(403, disabled);
          if (e instanceof RegistryInputError) return json(e instanceof RegistryConflict ? 409 : 400, { error: e.message });
          throw e;
        }
        return json(404, { error: "not found" });
      }
      // Policies: named versions the tenant publishes so a receipt's policyDigest reads as a name. The gateway never
      // reads these; enforcement stays on the tenant's machines.
      if (req.method === "GET" && url.pathname === "/api/policies") {
        const digest = url.searchParams.get("digest");
        if (digest !== null) {
          if (!/^[0-9a-f]{64}$/i.test(digest)) return json(400, { error: "a policy digest is 64 hexadecimal characters, the policyDigest a receipt carries" });
          return json(200, { match: await o.tenancy.policyByDigest(tenantId, digest) });
        }
        return json(200, { policies: await o.tenancy.listPolicies(tenantId) });
      }
      if (req.method === "POST" && url.pathname === "/api/policies") {
        const b = await jsonBody();
        const name = String(b.name ?? "").trim().slice(0, 80);
        const text = typeof b.text === "string" ? b.text : "";
        if (!name) return json(400, { error: "a name for this version is needed, for example refunds-v3 or 2026-10-01" });
        if (!text.trim()) return json(400, { error: "the policy text is empty" });
        if (text.length > 256_000) return json(400, { error: "a policy is at most 256 KB" });
        try {
          return json(200, { policy: await o.tenancy.addPolicy(tenantId, name, text, `portal:${user.email}`) });
        } catch (e) {
          return json(409, { error: e instanceof Error ? e.message : String(e) });
        }
      }
      const pol = /^\/api\/policies\/(pol_[0-9a-f]{16})(\/remove)?$/.exec(url.pathname);
      if (req.method === "GET" && pol && !pol[2]) {
        const p = await o.tenancy.policy(tenantId, pol[1]!);
        return p ? json(200, { policy: p }) : json(404, { error: "no such policy version" });
      }
      if (req.method === "POST" && pol && pol[2]) {
        await jsonBody();
        return json(200, { removed: await o.tenancy.removePolicy(tenantId, pol[1]!, `portal:${user.email}`) });
      }
      if (req.method === "POST" && url.pathname === "/api/checkout") {
        if (!o.stripe) return json(503, { error: "billing is not configured on this portal yet; email us and we move the plan by hand" });
        await jsonBody();
        if (tenant.plan !== "free") return json(409, { error: `this tenant is already on the ${tenant.plan} plan` });
        const portalUrl = (o.portalUrl ?? "http://localhost/").replace(/\/?$/, "/");
        const session = await stripeRequest(o.stripe, "checkout/sessions", { mode: "subscription", "line_items[0][price]": o.stripe.priceTeam, "line_items[0][quantity]": "1", client_reference_id: tenantId, customer_email: user.email, success_url: `${portalUrl}?upgraded=1`, cancel_url: `${portalUrl}?cancelled=1`, "metadata[tenant]": tenantId, "subscription_data[metadata][tenant]": tenantId });
        return json(200, { url: String(session.url) });
      }
      if (req.method === "POST" && url.pathname === "/api/billing-portal") {
        if (!o.stripe) return json(503, { error: "billing is not configured" });
        await jsonBody();
        const b = await store.billing(tenantId);
        if (!b?.customerId) return json(409, { error: "no billing record for this tenant" });
        const session = await stripeRequest(o.stripe, "billing_portal/sessions", { customer: b.customerId, return_url: (o.portalUrl ?? "http://localhost/").replace(/\/?$/, "/") });
        return json(200, { url: String(session.url) });
      }
      return json(404, { error: "not found" });
    } catch (e) {
      if (e instanceof ClientError) {
        if (!res.headersSent) json(e.status, { error: e.message });
        return;
      }
      // the detail can name a table, a query, or another service: it goes to the operator, not to the browser
      log(`agent-custody portal: ${req.method} ${url.pathname} failed: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}`);
      if (!res.headersSent) json(500, { error: "internal error" });
      else res.end();
    }
  };
}

export function servePortal(o: PortalOptions, opts: { port: number; host?: string }): Promise<RunningPortal> {
  const host = opts.host ?? "127.0.0.1";
  const handler = portalHandler(o);
  // A handler that rejects answers 500. A rejection that nothing handles ends the process.
  const server: HttpServer = createServer((req, res) => void handler(req, res).catch((e) => {
    try {
      (o.log ?? console.error)(`agent-custody portal: ${req.method} request failed outside the routes: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}`);
    } catch {}
    if (res.headersSent) return void res.end();
    res.writeHead(500, { "content-type": "application/json", "cache-control": "no-store" }).end(JSON.stringify({ error: "internal error" }));
  }));
  return new Promise((resolve) => {
    server.listen(opts.port, host, () => {
      const { port } = server.address() as AddressInfo;
      resolve({ url: `http://${host}:${port}/`, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }) });
    });
  });
}

// ---- the page: one file, no framework, no outside requests ----
/** The plan cards of the Billing page. The appends come from PLAN_QUOTAS; a test keeps the names, prices, and appends equal to site/pricing.md. */
export const PLAN_CARDS: readonly { plan: Plan; name: string; price: string; points: string[] }[] = [
  { plan: "free", name: "Free", price: "$0", points: ["One tenant on the shared log", "Export and audit trail", "Community support on GitHub"] },
  { plan: "team", name: "Team", price: "$50 a month", points: ["One tenant on the shared log", "Export and audit trail", "Email support, answer within two working days"] },
  { plan: "enterprise", name: "Enterprise", price: "by conversation", points: ["A dedicated log, your signing key, your region", "A named contact and a stated response time", "A signed agreement and a DPA"] },
];
const PLANS_JSON = JSON.stringify(PLAN_CARDS.map((c) => ({ ...c, appends: PLAN_QUOTAS[c.plan] })));
const FAVICON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#b45309"/><path d="M19 11H45V45L41.75 48 38.5 45 35.25 48 32 45 28.75 48 25.5 45 22.25 48 19 45Z" fill="#fff"/><path d="M25 20h14M25 27h14" stroke="#b45309" stroke-width="2.6" stroke-linecap="round"/><path d="M25 37.5l5 4.5 9.5-10" fill="none" stroke="#b45309" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/></svg>';


// The small pages outside the app (errors, results, the address check) share the brand without the app's script.
const RESULT_STYLE = `<style>
${DESIGN_CSS}
  body { min-height: 100vh; display: grid; place-items: center; padding: 1.5rem .75rem; font-size: var(--text-md); line-height: 1.6; background-color: var(--bg); background-image: radial-gradient(56rem 26rem at 50% -8rem, var(--accent-bg), transparent 72%), radial-gradient(circle at 1px 1px, color-mix(in srgb, var(--ink2) 20%, transparent) 1px, transparent 0); background-size: 100% 100%, 22px 22px; background-repeat: no-repeat, repeat; }
  main { position: relative; width: 100%; max-width: 27rem; padding: 2rem 2.25rem; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius-md); box-shadow: var(--shadow); }
  .brand { display: inline-flex; align-items: center; gap: .55rem; margin: 0 0 1.25rem; color: var(--ink); font-weight: 700; text-decoration: none; }
  .mark { width: 28px; height: 28px; display: block; } .mark .tile { fill: var(--accent); } .mark .ink { stroke: var(--accent); }
  h1 { margin: 0 0 .5rem; }
  p { margin: 0; color: var(--ink2); overflow-wrap: anywhere; }
  a { font-weight: 600; }
  @media (max-width: 30rem) { main { padding: 1.5rem 1.25rem; } }
</style>`;
const resultPage = (title: string, body: string, head = "") =>
  `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">${head}<title>${title}</title>${RESULT_STYLE}<main><a class="brand" href="/">${MARK}agent-custody</a><h1>${title}</h1>${body}</main>`;

// the website's one nav list, on the dashboard's own host
const DASHBOARD_NAV = SITE_NAV.map((l) => `<a href="${siteUrl(l.link)}" target="_blank" rel="noopener">${l.text}</a>`).join("");

const PORTAL_PAGE = `<!doctype html>
<html lang="en">
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>agent-custody</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<script>(() => { try { const t = localStorage.getItem("agent-custody-theme"); if (t === "dark" || t === "light") document.documentElement.dataset.theme = t; } catch {} })();</script>
<style>
${DESIGN_CSS}
  :root { --field: var(--line-strong); --lift: 0 1px 2px rgb(28 25 23 / .04); }
  .top { display: flex; align-items: center; gap: var(--space-3); min-height: 3.5rem; padding: 0 1.25rem; border-bottom: 1px solid var(--line); background: var(--panel); }
  .top [hidden] { display: none !important; }
  .brand { flex: none; font-weight: 600; font-size: var(--text-md); display: inline-flex; align-items: center; gap: var(--space-2); color: var(--ink); text-decoration: none; white-space: nowrap; } .brand svg { width: 28px; height: 28px; display: block; } .brand rect { fill: var(--accent); }
  .top .tenant { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--ink); font: 600 var(--text-md)/1.5rem var(--font); }
  .top .tenant::before { content: ""; display: inline-block; width: 1px; height: 1.5rem; margin: 0 var(--space-3) 0 0; vertical-align: middle; position: relative; top: .15rem; background: var(--ink3); opacity: .6; transform: rotate(20deg); }
  .top .badge { flex: none; padding: 0 var(--space-2); border: 1px solid var(--line-strong); border-radius: var(--radius-full); color: var(--ink2); font: 500 var(--text-xs)/1.25rem var(--font); }
  .top .links { margin-left: auto; display: flex; align-items: center; gap: var(--space-4); font-size: var(--text-sm); } .top .links a { color: var(--ink2); font-weight: 500; text-decoration: none; transition: color .15s; } .top .links a:hover { color: var(--ink); }
  .top .sep { width: 1px; height: 1.25rem; background: var(--line-strong); }
  #themeToggle[aria-pressed="true"] .moon, #themeToggle[aria-pressed="false"] .sun { display: none; }
  .pill { display: inline-block; padding: .05rem .55rem; border-radius: var(--radius-full); font: 600 var(--text-xs)/1.6 var(--font); background: var(--accent-bg); color: var(--accent); }
  .notice { padding: .6rem 1.25rem; font-size: .9rem; color: var(--ink); background: var(--accent-bg); border-bottom: 1px solid var(--line); } .notice a, .notice button { margin-left: .6rem; } .notice button { font: inherit; background: none; border: 1px solid var(--line); border-radius: var(--radius-sm); min-height: 0; padding: .1rem .5rem; color: var(--ink); font-weight: 600; cursor: pointer; }
  .notice button:hover { background: var(--panel); border-color: var(--line); }
  .layout { display: grid; grid-template-columns: 15rem 1fr; min-height: calc(100vh - 3.3rem); }
  nav { border-right: 1px solid var(--line); background: var(--panel); padding: 1rem 0; }
  nav .group { font: 600 var(--text-xs)/1.4 var(--font); color: var(--ink3); padding: 1rem 1.25rem .35rem; }
  nav a { display: flex; justify-content: space-between; gap: .5rem; padding: .45rem 1.25rem; color: var(--ink); text-decoration: none; border-left: 3px solid transparent; }
  nav a:hover { background: var(--bg); } nav a.on { border-left-color: var(--accent); background: var(--accent-bg); font-weight: 600; }
  nav a span.n { color: var(--ink2); font-size: var(--text-xs); font-variant-numeric: tabular-nums; }
  .navbtn { display: none; }
  .top .userbtn { flex: none; width: 2.25rem; min-height: 2.25rem; padding: 0; border-color: transparent; border-radius: var(--radius-full); }
  .top .userbtn:not(:disabled):hover, .top .userbtn[aria-expanded="true"] { background: var(--soft); border-color: transparent; }
  .userbtn svg, #userMenu svg { width: 18px; height: 18px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
  .avatar { display: inline-flex; align-items: center; justify-content: center; width: 1.75rem; height: 1.75rem; flex: none; border-radius: var(--radius-full); background: var(--accent-bg); color: var(--accent); font: 600 var(--text-sm)/1 var(--font); text-transform: uppercase; }
  #userMenu { position: fixed; inset: auto; margin: 0; width: 20rem; max-width: calc(100vw - 1rem); padding: var(--space-2); border: 1px solid var(--line); border-radius: var(--radius-md); background: var(--panel); color: var(--ink); box-shadow: var(--shadow); }
  #userMenu:popover-open { display: grid; }
  #userMenu .head { display: grid; gap: 2px; padding: var(--space-2) var(--space-3); }
  #userMenu .who { color: var(--ink); font-size: var(--text-sm); font-weight: 600; overflow-wrap: anywhere; }
  #userMenu .meta { color: var(--ink2); font-size: var(--text-xs); } #userMenu .plan { display: none; }
  #userMenu hr { margin: var(--space-1) 0; border: 0; border-top: 1px solid var(--line); }
  #userMenu .row { display: flex; align-items: center; justify-content: flex-start; gap: var(--space-3); width: 100%; min-height: 2.25rem; padding: 0 var(--space-3); border: 0; border-radius: var(--radius-sm); background: transparent; color: var(--ink); font: 500 var(--text-sm)/1.2 var(--font); text-decoration: none; text-align: left; }
  #userMenu .row:hover { background: var(--soft); color: var(--ink); border: 0; }
  #userMenu .row:focus-visible { outline-offset: -2px; }
  #userMenu .row.out:hover { color: var(--bad); }
  #userMenu .state { margin-left: auto; color: var(--ink2); font-size: var(--text-xs); } #userMenu .state::after { content: "Off"; } #themeToggle[aria-pressed="true"] .state::after { content: "On"; }
  nav .help { display: none; }
  @media (max-width: 48rem) { .navbtn { display: inline-flex; } nav { position: fixed; z-index: 10; inset: 0 auto 0 0; width: min(18rem, 85vw); overflow-y: auto; visibility: hidden; transform: translateX(-100%); } nav.open { visibility: visible; transform: none; box-shadow: 0 0 0 100vmax rgb(12 10 9 / .5); } }
  @media (max-width: 48rem) and (prefers-reduced-motion: no-preference) { nav { transition: transform .2s, visibility 0s .2s; } nav.open { transition: transform .2s, visibility 0s; } }
  @media (max-width: 48rem) { .top:has(#menuBtn:not([hidden])) :is(.links, .sep) { display: none; } .top:has(#menuBtn:not([hidden])) .userbtn { margin-left: auto; } nav { display: flex; flex-direction: column; } nav .help { display: flex; } nav .group.help { display: block; margin-top: auto; } }
  main { padding: 2rem 2rem 3rem; max-width: 72rem; min-width: 0; }
  h1 { margin: 0 0 1rem; } h2 { font-size: var(--text-md); margin: 1.5rem 0 .6rem; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(13rem, 1fr)); gap: .9rem; }
  .card { box-shadow: var(--lift); padding: 1rem 1.1rem; }
  .card:is(.ok, .warn, .bad) .k::before { content: ""; display: inline-block; width: .5rem; height: .5rem; margin-right: .45rem; border-radius: var(--radius-full); background: var(--ok); vertical-align: .05em; }
  .card.warn .k::before { background: var(--warn); } .card.bad .k::before { background: var(--bad); }
  .card .k { font-weight: 500; color: var(--ink2); }
  .card .v { font-size: var(--text-2xl); font-weight: 700; margin: .2rem 0 0; font-variant-numeric: tabular-nums; }
  .card .s { color: var(--ink2); font-size: .88rem; }
  .panel { padding: 1rem 1.25rem; margin-top: .9rem; box-shadow: var(--lift); overflow-x: auto; } .panel > h2:first-child { margin-top: 0; }
  table { border-collapse: collapse; width: 100%; font-size: .92rem; }
  th, td { text-align: left; padding: .55rem .75rem .55rem 0; border-bottom: 1px solid var(--line); vertical-align: middle; } tbody tr:last-child > * { border-bottom: 0; }
  td button:not(.link) { min-height: 2rem; padding: 0 .7rem; font-size: var(--text-xs); } td select { min-height: 2rem; }
  .feed { list-style: none; margin: 0; padding: 0; } .feed li { display: flex; justify-content: space-between; align-items: baseline; gap: var(--space-4); padding: var(--space-2) 0; border-bottom: 1px solid var(--line); } .feed li:last-child { border-bottom: 0; }
  .feed time { flex: none; color: var(--ink2); font-size: var(--text-xs); font-variant-numeric: tabular-nums; }
  progress { display: block; width: 100%; height: .5rem; margin: var(--space-2) 0; appearance: none; border: 0; border-radius: var(--radius-full); background: var(--soft); color: var(--accent); overflow: hidden; }
  progress::-webkit-progress-bar { background: var(--soft); } progress::-webkit-progress-value { background: currentColor; } progress::-moz-progress-bar { background: currentColor; }
  progress.warn { color: var(--warn); } progress.bad { color: var(--bad); }
  .plans { display: grid; grid-template-columns: repeat(auto-fit, minmax(14rem, 1fr)); gap: var(--space-4); margin-top: var(--space-4); }
  .card.plan { display: flex; flex-direction: column; gap: var(--space-2); padding: var(--space-5); } .card.plan.now { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }
  .plan h2 { margin: 0; display: flex; justify-content: space-between; align-items: center; gap: var(--space-2); } .plan .price { font-size: var(--text-xl); font-weight: 700; } .plan .price::first-letter { text-transform: uppercase; }
  .plan ul { margin: 0; padding-left: var(--space-5); color: var(--ink2); } .plan .act { margin-top: auto; padding-top: var(--space-3); } .plan .act p { margin: 0; }
  #policyView { width: min(48rem, calc(100vw - 2rem)); max-width: none; } #policyView pre { max-height: 60vh; overflow: auto; } #publishDialog { width: min(40rem, calc(100vw - 2rem)); max-width: none; } dialog h2 { margin-top: 0; }
  th { font-size: var(--text-xs); font-weight: 600; color: var(--ink2); } th::first-letter { text-transform: uppercase; }
  code, pre, .mono { font-size: .86em; }
  pre { background: var(--bg); border: 1px solid var(--line); border-radius: var(--radius-sm); padding: .8rem .9rem; overflow-x: auto; white-space: pre-wrap; }
  .bars { display: grid; grid-template-columns: repeat(6, 1fr); height: 11rem; }
  .bar { display: flex; flex-direction: column; align-items: center; height: 100%; font-size: .75rem; color: var(--ink2); }
  .bar .col { position: relative; flex: 1; width: 100%; display: flex; justify-content: center; align-items: flex-end; border-bottom: 1px solid var(--line); }
  .bar i { display: block; width: 70%; max-width: 4rem; background: var(--accent); border-radius: var(--radius-sm) var(--radius-sm) 0 0; min-height: 2px; }
  .bar s { position: absolute; left: 0; right: 0; border-top: 2px dashed var(--bad); }
  .bar b { font-weight: 400; font-variant-numeric: tabular-nums; margin-top: .3rem; }
  label { display: grid; gap: .25rem; font-size: .85rem; color: var(--ink2); margin: 0 0 .8rem; }
  label .opt { font-size: var(--text-xs); margin-left: .3rem; } label .hint { font-size: .8rem; line-height: 1.45; } label .hint code { font-family: var(--mono); font-size: .9em; }
  textarea { font: .86rem/1.5 var(--mono); padding: .5rem .6rem; width: 100%; }
  input { font: inherit; padding: .5rem .6rem; }
  input, textarea { border: 1px solid var(--field); border-radius: var(--radius-sm); background: var(--bg); color: var(--ink); transition: border-color .15s, box-shadow .15s; }
  input::placeholder, textarea::placeholder { color: var(--ink2); opacity: .8; }
  input:focus, select:focus, textarea:focus { outline: 2px solid transparent; border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 30%, transparent); }
  button.link { background: none; border: 0; padding: 0; color: var(--accent); font: inherit; text-decoration: underline; text-underline-offset: 3px; cursor: pointer; }
  body:has(> .auth:not([hidden])) { min-height: 100vh; background-color: var(--bg); background-image: radial-gradient(56rem 26rem at 50% -8rem, var(--accent-bg), transparent 72%), radial-gradient(circle at 1px 1px, color-mix(in srgb, var(--ink2) 20%, transparent) 1px, transparent 0); background-size: 100% 100%, 22px 22px; background-repeat: no-repeat, repeat; }
  .auth { --pad: 2.25rem; position: relative; max-width: 27rem; margin: 3.5rem auto 4rem; padding: var(--pad) var(--pad) 1.75rem; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius-md); box-shadow: var(--shadow); }
  #onboard { max-width: 31rem; } .auth.wide { max-width: 44rem; }
  .auth.split { padding: 0; } .auth.split > .pane { padding: var(--pad) var(--pad) 1.75rem; } .pitch { display: none; }
  .pitch .eyebrow { color: #f59e0b; }
  .pitch h2 { margin: 0 0 1rem; font: 700 var(--text-2xl)/1.15 var(--font); letter-spacing: -.025em; color: #fafaf9; }
  .pitch > p { margin: 0 0 2rem; max-width: 30rem; color: #a8a29e; }
  .flow { list-style: none; counter-reset: flow; display: grid; gap: 1.1rem; margin: 0; padding: 0; }
  .flow li { counter-increment: flow; display: grid; grid-template-columns: 2rem 1fr; gap: .1rem .85rem; }
  .flow li::before { content: counter(flow); grid-row: span 2; display: grid; place-items: center; width: 2rem; height: 2rem; border: 1px solid rgb(255 255 255 / .2); border-radius: var(--radius-full); color: #a8a29e; font: 700 var(--text-xs) var(--font); }
  .flow li.now::before { background: #f59e0b; border-color: #f59e0b; color: #1c1917; }
  .flow b { color: #fafaf9; font-weight: 600; } .flow span { color: #a8a29e; font-size: var(--text-sm); }
  @media (min-width: 60rem) {
    .auth.split { display: grid; grid-template-columns: minmax(0, 1fr) 27rem; max-width: 64rem; overflow: hidden; }
    #onboard.split { grid-template-columns: minmax(0, 1fr) 31rem; max-width: 68rem; }
    .pitch { display: flex; flex-direction: column; justify-content: center; padding: 3rem; background: radial-gradient(circle at 1px 1px, rgb(255 255 255 / .07) 1px, transparent 0) 0 0 / 22px 22px, linear-gradient(160deg, #292524, #0c0a09); }
    #onboard .pitch { justify-content: flex-start; padding-top: 4.5rem; }
    .split .fine { border-radius: 0; }
    .auth.wide { display: grid; grid-template-columns: 21rem minmax(0, 1fr); gap: 0 2.5rem; align-items: start; max-width: 72rem; }
    .wide .side { position: sticky; top: 1.5rem; } .wide #firstSetup > .step:first-child { border-top: 0; padding-top: 0; }
  }
  .auth .eyebrow { margin: 0 0 .3rem; font: 600 var(--text-sm)/1.4 var(--font); color: var(--accent); }
  .auth h1 { margin: 0 0 1.5rem; }
  .auth h1 + .muted { margin-top: -.75rem; }
  .auth label { color: var(--ink); font-weight: 600; font-size: .85rem; gap: .4rem; margin: 0 0 1rem; }
  .auth label { position: relative; } .auth label .opt { position: absolute; top: .1rem; right: 0; margin: 0; }
  .auth label .opt, .auth label .hint { font-weight: 400; color: var(--ink2); }
  .auth input { width: 100%; min-height: 2.75rem; padding: .6rem .8rem; font-size: 1rem; font-weight: 400; }
  .auth form > button[type="submit"] { display: block; width: 100%; min-height: 2.75rem; margin-top: .25rem; }
    .providers { display: grid; gap: .6rem; margin: 0 0 1.25rem; }
  .providers a { display: flex; align-items: center; justify-content: center; gap: .6rem; min-height: 2.75rem; padding: .55rem .9rem; border: 1px solid var(--field); border-radius: var(--radius-sm); background: var(--panel); color: var(--ink); text-decoration: none; font-weight: 600; transition: border-color .15s, background-color .15s; }
  .providers a:hover { border-color: var(--accent); background: var(--bg); } .providers svg { width: 18px; height: 18px; flex: none; }
  .or { display: flex; align-items: center; gap: .75rem; margin: .4rem 0 0; color: var(--ink2); font-size: var(--text-xs); }
  .or::before, .or::after { content: ""; flex: 1; height: 1px; background: var(--line); }
  #authNote { margin: 1rem 0 0; padding: .65rem .85rem; border-radius: var(--radius-sm); background: var(--accent-bg); color: var(--ink); font-size: .88rem; }
  #ssoForm { margin-top: 1.5rem; padding-top: 1.25rem; border-top: 1px solid var(--line); } #ssoForm button { margin-top: .25rem; }
  .auth .swap { text-align: center; margin: 1.25rem 0 0; }
  .tabs { display: grid; grid-template-columns: 1fr 1fr; gap: .25rem; margin: 0 0 1.5rem; padding: .25rem; border-radius: 10px; background: var(--bg); border: 1px solid var(--line); }
  .tabs button { background: transparent; border: 0; color: var(--ink2); padding: .5rem; border-radius: 7px; } .tabs button[aria-selected="true"] { background: var(--panel); color: var(--ink); box-shadow: 0 1px 2px rgb(0 0 0 / .12); }
  .tabs button:not([aria-selected="true"]):hover { color: var(--ink); background: transparent; }
  .auth .forgot { position: absolute; top: 0; right: 0; font-weight: 400; font-size: .82rem; }
  .qr { width: 12rem; max-width: 100%; margin: .5rem 0; } .qr svg { display: block; width: 100%; height: auto; border-radius: 6px; }
  .codes { columns: 2; font-family: var(--mono); }
  #firstSetup pre { overflow-wrap: anywhere; }
  .auth .fine { margin: 1.5rem calc(-1 * var(--pad)) -1.75rem; padding: 1rem var(--pad); border-top: 1px solid var(--line); border-radius: 0 0 var(--radius-md) var(--radius-md); background: var(--bg); font-size: .82rem; line-height: 1.55; }
  .auth .msg { min-height: 0; margin: .75rem 0 0; font-size: .9rem; } .auth .msg:empty { margin: 0; }
  .auth .msg.err:not(:empty), .auth .msg.ok:not(:empty) { padding: .55rem .8rem; border-radius: var(--radius-sm); border: 1px solid; }
  .auth .msg.err:not(:empty) { border-color: color-mix(in srgb, var(--bad) 40%, var(--panel)); background: color-mix(in srgb, var(--bad) 8%, var(--panel)); }
  .auth .msg.ok:not(:empty) { border-color: color-mix(in srgb, var(--ok) 40%, var(--panel)); background: color-mix(in srgb, var(--ok) 8%, var(--panel)); }
  @media (max-width: 30rem) { .top { padding: 0 var(--space-3); } .top:not(:has(#menuBtn:not([hidden]))) { flex-wrap: wrap; padding-block: var(--space-2); row-gap: var(--space-1); } .top:not(:has(#menuBtn:not([hidden]))) .links { order: 1; flex-basis: 100%; margin-left: 0; } .top:not(:has(#menuBtn:not([hidden]))) .userbtn { margin-left: auto; } .top .sep { display: none; } #planTag { display: none !important; } #userMenu .plan { display: block; } .auth { --pad: 1.25rem; margin: 1rem .75rem 2rem; } .auth h1 { font-size: var(--text-xl); } }
  .step { display: grid; grid-template-columns: 2rem 1fr; gap: .2rem .8rem; padding: 1rem 0; border-top: 1px solid var(--line); }
  .step .n { font: 700 var(--text-sm)/1.6 var(--font); color: var(--accent); }
  .step h3 { margin: 0 0 .3rem; font-size: 1rem; } .step p { margin: 0 0 .5rem; color: var(--ink2); font-size: .92rem; }
  .snip { position: relative; margin: .4rem 0 .6rem; } .snip pre { margin: 0; padding-right: 4.5rem; font-family: var(--mono); font-size: .84rem; }
  .snip button { position: absolute; top: .45rem; right: .45rem; min-height: 1.75rem; padding: 0 .6rem; font-size: var(--text-xs); }
  .addr th { text-align: left; font-weight: 600; padding-right: 1rem; white-space: nowrap; } .addr td { word-break: break-all; }
  .once { border: 1px solid var(--warn); background: color-mix(in srgb, var(--warn) 10%, var(--panel)); border-radius: var(--radius-md); padding: 1rem 1.1rem; margin: 1rem 0; }
  .tok { font-family: var(--mono); word-break: break-all; padding: .6rem .75rem; background: var(--bg); border: 1px solid var(--line); border-radius: var(--radius-sm); }
  .msg { min-height: 1.4rem; margin: .6rem 0; color: var(--ink2); } .panel > .msg:empty { display: none; } .msg.err { color: var(--bad); } .msg.ok { color: var(--ok); }
  .muted { color: var(--ink2); }
  [hidden] { display: none !important; }
  @media (max-width: 48rem) { .layout { grid-template-columns: 1fr; } main { padding: 1.25rem 1rem 2rem; }
    .cards { grid-template-columns: 1fr 1fr; gap: .6rem; } .card { padding: .75rem .85rem; } .card .k { font-size: var(--text-xs); } .card .v { font-size: var(--text-xl); } .card .s { font-size: .8rem; line-height: 1.35; }
    table:has(#urls), #urls { display: block; } .feed li { flex-direction: column; gap: var(--space-1); }
    #urls tr { display: grid; gap: .15rem; padding: .55rem 0; border-bottom: 1px solid var(--line); } #urls tr:last-child { border-bottom: 0; }
    #urls th, #urls td { padding: 0; border: 0; } #urls td { overflow-wrap: anywhere; font-size: .8rem; }
    }
  .toast { position: fixed; right: var(--space-4); bottom: var(--space-4); z-index: 20; max-width: min(26rem, calc(100vw - 2rem)); padding: var(--space-3) var(--space-4); background: var(--panel); color: var(--ink); border: 1px solid var(--line); border-left: 4px solid var(--ok); border-radius: var(--radius-sm); box-shadow: var(--shadow); } .toast.err { border-left-color: var(--bad); } .toast:empty { visibility: hidden; }
  dialog.confirm { padding: 0; width: min(28rem, calc(100vw - 2rem)); } dialog.confirm form { padding: var(--space-5); } dialog.confirm h2 { margin: 0 0 var(--space-2); overflow-wrap: anywhere; } dialog.confirm p:empty { display: none; }
  dialog.confirm .acts { display: flex; justify-content: flex-end; gap: var(--space-3); margin-top: var(--space-5); flex-wrap: wrap; } dialog.confirm .choice { display: grid; grid-template-columns: auto 1fr; column-gap: var(--space-3); margin: var(--space-3) 0; font-weight: 400; cursor: pointer; } dialog.confirm .choice input { width: auto; margin: .2rem 0 0; } dialog.confirm .choice span { grid-column: 2; color: var(--ink2); font-size: var(--text-sm); }
  abbr[title] { text-decoration: underline dotted; text-underline-offset: 2px; cursor: help; }
</style>
<div class="top"><button class="navbtn icon" id="menuBtn" type="button" aria-expanded="false" aria-controls="nav" aria-label="Navigation" hidden><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/></svg></button><a class="brand" href="#overview" aria-label="agent-custody, Overview"><svg viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="14"/><path d="M19 11H45V45L41.75 48 38.5 45 35.25 48 32 45 28.75 48 25.5 45 22.25 48 19 45Z" fill="#fff"/><path d="M25 20h14M25 27h14" stroke="var(--accent)" stroke-width="2.6" stroke-linecap="round"/><path d="M25 37.5l5 4.5 9.5-10" fill="none" stroke="var(--accent)" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/></svg><span data-out>agent-custody</span></a><span id="tenantTag" class="tenant" hidden></span><span id="planTag" class="badge" hidden></span><span class="links">${DASHBOARD_NAV}</span><span class="sep" aria-hidden="true"></span><button class="userbtn quiet" id="userBtn" type="button" popovertarget="userMenu" aria-expanded="false" aria-controls="userMenu" aria-label="Appearance"><span class="avatar" id="avatar" aria-hidden="true" data-acct hidden></span><svg class="theme-ic" viewBox="0 0 24 24" aria-hidden="true" data-out><circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/></svg></button><div id="userMenu" popover><div class="head" data-acct><span class="who" id="who"></span><span class="meta" id="whoMeta"></span><span class="meta plan" id="whoPlan"></span></div><hr data-acct><a class="row" href="#account" data-view="account" data-acct><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg>Security</a><button class="row" id="themeToggle" type="button" aria-label="Dark mode" aria-pressed="false" title="Dark mode"><svg class="moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg><svg class="sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>Dark mode<span class="state" aria-hidden="true"></span></button><hr data-acct><button class="row out" id="signout" type="button" data-acct><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 4H5v16h4M16 8l4 4-4 4M20 12H9"/></svg>Sign out</button></div></div>
<div id="notice" class="notice" hidden></div>
<section id="auth" class="auth split" hidden>
  <aside class="pitch">
    <p class="eyebrow">agent-custody hosted log</p>
    <h2>Proof of what your AI agents did.</h2>
    <p>Your gateway signs a receipt for each tool call that it checks. This log keeps the hash of each receipt in a Merkle tree with signed heads, so a changed or removed receipt shows.</p>
    <ol class="flow">
      <li><b>Your agent calls a tool</b><span>The gateway checks the call against your policy before it runs.</span></li>
      <li><b>The gateway signs a receipt</b><span>The receipt stays on your machines.</span></li>
      <li><b>Its hash comes to this log</b><span>Anyone with the public keys can verify the receipt and its place in the log.</span></li>
    </ol>
  </aside>
  <div class="pane">
  <p class="eyebrow">Hosted log</p>
  <h1 id="authTitle">Sign in</h1>
  <div class="tabs" id="authTabs" role="tablist"><button type="button" role="tab" id="tabSignIn" aria-selected="true">Sign in</button><button type="button" role="tab" id="tabSignUp" aria-selected="false">Sign up</button></div>
  <div id="providers" class="providers" hidden></div>
  <form id="authForm">
    <label>Work email<input id="email" type="email" autocomplete="email" required></label>
    <label>Password<button class="link forgot" id="forgotOpen" type="button" hidden>Forgot password?</button><input id="password" type="password" autocomplete="current-password" minlength="10" required><span class="hint" id="pwRule" hidden>At least ten characters.</span></label>
    <button id="authGo" type="submit">Sign in</button>
    <p class="msg" id="authMsg" aria-live="polite"></p>
  </form>
  <form id="forgotForm" hidden>
    <p class="muted">Enter the address of your account. We send a link to set a new password. The link works for one hour.</p>
    <label>Work email<input id="forgotEmail" type="email" autocomplete="email" required></label>
    <button type="submit">Send the link</button>
    <p class="msg" id="forgotMsg" aria-live="polite"></p>
    <p class="muted swap"><button class="link" id="forgotBack" type="button">Back to sign in</button></p>
  </form>
  <form id="mfaForm" hidden>
    <p class="muted">Your account has two-step sign-in. Enter the six-digit code from your authenticator app, or one of your recovery codes.</p>
    <label>Code<input id="mfaCode" autocomplete="one-time-code" maxlength="20" required></label>
    <button type="submit">Verify</button>
    <p class="msg" id="mfaMsg" aria-live="polite"></p>
  </form>
  <p class="muted" id="authNote" hidden>Next you name your organisation and get your tenant and its first key. Two minutes.</p>
  <p class="muted swap" id="ssoSwap"><button class="link" id="ssoOpen" type="button">Sign in with single sign-on</button></p>
  <form id="ssoForm" action="/auth/sso" method="get" hidden>
    <label>Work email for single sign-on<input name="email" type="email" autocomplete="email" required></label>
    <button class="quiet" type="submit">Continue with single sign-on</button>
  </form>
  <p class="muted fine">The free plan is ten thousand <abbr title="An append is one receipt hash your gateway writes to your log.">appends</abbr> a month, no card. Your gateway sends only hashes; nothing you log here can be read by us.</p>
  </div>
</section>
<section id="onboard" class="auth split" hidden>
  <aside class="pitch">
    <p class="eyebrow">Setup, step 1 of 4</p>
    <h2>Your own log, in about two minutes.</h2>
    <ol class="flow">
      <li class="now"><b>Create your tenant</b><span>Name your organisation. The tenant id becomes the path of your log.</span></li>
      <li><b>Copy your first API key</b><span>We show it once and keep only its hash.</span></li>
      <li><b>Point your gateway at the log</b><span>One config entry and one environment variable.</span></li>
      <li><b>Send your first receipt</b><span>The dashboard shows the append within seconds.</span></li>
    </ol>
  </aside>
  <div class="pane">
  <h1>Set up your tenant</h1>
  <p class="muted">Signed in as <b id="onboardWho"></b>. A tenant is your own log on this service, with its own keys and its own path.</p>
  <div id="invites" class="panel" hidden><p><b>You are invited to join a tenant.</b> Your email address must be verified first.</p><div id="inviteList"></div></div>
  <form id="onboardForm">
    <label>Your name<input id="name" autocomplete="name" maxlength="120" required></label>
    <label>Company or organisation<input id="company" autocomplete="organization" maxlength="160" required></label>
    <label>Tenant id<input id="tenant" placeholder="acme" pattern="[a-z0-9][a-z0-9\\-]{1,38}[a-z0-9]" required><span class="hint">A short name for your organisation, filled in from the company name; change it if you like. It becomes the path of your log, which your gateway config and your auditors will use: <code id="tenantPreview">__LOG_BASE__t/&lt;tenant&gt;/</code></span></label>
    <label>Your role <span class="opt">optional</span><input id="role" autocomplete="organization-title" maxlength="120" placeholder="Head of Platform"></label>
    <button type="submit">Create tenant</button>
    <p class="msg" id="onboardMsg" aria-live="polite"></p>
  </form>
  <p class="muted"><a href="#" id="signoutOnboard">Sign out</a></p>
  </div>
</section>
<section id="welcome" class="auth wide" hidden>
  <div class="side">
  <h1>Your tenant is ready</h1>
  <p class="muted">That was step 1 of 4. Steps 2 to 4 take you to your first receipt in this log. Everything here is under <b>Setup</b> in the dashboard whenever you need it again.</p>
  <div class="once"><p><b>Your first API key, shown once.</b> Put it in the environment your gateway reads as <code>AGENT_CUSTODY_LOG_TOKEN</code>. We keep only its hash.</p><p class="tok" id="firstToken"></p><button class="quiet" id="copyFirst" data-copy>Copy API key</button> <button type="button" id="savedFirst">I saved the key</button></div>
  <p><button id="toDash">Go to the dashboard</button></p>
  </div>
  <div id="firstSetup"></div>
</section>
<section id="loadFail" class="auth" role="alert" hidden>
  <h1>We could not load your account</h1>
  <p class="muted" id="loadErr"></p>
  <p><button type="button" id="retry">Retry</button></p>
</section>
<div class="layout" id="app" hidden>
  <nav id="nav" aria-label="Main">
    <div class="group">Monitor</div>
    <a href="#overview" data-view="overview">Overview</a>
    <a href="#usage" data-view="usage">Usage</a>
    <a href="#activity" data-view="activity">Activity</a>
    <div class="group">Log</div>
    <a href="#setup" data-view="setup">Setup</a>
    <a href="#keys" data-view="keys">API keys <span class="n" id="nKeys"></span></a>
    <a href="#policies" data-view="policies">Policies <span class="n" id="nPolicies"></span></a>
    <a href="#export" data-view="export">Export</a>
    <div class="group">Organisation</div>
    <a href="#members" data-view="members">Members <span class="n" id="nMembers"></span></a>
    <a href="#billing" data-view="billing">Billing</a>
    <div class="group help">Help</div>
    ${DASHBOARD_NAV.replaceAll("<a ", '<a class="help" ')}
  </nav>
  <main>
    <div data-pane="overview">
      <h1>Overview</h1>
      <div class="panel" id="firstReceipt" hidden><h2>Send your first receipt</h2><p>Your log is empty. Put your API key where your gateway runs, point the gateway at this log, and run your agent once. The numbers show here after the first append.</p><p><a href="#setup" data-view="setup">Open Setup</a></p></div>
      <div class="cards" id="ovCards">
        <div class="card" id="cUsed"><div class="k">Appends this month</div><div class="v" id="vUsed">–</div><div class="s" id="sUsed"></div></div>
        <div class="card" id="cSize"><div class="k">Receipts in your log</div><div class="v" id="vSize">–</div><div class="s">leaf hashes, all time</div></div>
        <div class="card" id="cKeys"><div class="k">Active keys</div><div class="v" id="vKeys">–</div><div class="s" id="sKeys"></div></div>
        <div class="card" id="cCp"><div class="k"><abbr title="A checkpoint is the log's size and root hash, signed and published apart from the log, so anyone can check later that it was never rewritten.">Latest checkpoint</abbr></div><div class="v" id="vCp">–</div><div class="s" id="sCp"></div></div>
      </div>
      <p class="muted">Tree heads on this log are signed by our key; there is no second, independent witness yet. Every receipt you log here is checkable by anyone with your gateway's public key and ours: <a href="https://github.com/svayatta/agent-custody/tree/main/packages/receipts#what-a-receipt-proves-and-what-it-does-not" target="_blank" rel="noopener">what a receipt proves and what it does not</a>.</p>
      <h2>Your log</h2>
      <div class="panel"><table><tbody id="urls"></tbody></table></div>
    </div>
    <div data-pane="activity" hidden>
      <h1>Activity</h1>
      <p class="muted">Every change to your tenant, newest first. Times are in your time zone. Hold the pointer on a time to see it in UTC.</p>
      <div class="panel"><ul class="feed" id="activityFeed"></ul></div>
      <p><button type="button" class="quiet" id="activityMore" hidden>Show older</button></p>
    </div>
    <div data-pane="usage" hidden>
      <h1>Usage</h1>
      <div class="panel"><h2>This month</h2><p id="usageNow"></p><progress id="usageBar" aria-label="Appends this month against the plan limit"></progress></div>
      <div class="panel"><h2>Last six months</h2><div class="bars" id="bars"></div><p class="muted" id="usageNote"></p></div>
    </div>
    <div data-pane="keys" hidden>
      <h1>API keys</h1>
      <p class="muted">An API key is what your gateway sends with each append. You see it one time, when you create it; we keep only its hash. To rotate without a gap, create the new API key before you revoke the old one.</p>
      <div class="panel"><form id="mintForm" style="display:flex;gap:.6rem;align-items:end;flex-wrap:wrap"><label style="margin:0">Label<input id="label" placeholder="support fleet"></label><button type="submit">Create API key</button></form>
        <div id="minted" class="once" hidden><p><b>Shown once.</b></p><p class="tok" id="mintedTok"></p><button class="quiet" id="copyMinted" data-copy>Copy API key</button> <button type="button" id="savedMinted">I saved the key</button></div>
        <table style="margin-top:1rem"><thead><tr><th>label</th><th>created</th><th>last used</th><th>state</th><th></th></tr></thead><tbody id="keyRows"></tbody></table></div>
    </div>
    <div data-pane="policies" hidden>
      <h1>Policies</h1>
      <p class="muted">Publish each <abbr title="Cedar is the policy language the gateway uses to allow or deny each tool call.">Cedar</abbr> policy version that your gateway loads, and the <code>policyDigest</code> of a receipt reads as its name, such as "refunds-v3". Enforcement stays on your machines: the gateway never reads this page. <a href="https://agent-custody.dev/reference/hosted#policies-names-for-the-digests-receipts-carry" target="_blank" rel="noopener">How policy names work</a></p>
      <p><button type="button" id="policyNew">Publish version</button></p>
      <div class="panel"><table><thead><tr><th>name</th><th>digest</th><th>bytes</th><th>published</th><th>by</th><th></th></tr></thead><tbody id="policyRows"></tbody></table></div>
      <div class="panel"><h2>Match a receipt</h2><p class="muted">Paste a receipt file, or just its <code>policyDigest</code>, to see which published version decided it.</p><form id="matchForm"><label>Receipt JSON or digest<textarea id="matchIn" rows="3" spellcheck="false"></textarea></label><button type="submit" class="quiet">Match</button></form><p class="msg" id="matchOut"></p></div>
      <dialog id="publishDialog" aria-labelledby="publishTitle"><form id="policyForm"><h2 id="publishTitle">Publish a policy version</h2><label>Name for this version<input id="policyName" placeholder="refunds-v3" maxlength="80" required></label><label>Policy text, exactly as the gateway's file<textarea id="policyText" rows="10" spellcheck="false" placeholder="permit(principal, action == Action::&quot;stripe.refund&quot;, resource) when { context.args.amount <= 100000 };" required></textarea></label><p class="muted" id="policyDigestPreview"></p><button type="submit">Publish</button> <button type="button" class="quiet" id="publishCancel">Cancel</button><p class="msg" id="publishMsg"></p></form></dialog>
      <dialog id="policyView" aria-labelledby="policyViewName"><h2 id="policyViewName"></h2><pre id="policyViewText"></pre><button type="button" class="quiet" id="policyViewClose">Close</button></dialog>
    </div>
    <div data-pane="members" hidden>
      <h1>Members</h1>
      <p class="muted">Each member has one role. The list of choices explains each role. An invited person creates an account with the invited address, verifies it, and accepts on the first screen. An invite is good for seven days.</p>
      <div class="panel" id="inviteBox" hidden><form id="inviteForm" style="display:flex;gap:.6rem;align-items:end;flex-wrap:wrap"><label style="margin:0">Email<input id="inviteEmail" type="email" required></label><label style="margin:0">Role<select id="inviteRole"></select></label><button type="submit">Invite</button></form><p class="muted" id="inviteRoleHint"></p></div>
      <div class="panel"><table><thead><tr><th>member</th><th>role</th><th>joined</th><th>two-step</th><th></th></tr></thead><tbody id="memberRows"></tbody></table></div>
      <h2>Pending invites</h2>
      <div class="panel"><table><thead><tr><th>email</th><th>role</th><th>invited by</th><th>sent</th><th></th></tr></thead><tbody id="inviteRows"></tbody></table></div>
    </div>
    <div data-pane="account" hidden>
      <h1>Account</h1>
      <h2>Two-step sign-in</h2>
      <p class="muted">Two-step sign-in is <b id="mfaState">off</b>. With it on, a password or a GitHub or Google sign-in is followed by a six-digit code from an authenticator app (TOTP).</p>
      <div class="panel">
        <button id="mfaStart" type="button">Set up</button>
        <div id="mfaSetupBox" hidden>
          <p>Scan this QR code with your authenticator app, then type a code from the app.</p>
          <div class="qr" id="mfaQr"></div>
          <p class="muted">Cannot scan? Type this secret into the app by hand:</p>
          <p class="tok" id="mfaSecret"></p>
          <details><summary class="muted">Show the setup address</summary><p class="tok" id="mfaUri"></p></details>
          <form id="mfaOnForm"><label>Code<input id="mfaOnCode" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label><button type="submit">Turn on</button></form>
        </div>
        <div id="recoveryBox" class="once" hidden><p><b>Your recovery codes, shown once.</b> Keep them in a safe place. Each code works one time in place of a code from the app, if you lose your phone. We keep only their hashes.</p><div class="snip"><pre class="codes" id="recoveryCodes"></pre><button type="button" class="quiet" data-copy>Copy</button></div></div>
        <form id="mfaOffForm" hidden><label>Current code or recovery code<input id="mfaOffCode" autocomplete="one-time-code" maxlength="20" required></label><button type="submit" class="quiet">Turn off</button></form>
        <form id="recoveryForm" hidden><p class="muted"><span id="recoveryLeft"></span> Make new codes to replace all of them.</p><label>Current code<input id="recoveryCode" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label><button type="submit" class="quiet">Make new recovery codes</button></form>
      </div>
      <p class="msg" id="accountMsg"></p>
      <h2>Password</h2>
      <div class="panel">
        <form id="pwForm"><label>Current password<input id="pwCurrent" type="password" autocomplete="current-password" required></label><label>New password<input id="pwNew" type="password" autocomplete="new-password" minlength="10" required><span class="hint">At least ten characters.</span></label><button type="submit">Change password</button></form>
        <p class="muted">A change signs out every other session of this account. An account made through GitHub, Google, or single sign-on has a random password that nobody knows<span id="pwNoMail">.</span><span id="pwMail" hidden>: to set one, sign out and use <b>Forgot password?</b> on the sign-in page.</span></p>
        <p class="msg" id="pwMsg"></p>
      </div>
    </div>
    <div data-pane="billing" hidden>
      <h1>Billing</h1>
      <div class="panel" id="billingNow"></div>
      <div class="plans" id="plans"></div>
      <p class="muted">The prices and limits are the same as on the <a href="https://agent-custody.dev/pricing" target="_blank" rel="noopener">pricing page</a>. No plan has an availability commitment yet.</p>
      <p class="msg" id="billingMsg"></p>
    </div>
    <div data-pane="export" hidden>
      <h1>Export</h1>
      <p class="muted">Everything the log holds about you, any time, with your key: every <abbr title="A leaf is one entry in the log: the hash of one receipt.">leaf</abbr> hash as a log file the verifier reads offline, the signed head, the published keys, the checkpoints, your usage, and the actions taken on your tenant. It checks itself before writing.</p>
      <div class="snip"><pre id="exportCmd"></pre><button type="button" class="quiet" data-copy>Copy</button></div>
    </div>
    <div data-pane="setup" hidden>
      <h1>Setup</h1>
      <p class="muted">How to connect a gateway or SDK to your log, what to hand your auditors, and how to take your data. The same sheet you saw at registration.</p>
      <div id="setupPane"></div>
    </div>
  </main>
</div>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
<dialog id="dlg" class="confirm" aria-labelledby="dlgTitle" aria-describedby="dlgText">
  <form method="dialog">
    <h2 id="dlgTitle"></h2>
    <p id="dlgText" class="muted"></p>
    <div id="dlgChoices"></div>
    <div class="acts"><button type="submit" value="cancel" class="quiet" id="dlgNo" formnovalidate autofocus>Go back</button><button type="submit" value="ok" id="dlgOk"></button></div>
  </form>
</dialog>
<script>
(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const api = async (method, path, body) => {
    const r = await fetch(path, { method, headers: body !== undefined ? { "content-type": "application/json" } : {}, body: body !== undefined ? JSON.stringify(body) : undefined, credentials: "same-origin" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(j.error || r.statusText); e.status = r.status; throw e; }
    return j;
  };
  const fmt = (n) => Number(n).toLocaleString();
  const ago = (iso) => { const m = Math.round((Date.now() - Date.parse(iso)) / 60000); return m < 60 ? m + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago"; };
  let registering = false;
  let myRole = "readonly";
  const ROLES = ["readonly", "reviewer", "admin", "owner"];
  const can = (least) => ROLES.indexOf(myRole) >= ROLES.indexOf(least);
  const note = (id, text, ok) => { $(id).className = "msg " + (ok ? "ok" : "err"); $(id).textContent = text; };
  const toast = (text, ok) => {
    const t = $("toast"), s = String(text).charAt(0).toUpperCase() + String(text).slice(1);
    t.className = "toast " + (ok ? "ok" : "err"); t.textContent = /[.!?…]$/.test(s) ? s : s + ".";
    clearTimeout(toast.timer); toast.timer = setTimeout(() => { t.textContent = ""; }, ok ? 6000 : 10000);
  };
  const ask = (o) => new Promise((resolve) => {
    const d = $("dlg"), box = $("dlgChoices");
    $("dlgTitle").textContent = o.title; $("dlgText").textContent = o.text || ""; $("dlgOk").textContent = o.ok; $("dlgOk").className = o.danger ? "danger" : "";
    box.replaceChildren(...(o.choices || []).map(([v, label, desc]) => {
      const l = document.createElement("label"), r = document.createElement("input"), b = document.createElement("b"), t = document.createElement("span");
      l.className = "choice"; r.type = "radio"; r.name = "dlgChoice"; r.value = v; r.checked = v === o.current; b.textContent = label; t.textContent = desc; l.append(r, b, t); return l;
    }));
    d.returnValue = "";
    d.onclose = () => { const c = box.querySelector("input:checked"); resolve(d.returnValue !== "ok" ? null : o.choices ? c && c.value : true); };
    d.showModal();
  });
  $("dlg").addEventListener("click", (e) => { if (e.target === e.currentTarget) e.currentTarget.close(); });
  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
  const show = (id) => {
    for (const s of ["auth", "onboard", "welcome", "loadFail", "app"]) $(s).hidden = s !== id;
    $("menuBtn").hidden = id !== "app";
    for (const el of document.querySelectorAll("[data-acct]")) el.toggleAttribute("hidden", id !== "app");
    for (const el of document.querySelectorAll("[data-out]")) el.toggleAttribute("hidden", id === "app");
    if (id !== "app") { $("tenantTag").hidden = true; $("planTag").hidden = true; }
    $("userBtn").setAttribute("aria-label", id === "app" ? "Account menu for " + myEmail : "Appearance");
    if (id !== "app") { document.title = "agent-custody"; setDrawer(false); }
  };
  const PROVIDERS = __PROVIDERS__;
  const PLANS = __PLANS__;
  const PLAN_NAMES = Object.fromEntries(PLANS.map((p) => [p.plan, p.name]));
  let myEmail = "";
  let keyList = [];
  let activityNext = null;
  const when = (iso) => "<time datetime=\\"" + esc(iso) + "\\" title=\\"" + esc(iso.slice(0, 16).replace("T", " ")) + " UTC\\">" + esc(new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })) + "</time>";
  const actor = (a) => a === "portal:" + myEmail ? "You" : a.startsWith("portal:") ? a.slice(7) : a.startsWith("stripe:") ? "Stripe billing" : a.startsWith("cli:") ? "The operator" : a === "unattributed" ? "Someone" : a;
  const keyName = (prefix) => { const k = keyList.find((k) => prefix && k.hash.startsWith(String(prefix).slice(0, 12))); return k ? "the key '" + k.label + "'" : "the key " + prefix; };
  const SENTENCES = {
    "tenant.add": (d) => "created the tenant" + (d.logId ? " with the log id '" + d.logId + "'" : ""),
    "tenant.disable": () => "disabled the tenant",
    "tenant.enable": () => "enabled the tenant again",
    "tenant.plan": (d) => "moved the tenant to the " + (PLAN_NAMES[d.plan] || d.plan) + " plan",
    "token.add": (d) => "created the key '" + d.label + "'",
    "token.revoke": (d) => d.revoked === 0 ? "tried to revoke " + keyName(d.hashPrefix) + ", but no active key matched" : "revoked " + keyName(d.hashPrefix),
    "policy.add": (d) => "published the policy version '" + d.name + "'",
    "policy.remove": (d) => "removed the policy version '" + d.name + "'",
    "sso.set": (d) => "set up single sign-on" + (d.protocol ? " (" + String(d.protocol).toUpperCase() + ")" : ""),
    "sso.remove": () => "removed single sign-on",
    "user.mfa-reset": (d) => "turned off two-step sign-in for " + (d.email || "a member"),
    "user.mfa-on": () => "turned on two-step sign-in",
    "user.mfa-off": () => "turned off two-step sign-in",
    "user.mfa-recovery": () => "made new recovery codes for two-step sign-in",
    "member.invite": (d) => "invited " + d.email + " as " + d.role,
    "member.uninvite": (d) => "cancelled the invite of " + d.email,
    "member.join": (d) => "joined the tenant as " + d.role + (d.by ? " by " + d.by : ""),
    "member.role": (d) => "changed the role of " + (d.email || "a member") + " from " + d.from + " to " + d.to,
    "member.remove": (d) => "removed " + (d.email || "a member") + " from the tenant",
    "agent.register": (d) => "registered the agent " + d.agent + " in the agent registry",
    "agent.update": (d) => "changed the agent " + d.agent + (Array.isArray(d.changed) && d.changed.length ? " (" + d.changed.join(", ") + ")" : ""),
    "agent.revoke": (d) => "revoked the agent " + d.agent + "; the registry issues it no more passports",
    "operator.add": (d) => "created the operator account '" + d.name + "'",
    "operator.revoke": (d) => "revoked the operator account '" + d.name + "'",
    "admin.denied": (d) => "was refused on the admin page (" + d.reason + ")",
  };
  const sentence = (e) => { const d = e.detail || {}; return actor(e.actor) + " " + (Object.hasOwn(SENTENCES, e.action) ? SENTENCES[e.action](d) : "did '" + e.action + "'" + (Object.keys(d).length ? " (" + Object.entries(d).map(([k, v]) => k + ": " + v).join(", ") + ")" : "")) + "."; };
  const feed = (entries) => entries.map((e) => "<li><span title=\\"" + esc(e.action + " " + JSON.stringify(e.detail || {})) + "\\">" + esc(sentence(e)) + "</span>" + when(e.at) + "</li>").join("");
  const loadActivity = async (older) => {
    try {
      const r = await api("GET", "/api/audit?limit=25" + (older ? "&before=" + activityNext : ""));
      if (older) $("activityFeed").insertAdjacentHTML("beforeend", feed(r.entries)); else $("activityFeed").innerHTML = feed(r.entries) || "<li class=muted>Nothing yet.</li>";
      activityNext = r.next; $("activityMore").hidden = r.next === null;
    } catch (err) { toast(err.message, false); }
  };
  $("activityMore").onclick = () => loadActivity(true);
  const meter = (bar, used, quota) => { bar.hidden = quota === null; if (quota === null) return; bar.max = quota; bar.value = Math.min(used, quota); bar.className = used >= quota ? "bad" : used >= .8 * quota ? "warn" : ""; };
  const resets = () => { const d = new Date(); return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1)).toLocaleDateString(undefined, { day: "numeric", month: "long", timeZone: "UTC" }); };
  const usedLine = (o) => fmt(o.used) + (o.quota === null ? " appends this month. Your plan has no limit." : " of " + fmt(o.quota) + " appends this month (" + Math.floor(100 * o.used / o.quota) + "%). The count resets on " + resets() + ", UTC.");
  const monthName = (m) => new Date(m + "-01T00:00:00Z").toLocaleDateString(undefined, { month: "short", year: "numeric", timeZone: "UTC" });
  const MAIL = __MAIL__;
  const ICONS = { github: "<svg viewBox='0 0 16 16' aria-hidden='true'><path fill='currentColor' d='M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z'/></svg>", google: "<svg viewBox='0 0 48 48' aria-hidden='true'><path fill='#EA4335' d='M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z'/><path fill='#4285F4' d='M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z'/><path fill='#FBBC05' d='M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z'/><path fill='#34A853' d='M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z'/></svg>" };
  if (PROVIDERS.length) { $("providers").innerHTML = PROVIDERS.map((p) => "<a href='/auth/" + p + "'>" + ICONS[p] + "Continue with " + (p === "github" ? "GitHub" : "Google") + "</a>").join("") + "<p class=or>or with email</p>"; $("providers").hidden = false; }
  const TITLES = { overview: "Overview", usage: "Usage", activity: "Activity", setup: "Setup", keys: "API keys", policies: "Policies", export: "Export", members: "Members", billing: "Billing", account: "Security" };
  const route = () => {
    if ($("app").hidden) return;
    const h = location.hash.slice(1), name = Object.hasOwn(TITLES, h) ? h : "overview";
    for (const p of document.querySelectorAll("[data-pane]")) p.hidden = p.dataset.pane !== name;
    for (const a of document.querySelectorAll("nav a[data-view]")) a.classList.toggle("on", a.dataset.view === name);
    document.title = TITLES[name] + " \u00b7 agent-custody";
    if (h !== name) history.replaceState(null, "", "#" + name);
    scrollTo(0, 0);
  };
  addEventListener("hashchange", route);
  const setDrawer = (open, refocus) => {
    $("nav").classList.toggle("open", open); $("menuBtn").setAttribute("aria-expanded", open);
    if (open) $("nav").querySelector("a").focus(); else if (refocus) $("menuBtn").focus();
  };
  const drawerOpen = () => $("nav").classList.contains("open");
  $("menuBtn").onclick = () => setDrawer(!drawerOpen());
  matchMedia("(max-width: 48rem)").onchange = () => setDrawer(false);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && drawerOpen()) setDrawer(false, true); });
  $("userMenu").addEventListener("beforetoggle", (e) => { if (e.newState === "open") { const r = $("userBtn").getBoundingClientRect(); $("userMenu").style.top = r.bottom + 6 + "px"; $("userMenu").style.right = document.documentElement.clientWidth - r.right + "px"; } });
  $("userMenu").addEventListener("toggle", (e) => $("userBtn").setAttribute("aria-expanded", e.newState === "open"));
  const LOG_BASE = $("tenantPreview").textContent.replace("t/<tenant>/", "");
  const slug = (s) => s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
  let tenantEdited = false;
  const previewTenant = () => { $("tenantPreview").textContent = LOG_BASE + "t/" + ($("tenant").value || "<tenant>") + "/"; };
  $("company").oninput = () => { if (!tenantEdited) { $("tenant").value = slug($("company").value); previewTenant(); } };
  $("tenant").oninput = () => { tenantEdited = $("tenant").value !== ""; previewTenant(); };
  const authTab = (signUp) => {
    registering = signUp;
    $("tabSignIn").setAttribute("aria-selected", String(!signUp)); $("tabSignUp").setAttribute("aria-selected", String(signUp));
    $("authTitle").textContent = signUp ? "Sign up" : "Sign in"; $("authGo").textContent = signUp ? "Sign up" : "Sign in";
    $("authNote").hidden = !signUp; $("pwRule").hidden = !signUp; $("forgotOpen").hidden = signUp || !MAIL; $("ssoSwap").hidden = signUp; $("ssoForm").hidden = true;
    $("password").autocomplete = signUp ? "new-password" : "current-password";
    $("authForm").hidden = false; $("forgotForm").hidden = true; $("authMsg").textContent = "";
  };
  $("tabSignIn").onclick = () => authTab(false);
  $("tabSignUp").onclick = () => authTab(true);
  authTab(false);
  $("ssoOpen").onclick = () => { $("ssoSwap").hidden = true; $("ssoForm").hidden = false; $("ssoForm").querySelector("input").focus(); };
  $("forgotOpen").onclick = () => { $("authForm").hidden = true; $("ssoSwap").hidden = true; $("authTitle").textContent = "Reset your password"; $("forgotForm").hidden = false; $("forgotEmail").value = $("email").value; $("forgotMsg").textContent = ""; $("forgotEmail").focus(); };
  $("forgotBack").onclick = () => authTab(false);
  $("forgotForm").onsubmit = async (e) => {
    e.preventDefault();
    try { await api("POST", "/api/password/forgot", { email: $("forgotEmail").value }); note("forgotMsg", "If an account has this address, we sent it a link to set a new password. The link works for one hour.", true); }
    catch (err) { note("forgotMsg", err.message, false); }
  };
  $("authForm").onsubmit = async (e) => {
    e.preventDefault(); $("authMsg").className = "msg"; $("authMsg").textContent = "";
    try {
      const r = await api("POST", registering ? "/api/register" : "/api/login", { email: $("email").value, password: $("password").value });
      if (r.mfa) { askCode(); return; }
      await enter();
    } catch (err) { $("authMsg").className = "msg err"; $("authMsg").textContent = err.message; }
  };
  const askCode = () => { $("authForm").hidden = true; $("ssoForm").hidden = true; $("ssoSwap").hidden = true; $("providers").hidden = true; $("authTabs").hidden = true; $("authTitle").textContent = "Enter your code"; $("mfaForm").hidden = false; $("mfaCode").focus(); };
  $("mfaForm").onsubmit = async (e) => {
    e.preventDefault();
    try { await api("POST", "/api/login/mfa", { code: $("mfaCode").value }); location.href = "/"; }
    catch (err) { note("mfaMsg", err.message, false); }
  };
  $("onboardForm").onsubmit = async (e) => {
    e.preventDefault(); $("onboardMsg").className = "msg"; $("onboardMsg").textContent = "";
    try {
      const r = await api("POST", "/api/onboard", { tenant: $("tenant").value, name: $("name").value, company: $("company").value, role: $("role").value });
      $("firstToken").textContent = r.token; renderSetup($("firstSetup"), Object.assign({}, r.setup, { env: "export AGENT_CUSTODY_LOG_TOKEN=" + r.token }), true); $("savedFirst").disabled = false; $("savedFirst").textContent = "I saved the key"; show("welcome");
    } catch (err) { $("onboardMsg").className = "msg err"; $("onboardMsg").textContent = err.message; }
  };
  $("signoutOnboard").onclick = async (e) => { e.preventDefault(); await api("POST", "/api/logout", {}); location.hash = ""; show("auth"); };
  // Light or dark by choice, kept in this browser; unset, the page follows the system. The button says where it is going.
  const themeNow = () => document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  const themeLabel = () => { $("themeToggle").setAttribute("aria-pressed", String(themeNow() === "dark")); };
  $("themeToggle").onclick = () => { const next = themeNow() === "dark" ? "light" : "dark"; document.documentElement.dataset.theme = next; try { localStorage.setItem("agent-custody-theme", next); } catch {} themeLabel(); };
  themeLabel();
  const snip = (text) => "<div class=snip><pre>" + esc(text) + "</pre><button type=button class=quiet data-copy>Copy</button></div>";
  const step = (n, title, body) => "<div class=step><span class=n>" + n + "</span><div><h3>" + title + "</h3>" + body + "</div></div>";
  const renderSetup = (el, s, atRegistration) => {
    const n = atRegistration ? 1 : 0;
    el.innerHTML =
      step(n + 1, "Keep the key where your gateway runs", (atRegistration ? "<p>Your first key is shown once; we keep only its hash. Put it in the environment of the machine that runs your gateway or SDK. The command below holds your key:</p>" : "<p>Your key was shown once at registration. If it is gone, create another under <a href=\\"#keys\\" data-view=\\"keys\\">API keys</a>. It lives in the environment of the machine that runs your gateway or SDK:</p>") + snip(s.env)) +
      step(n + 2, "Point your gateway or SDK at your log", "<p>Add this to <code>gateway.json</code> or <code>sdk.json</code>. <code>hashOnly</code> means this log receives the hash of each receipt and never the receipt.</p>" + snip(s.config)) +
      step(n + 3, "Send the first receipt", "<p>Run your agent through the gateway once. The <a href=\\"#overview\\" data-view=\\"overview\\">Overview</a> shows the append within seconds, and the first signed checkpoint follows within minutes. New to the gateway? <a href=\\"https://agent-custody.dev/guide/getting-started\\" target=\\"_blank\\" rel=\\"noopener\\">Getting started</a> takes ten minutes.</p>") +
      "<h2>After the first receipt</h2>" + step("", "Hand this to whoever verifies your receipts", "<p>Both commands fetch this log's published keys and pin them; <code>--log-id</code> makes sure the tree heads are this log's.</p>" + snip(s.verify) + snip(s.audit)) +
      step("", "Take your data, any time", "<p>Every leaf hash, the signed head, the keys, the checkpoints, your usage, and the actions taken on your tenant, checked against each other and written as a log copy the verifier reads offline.</p>" + snip(s.export)) +
      "<h2>Your log's addresses</h2><div class=panel><table class=addr><tbody>" + [["Your log", s.log], ["Log id on tree heads", s.logId], ["Your checkpoints", s.checkpoints || "published after your first append"], ["The log's keys", s.keys + (s.keyid ? " (current keyid " + s.keyid.slice(0, 12) + "…)" : "")]].map(([k, v]) => "<tr><th>" + esc(k) + "</th><td class=mono>" + esc(v) + "</td></tr>").join("") + "</tbody></table></div>" +
      "<h2>What this log does not do</h2><p class=muted>Hold receipt contents; forge a receipt, since your gateway key signs those; or, today, countersign with a second independent witness. <a href=\\"https://github.com/svayatta/agent-custody/tree/main/packages/receipts#what-a-receipt-proves-and-what-it-does-not\\" target=\\"_blank\\" rel=\\"noopener\\">What a receipt proves and what it does not.</a></p>";
  };
  document.addEventListener("click", (e) => {
    const b = e.target.closest("button[data-copy]"); if (b) { const was = b.dataset.was || b.textContent; b.dataset.was = was; navigator.clipboard.writeText(b.previousElementSibling.textContent).then(() => { b.textContent = "Copied"; setTimeout(() => { b.textContent = was; }, 1500); }, () => toast("Copy failed. Select the text and copy it by hand.", false)); return; }
    if (drawerOpen() && !e.target.closest("#menuBtn") && (!e.target.closest("nav") || e.target.closest("nav a"))) setDrawer(false);
    if (e.target.closest("#userMenu a")) $("userMenu").hidePopover();
  });
  $("savedFirst").onclick = () => { $("savedFirst").disabled = true; $("savedFirst").textContent = "Key saved"; };
  $("toDash").onclick = async () => { if (!$("savedFirst").disabled && !(await ask({ title: "Leave without saving the key?", text: "We show the key one time. If you did not copy it, create a new key under API keys.", ok: "Leave anyway" }))) return; enter(); };
  addEventListener("beforeunload", (e) => { if ((!$("welcome").hidden && !$("savedFirst").disabled) || !$("minted").hidden) e.preventDefault(); });
  $("signout").onclick = async () => { $("userMenu").hidePopover(); await api("POST", "/api/logout", {}); location.hash = ""; show("auth"); };
  const render = (o) => {
    $("tenantTag").textContent = o.tenant; $("tenantTag").hidden = false; $("planTag").textContent = cap(o.plan); $("planTag").hidden = false;
    const pct = o.quota ? o.used / o.quota : 0;
    $("cUsed").className = "card " + (o.quota === null ? "ok" : pct >= 1 ? "bad" : pct >= .8 ? "warn" : "ok");
    $("vUsed").textContent = fmt(o.used); $("sUsed").textContent = o.quota === null ? "no allowance on " + o.plan : "of " + fmt(o.quota) + " on " + o.plan + (pct >= 1 ? ": appends are refused until next month" : "");
    $("vSize").textContent = fmt(o.treeSize);
    $("firstReceipt").hidden = o.treeSize > 0; $("ovCards").hidden = o.treeSize === 0;
    const live = o.keys.filter((k) => !k.revokedAt).length; $("vKeys").textContent = live; $("sKeys").textContent = o.keys.length - live + " revoked"; $("nKeys").textContent = live;
    $("cCp").className = "card " + (o.latestCheckpoint ? (Date.now() - Date.parse(o.latestCheckpoint.signedAt) < 7 * 3600e3 ? "ok" : "warn") : "warn");
    $("vCp").textContent = o.latestCheckpoint ? "size " + fmt(o.latestCheckpoint.treeSize) : "none yet"; $("sCp").textContent = o.latestCheckpoint ? "signed " + ago(o.latestCheckpoint.signedAt) : "published after your first append";
    $("urls").innerHTML = [["Append here", o.urls.log], ["Log id on tree heads", o.logId], ["The log's keys", o.urls.keys], ["Your checkpoints", o.urls.checkpoints || "(not published)"], ["Current root", o.rootHash || "none until the first append"]].map(([k, v]) => "<tr><th>" + esc(k) + "</th><td class=mono>" + esc(v) + "</td></tr>").join("");
    keyList = o.keys;
    const max = 1.15 * Math.max(1, o.quota || 0, ...o.months.map((m) => m.appends));
    $("bars").innerHTML = o.months.map((m) => "<div class=bar><span class=mono>" + fmt(m.appends) + "</span><div class=col><i style=\\"height:" + Math.max(1, Math.round(100 * m.appends / max)) + "%\\"></i>" + (o.quota === null ? "" : "<s style=\\"bottom:" + (100 * o.quota / max) + "%\\"></s>") + "</div><b>" + esc(monthName(m.month)) + "</b></div>").join("");
    $("usageNote").textContent = "Appends per calendar month, UTC. " + (o.quota === null ? "Your plan has no limit." : "The dashed line is your plan limit, " + fmt(o.quota) + " appends a month.");
    $("usageNow").textContent = usedLine(o); meter($("usageBar"), o.used, o.quota);
    $("keyRows").innerHTML = o.keys.map((k) => "<tr><td><span title=\\"Hash " + esc(k.hash) + "\\">" + esc(k.label) + "</span></td><td>" + when(k.createdAt) + "</td><td>" + (k.lastUsedAt ? when(k.lastUsedAt) : "<span class=muted>never</span>") + "</td><td>" + (k.revokedAt ? "Revoked " + when(k.revokedAt) : "Active") + "</td><td>" + (k.revokedAt || !can("admin") ? "" : "<button class=quiet data-revoke=\\"" + esc(k.hash) + "\\" data-label=\\"" + esc(k.label) + "\\">Revoke</button>") + "</td></tr>").join("");
    $("billingNow").innerHTML = "<p>You are on the <b>" + esc(PLAN_NAMES[o.plan] || o.plan) + "</b> plan" + (o.billing ? " (subscription " + esc(o.billing.status) + ")" : "") + ". " + esc(usedLine(o)) + "</p><progress id=billingBar aria-label=\\"Appends this month against the plan limit\\"></progress>";
    meter($("billingBar"), o.used, o.quota);
    $("plans").innerHTML = PLANS.map((p) => {
      const now = p.plan === o.plan;
      const act = now ? (o.stripe && o.billing && can("owner") ? "<button class=quiet id=manage>Manage billing</button>" : "")
        : p.plan === "team" && o.plan === "free" ? (o.stripe ? (can("owner") ? "<button id=upgrade>Upgrade to Team</button>" : "<p class=muted>An owner upgrades the plan.</p>") : "<p class=muted>Card payments are off on this portal. Email us and we move the plan by hand.</p>")
        : p.plan === "enterprise" ? "<a class=\\"btn quiet\\" href=\\"https://agent-custody.dev/contact\\" target=\\"_blank\\" rel=\\"noopener\\">Contact us</a>" : "";
      return "<div class=\\"card plan" + (now ? " now" : "") + "\\"" + (now ? " aria-current=true" : "") + "><h2>" + esc(p.name) + (now ? " <span class=pill>Current plan</span>" : "") + "</h2><div class=price>" + esc(p.price) + "</div><div class=muted>" + (p.appends === null ? "No append limit" : fmt(p.appends) + " appends a month") + "</div><ul>" + p.points.map((x) => "<li>" + esc(x) + "</li>").join("") + "</ul><div class=act>" + act + "</div></div>";
    }).join("");
    $("exportCmd").textContent = o.exportCommand; renderSetup($("setupPane"), o.setup, false);
    const up = $("upgrade"); if (up) up.onclick = async () => { try { const r = await api("POST", "/api/checkout", {}); location.href = r.url; } catch (err) { $("billingMsg").className = "msg err"; $("billingMsg").textContent = err.message; } };
    const mg = $("manage"); if (mg) mg.onclick = async () => { try { const r = await api("POST", "/api/billing-portal", {}); location.href = r.url; } catch (err) { $("billingMsg").className = "msg err"; $("billingMsg").textContent = err.message; } };
  };
  const load = async () => { render(await api("GET", "/api/overview")); await loadPolicies(); await loadMembers(); await loadActivity(false); };
  const recoveryLeft = (n) => { $("recoveryLeft").textContent = n === 1 ? "1 recovery code is left." : n + " recovery codes are left."; };
  const showCodes = (codes) => { $("recoveryCodes").textContent = codes.join("\\n"); $("recoveryBox").hidden = false; recoveryLeft(codes.length); };
  const mfaShow = (on, left) => { $("mfaState").textContent = on ? "on" : "off"; $("mfaStart").hidden = on; $("mfaOffForm").hidden = !on; $("recoveryForm").hidden = !on; $("mfaSetupBox").hidden = true; if (!on) $("recoveryBox").hidden = true; if (left !== undefined) recoveryLeft(left); };
  $("mfaStart").onclick = async () => { try { const r = await api("POST", "/api/mfa/setup", {}); $("mfaQr").innerHTML = r.qr; $("mfaSecret").textContent = r.secret; $("mfaUri").textContent = r.uri; $("mfaSetupBox").hidden = false; $("mfaStart").hidden = true; $("accountMsg").textContent = ""; } catch (err) { note("accountMsg", err.message, false); } };
  $("mfaOnForm").onsubmit = async (e) => { e.preventDefault(); try { const r = await api("POST", "/api/mfa/enable", { code: $("mfaOnCode").value }); $("mfaOnCode").value = ""; mfaShow(true); showCodes(r.recoveryCodes); note("accountMsg", "Two-step sign-in is on.", true); } catch (err) { note("accountMsg", err.message, false); } };
  $("mfaOffForm").onsubmit = async (e) => { e.preventDefault(); try { await api("POST", "/api/mfa/disable", { code: $("mfaOffCode").value }); $("mfaOffCode").value = ""; mfaShow(false); note("accountMsg", "Two-step sign-in is off.", true); } catch (err) { note("accountMsg", err.message, false); } };
  $("recoveryForm").onsubmit = async (e) => { e.preventDefault(); try { const r = await api("POST", "/api/mfa/recovery", { code: $("recoveryCode").value }); $("recoveryCode").value = ""; showCodes(r.recoveryCodes); note("accountMsg", "New recovery codes are made. The old codes no longer work.", true); } catch (err) { note("accountMsg", err.message, false); } };
  $("pwMail").hidden = !MAIL; $("pwNoMail").hidden = MAIL;
  $("pwForm").onsubmit = async (e) => { e.preventDefault(); try { await api("POST", "/api/password/change", { current: $("pwCurrent").value, password: $("pwNew").value }); $("pwCurrent").value = ""; $("pwNew").value = ""; note("pwMsg", "Your password is changed. Other sessions are signed out.", true); } catch (err) { note("pwMsg", err.message, false); } };
  const ROLE_LABEL = { readonly: "Read-only", reviewer: "Reviewer", admin: "Admin", owner: "Owner" };
  const ROLE_DESC = { readonly: "Looks at everything. Changes nothing.", reviewer: "Looks at everything and publishes policy versions.", admin: "Does what a reviewer does, and manages API keys and members below owner.", owner: "Manages everything, including billing and owners." };
  const roleChoices = () => ROLES.filter((r) => r !== "owner" || can("owner")).map((r) => [r, ROLE_LABEL[r], ROLE_DESC[r]]);
  const hint = () => { $("inviteRoleHint").textContent = ROLE_DESC[$("inviteRole").value]; };
  $("inviteRole").onchange = hint;
  const loadMembers = async () => {
    const r = await api("GET", "/api/members");
    $("nMembers").textContent = r.members.length;
    $("inviteRole").innerHTML = roleChoices().map(([v, label]) => "<option value=" + v + ">" + label + "</option>").join(""); hint();
    const owners = r.members.filter((m) => m.role === "owner").length;
    $("memberRows").innerHTML = r.members.map((m) => {
      const mine = can("admin") && (m.role !== "owner" || can("owner")), last = m.role === "owner" && owners === 1;
      return "<tr><td>" + esc(m.email) + "</td><td>" + esc(ROLE_LABEL[m.role]) + (mine && !last ? " <button class=link data-setrole=" + m.id + " data-role=" + m.role + ">Change</button>" : "") + "</td><td>" + esc(m.joinedAt.slice(0, 10)) + "</td><td>" + (m.mfa ? "on" : "off") + "</td><td>" + (last ? "<span class=muted>Last owner</span>" : mine ? "<button class=link data-rmmember=" + m.id + ">Remove</button>" : "") + "</td></tr>";
    }).join("");
    $("inviteRows").innerHTML = r.invites.map((i) => "<tr><td>" + esc(i.email) + "</td><td>" + esc(ROLE_LABEL[i.role]) + (i.valid ? "" : " <span class=muted>(no longer valid: older than seven days, or its sender can no longer give this role)</span>") + "</td><td class=mono>" + esc(i.invitedBy) + "</td><td>" + esc(i.createdAt.slice(0, 10)) + "</td><td>" + (can("admin") ? "<button class=link data-rminvite=\\"" + esc(i.email) + "\\">Cancel</button>" : "") + "</td></tr>").join("") || "<tr><td colspan=5 class=muted>none</td></tr>";
  };
  const membersDo = async (path, body, done) => { try { await api("POST", path, body); toast(done, true); } catch (err) { toast(err.message, false); } await loadMembers(); };
  $("inviteForm").onsubmit = async (e) => { e.preventDefault(); const to = $("inviteEmail").value; try { const r = await api("POST", "/api/members", { email: to, role: $("inviteRole").value }); toast(r.emailSent ? "Invite sent to " + to + "." : "The invite is saved, but the email did not go out to " + to + ". Ask them to sign in at " + location.origin + "/ with that address and accept the invite.", r.emailSent); $("inviteEmail").value = ""; } catch (err) { toast(err.message, false); } await loadMembers(); };
  document.addEventListener("click", async (e) => {
    const cell = (b) => b.closest("tr").cells[0].textContent;
    const ch = e.target.closest("button[data-setrole]");
    if (ch) { const who = cell(ch), role = await ask({ title: "Change the role of " + who, ok: "Save role", current: ch.dataset.role, choices: roleChoices() }); if (role && role !== ch.dataset.role) membersDo("/api/members/" + ch.dataset.setrole + "/role", { role }, "Role of " + who + " is now " + ROLE_LABEL[role] + "."); return; }
    const rm = e.target.closest("button[data-rmmember]");
    if (rm) { const who = cell(rm); if (await ask({ title: "Remove " + who + "?", text: "This member loses access to the tenant at once.", ok: "Remove member", danger: true })) membersDo("/api/members/" + rm.dataset.rmmember + "/remove", {}, who + " is removed."); return; }
    const ri = e.target.closest("button[data-rminvite]");
    if (ri) { if (await ask({ title: "Cancel the invite to " + ri.dataset.rminvite + "?", text: "This person can no longer accept it.", ok: "Cancel invite", danger: true })) membersDo("/api/invites/remove", { email: ri.dataset.rminvite }, "Invite to " + ri.dataset.rminvite + " is cancelled."); return; }
    const ac = e.target.closest("button[data-accept]"); if (ac) { try { await api("POST", "/api/invites/accept", { tenant: ac.dataset.accept }); await enter(); } catch (err) { note("onboardMsg", err.message, false); } }
  });
  const enter = async () => {
    try {
      const me = await api("GET", "/api/me");
      accountNotice(me);
      if (me.tenant === null) { $("onboardWho").textContent = me.email; $("invites").hidden = !(me.invites || []).length; $("inviteList").innerHTML = (me.invites || []).map((i) => "<p>Join <b>" + esc(i.tenant) + "</b> as " + esc(i.role) + " <button type=button data-accept=\\"" + esc(i.tenant) + "\\">Accept</button></p>").join(""); if (me.profile) { for (const k of ["name", "company", "role"]) if (me.profile[k]) $(k).value = me.profile[k]; } previewTenant(); show("onboard"); return; }
      $("who").textContent = me.email; myEmail = me.email; $("avatar").textContent = me.email.charAt(0); $("whoMeta").textContent = me.tenant + " \u00b7 " + ROLE_LABEL[me.role]; $("whoPlan").textContent = cap(me.plan) + " plan"; myRole = me.role; $("mintForm").hidden = !can("admin"); $("policyNew").hidden = !can("reviewer"); $("inviteBox").hidden = !can("admin") || !!(me.sso && me.sso.enforced); mfaShow(me.mfa, me.recoveryCodes); show("app"); await load(); route();
    }
    catch (err) { if (err.status === 401) { show("auth"); if (location.hash === "#register" && !registering) authTab(true); if (new URLSearchParams(location.search).get("mfa") === "1") askCode(); } else { $("loadErr").textContent = err.message.charAt(0).toUpperCase() + err.message.slice(1) + "."; show("loadFail"); } }
  };
  $("retry").onclick = () => enter();
  const recheck = () => { if ($("resendVerify")) api("GET", "/api/me").then((me) => { if (me.emailVerified !== false) accountNotice(me); }, () => {}); };
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") recheck(); });
  addEventListener("focus", recheck);
  const accountNotice = (me) => {
    const parts = [];
    if (me.emailVerified === false && me.mail) parts.push("Verify your email address: we sent a link to " + esc(me.email) + ". <button type=button id=resendVerify>Send it again</button>");
    const unlinked = (me.providers || []).filter((p) => !(me.identities || []).includes(p));
    if (unlinked.length) parts.push("Sign in faster next time:" + unlinked.map((p) => "<a href='/auth/" + p + "?link=1'>Link " + (p === "github" ? "GitHub" : "Google") + "</a>").join(""));
    $("notice").innerHTML = parts.join(" &middot; ");
    $("notice").hidden = parts.length === 0;
    const b = document.getElementById("resendVerify");
    if (b) b.onclick = async () => { b.disabled = true; try { await api("POST", "/api/verify-email/resend", {}); b.textContent = "Sent"; } catch (e) { b.textContent = e.message; } };
  };
  const sha256hex = async (text) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))].map((b) => b.toString(16).padStart(2, "0")).join("");
  const loadPolicies = async () => {
    const r = await api("GET", "/api/policies");
    $("nPolicies").textContent = r.policies.length || "";
    $("policyRows").innerHTML = r.policies.map((p) => "<tr><td>" + esc(p.name) + "</td><td class=mono>" + esc(p.digest.slice(0, 16)) + "…</td><td>" + p.bytes + "</td><td>" + esc(p.createdAt.slice(0, 10)) + "</td><td class=mono>" + esc(p.createdBy.replace(/^portal:/, "")) + "</td><td><button class=link data-viewpol=\\"" + esc(p.id) + "\\">View</button>" + (can("reviewer") ? " <button class=link data-rmpol=\\"" + esc(p.id) + "\\">Remove</button>" : "") + "</td></tr>").join("") || "<tr><td colspan=6 class=muted>No versions published yet. Receipts keep their digests either way; a name is for the people reading them.</td></tr>";
  };
  $("policyText").oninput = async () => { const t = $("policyText").value; $("policyDigestPreview").textContent = t ? "sha256 " + (await sha256hex(t)).slice(0, 16) + "…" : ""; };
  $("policyNew").onclick = () => { $("publishMsg").textContent = ""; $("publishDialog").showModal(); };
  $("publishCancel").onclick = () => $("publishDialog").close();
  $("policyViewClose").onclick = () => $("policyView").close();
  $("policyForm").onsubmit = async (e) => {
    e.preventDefault(); $("publishMsg").textContent = "";
    try { const r = await api("POST", "/api/policies", { name: $("policyName").value, text: $("policyText").value }); $("publishDialog").close(); toast("Published version " + r.policy.name + " (digest " + r.policy.digest.slice(0, 16) + "…).", true); $("policyName").value = ""; $("policyText").value = ""; $("policyDigestPreview").textContent = ""; await loadPolicies(); await loadActivity(false); }
    catch (err) { note("publishMsg", err.message, false); }
  };
  $("matchForm").onsubmit = async (e) => {
    e.preventDefault(); $("matchOut").className = "msg";
    try {
      const raw = $("matchIn").value.trim(); let digest = raw;
      if (!/^[0-9a-f]{64}$/i.test(raw)) { try { const b = JSON.parse(raw); const st = JSON.parse(atob(b.envelope ? b.envelope.payload : b.payload)); digest = st.predicate && st.predicate.policy ? st.predicate.policy.policyDigest : ""; } catch { throw new Error("Paste a receipt file or a 64-character digest."); } if (!digest) throw new Error("This receipt carries no policy decision."); }
      const r = await api("GET", "/api/policies?digest=" + encodeURIComponent(digest));
      $("matchOut").className = r.match ? "msg ok" : "msg"; $("matchOut").textContent = r.match ? "Decided by \\"" + r.match.name + "\\", published " + r.match.createdAt.slice(0, 10) + " (" + digest.slice(0, 16) + "…)" : "No published version has digest " + digest.slice(0, 16) + "…; publish the file the gateway loaded to name it.";
    } catch (err) { $("matchOut").className = "msg err"; $("matchOut").textContent = err.message; }
  };
  document.addEventListener("click", async (e) => {
    const v = e.target.closest("button[data-viewpol]"); if (v) { try { const r = await api("GET", "/api/policies/" + v.dataset.viewpol); $("policyViewName").textContent = r.policy.name + " · " + r.policy.digest; $("policyViewText").textContent = r.policy.text; $("policyView").showModal(); } catch (err) { toast(err.message, false); } return; }
    const rm = e.target.closest("button[data-rmpol]"); if (rm && await ask({ title: "Remove version " + rm.closest("tr").cells[0].textContent + "?", text: "Receipts keep their digests. Only the name goes.", ok: "Remove version", danger: true })) { try { await api("POST", "/api/policies/" + rm.dataset.rmpol + "/remove", {}); await loadPolicies(); await loadActivity(false); toast("Version removed.", true); } catch (err) { toast(err.message, false); } }
  });
  $("mintForm").onsubmit = async (e) => {
    e.preventDefault();
    if (!$("minted").hidden && !(await ask({ title: "Replace the key that is still shown?", text: "You did not confirm that you saved it. We show a key one time.", ok: "Continue" }))) return;
    try { const r = await api("POST", "/api/keys", { label: $("label").value }); $("mintedTok").textContent = r.token; $("minted").hidden = false; toast("Key created" + (r.label ? ": " + r.label : "") + ". We keep only its hash, " + r.tokenHash + ".", true); await load(); } catch (err) { toast(err.message, false); }
  };
  $("savedMinted").onclick = () => { $("minted").hidden = true; $("mintedTok").textContent = ""; toast("Key hidden. We do not show it again.", true); };
  document.addEventListener("click", async (e) => {
    const b = e.target.closest("button[data-revoke]"); if (!b) return;
    if (!(await ask({ title: "Revoke key " + b.closest("tr").cells[0].textContent + " (" + b.dataset.revoke + ")?", text: "A gateway that uses it stops appending at once. You cannot undo this.", ok: "Revoke key", danger: true }))) return;
    try { await api("POST", "/api/keys/" + b.dataset.revoke + "/revoke", {}); toast("Key revoked.", true); await load(); } catch (err) { toast(err.message, false); }
  });
  if (new URLSearchParams(location.search).get("upgraded")) history.replaceState(null, "", "/#billing");
  enter();
})();
</script>
`;
