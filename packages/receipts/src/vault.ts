// The vault: one encrypted file for each upstream and user, holding that user's own credential for the upstream.
// AES-256-GCM under a 32-byte key from the environment, a fresh IV on every write, and the owner (upstream, issuer,
// subject) and the entry's id and source bound in as additional data, so a file copied to another owner's name does not
// open. Files are 0600 in a 0700 directory, written whole and renamed into place. No network: the credentials come in
// through vault-oauth.ts and the CLI, and go out through vault-oauth.ts.
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, writeSync } from "node:fs";
import { join } from "node:path";
import type { VaultConfig } from "./config.ts";
import { captureKeyFrom } from "./capture.ts";
import { takeLock } from "./lock.ts";
import { BEARER } from "./token-exchange.ts";

/** whose credential it is: the upstream, the authorisation server that issued the caller's token, and that token's subject */
export interface VaultOwner { upstream: string; issuer: string; subject: string }
export interface VaultSecret { accessToken: string; refreshToken?: string; expiresAt?: number }
export interface VaultEntry extends VaultOwner { id: string; source: "consent" | "operator"; createdAt: string; updatedAt: string; keyid: string; secret: VaultSecret }
export interface VaultListing { file: string; id: string; upstream: string; issuer: string; subject: string; source: string; createdAt: string; updatedAt: string; expiresAt?: number; refresh: boolean; key: "current" | "previous" | "unknown"; opens: boolean }

/** An entry that exists and cannot be used; the reason is a fixed text that holds nothing of the file. */
export class VaultEntryUnreadable extends Error {}
/** The entry's lock stayed with another holder for the whole wait. */
export class VaultBusy extends Error {}

/** `name` is what the operator called the person; `expiresAt` is the link's end, in ms */
export type ConsentTaken = { ok: true; owner: VaultOwner; verifier: string; name?: string; expiresAt: number } | { ok: false; why: "unknown or used" | "expired" | "unreadable" };

export interface Vault {
  /** the entry for `owner`, or null when there is none; throws VaultEntryUnreadable for one that does not open */
  read(owner: VaultOwner): VaultEntry | null;
  /** writes the entry under the current key; the caller holds the owner's lock. A refresh passes `keep`, so the id and the creation time stay */
  write(owner: VaultOwner, source: "consent" | "operator", secret: VaultSecret, keep?: { id: string; createdAt: string }): VaultEntry;
  /** true when an entry was removed */
  remove(owner: VaultOwner): Promise<boolean>;
  /** runs `fn` under the owner's file lock, waiting up to `waitMs` for another holder, then throws VaultBusy */
  locked<T>(owner: VaultOwner, waitMs: number, fn: () => Promise<T> | T): Promise<T>;
  list(): VaultListing[];
  /** rewrites every entry that is not under the current key; `unreadable` names the files that do not open */
  rekey(): Promise<{ rewritten: number; current: number; unreadable: string[] }>;
  /** stores one consent link for `owner`; returns its state, of which only the hash is kept */
  beginConsent(owner: VaultOwner, verifier: string, expiresAt: number, label?: string): string;
  /** what the browser that confirmed a link shows at the callback: a MAC of the state under the vault's current key */
  consentProof(state: string): string;
  /** spends a consent link: the second use of a state finds nothing */
  takeConsent(state: string): ConsentTaken;
  /** the same answer as takeConsent, and the link stays as it is: a page may be read before anyone consents */
  peekConsent(state: string): ConsentTaken;
  /** the consent links not yet used */
  pending(): number;
}

const ENTRY_NAME = /^[0-9a-f]{64}\.json$/;
const sha256hex = (v: string) => createHash("sha256").update(v).digest("hex");
const REFRESH = /^[\x21-\x7e]{1,4096}$/;
const SOURCES = ["consent", "operator"] as const;
const isString = (v: unknown): v is string => typeof v === "string";
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

function keyIdOf(key: Buffer): string {
  return createHash("sha256").update("agent-custody vault key\0").update(key).digest("hex").slice(0, 32);
}

function syncDir(dir: string): void {
  const fd = openSync(dir, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function privateDir(dir: string): void {
  // mkdir's mode applies only to a directory it creates: one that was there keeps its own, so it is set after
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (lstatSync(dir).isSymbolicLink()) throw new Error(`vault: ${dir} is a symbolic link; the vault is not kept through it`);
  chmodSync(dir, 0o700);
}

function writeWhole(file: string, text: string): void {
  const tmp = `${file}.${randomUUID()}.tmp`;
  const fd = openSync(tmp, "wx", 0o600);
  try {
    writeSync(fd, text);
    fsyncSync(fd);
  } catch (e) {
    closeSync(fd);
    rmSync(tmp, { force: true });
    throw e;
  }
  closeSync(fd);
  try {
    renameSync(tmp, file);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
  syncDir(join(file, ".."));
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** The vault of `cfg`. Reads the keys from `env` now: a missing or malformed one throws, without its value. Creates the directory. */
export function openVault(cfg: VaultConfig, env: Record<string, string | undefined> = process.env, now: () => number = () => Date.now()): Vault {
  const keyFrom = (variable: string): Buffer => {
    const text = env[variable];
    if (!text) throw new Error(`vault: environment variable ${variable} is not set`);
    try {
      return captureKeyFrom(text);
    } catch {
      throw new Error(`vault: the variable ${variable} does not hold a 32-byte key, as 64 hex characters or 44 characters of base64`);
    }
  };
  const current = keyFrom(cfg.keyEnv);
  const currentId = keyIdOf(current);
  const keys = new Map<string, Buffer>([[currentId, current]]);
  for (const v of cfg.previousKeyEnvs ?? []) {
    const k = keyFrom(v);
    keys.set(keyIdOf(k), k);
  }
  const dir = cfg.dir;
  const pendingDir = join(dir, "pending");
  privateDir(dir);
  privateDir(pendingDir);

  const fileOf = (o: VaultOwner) => join(dir, `${sha256hex(JSON.stringify([o.upstream, o.issuer, o.subject]))}.json`);
  const entryAad = (id: string, o: VaultOwner, source: string) => Buffer.from(JSON.stringify(["agent-custody vault entry", 1, id, o.upstream, o.issuer, o.subject, source]));
  const consentAad = (name: string, expiresAt: string) => Buffer.from(JSON.stringify(["agent-custody vault consent", 1, name, expiresAt]));

  const seal = (plain: string, aad: Buffer) => {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", current, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
    return { keyid: currentId, iv: iv.toString("base64"), ciphertext: ciphertext.toString("base64"), tag: cipher.getAuthTag().toString("base64") };
  };
  /** null when the key is not held or the file does not authenticate */
  const unseal = (h: { keyid: string; iv: string; ciphertext: string; tag: string }, aad: Buffer): string | null => {
    const key = keys.get(h.keyid);
    if (!key) return null;
    try {
      const iv = Buffer.from(h.iv, "base64");
      const tag = Buffer.from(h.tag, "base64");
      if (iv.length !== 12 || tag.length !== 16) return null;
      const decipher = createDecipheriv("aes-256-gcm", key, iv);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(Buffer.from(h.ciphertext, "base64")), decipher.final()]).toString("utf8");
    } catch {
      return null;
    }
  };

  const secretFrom = (plain: string): VaultSecret | null => {
    let v: unknown;
    try {
      v = JSON.parse(plain);
    } catch {
      return null;
    }
    if (!isObject(v) || !isString(v.accessToken) || !BEARER.test(v.accessToken)) return null;
    if (v.refreshToken !== undefined && !(isString(v.refreshToken) && REFRESH.test(v.refreshToken))) return null;
    if (v.expiresAt !== undefined && !(typeof v.expiresAt === "number" && Number.isFinite(v.expiresAt))) return null;
    return { accessToken: v.accessToken, ...(v.refreshToken !== undefined ? { refreshToken: v.refreshToken } : {}), ...(v.expiresAt !== undefined ? { expiresAt: v.expiresAt } : {}) };
  };

  const readFile = (file: string): string | null => {
    try {
      return readFileSync(file, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw new VaultEntryUnreadable("it cannot be read");
    }
  };

  const header = (text: string) => {
    let h: unknown;
    try {
      h = JSON.parse(text);
    } catch {
      h = undefined;
    }
    if (!isObject(h) || h.v !== 1 || !["id", "upstream", "issuer", "subject", "source", "createdAt", "updatedAt", "keyid", "iv", "ciphertext", "tag"].every((k) => isString(h[k])) || !(SOURCES as readonly string[]).includes(h.source as string)) throw new VaultEntryUnreadable("it is not a vault entry");
    return h as { id: string; upstream: string; issuer: string; subject: string; source: "consent" | "operator"; createdAt: string; updatedAt: string; keyid: string; iv: string; ciphertext: string; tag: string };
  };

  const open = (text: string, owner: VaultOwner): VaultEntry => {
    const h = header(text);
    if (h.upstream !== owner.upstream || h.issuer !== owner.issuer || h.subject !== owner.subject) throw new VaultEntryUnreadable("it names another upstream or user");
    if (!keys.has(h.keyid)) throw new VaultEntryUnreadable("it was written under a key that the vault does not hold");
    const plain = unseal(h, entryAad(h.id, owner, h.source));
    if (plain === null) throw new VaultEntryUnreadable("it does not authenticate under its key");
    const secret = secretFrom(plain);
    if (!secret) throw new VaultEntryUnreadable("its content is not a credential");
    return { ...owner, id: h.id, source: h.source, createdAt: h.createdAt, updatedAt: h.updatedAt, keyid: h.keyid, secret };
  };

  const read = (owner: VaultOwner): VaultEntry | null => {
    const text = readFile(fileOf(owner));
    return text === null ? null : open(text, owner);
  };

  const write: Vault["write"] = (owner, source, secret, keep) => {
    const id = keep?.id ?? randomUUID();
    const stamp = new Date(now()).toISOString();
    const createdAt = keep?.createdAt ?? stamp;
    const sealed = seal(JSON.stringify(secret), entryAad(id, owner, source));
    writeWhole(fileOf(owner), JSON.stringify({ v: 1, id, ...owner, source, createdAt, updatedAt: stamp, ...sealed }));
    return { ...owner, id, source, createdAt, updatedAt: stamp, keyid: currentId, secret };
  };

  const locked: Vault["locked"] = async (owner, waitMs, fn) => {
    const lock = `${fileOf(owner)}.lock`;
    const deadline = Date.now() + waitMs;
    for (;;) {
      const release = takeLock(lock, 180_000);
      if (release) {
        try {
          return await fn();
        } finally {
          release();
        }
      }
      if (Date.now() >= deadline) throw new VaultBusy("the entry is locked by another holder");
      await sleep(10 + Math.random() * 40);
    }
  };

  const openPending = (name: string, text: string): ConsentTaken => {
    let h: unknown;
    try {
      h = JSON.parse(text);
    } catch {
      return { ok: false, why: "unreadable" };
    }
    if (!isObject(h) || h.v !== 1 || !["expiresAt", "keyid", "iv", "ciphertext", "tag"].every((k) => isString(h[k]))) return { ok: false, why: "unreadable" };
    const sealed = h as { expiresAt: string; keyid: string; iv: string; ciphertext: string; tag: string };
    if (Date.parse(sealed.expiresAt) <= now()) return { ok: false, why: "expired" };
    const plain = unseal(sealed, consentAad(name, sealed.expiresAt));
    let p: unknown;
    try {
      p = plain === null ? undefined : JSON.parse(plain);
    } catch {
      p = undefined;
    }
    if (!isObject(p) || !["upstream", "issuer", "subject", "verifier"].every((k) => isString(p[k]))) return { ok: false, why: "unreadable" };
    return { ok: true, owner: { upstream: p.upstream as string, issuer: p.issuer as string, subject: p.subject as string }, verifier: p.verifier as string, ...(isString(p.name) ? { name: p.name } : {}), expiresAt: Date.parse(sealed.expiresAt) };
  };

  const files = (d: string) => readdirSync(d).filter((n) => ENTRY_NAME.test(n));
  const ownerOfFile = (name: string) => {
    const h = header(readFileSync(join(dir, name), "utf8"));
    return { h, owner: { upstream: h.upstream, issuer: h.issuer, subject: h.subject } };
  };

  return {
    read,
    write,
    locked,
    async remove(owner) {
      return locked(owner, 10_000, () => {
        const file = fileOf(owner);
        const existed = readFile(file) !== null;
        rmSync(file, { force: true });
        if (existed) syncDir(dir);
        return existed;
      });
    },
    list() {
      return files(dir).map((name): VaultListing => {
        try {
          const { h, owner } = ownerOfFile(name);
          let secret: VaultSecret | undefined;
          // a file whose name is not the hash of its owner does not open
          if (name === `${sha256hex(JSON.stringify([owner.upstream, owner.issuer, owner.subject]))}.json`) {
            try {
              secret = read(owner)?.secret;
            } catch {
              secret = undefined;
            }
          }
          return { file: name, id: h.id, ...owner, source: h.source, createdAt: h.createdAt, updatedAt: h.updatedAt, ...(secret?.expiresAt !== undefined ? { expiresAt: secret.expiresAt } : {}), refresh: !!secret?.refreshToken, key: h.keyid === currentId ? "current" : keys.has(h.keyid) ? "previous" : "unknown", opens: !!secret };
        } catch {
          return { file: name, id: "", upstream: "", issuer: "", subject: "", source: "", createdAt: "", updatedAt: "", refresh: false, key: "unknown", opens: false };
        }
      });
    },
    async rekey() {
      let rewritten = 0;
      let currentCount = 0;
      const unreadable: string[] = [];
      for (const name of files(dir)) {
        try {
          const { owner } = ownerOfFile(name);
          // a file whose name is not the hash of its owner is not that owner's entry: it is reported, not counted
          if (fileOf(owner) !== join(dir, name)) throw new VaultEntryUnreadable(name);
          await locked(owner, 10_000, () => {
            const entry = read(owner);
            if (!entry) return;
            if (entry.keyid === currentId) return void currentCount++;
            write(owner, entry.source, entry.secret, { id: entry.id, createdAt: entry.createdAt });
            rewritten++;
          });
        } catch {
          unreadable.push(name);
        }
      }
      return { rewritten, current: currentCount, unreadable };
    },
    beginConsent(owner, verifier, expiresAt, label) {
      for (const name of files(pendingDir)) {
        try {
          const h = JSON.parse(readFileSync(join(pendingDir, name), "utf8")) as { expiresAt?: unknown };
          if (!isString(h.expiresAt) || Date.parse(h.expiresAt) <= now()) rmSync(join(pendingDir, name), { force: true });
        } catch {
          // a file that is not read here is left for takeConsent to judge
        }
      }
      const state = randomBytes(32).toString("base64url");
      const name = sha256hex(state);
      const at = new Date(expiresAt).toISOString();
      const sealed = seal(JSON.stringify({ ...owner, verifier, ...(label !== undefined ? { name: label } : {}) }), consentAad(name, at));
      const fd = openSync(join(pendingDir, `${name}.json`), "wx", 0o600);
      try {
        writeSync(fd, JSON.stringify({ v: 1, expiresAt: at, ...sealed }));
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      syncDir(pendingDir);
      return state;
    },
    takeConsent(state) {
      const name = sha256hex(state);
      const file = join(pendingDir, `${name}.json`);
      const taken = `${file}.${randomUUID()}.taken`;
      try {
        // the rename is atomic: of two callbacks with one state, one finds the file
        renameSync(file, taken);
      } catch {
        return { ok: false, why: "unknown or used" };
      }
      let text: string;
      try {
        text = readFileSync(taken, "utf8");
      } catch {
        return { ok: false, why: "unreadable" };
      } finally {
        rmSync(taken, { force: true });
      }
      return openPending(name, text);
    },
    peekConsent(state) {
      const name = sha256hex(state);
      let text: string;
      try {
        text = readFileSync(join(pendingDir, `${name}.json`), "utf8");
      } catch {
        return { ok: false, why: "unknown or used" };
      }
      return openPending(name, text);
    },
    consentProof(state) {
      return createHmac("sha256", keys.get(currentId)!).update("agent-custody vault consent browser\n").update(state).digest("base64url");
    },
    pending() {
      return files(pendingDir).length;
    },
  };
}
