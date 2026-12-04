// Hashing, Ed25519 keys, and DSSE envelopes. No third-party crypto.
import { createHash, generateKeyPairSync, sign, verify, createPrivateKey, createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

/** Deterministic JSON: sorted keys, no whitespace, undefined dropped. Not full RFC 8785, but stable across runs. */
export function canonicalize(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") {
    // A null-prototype object: an own property named __proto__ (which JSON.parse produces) stays a property here,
    // where on a plain object the assignment would set the prototype and the key would vanish from the digest.
    const out: Record<string, unknown> = Object.create(null);
    for (const k of Object.keys(v as object).sort()) {
      const x = (v as Record<string, unknown>)[k];
      if (x !== undefined) out[k] = sortKeys(x);
    }
    return out;
  }
  return v;
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** sha256 over the canonical JSON of a value; with a salt (hex), over salt || canonical, so a digest over withheld values confirms no guess (issue #126). */
export function digestOf(value: unknown, salt?: string): string {
  const canonical = Buffer.from(canonicalize(value), "utf8");
  return sha256Hex(salt ? Buffer.concat([Buffer.from(salt, "hex"), canonical]) : canonical);
}

export interface PublicKeyRef {
  publicKey: KeyObject;
  keyid: string;
}

export interface KeyPair extends PublicKeyRef {
  privateKey: KeyObject;
}

/** keyid = sha256 of the SPKI DER encoding of the public key. */
export function keyidOf(publicKey: KeyObject): string {
  return sha256Hex(publicKey.export({ type: "spki", format: "der" }));
}

export function generateKeyPair(): KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { privateKey, publicKey, keyid: keyidOf(publicKey) };
}

/** Writes <dir>/<name>.key (PKCS8 PEM, mode 0600) and <dir>/<name>.pub (SPKI PEM). */
export function writeKeyPair(kp: KeyPair, dir: string, name: string): { keyFile: string; pubFile: string } {
  mkdirSync(dir, { recursive: true });
  const keyFile = join(dir, `${name}.key`);
  const pubFile = join(dir, `${name}.pub`);
  writeFileSync(keyFile, kp.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  writeFileSync(pubFile, kp.publicKey.export({ type: "spki", format: "pem" }));
  return { keyFile, pubFile };
}

export function loadPrivateKey(path: string): KeyPair {
  const privateKey = createPrivateKey(readFileSync(path));
  const publicKey = createPublicKey(privateKey);
  return { privateKey, publicKey, keyid: keyidOf(publicKey) };
}

export function loadPublicKey(path: string): PublicKeyRef {
  return publicKeyFromPem(readFileSync(path, "utf8"));
}

/** A public key from its SPKI PEM text, as found in a .pub file or a conformance vector. */
/** The SPKI PEM of a public key: what a grant carries as `agentKey`, and what `.pub` files hold. */
export function publicKeyToPem(publicKey: KeyObject): string {
  return publicKey.export({ type: "spki", format: "pem" }).toString();
}

export function publicKeyFromPem(pem: string): PublicKeyRef {
  const publicKey = createPublicKey(pem);
  // Every signature in a receipt is Ed25519. A key of another type must not become a trusted key.
  if (publicKey.asymmetricKeyType !== "ed25519") throw new Error("not an Ed25519 public key");
  const fault = weakEd25519Fault(Buffer.from(publicKey.export({ format: "jwk" }).x as string, "base64url"));
  if (fault) throw new Error(fault);
  return { publicKey, keyid: keyidOf(publicKey) };
}

// Ed25519 public keys whose signatures anyone can forge, or that have more than one encoding: a y of 2^255-19 or more,
// a point not on the curve, or a point of small order (the y values below, sign bit aside), as libsodium refuses.
const P25519 = 2n ** 255n - 19n;
const SMALL_ORDER_Y = new Set([0n, 1n, P25519 - 1n, 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n, 0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826n]);
const modP = (a: bigint) => ((a % P25519) + P25519) % P25519;
function powP(b: bigint, e: bigint): bigint {
  let r = 1n;
  for (b = modP(b); e > 0n; e >>= 1n, b = modP(b * b)) if (e & 1n) r = modP(r * b);
  return r;
}
const D25519 = modP(-121665n * powP(121666n, P25519 - 2n));

/** Why a raw 32-byte Ed25519 public key must not be trusted, or null when it is an ordinary key. */
export function weakEd25519Fault(raw: Uint8Array): string | null {
  if (raw.length !== 32) return `an Ed25519 public key is 32 bytes, not ${raw.length}`;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? raw[i]! & 0x7f : raw[i]!);
  if (y >= P25519) return "the Ed25519 public key is not canonically encoded";
  if (SMALL_ORDER_Y.has(y)) return "the Ed25519 public key is a point of small order, whose signatures anyone can forge";
  // on the curve when x^2 = (y^2 - 1) / (d y^2 + 1) has a square root (Euler's criterion)
  const x2 = modP((y * y - 1n) * powP(D25519 * y * y + 1n, P25519 - 2n));
  if (x2 !== 0n && powP(x2, (P25519 - 1n) / 2n) !== 1n) return "the Ed25519 public key is not a point on the curve";
  return null;
}

// ---- DSSE (https://github.com/secure-systems-lab/dsse) ----

export interface Envelope {
  payloadType: string;
  payload: string; // base64
  signatures: { keyid: string; sig: string }[]; // sig base64
}

/** The DSSE pre-authentication encoding: the bytes a DSSE signature is made over. */
export function pae(payloadType: string, payload: Buffer): Buffer {
  const header = `DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${payload.length} `;
  return Buffer.concat([Buffer.from(header), payload]);
}

export function dsseSign(payloadType: string, payloadObj: unknown, kp: KeyPair): Envelope {
  const payload = Buffer.from(canonicalize(payloadObj));
  const sig = sign(null, pae(payloadType, payload), kp.privateKey);
  return {
    payloadType,
    payload: payload.toString("base64"),
    signatures: [{ keyid: kp.keyid, sig: sig.toString("base64") }],
  };
}

/** Adds a signature over the same payload: a countersignature, the DSSE way. The envelope keeps every earlier signature. */
export function dsseCountersign(env: Envelope, kp: KeyPair): Envelope {
  const payload = Buffer.from(env.payload, "base64");
  const sig = sign(null, pae(env.payloadType, payload), kp.privateKey);
  return { ...env, signatures: [...env.signatures.filter((s) => s.keyid !== kp.keyid), { keyid: kp.keyid, sig: sig.toString("base64") }] };
}

/** Every trusted key whose signature on the envelope verifies, by keyid. Empty when none does. */
// An envelope can come from anyone (a request header, a file): every field the checks read must have its type first.
function wellFormed(env: Envelope): boolean {
  return !!env && typeof env === "object" && typeof env.payloadType === "string" && typeof env.payload === "string" && Array.isArray(env.signatures)
    && env.signatures.every((s) => !!s && typeof s === "object" && typeof s.keyid === "string" && typeof s.sig === "string");
}

export function dsseVerifiers(env: Envelope, trusted: PublicKeyRef[]): string[] {
  if (!wellFormed(env)) return [];
  const payload = Buffer.from(env.payload, "base64");
  const data = pae(env.payloadType, payload);
  const out: string[] = [];
  for (const s of env.signatures) {
    const key = trusted.find((t) => t.keyid === s.keyid);
    if (key && verify(null, data, key.publicKey, Buffer.from(s.sig, "base64"))) out.push(s.keyid);
  }
  return out;
}

export type DsseVerifyResult =
  | { ok: true; payload: unknown; keyid: string }
  | { ok: false; error: string };

/** Verifies the envelope against any of the given trusted keys, matched by keyid. */
export function dsseVerify(env: Envelope, trusted: PublicKeyRef[]): DsseVerifyResult {
  if (!wellFormed(env) || env.signatures.length === 0) {
    return { ok: false, error: "malformed envelope" };
  }
  const payload = Buffer.from(env.payload, "base64");
  const data = pae(env.payloadType, payload);
  for (const s of env.signatures) {
    const key = trusted.find((t) => t.keyid === s.keyid);
    if (!key) continue;
    const good = verify(null, data, key.publicKey, Buffer.from(s.sig, "base64"));
    if (good) {
      try {
        return { ok: true, payload: JSON.parse(payload.toString()), keyid: s.keyid };
      } catch {
        return { ok: false, error: "payload is not JSON" };
      }
    }
    return { ok: false, error: `signature by ${s.keyid.slice(0, 12)} did not verify` };
  }
  return { ok: false, error: `no trusted key matches keyids [${env.signatures.map((s) => s.keyid.slice(0, 12)).join(", ")}]` };
}
