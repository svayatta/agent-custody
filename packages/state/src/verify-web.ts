// The receipt verifier for the browser: the same checks as @agent-custody/receipts' verifyBundle, over WebCrypto.
// Asynchronous because WebCrypto is. No dependencies. Conformance is proven by running it against the published
// vectors in the test next to this file, which is how any second implementation should prove itself.
export interface Envelope { payloadType: string; payload: string; signatures: { keyid: string; sig: string }[] }
export interface Bundle { envelope: Envelope; treeHead: Envelope; inclusion: { leafIndex: number; treeSize: number; hashes: string[] } }
export interface Check { name: string; ok: boolean; detail?: string }
export interface PublicKey { key: CryptoKey; keyid: string; pem: string }
export interface Result { ok: boolean; checks: Check[]; statement: any | null; issuerNote: string | null; treeHeadSigner: "log key" | "issuer key" | null }

const RECEIPT_TYPE = "application/vnd.in-toto+json";
const PREDICATE_TYPE = "https://agent-custody.dev/receipt/v0.2";
const TREEHEAD_TYPE = "application/vnd.agent-custody.treehead+json";

// A copy of packages/receipts/src/addresses.ts: this file has no imports. Keep the two lists identical.
const V4: [string, number][] = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 4], ["240.0.0.0", 4],
];
// `::/96` holds the unspecified address, loopback, and the IPv4-compatible form; `::ffff:0:0:0/96` is SIIT; `2001::/23` is
// the IETF protocol block, Teredo included; `3ffe::/16` is the old 6bone block; `5f00::/16` holds segment routing
// identifiers. None of these prefixes is routed, so each is internal whatever it carries.
const V6: [string, number][] = [
  ["::", 96], ["::ffff:0:0:0", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 23], ["2001:db8::", 32], ["3ffe::", 16], ["3fff::", 20],
  ["5f00::", 16], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
];

function v4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    // no leading zeros: `010` is octal to getaddrinfo and an error to Python's ipaddress, so it is not an address here either
    if (!/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255) return null;
    n = n * 256 + Number(p);
  }
  return n;
}

function v6(ip: string): number[] | null {
  let s = ip.toLowerCase();
  // an embedded IPv4 tail (::ffff:10.0.0.1) becomes its two hex groups
  if (s.includes(".")) {
    const at = s.lastIndexOf(":");
    const n = at < 0 ? null : v4(s.slice(at + 1));
    if (n === null) return null;
    s = `${s.slice(0, at + 1)}${Math.floor(n / 65536).toString(16)}:${(n % 65536).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const read = (h: string) => (h === "" ? [] : h.split(":").map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN)));
  const head = read(halves[0]!);
  const rest = halves.length === 2 ? read(halves[1]!) : [];
  const fill = 8 - head.length - rest.length;
  if (halves.length === 1 ? fill !== 0 : fill < 1) return null;
  const groups = [...head, ...Array<number>(halves.length === 2 ? fill : 0).fill(0), ...rest];
  return groups.every((g) => Number.isInteger(g)) ? groups : null;
}

/** An IPv6 address without its brackets and its zone. Brackets count only as one pair around the whole text. */
function bare(ip: string): string {
  return (/^\[(.*)\]$/.exec(ip)?.[1] ?? ip).replace(/%.*$/, "");
}

function inV6(g: number[], base: number[], bits: number): boolean {
  for (let i = 0; i < 8 && bits > 0; i++, bits -= 16) {
    const mask = bits >= 16 ? 0xffff : (0xffff << (16 - bits)) & 0xffff;
    if ((g[i]! & mask) !== (base[i]! & mask)) return false;
  }
  return true;
}

/** True when `ip` is not a public address, or is not an address at all: a caller that cannot read it must not dial it. */
function internalAddress(ip: string): boolean {
  const n = v4(ip);
  if (n !== null) return V4.some(([base, bits]) => Math.floor(n / 2 ** (32 - bits)) === Math.floor(v4(base)! / 2 ** (32 - bits)));
  const g = v6(bare(ip));
  if (!g) return true;
  const embedded = embeddedV4(g);
  if (embedded) return internalAddress(embedded);
  return V6.some(([base, bits]) => inV6(g, v6(base)!, bits));
}

/** The IPv4 address inside an IPv4-mapped (::ffff:0:0/96), NAT64 (64:ff9b::/96), or 6to4 (2002::/16) address, else null: a DNS64 answer can wrap an internal IPv4 address. */
function embeddedV4(g: number[]): string | null {
  const mapped = g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff;
  const nat64 = g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0);
  const at = mapped || nat64 ? 6 : g[0] === 0x2002 ? 1 : -1;
  return at < 0 ? null : `${g[at]! >> 8}.${g[at]! & 255}.${g[at + 1]! >> 8}.${g[at + 1]! & 255}`;
}

/** The address in a canonical form (IPv4 dotted, or eight IPv6 groups; a mapped IPv4 address as IPv4), or null when it is not one. */
function canonicalAddress(ip: string): string | null {
  if (v4(ip) !== null) return ip.split(".").map(Number).join(".");
  const g = v6(bare(ip));
  if (!g) return null;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return embeddedV4(g);
  return g.map((x) => x.toString(16)).join(":");
}

/** True when `a` and `b` are the same address, written however (::1 and 0:0::1; 10.0.0.1 and ::ffff:10.0.0.1). */
function sameAddress(a: string, b: string): boolean {
  const x = canonicalAddress(a);
  return x !== null && x === canonicalAddress(b);
}

/** True when `host` is an IP address rather than a name. */
function isAddressLiteral(host: string): boolean {
  return canonicalAddress(host) !== null;
}

const DELEGATION_TYPE = "application/vnd.agent-custody.delegation+json";
const UPSTREAM_TYPE = "application/vnd.agent-custody.upstream+json";
const AUTHORIZATION_TYPE = "https://agent-custody.dev/authorization/v0.1";
const APPROVAL_TYPE = "application/vnd.agent-custody.approval+json";
const subtle = () => globalThis.crypto.subtle;

type Bytes = Uint8Array<ArrayBuffer>;
const enc = new TextEncoder();
const b64 = { decode: (s: string): Bytes => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)) };
/** non-empty base64 that encodes back to itself, so no padding or stray bit rides along; of exactly `n` bytes when given */
const b64Exact = (v: unknown, n?: number) => { try { return typeof v === "string" && v.length > 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(v) && (n === undefined || atob(v).length === n) && btoa(atob(v)) === v; } catch { return false; } };
const hex = (buf: ArrayBuffer | Uint8Array) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (h: string): Bytes => Uint8Array.from(h.match(/.{2}/g) ?? [], (x) => parseInt(x, 16));
const concat = (...parts: Bytes[]): Bytes => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const sha256 = async (data: Bytes): Promise<Bytes> => new Uint8Array(await subtle().digest("SHA-256", data));

export function canonicalize(value: unknown): string {
  const sort = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(sort);
    // null-prototype, so an own property named __proto__ survives (mirrors src/crypto.ts)
    if (v && typeof v === "object") { const o: Record<string, unknown> = Object.create(null); for (const k of Object.keys(v as object).sort()) { const x = (v as any)[k]; if (x !== undefined) o[k] = sort(x); } return o; }
    return v;
  };
  return JSON.stringify(sort(value));
}
/** sha256 over the canonical JSON. A digest over withheld values is salted from their salts, which the browser never has, so it recomputes only digests over values in clear. */
export const digestOf = async (v: unknown) => hex(await sha256(enc.encode(canonicalize(v))));

/** Loads an Ed25519 public key from SPKI PEM. keyid is the sha256 of the DER. */
export async function publicKeyFromPem(pem: string): Promise<PublicKey> {
  const der = b64.decode(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""));
  const key = await subtle().importKey("spki", der, { name: "Ed25519" }, true, ["verify"]);
  // mirrors publicKeyFromPem in the package: such a key verifies a signature that no private key made
  if (weakEd25519([...new Uint8Array(await subtle().exportKey("raw", key))])) throw new Error("the Ed25519 public key is a point of small order, is not on the curve, or is not canonically encoded");
  return { key, keyid: hex(await sha256(der)), pem };
}

function pae(payloadType: string, payload: Bytes): Bytes {
  return concat(enc.encode(`DSSEv1 ${enc.encode(payloadType).length} ${payloadType} ${payload.length} `), payload);
}

export async function dsseVerify(env: Envelope, trusted: PublicKey[]): Promise<{ ok: true; payload: any; keyid: string } | { ok: false; error: string }> {
  if (!env || typeof env.payload !== "string" || !Array.isArray(env.signatures) || env.signatures.length === 0) return { ok: false, error: "malformed envelope" };
  const payload = b64.decode(env.payload);
  const data = pae(env.payloadType, payload);
  for (const s of env.signatures) {
    const key = trusted.find((t) => t.keyid === s.keyid);
    if (!key) continue;
    const good = await subtle().verify({ name: "Ed25519" }, key.key, b64.decode(s.sig), data);
    if (good) { try { return { ok: true, payload: JSON.parse(new TextDecoder().decode(payload)), keyid: s.keyid }; } catch { return { ok: false, error: "payload is not JSON" }; } }
    return { ok: false, error: `signature by ${s.keyid.slice(0, 12)} did not verify` };
  }
  return { ok: false, error: `no trusted key matches keyids [${env.signatures.map((s) => s.keyid.slice(0, 12)).join(", ")}]` };
}

// ---- delegation chains ----
const delegationShape = (d: any) => !!d && d.version === "0.1" && typeof d.principal === "string" && typeof d.agent === "string" && Array.isArray(d.scopes) && typeof d.issuedAt === "string" && typeof d.expiresAt === "string";
function decodeDelegationPayload(env: Envelope): any {
  try { const d = JSON.parse(new TextDecoder().decode(b64.decode(env.payload))); return delegationShape(d) ? d : null; } catch { return null; }
}
export function delegationHasParent(env: Envelope): boolean {
  return decodeDelegationPayload(env)?.parent !== undefined;
}
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const P25519 = 2n ** 255n - 19n;
const SMALL_ORDER_Y = new Set([0n, 1n, P25519 - 1n, 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n, 0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826n]);
const modP = (a: bigint) => ((a % P25519) + P25519) % P25519;
function powP(b: bigint, e: bigint): bigint {
  let r = 1n;
  for (b = modP(b); e > 0n; e >>= 1n, b = modP(b * b)) if (e & 1n) r = modP(r * b);
  return r;
}
/** Mirrors weakEd25519Fault in the package: true for 32 key bytes whose signatures anyone could forge. */
function weakEd25519(raw: number[]): boolean {
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? raw[i]! & 0x7f : raw[i]!);
  if (y >= P25519 || SMALL_ORDER_Y.has(y)) return true;
  const d = modP(-121665n * powP(121666n, P25519 - 2n));
  const x2 = modP((y * y - 1n) * powP(d * y * y + 1n, P25519 - 2n));
  return x2 !== 0n && powP(x2, (P25519 - 1n) / 2n) !== 1n;
}
/** Mirrors didKeyAgentFault in the package: why a did:key agent does not check out, or null. */
async function didKeyAgentFault(did: string, agentKey: unknown): Promise<string | null> {
  const text = did.slice(9);
  const bytes: number[] = [];
  // a leading "1" is a zero byte, and an Ed25519 did:key starts with 0xed
  let good = did.length <= 100 && did.startsWith("did:key:z") && text[0] !== "1";
  for (const ch of good ? text : "") {
    let carry = BASE58.indexOf(ch);
    if (carry < 0) { good = false; break; }
    for (let i = bytes.length - 1; i >= 0; i--) { carry += bytes[i]! * 58; bytes[i] = carry & 0xff; carry >>= 8; }
    for (; carry; carry >>= 8) bytes.unshift(carry & 0xff);
  }
  if (!good || bytes.length !== 34 || bytes[0] !== 0xed || bytes[1] !== 0x01 || weakEd25519(bytes.slice(2))) return "the grant's did:key agent does not decode to an Ed25519 key";
  if (agentKey === undefined) return null;
  let raw: Bytes;
  try { raw = new Uint8Array(await subtle().exportKey("raw", (await publicKeyFromPem(agentKey as string)).key)); } catch { return "the grant's agentKey is not a public key"; }
  return raw.every((b, i) => b === bytes[i + 2]) ? null : "the grant's agentKey is not the key its did:key agent names";
}
/** Mirrors verifyDelegation in the package: walks a chain to a grant signed by a trusted principal key, and checks each did:key agent. */
export async function verifyDelegationChain(env: Envelope, trusted: PublicKey[]): Promise<{ ok: true; delegation: any; keyid: string; chain: any[] } | { ok: false; error: string }> {
  const checked = await walkDelegationChain(env, trusted, 1);
  if (!checked.ok) return checked;
  for (const [i, link] of checked.chain.entries()) {
    if (!link.agent.startsWith("did:key:")) continue;
    const fault = await didKeyAgentFault(link.agent, link.agentKey);
    if (fault) return { ok: false, error: (i === checked.chain.length - 1 ? "" : `link ${i} (${link.agent}): `) + fault };
  }
  return checked;
}
async function walkDelegationChain(env: Envelope, trusted: PublicKey[], depth: number): Promise<{ ok: true; delegation: any; keyid: string; chain: any[] } | { ok: false; error: string }> {
  if (env.payloadType !== DELEGATION_TYPE) return { ok: false, error: `unexpected payloadType ${env.payloadType}` };
  if (depth > 4) return { ok: false, error: "delegation chain deeper than 4" };
  const unverified = decodeDelegationPayload(env);
  if (!unverified) return { ok: false, error: "malformed delegation" };
  if (unverified.parent === undefined) {
    const r = await dsseVerify(env, trusted);
    if (!r.ok) return r;
    if (!delegationShape(r.payload)) return { ok: false, error: "malformed delegation" };
    return { ok: true, delegation: r.payload, keyid: r.keyid, chain: [r.payload] };
  }
  const up = await walkDelegationChain(unverified.parent, trusted, depth + 1);
  if (!up.ok) return { ok: false, error: `link ${depth}: ${up.error}` };
  const parent = up.delegation;
  if (typeof parent.agentKey !== "string") return { ok: false, error: `link ${depth}: ${parent.agent} holds no agent key and cannot delegate` };
  let parentKey: PublicKey;
  try { parentKey = await publicKeyFromPem(parent.agentKey); } catch { return { ok: false, error: `link ${depth}: the agent key named for ${parent.agent} is not a public key` }; }
  const r = await dsseVerify(env, [parentKey]);
  if (!r.ok) return { ok: false, error: `link ${depth}: not signed by ${parent.agent}'s key: ${r.error}` };
  const d = r.payload;
  if (!delegationShape(d)) return { ok: false, error: "malformed delegation" };
  if (d.principal !== parent.principal) return { ok: false, error: `link ${depth}: principal changed from ${parent.principal} to ${d.principal}` };
  const extra = (d.scopes as string[]).filter((s) => !parent.scopes.includes(s));
  if (extra.length) return { ok: false, error: `link ${depth}: ${d.agent} was given scopes ${parent.agent} does not hold: ${extra.join(", ")}` };
  const [ci, ce, pi, pe] = [d.issuedAt, d.expiresAt, parent.issuedAt, parent.expiresAt].map((x) => Date.parse(x));
  if ([ci, ce, pi, pe].some(Number.isNaN)) return { ok: false, error: `link ${depth}: a window timestamp is not a date` };
  if (ci < pi || ce > pe) return { ok: false, error: `link ${depth}: ${d.agent}'s window is not inside ${parent.agent}'s` };
  return { ok: true, delegation: d, keyid: up.keyid, chain: [...up.chain, d] };
}

// ---- RFC 6962 / 9162 ----
const leafHash = (data: string) => sha256(concat(new Uint8Array([0]), enc.encode(data)));
const nodeHash = (l: Bytes, r: Bytes) => sha256(concat(new Uint8Array([1]), l, r));
// every hash a proof check reads is 32 bytes: a proof hash and a root are each a string of 64 lowercase hex digits;
// sizes and indices are integers, since the loops halve them with Math.floor
const HASH_HEX = /^[0-9a-f]{64}$/;
const isHash = (x: unknown): x is string => typeof x === "string" && HASH_HEX.test(x);
const isSize = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0;
// exact for every safe integer: `(n & (n - 1)) === 0` reads only the low 32 bits of n
const isPowerOfTwo = (n: number) => { let k = 1; while (k < n) k *= 2; return k === n; };
const EMPTY_ROOT = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
export async function verifyInclusion(leaf: Bytes, proof: Bundle["inclusion"], rootHex: string): Promise<boolean> {
  if (!isSize(proof.leafIndex) || !isSize(proof.treeSize)) return false;
  let fn = proof.leafIndex, sn = proof.treeSize - 1;
  if (fn < 0 || sn < 0 || fn > sn) return false;
  if (leaf.length !== 32 || !isHash(rootHex) || !Array.isArray(proof.hashes) || !proof.hashes.every(isHash)) return false;
  let r = leaf;
  for (const h of proof.hashes) {
    if (sn === 0) return false;
    const p = unhex(h);
    if (fn % 2 === 1 || fn === sn) { r = await nodeHash(p, r); if (fn % 2 === 0) { while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); } } }
    else r = await nodeHash(r, p);
    fn = Math.floor(fn / 2); sn = Math.floor(sn / 2);
  }
  return sn === 0 && hex(r) === rootHex;
}
export async function verifyConsistency(oldSize: number, oldRoot: string, newSize: number, newRoot: string, proofHex: string[]): Promise<boolean> {
  if (!isSize(oldSize) || !isSize(newSize) || oldSize > newSize) return false;
  if (!isHash(oldRoot) || !isHash(newRoot) || !Array.isArray(proofHex) || !proofHex.every(isHash)) return false;
  // the empty tree has one root, sha256 of nothing; any other root at size 0, old or new, is a head no log could have signed
  if (oldSize === 0) return proofHex.length === 0 && oldRoot === EMPTY_ROOT && (newSize > 0 || newRoot === EMPTY_ROOT);
  if (oldSize === newSize) return proofHex.length === 0 && oldRoot === newRoot;
  if (proofHex.length === 0) return false;
  const proof = proofHex.map(unhex);
  if (isPowerOfTwo(oldSize)) proof.unshift(unhex(oldRoot));
  let fn = oldSize - 1, sn = newSize - 1;
  while (fn % 2 === 1) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
  let fr = proof[0]!, sr = proof[0]!;
  for (const c of proof.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) { fr = await nodeHash(c, fr); sr = await nodeHash(c, sr); while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); } }
    else sr = await nodeHash(sr, c);
    fn = Math.floor(fn / 2); sn = Math.floor(sn / 2);
  }
  return sn === 0 && hex(fr) === oldRoot && hex(sr) === newRoot;
}

const ISSUER_NOTE: Record<string, string> = {
  gateway: "enforced outside the agent's process; the agent could neither skip nor forge this receipt",
  sdk: "self-reported by the agent's own process; tamper-evident after issue, but nothing here was enforced outside the agent",
  door: "enforced in front of the business's own HTTP surface; the arriving party could not forge this receipt and is attested only when it presented a grant, and a request that reached the origin some other way leaves no receipt",
  "door/authz": "decided by the door for a proxy in front of the business's own HTTP surface (nginx auth_request or Envoy ext_authz): the receipt records the decision, not the result, since the proxy relayed an allowed request and the door saw neither its body nor the origin's answer; the arriving party could not forge this receipt and is attested only when it presented a grant",
  guardian: "decided by an ACS Guardian outside the agent's process and signed with its own key, so the decision is attributable to it; the call is the agent's own report, and the agent could skip the Guardian or ignore its answer",
  egress: "observed by a forward proxy in the agent's network path, for a connection that went around the gateway: where it went and how much, never what was sent; the agent is known only by the proxy credential the witness checked, and a connection that skipped the proxy (no lockdown) leaves no receipt at all",
};
/** What kind of evidence the issuer gives; a door answering a proxy's authz check gives a decision only. */
const issuerNote = (issuer: { kind: string; framework?: string }) => (issuer.kind === "door" && issuer.framework === "authz" ? ISSUER_NOTE["door/authz"]! : ISSUER_NOTE[issuer.kind] ?? "unknown issuer kind");
const short = (s: string) => s.slice(0, 12);

export interface Options { issuerKeys: PublicKey[]; principalKeys: PublicKey[]; approvalKeys?: PublicKey[]; idp?: { issuer: string; keys: IdpKey[]; clientId?: string }; logKeys?: PublicKey[]; upstreamKeys?: PublicKey[]; findingsKeys?: PublicKey[]; evaluatorKeys?: PublicKey[]; policyKeys?: PublicKey[]; providerSecrets?: { stripe?: string; github?: string }; logId?: string; requireStrict?: boolean; logLeaves?: (string | { pruned?: string; hash?: string })[] }

/** Mirrors headKeys in src/verify.ts: a reader who gives log keys accepts a tree head under those keys only; the issuer keys vouch for a tree head only when no log key is given. */
const headKeys = (opts: Options) => (opts.logKeys?.length ? opts.logKeys : opts.issuerKeys);

async function hmacHex(secret: string, data: string): Promise<string> {
  const key = await subtle().importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await subtle().sign("HMAC", key, enc.encode(data)));
}
/** Whether two texts are the same bytes. The time does not show where they differ. */
function equal(a: string, b: string): boolean {
  const x = enc.encode(a), y = enc.encode(b);
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i]! ^ y[i]!;
  return diff === 0;
}

// The binding below mirrors pathValue, identifierText, receivedValues, and hasWord in src/upstream.ts.
const WORD = /[0-9A-Za-z_]/;
function hasWord(text: string, id: string): boolean {
  for (let i = text.indexOf(id); i >= 0; i = text.indexOf(id, i + 1)) {
    if (!WORD.test(text[i - 1] ?? "") && !WORD.test(text[i + id.length] ?? "")) return true;
  }
  return false;
}

async function checkProvider(att: any, secrets: { stripe?: string; github?: string }, timestamp: string, result: unknown): Promise<{ ok: boolean; detail: string }> {
  const secret = att.provider === "stripe-webhook" ? secrets.stripe : secrets.github;
  if (!secret) return { ok: false, detail: `no ${att.provider === "stripe-webhook" ? "Stripe" : "GitHub"} secret given` };
  if (att.provider === "stripe-webhook") {
    // one timestamp, and one v1 signature for each secret in use while a secret rolls
    const pairs = String(att.signature).split(",").filter((kv) => kv.includes("=")).map((kv) => kv.split(/=(.*)/s, 2) as [string, string]);
    const stamps = pairs.filter(([k]) => k === "t").map(([, v]) => v);
    const v1 = pairs.filter(([k, v]) => k === "v1" && v).map(([, v]) => v);
    const t = stamps[0];
    if (stamps.length !== 1 || !t || !/^[0-9]{1,15}$/.test(t) || !v1.length) return { ok: false, detail: "Stripe-Signature header lacks t or v1" };
    const expected = await hmacHex(secret, `${t}.${att.rawBody}`);
    if (!v1.some((v) => equal(expected, v))) return { ok: false, detail: "Stripe signature does not verify with this secret" };
    const skew = Math.abs(Number(t) * 1000 - Date.parse(timestamp)) / 1000;
    if (!(skew <= 300)) return { ok: false, detail: `Stripe timestamp is ${Math.round(skew)}s from the receipt, beyond tolerance` };
  } else {
    const hexSig = String(att.signature).startsWith("sha256=") ? String(att.signature).slice(7) : "";
    if (!hexSig || !equal(await hmacHex(secret, att.rawBody), hexSig)) return { ok: false, detail: "GitHub signature does not verify with this secret" };
  }
  let body: unknown;
  try { body = JSON.parse(att.rawBody); } catch { return { ok: false, detail: "delivery body is not JSON" }; }
  // through own properties of objects, and items of lists by index
  const bound = String(att.bind).split(".").reduce<unknown>((v, k) => ((Array.isArray(v) ? /^(0|[1-9][0-9]{0,8})$/.test(k) : !!v && typeof v === "object") && Object.hasOwn(v as object, k) ? (v as Record<string, unknown>)[k] : undefined), body);
  if (bound === undefined || bound === null || bound === "") return { ok: false, detail: `delivery has no value at ${att.bind}` };
  // a string, or the digits of a safe integer: never a boolean, an object, or a list
  const id = typeof bound === "string" ? bound : Number.isSafeInteger(bound) ? String(bound) : null;
  if (id === null) return { ok: false, detail: `delivery's ${att.bind} is not a string or an integer` };
  // what the agent received, values only: never a key, and never _meta, where the delivery's own copy always contains the bound value
  const r: Record<string, unknown> = isObj(result) ? result : {};
  const stack: unknown[] = [r.content, r.isError, r.structuredContent];
  let found = false;
  while (stack.length && !found) {
    const v = stack.pop();
    if (typeof v === "string") found = hasWord(v, id);
    else if (typeof v === "number") found = String(v) === id;
    else if (v && typeof v === "object") for (const x of Object.values(v)) stack.push(x);
  }
  if (!found) return { ok: false, detail: `delivery's ${att.bind} (${id}) does not appear in the receipt's result` };
  return { ok: true, detail: `shared secret (${att.provider}, bound on ${att.bind})` };
}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === "object" && !Array.isArray(v);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const hex64 = (v: unknown) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
/** mirrors isCommitment in src/capture.ts: exactly the fields of its variant, so no clear field rides beside a commitment */
const ownKeys = (v: Record<string, unknown>, keys: string[]) => Object.keys(v).length === keys.length && keys.every((k) => Object.hasOwn(v, k));
const isCommitment = (v: any) => isObj(v) && hex64(v.sha256) && ((v.$custody === "withheld" && ownKeys(v, ["$custody", "sha256"])) || (v.$custody === "encrypted" && ownKeys(v, ["$custody", "alg", "keyid", "iv", "ciphertext", "tag", "sha256"]) && v.alg === "A256GCM" && hex64(v.keyid) && b64Exact(v.ciphertext) && b64Exact(v.iv, 12) && b64Exact(v.tag, 16)));
function operationProblem(o: unknown): string | null {
  if (!isObj(o) || (o.id !== undefined && (typeof o.id !== "string" || !UUID.test(o.id))) || typeof o.originalReceiptId !== "string" || !UUID.test(o.originalReceiptId)) return "operation ids are not UUIDs";
  if (!hex64(o.idempotencyKey) || !hex64(o.lookupDigest)) return "operation idempotencyKey or lookupDigest is not a sha256";
  if (!["submitted", "pending", "confirmed", "failed", "unknown"].includes(String(o.status)) || o.provenance !== "observed") return "operation status or provenance is invalid";
  if (!isObj(o.budget) || typeof o.budget.id !== "string" || !o.budget.id.length || o.budget.id.length > 128 || typeof o.budget.currency !== "string" || !/^[A-Z]{3}$/.test(o.budget.currency) || typeof o.budget.period !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(o.budget.period)) return "operation budget is invalid";
  return null;
}
/** Provider records are JSON in the first text result, just as the gateway's ordinary fact extraction reads them. */
function providerValue(result: unknown, path: string): unknown {
  let record: unknown;
  if (isObj(result) && Array.isArray(result.content)) {
    const text = result.content.find((c) => isObj(c) && c.type === "text");
    if (isObj(text) && typeof text.text === "string") {
      try { record = JSON.parse(text.text); } catch { return undefined; }
    }
  }
  return path.split(".").reduce<unknown>((v, k) => isObj(v) && Object.hasOwn(v, k) ? v[k] : undefined, record);
}

/** A committed authorization is sufficient original evidence after a process crash before the outcome receipt. */
type Add = (name: string, ok: boolean, detail?: string) => unknown;
const APPROVAL_VALID_DETAIL = "the precommit must record an approved statement with trusted signer observations and a check inside its validity window";
const APPROVAL_SEALED_DETAIL = "the envelope is withheld, so only the recorded status, times, and signer count are checked; disclose it or give the capture key to check the signatures";
const declaresEnvelope = (paths: string[][]) => paths.some((w) => w.length === 2 && w[0] === "approval" && w[1] === "envelope");

/** Mirror the channel checks of src/verify.ts. */
const CHANNEL_CLOCK_SKEW_SECONDS = 60;
const CHANNEL_ANSWER_CHECK = "approval answer (observed by the gateway)";
const CHANNEL_BINDING_CHECK = "approval payload binding not checked";
const CHANNEL_BINDING_DETAIL = "only the gateway's record ties the answer to this call: nothing the approver signed names it";
const CHANNEL_NAMES: Record<string, string> = { slack: "Slack", jira: "Jira", servicenow: "ServiceNow" };
const channelAnswerDetail = (c: any) => `answered in ${CHANNEL_NAMES[c.via]} by ${c.answeredBy.join(", ")}; observed by the gateway only: no approver's or IdP's signature attests it`;
const channelInWindow = (c: any, times: string[]) => times.every((t) => Date.parse(t) >= Date.parse(c.askedAt) - CHANNEL_CLOCK_SKEW_SECONDS * 1000 && Date.parse(t) < Date.parse(c.expiresAt));

/** Mirrors `precommitApproval` in src/verify.ts: `authorization approval was valid`, checked at or after `from` and at or before `until`. */
async function precommitApproval(ac: any, envelopeWithheld: boolean, argsWithheld: boolean, from: string, until: string, opts: Options, p: any) {
  if (isObj(ac) && ac.channel) {
    const valid = ac.status === "approved" && ac.provenance === "observed" && iso(ac.checkedAt) && channelInWindow(ac.channel, [ac.checkedAt]) &&
      Date.parse(ac.checkedAt) >= Date.parse(from) && Date.parse(ac.checkedAt) <= Date.parse(until) && Array.isArray(ac.approverKeyids) && ac.approverKeyids.length === 0 && ac.channel.answeredBy.length >= ac.requiredApprovers;
    return { valid, sealed: false, signed: null };
  }
  if (isObj(ac) && ac.idp) {
    const { signed, inWindow } = await idpApprovalToken(ac, p, [ac.checkedAt], opts);
    const valid = ac.status === "approved" && ac.provenance === "observed" && iso(ac.checkedAt) && signed && inWindow &&
      Date.parse(ac.checkedAt) >= Date.parse(from) && Date.parse(ac.checkedAt) <= Date.parse(until) && Array.isArray(ac.approverKeyids) && ac.approverKeyids.length === 0;
    return { valid, sealed: false, signed: null };
  }
  // Under a private rule the precommit carries a commitment to the envelope, which this verifier cannot open.
  // an envelope withheld beside arguments in clear is not a private receipt: see "approval signatures (human keys)"
  // a commitment counts as a withheld envelope only where the capture note declares it
  const sealed = envelopeWithheld && isCommitment(ac?.envelope) && argsWithheld;
  const signed = ac && !sealed && (ac.requiredApprovers === 1 || ac.requiredApprovers === 2) ? await verifyApprovalStatement(ac.envelope, opts.approvalKeys ?? [], ac.requiredApprovers) : null;
  const valid = !!ac && ac.status === "approved" && ac.provenance === "observed" && iso(ac.checkedAt) && (sealed || !!signed?.ok) &&
    (!signed?.ok || (Date.parse(ac.checkedAt) >= Date.parse(signed.approval.issuedAt) && Date.parse(ac.checkedAt) < Date.parse(signed.approval.expiresAt))) &&
    Date.parse(ac.checkedAt) >= Date.parse(from) && Date.parse(ac.checkedAt) <= Date.parse(until) &&
    Array.isArray(ac.approverKeyids) && new Set(ac.approverKeyids).size === ac.approverKeyids.length && ac.approverKeyids.length >= ac.requiredApprovers && (!signed?.ok || ac.approverKeyids.every((id: unknown) => typeof id === "string" && signed.approverKeyids.includes(id)));
  return { valid, sealed, signed };
}

const findingsKeysFor = (name: string, opts: Options) => ((name === "argsFindings" || name === "resultFindings") && opts.findingsKeys?.length ? opts.findingsKeys : opts.upstreamKeys);

/** Mirrors `attestedFactChecks` in src/verify.ts: `fact <name> signature (upstream key)` for each fact its source signed. */
async function attestedFactChecks(p: any, opts: Options, add: Add): Promise<void> {
  const withheld: string[][] = p.capture?.withheld ?? [];
  for (const [name, f] of Object.entries<any>(p.facts)) {
    if (f?.provenance !== "attested") continue;
    const label = `fact ${name} signature (upstream key)`;
    const keys = findingsKeysFor(name, opts);
    const env = f.attestation;
    const wellFormed = !!env && typeof env === "object" && typeof env.payload === "string" && Array.isArray(env.signatures);
    if (withheld.some((w) => w.length >= 3 && w[0] === "facts" && w[1] === name && w[2] === "value")) add(`fact ${name} signature not checked`, true, "the value is withheld; disclose it with the command-line verifier to check its signature");
    else if (withheld.some((w) => JSON.stringify(w) === JSON.stringify(["facts", name, "attestation"]))) add(label, false, "the value is in clear but its signature is withheld; disclose it or give the capture key to check it");
    else if (!wellFormed) add(label, false, "the fact is marked attested and carries no signature, and the capture note does not say it is withheld");
    else if (!keys?.length) add(label, false, "the fact is marked attested; give the signer's public key to check it");
    else {
      const u = await dsseVerify(env, keys);
      let ok = u.ok && env.payloadType === UPSTREAM_TYPE;
      let detail = u.ok ? (ok ? `keyid ${short(u.keyid)}` : `payload type ${env.payloadType}`) : u.error;
      if (ok && u.ok) {
        if (u.payload.receiptId !== p.receiptId) { ok = false; detail = "signed for a different receipt"; }
        else if (u.payload.tool !== p.tool.name) { ok = false; detail = `signed for tool ${u.payload.tool}`; }
        else if (u.payload.contentDigest !== await digestOf(f.value)) { ok = false; detail = "signed content differs from the result in the receipt"; }
      }
      add(label, ok, detail);
    }
  }
}

/** Mirrors `resultFactChecks` in src/verify.ts: `result fact <name> signature (upstream key)` for each fact on the result its source signed; nothing while the facts are withheld. */
async function resultFactChecks(p: any, opts: Options, add: Add): Promise<void> {
  const facts = p.resultPolicy?.facts;
  if (!isObj(facts) || isCommitment(facts)) return;
  for (const [name, f] of Object.entries<any>(facts)) {
    if (!isObj(f) || f.provenance !== "attested") continue;
    const label = `result fact ${name} signature (upstream key)`;
    const keys = findingsKeysFor(name, opts);
    const env = f.attestation;
    const wellFormed = !!env && typeof env === "object" && typeof env.payload === "string" && Array.isArray(env.signatures);
    if (!wellFormed) add(label, false, "the fact is marked attested and carries no signature");
    else if (!keys?.length) add(label, false, "the fact is marked attested; give the signer's public key to check it");
    else {
      const u = await dsseVerify(env, keys);
      let ok = u.ok && env.payloadType === UPSTREAM_TYPE;
      let detail = u.ok ? (ok ? `keyid ${short(u.keyid)}` : `payload type ${env.payloadType}`) : u.error;
      if (ok && u.ok) {
        if (u.payload.receiptId !== p.receiptId) { ok = false; detail = "signed for a different receipt"; }
        else if (u.payload.tool !== p.tool.name) { ok = false; detail = `signed for tool ${u.payload.tool}`; }
        else if (u.payload.contentDigest !== await digestOf(f.value)) { ok = false; detail = "signed content differs from the result in the receipt"; }
      }
      add(label, ok, detail);
    }
  }
}

/** Mirrors `attestedPolicyCheck` in src/verify.ts: `policy signature (policy key)` for a decision its AuthZEN service signed, bound to the call the receipt records. */
async function attestedPolicyCheck(p: any, opts: Options, add: Add): Promise<void> {
  if (p.policy?.provenance !== "attested") return;
  const label = "policy signature (policy key)";
  const withheld: string[][] = p.capture?.withheld ?? [];
  const hidden = (path: string[]) => withheld.some((w) => w.slice(0, path.length).every((s, i) => s === path[i]) || path.slice(0, w.length).every((s, i) => s === w[i]));
  const e = p.policy.authzen;
  const env = e?.attestation;
  const wellFormed = isObj(e) && typeof e.requestDigest === "string" && isObj(e.answer) && !!env && typeof env === "object" && typeof env.payload === "string" && Array.isArray(env.signatures);
  if (hidden(["policy", "authzen"])) add("policy signature not checked", true, "the service's answer is withheld; disclose it with the command-line verifier to check its signature");
  else if (!wellFormed) add(label, false, "the decision is marked attested and carries no signed answer, and the capture note does not say it is withheld");
  else if (hidden(["request", "args"]) || hidden(["delegation"]) || Object.keys(p.facts ?? {}).some((n) => hidden(["facts", n, "value"]))) add("policy signature not checked", true, "the call's arguments, facts, or grant are withheld; disclose them with the command-line verifier to check the service's answer against the call");
  else if (!opts.policyKeys?.length) add(label, false, "the decision is marked attested; give the service's public key to check it");
  else {
    const u = await dsseVerify(env, opts.policyKeys);
    let ok = u.ok && env.payloadType === UPSTREAM_TYPE;
    let detail = u.ok ? (ok ? `keyid ${short(u.keyid)}` : `payload type ${env.payloadType}`) : u.error;
    if (ok && u.ok) {
      const decision = e.answer.decision;
      if (u.payload.receiptId !== p.receiptId) { ok = false; detail = "signed for a different receipt"; }
      else if (u.payload.tool !== p.tool.name) { ok = false; detail = `signed for tool ${u.payload.tool}`; }
      else if (u.payload.contentDigest !== await digestOf({ request: e.requestDigest, answer: e.answer })) { ok = false; detail = "signed content differs from the result in the receipt"; }
      else if (!(await askedAbout(p, e.requestDigest))) { ok = false; detail = "the signed answer is about another request: its digest is not that of this call's arguments, facts, and grant"; }
      else if (typeof decision !== "boolean" || decision !== (p.policy.decision === "allow")) { ok = false; detail = `the signed answer's decision is ${JSON.stringify(decision)}, and the receipt says ${p.policy.decision}`; }
    }
    add(label, ok, detail);
  }
}

/** Mirrors `askedAbout` in src/verify.ts: the request the gateway sends for one agent of the chain (authzenRequest in src/authzen.ts), rebuilt from the receipt; the last agent's for an allow, any agent's for a deny. */
async function askedAbout(p: any, requestDigest: string): Promise<boolean> {
  if (!isObj(p.request?.args)) return false;
  const chain: string[] = [];
  let authority: Record<string, unknown>;
  let principal: unknown;
  if (p.token !== undefined && !p.delegation) {
    if (!isTokenRecord(p.token)) return false;
    chain.push(`oauth:${p.token.clientId}`);
    authority = { token: { issuer: p.token.issuer, subject: p.token.subject, clientId: p.token.clientId, scopes: p.token.scopes } };
    principal = `oauth:${p.token.subject}`;
  } else {
    const env = p.delegation?.envelope;
    const grant = env?.payloadType === DELEGATION_TYPE ? decodeDelegationPayload(env) : null;
    if (!grant) return false;
    for (let d = grant; d && chain.length <= 4; d = d.parent ? decodeDelegationPayload(d.parent) : null) chain.unshift(d.agent);
    authority = { grant: { principal: grant.principal, scopes: grant.scopes, chain } };
    principal = grant.principal;
  }
  const facts = Object.fromEntries(Object.entries(p.facts ?? {}).map(([name, f]: [string, any]) => [name, f?.value]));
  const rate = isObj(p.rate) ? { rate: { agent: p.rate.agent, tool: p.rate.tool } } : {};
  const context = { args: p.request.args, facts, ...authority, ...rate };
  for (const agentId of p.policy.decision === "allow" ? chain.slice(-1) : chain) {
    const request = { subject: { type: "agent", id: agentId, properties: { principal } }, action: { name: p.tool.name }, resource: { type: "tool", id: p.tool.name }, context };
    if (await digestOf(request) === requestDigest) return true;
  }
  return false;
}

/** Mirrors `strictChecks` in src/verify.ts. */
async function strictChecks(issuer: any, treeHead: any, opts: Options, add: Add): Promise<void> {
  add("strict mode in force", issuer.kind === "gateway" && issuer.strict === true, issuer.strict === true ? undefined : "the issuer does not say it ran in strict mode");
  // strict mode logs to a log that the operator does not run, and only that log's key shows that a tree head is its own
  const byLogKey = (await dsseVerify(treeHead, opts.logKeys ?? [])).ok;
  add("strict: tree head signed by a log key", byLogKey, byLogKey ? undefined : opts.logKeys?.length ? "none of the given log keys signed the tree head" : "give the public key of the gateway's remote log; an issuer key does not show that the log is remote");
}

/** The action an approval must name for this call: what `verifyApproval` in src/approval.ts compares. */
async function approvalMismatch(approval: any, p: any, fields: Record<string, string> | undefined): Promise<string | undefined> {
  const action: Record<string, unknown> = { principal: p.principal.id ?? "", agent: p.agent.id, tool: p.tool.name, argsDigest: await digestOf(p.request.args) };
  for (const field of ["amount", "currency", "beneficiary"]) {
    const name = fields?.[field] ?? field;
    if (Object.hasOwn(p.request.args, name)) action[field] = p.request.args[name];
  }
  return ["principal", "agent", "tool", "argsDigest", "amount", "currency", "beneficiary"].find((k) => approval[k] !== action[k]);
}

async function verifyOriginalAuthorization(bundle: Bundle, opts: Options): Promise<{ ok: boolean; checks: Check[] }> {
  const checks: Check[] = [];
  const add = (name: string, ok: boolean, detail?: string) => checks.push({ name, ok, ...(detail === undefined ? {} : { detail }) });
  const sig = await dsseVerify(bundle.envelope, opts.issuerKeys);
  const st = sig.ok ? sig.payload : null;
  const typed = !!st && bundle.envelope.payloadType === RECEIPT_TYPE && st.predicateType === AUTHORIZATION_TYPE;
  add("authorization signature (issuer key)", sig.ok && typed);
  if (!sig.ok || !st || !typed) return { ok: false, checks };
  const p = st.predicate;
  const problem = structuralProblem({ ...p, session: { id: null, toolUseId: null, provenance: "claimed" }, model: { id: null, provenance: "claimed" }, execution: { status: "withheld", provenance: "observed" } });
  add("structural parts in clear", !problem, problem ?? undefined);
  if (problem) return { ok: false, checks };
  add("authorization issued by the gateway", (p.issuer.kind === "gateway" || p.issuer.kind === "door") && p.issuer.keyid === sig.keyid, p.issuer.kind === "door" ? "a door commits a request before relaying it, as a gateway commits a call" : undefined);
  add("authorization operation is submitted", p.issuer.kind === "door" || p.operation?.status === "submitted", p.issuer.kind === "door" ? "a door has no operations" : undefined);
  add("authorization permits the original call", p.policy?.decision === "allow" ? Array.isArray(p.policy.errors) && p.policy.errors.length === 0 : p.policy?.decision === "deny" && p.policy.enforced === false);
  // the original is held to what the reader asks of the receipt, as an original receipt is
  if (opts.requireStrict) await strictChecks(p.issuer, bundle.treeHead, opts, add);
  if (p.token) {
    add("access token binds principal and agent", tokenBinds(p));
    add("access token valid at receipt time", tokenValidAt(p.token, p.timestamp));
    add("executed tool within token scope", p.token.scopes.includes(tokenScopeOf(p.token, p.tool.name)));
  } else {
    const del = p.delegation && await verifyDelegationChain(p.delegation.envelope, opts.principalKeys);
    add("delegation signature (principal key)", !!del?.ok);
    if (del?.ok) {
      const d = del.delegation;
      add("delegation binds principal and agent", d.principal === p.principal.id && d.agent === p.agent.id && p.principal.provenance === "attested" && p.principal.keyid === del.keyid);
      const at = Date.parse(p.timestamp);
      add("delegation valid at receipt time", !Number.isNaN(at) && Date.parse(d.issuedAt) <= at && at < Date.parse(d.expiresAt));
      add("executed tool within delegated scope", d.scopes.includes(p.tool.name));
    }
    await buildChecks(p, true, del?.ok ? { build: del.delegation.build, delegated: del.chain.length > 1 } : null, opts, add);
  }
  const getAt = (root: any, path: string[]) => path.reduce((v, k) => isObj(v) && Object.hasOwn(v, k) ? v[k] : undefined, root);
  const paths: string[][] = p.capture?.withheld ?? [];
  add("captured commitments are well formed", paths.every((w) => isCommitment(getAt(p, w))));
  const missingArgs = paths.some((w) => w[0] === "request" && w[1] === "args");
  add("request args digest", st.subject[0]?.digest.sha256 === p.request.argsDigest && (missingArgs || (await digestOf(p.request.args)) === p.request.argsDigest));
  // mirrors src/verify.ts: the precommit's approval must be valid and bind this authorization's own call
  if (p.approval) {
    const { valid, sealed, signed } = await precommitApproval(p.approval, declaresEnvelope(paths), missingArgs, p.timestamp, p.approval.checkedAt, opts, p);
    add("authorization approval was valid", valid, sealed ? APPROVAL_SEALED_DETAIL : APPROVAL_VALID_DETAIL);
    if (p.approval.channel) {
      add(CHANNEL_BINDING_CHECK, true, CHANNEL_BINDING_DETAIL);
    } else if (p.approval.idp) {
      const { token } = await idpApprovalToken(p.approval, p, [p.approval.checkedAt], opts);
      if (token.ok) {
        const binding = missingArgs ? { name: "approval payload binding", ok: false, detail: "the arguments are withheld, so the action digest cannot be recomputed" } : await idpBinding(p.approval, token.claims, p);
        add(binding.name, binding.ok, binding.detail);
      }
    } else if (signed?.ok) {
      if (missingArgs) {
        // the arguments stay committed, but the approval must still name this principal, agent, and tool, and be valid at the check
        const a = signed.approval;
        const at = Date.parse(p.approval.checkedAt);
        const binds = a.principal === p.principal.id && a.agent === p.agent.id && a.tool === p.tool.name && at >= Date.parse(a.issuedAt) && at < Date.parse(a.expiresAt);
        add("approval payload binding", binds, binds ? "principal, agent, and tool match; the arguments are withheld, so disclose them with the command-line verifier to recompute the rest" : "the approval names another principal, agent, or tool, or is not valid at the check time");
      } else {
        const mismatch = await approvalMismatch(signed.approval, p, p.approval.fields);
        const at = Date.parse(p.approval.checkedAt);
        const atValid = at >= Date.parse(signed.approval.issuedAt) && at < Date.parse(signed.approval.expiresAt);
        add("approval payload binding", !mismatch && atValid, mismatch ? `approval ${mismatch} does not match this call` : atValid ? "principal, agent, tool, full arguments, amount, currency, and beneficiary match" : "approval has expired or is not yet valid");
      }
    }
  }
  await attestedFactChecks(p, opts, add);
  await attestedPolicyCheck(p, opts, add);
  const th = await dsseVerify(bundle.treeHead, headKeys(opts));
  // a tree size is a count: a tree head with a size of another type does not verify, and no tree computation reads it
  const sized = th.ok && isSize(th.payload?.treeSize);
  add("tree head signature", sized && bundle.treeHead.payloadType === TREEHEAD_TYPE);
  if (th.ok && sized) {
    const head = th.payload;
    if (opts.logId !== undefined) add("tree head names the expected log", head.log === opts.logId);
    add("log inclusion proof", head.treeSize === bundle.inclusion.treeSize && await verifyInclusion(await leafHash(canonicalize(bundle.envelope)), bundle.inclusion, head.rootHash));
    if (opts.logLeaves) {
      const hashes: Bytes[] = [];
      for (const l of opts.logLeaves) hashes.push(typeof l === "string" ? await leafHash(l) : unhex((l.pruned ?? l.hash)!));
      add("log file root matches tree head", head.treeSize <= hashes.length && await rootOf(hashes, head.treeSize) === head.rootHash);
    }
  }
  return { ok: checks.every((c) => c.ok), checks };
}

/** mirrors isApprovalTime in src/approval.ts: an ISO time with an offset, as the approval and the receipt's approval record write it */
const iso = (v: unknown) => {
  if (typeof v !== "string") return false;
  const m = /^(\d{4})-(\d{2})-(\d{2})T([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(v);
  if (!m || !Number.isFinite(Date.parse(v))) return false;
  const y = Number(m[1]), month = Number(m[2]), day = Number(m[3]);
  const days = [31, y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1]!;
};
const isSha = (v: unknown) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const BUILD_RESULT_TYPE = "application/vnd.agent-custody.build-result+json";
/** Mirrors verifyBuildResult in src/build.ts: the evaluator's signed result, with exactly its own fields. */
async function verifyBuildResult(env: any, keys: PublicKey[]): Promise<{ ok: true; result: any; keyid: string } | { ok: false; error: string }> {
  try {
    if (env.payloadType !== BUILD_RESULT_TYPE) return { ok: false, error: "it is not a build result" };
    const signed = await dsseVerify(env, keys);
    if (!signed.ok) return { ok: false, error: "no trusted evaluator key signed it" };
    const r = signed.payload;
    const only = (o: any, names: string[]) => isObj(o) && Object.keys(o).length === names.length && names.every((k) => Object.hasOwn(o, k));
    const count = (n: unknown) => Number.isSafeInteger(n) && (n as number) >= 0;
    const ok = only(r, ["version", "build", "suite", "resultsDigest", "passed", "failed", "issuedAt", "expiresAt"]) && r.version === "0.1" && isSha(r.build) && only(r.suite, ["name", "digest"]) && typeof r.suite.name === "string" && r.suite.name.length > 0 && isSha(r.suite.digest) &&
      isSha(r.resultsDigest) && count(r.passed) && count(r.failed) && iso(r.issuedAt) && iso(r.expiresAt) && Date.parse(r.expiresAt) > Date.parse(r.issuedAt);
    return ok ? { ok: true, result: r, keyid: signed.keyid } : { ok: false, error: "it is malformed" };
  } catch {
    return { ok: false, error: "it is malformed" };
  }
}
/** Mirrors buildChecks in src/verify.ts. */
async function buildChecks(p: any, forwarded: boolean, grant: { build?: unknown; delegated: boolean } | null, opts: Options, add: (name: string, ok: boolean, detail?: string) => unknown): Promise<void> {
  const b = p.build;
  if (!b) return;
  add("tested build consistent with execution", p.issuer.kind === "gateway" && (!forwarded || b.status === "tested"), b.status === "refused" ? `build refused: ${b.reason ?? "not tested"}` : undefined);
  if (b.status !== "tested") return;
  add("tested build is the grant's build", !!grant && !grant.delegated && grant.build === b.digest, !grant ? "no verified grant names a build" : grant.delegated ? "the grant is delegated" : `${short(b.digest)}; what was registered and tested, not what is running`);
  const signed = await verifyBuildResult(b.result, opts.evaluatorKeys ?? []);
  add("build result signature (evaluator key)", signed.ok, signed.ok ? `keyid ${short(signed.keyid)}` : opts.evaluatorKeys?.length ? signed.error : "give the evaluator's public key to check it");
  if (!signed.ok) return;
  const r = signed.result;
  const t = Date.parse(b.checkedAt);
  const ok = r.build === b.digest && r.passed > 0 && r.failed === 0 && t >= Date.parse(r.issuedAt) && t < Date.parse(r.expiresAt) && t >= Date.parse(p.timestamp);
  add("build result passing and in force", ok, `${r.passed} passed, ${r.failed} failed in ${r.suite.name}; ${r.issuedAt} .. ${r.expiresAt}`);
}
/** mirrors isTokenRecord in src/verify.ts: what the issuer checked of an access token, never the token */
const isTokenRecord = (t: unknown) =>
  isObj(t) && typeof t.issuer === "string" && typeof t.subject === "string" && typeof t.clientId === "string" && typeof t.audience === "string" && typeof t.keyid === "string" &&
  Array.isArray(t.scopes) && t.scopes.every((x: unknown) => typeof x === "string") && iso(t.expiresAt) && (t.notBefore === undefined || iso(t.notBefore)) &&
  iso(t.issuedAt) && (t.jti === undefined || typeof t.jti === "string") && (t.scopePrefix === undefined || typeof t.scopePrefix === "string") &&
  Number.isSafeInteger(t.clockSkewSeconds) && t.clockSkewSeconds >= 0 && t.provenance === "observed";
/** mirrors tokenBinds in src/verify.ts: the principal and the agent are oauth: and the token's subject and client, observed, on a gateway or door receipt */
const tokenBinds = (p: any): boolean => !!p.token && (p.issuer.kind === "gateway" || p.issuer.kind === "door") && p.principal.provenance === "observed" && p.principal.id === `oauth:${p.token.subject}` && p.agent.provenance === "observed" && p.agent.id === `oauth:${p.token.clientId}`;
/** mirrors scopeOf in src/access-token.ts: the scope that names a tool, or at the door a route */
const tokenScopeOf = (t: any, tool: string): string => `${t.scopePrefix ?? ""}${tool}`;
/** mirrors accessTokenProblem in src/access-token.ts: inside [notBefore, expiresAt), widened by the clock skew the issuer allowed */
const tokenValidAt = (t: any, at: string): boolean => {
  const ms = Date.parse(at);
  const skew = t.clockSkewSeconds * 1000;
  return !Number.isNaN(ms) && (t.notBefore === undefined || ms >= Date.parse(t.notBefore) - skew) && ms < Date.parse(t.expiresAt) + skew;
};
const STRUCTURAL_TOP = new Set(["receiptId", "timestamp", "issuer", "principal", "agent", "delegation", "token", "tool", "authorization", "build", "capture"]);
// The approval record's envelope and reason are withheld under a private rule; its status, times, and signer ids are not.
const STRUCTURAL_IN: Record<string, Set<string>> = { approval: new Set(["status", "requiredApprovers", "checkedAt", "consumedAt", "approverKeyids", "fields", "channel", "provenance"]), request: new Set(["argsDigest", "provenance"]), execution: new Set(["status", "resultDigest", "provenance"]), policy: new Set(["decision", "reasons", "policyDigest", "enforced", "provenance"]), consumed: new Set(["provenance"]), session: new Set(["provenance"]), model: new Set(["provenance"]), operation: new Set(["idempotencyKey", "lookupDigest", "status", "budget", "originalReceiptId", "provenance"]), reconciliation: new Set(["original", "lookup"]), resultPolicy: new Set(["decision", "reasons", "policyDigest", "enforced", "provenance", "outcome"]) };
const pathTextOf = (w: string[]) => w.map((s) => (/^[A-Za-z0-9_$-]+$/.test(s) ? s : JSON.stringify(s))).join(".");
/** Why a capture note is malformed or names a structural part, or null. */
function noteProblem(note: unknown): string | null {
  if (!isObj(note) || (note.mode !== "digest" && note.mode !== "encrypted") || !Array.isArray(note.withheld)) return "the capture note is malformed";
  if (new Set(note.withheld.map((w: unknown) => JSON.stringify(w))).size !== note.withheld.length) return "the capture note names a path twice";
  for (const w of note.withheld) {
    if (!Array.isArray(w) || w.length === 0 || !w.every((s: unknown) => typeof s === "string" && s.length > 0)) return "the capture note names a malformed path";
    const path = w as string[];
    if (note.withheld.some((o: unknown) => Array.isArray(o) && o.length > path.length && path.every((s, i) => o[i] === s))) return "the capture note names a path inside another";
    const head = path[0]!;
    // a structural part, the object above it, or a path inside it; the Python verifier applies the same rule
    const named = STRUCTURAL_TOP.has(head) || (Object.hasOwn(STRUCTURAL_IN, head) && (path.length === 1 || STRUCTURAL_IN[head]!.has(path[1]!))) || head === "facts" && (path.length <= 2 || path[2] === "tool" || path[2] === "provenance") || (head === "execution" && path[1] === "upstream" && (path.length === 2 || path[2] === "provider")) || (head === "execution" && path[1] === "result" && path[2] === "isError") || (head === "resultPolicy" && path[1] === "redaction" && !(path[2] === "fields" && path.length >= 4));
    if (named) return `the capture note names a structural part: ${pathTextOf(path)}`;
  }
  return null;
}
/** The paths a well-formed capture note names; a malformed note names none, as in the Python verifier. */
function notePaths(p: { capture?: unknown } | undefined): string[][] {
  const note = p?.capture;
  return note === undefined || noteProblem(note) !== null ? [] : (note as { withheld: string[][] }).withheld;
}
/** mirrors src/verify.ts labelProblem: a label stronger than its evidence, or null */
function labelProblem(p: Record<string, unknown>): string | null {
  const sdk = (isObj(p.issuer) ? p.issuer.kind : undefined) === "sdk";
  const facts = (f: unknown): [string, unknown][] => (isObj(f) ? Object.values(f).map((x) => ["fact", x]) : []);
  const parts: [string, unknown][] = [...Object.entries(p), ...facts(p.facts), ...facts(isObj(p.resultPolicy) ? p.resultPolicy.facts : undefined)];
  for (const [name, part] of parts) {
    const label = isObj(part) ? part.provenance : undefined;
    if (label === undefined) continue;
    if (label !== "attested" && label !== "observed" && label !== "claimed") return `${name} has a provenance that is not attested, observed, or claimed`;
    if (label === "attested" && !["principal", "delegation", "fact", "policy"].includes(name) && !(name === "agent" && p.delegation !== undefined)) return `${name} is labelled attested, and nothing in the receipt attests it`;
    if (label === "observed" && sdk) return `${name} is labelled observed, and an SDK only claims`;
  }
  return null;
}

/** mirrors src/verify.ts structuralProblem: a capture note may never name what a verifier reads to run its checks, and those parts must be what every check assumes */
export function structuralProblem(p: unknown): string | null {
  if (!isObj(p)) return "the predicate is not an object";
  if (p.capture !== undefined) {
    const problem = noteProblem(p.capture);
    if (problem) return problem;
  }
  if (typeof p.receiptId !== "string" || typeof p.timestamp !== "string") return "receiptId or timestamp is not a string";
  if (!isObj(p.issuer) || !isObj(p.principal) || !isObj(p.agent) || !isObj(p.session) || !isObj(p.model)) return "issuer, principal, agent, session, or model is not an object";
  if (p.principal.provenance === "attested" && typeof p.principal.keyid !== "string") return "an attested principal has no keyid";
  if (!isObj(p.tool) || typeof p.tool.name !== "string") return "tool.name is not a string";
  if (!isObj(p.request) || typeof p.request.argsDigest !== "string" || !isObj(p.request.args)) return "request.args or request.argsDigest is not what it should be";
  if (!isObj(p.execution) || typeof p.execution.status !== "string" || !["executed", "failed", "denied", "error", "withheld"].includes(p.execution.status)) return "execution.status is not a status";
  if (p.policy !== null && (!isObj(p.policy) || (p.policy.decision !== "allow" && p.policy.decision !== "deny") || !Array.isArray(p.policy.reasons) || typeof p.policy.policyDigest !== "string")) return "policy is neither null nor a decision";
  if (isObj(p.policy) && p.policy.errors !== undefined && !Array.isArray(p.policy.errors) && !isCommitment(p.policy.errors)) return "policy.errors is not a list";
  if (!isObj(p.facts) || Object.values(p.facts).some((f) => !isObj(f) || typeof f.tool !== "string")) return "facts is not a map of facts";
  if (p.consumed !== undefined && !isObj(p.consumed)) return "consumed is not an object";
  if (p.delegation !== undefined && (!isObj(p.delegation) || !isObj(p.delegation.envelope))) return "delegation is not a signed envelope";
  if (p.token !== undefined && !isTokenRecord(p.token)) return "token is not an access token record";
  if (p.token !== undefined && p.delegation !== undefined) return "a receipt carries a grant or an access token, not both";
  if (p.authorization !== undefined && (!isObj(p.authorization) || !isObj(p.authorization.envelope) || !isObj(p.authorization.treeHead) || !isObj(p.authorization.inclusion))) return "authorization is not a bundle";
  if (p.build !== undefined) {
    const b = p.build;
    if (!isObj(b) || (b.status !== "tested" && b.status !== "refused") || (b.digest !== undefined && !isSha(b.digest)) || (b.reason !== undefined && typeof b.reason !== "string") || (b.result !== undefined && !isObj(b.result)) || !iso(b.checkedAt) || b.provenance !== "observed") return "build is not a tested build record";
    if (b.status === "tested" && (b.digest === undefined || b.result === undefined)) return "a tested build has no digest and result";
  }
  if (p.approval !== undefined) {
    const a = p.approval;
    if (!isObj(a) || typeof a.status !== "string" || !["approved", "denied"].includes(a.status) || (a.requiredApprovers !== 1 && a.requiredApprovers !== 2) || !iso(a.checkedAt) || !Array.isArray(a.approverKeyids) || !a.approverKeyids.every((k: unknown) => typeof k === "string") || a.provenance !== "observed") return "approval is not an approval record";
    if (a.consumedAt !== undefined && !iso(a.consumedAt)) return "approval consumption time is not a timestamp";
    if (a.fields !== undefined && (!isObj(a.fields) || Object.entries(a.fields).some(([k, v]) => !["amount", "currency", "beneficiary"].includes(k) || typeof v !== "string" || !v.length))) return "approval field mapping is malformed";
    if (a.idp !== undefined) {
      const i = a.idp;
      const nonempty = (v: unknown) => typeof v === "string" && v.length > 0;
      if (!isObj(i) || i.attestedBy !== "idp-key" || !nonempty(i.issuer) || !nonempty(i.clientId) || !nonempty(i.approver) || (i.subject !== undefined && !nonempty(i.subject)) || (i.binding !== "authorization_details" && i.binding !== "binding_message") || !hex64(i.actionDigest) || (i.token !== undefined && typeof i.token !== "string")) return "approval idp is not an IdP approval record";
      if (a.envelope !== undefined) return "an approval the IdP attested carries no approval envelope";
    }
    if (a.channel !== undefined) {
      const c = a.channel;
      if (!isObj(c) || c.observedBy !== "gateway" || !["slack", "jira", "servicenow"].includes(c.via as string) || typeof c.ref !== "string" || !/^[A-Za-z0-9._/-]{1,200}$/.test(c.ref) ||
        !Array.isArray(c.answeredBy) || !c.answeredBy.every((x: unknown) => typeof x === "string" && /^[A-Za-z0-9:_-]{1,128}$/.test(x)) || new Set(c.answeredBy).size !== c.answeredBy.length ||
        !iso(c.askedAt) || !iso(c.expiresAt) || !(Date.parse(c.askedAt) < Date.parse(c.expiresAt))) return "approval channel is not a channel approval record";
      if (a.envelope !== undefined || a.idp !== undefined) return "an approval observed in a channel carries no approval envelope or IdP token";
    }
  }
  if (p.operation !== undefined) {
    const problem = operationProblem(p.operation);
    if (problem) return problem;
  }
  if (p.reconciliation !== undefined) {
    const r = p.reconciliation;
    if (!isObj(r) || !isObj(r.original) || !isObj(r.original.envelope) || !isObj(r.original.treeHead) || !isObj(r.original.inclusion) || !isObj(r.lookup)) return "reconciliation is not a lookup and an original bundle";
    const l = r.lookup;
    const statuses = (v: unknown) => Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === "string" && s.length > 0 && s.length <= 128);
    const path = (v: unknown) => typeof v === "string" && v.length > 0 && v.length <= 512 && v.split(".").every((s) => s.length > 0);
    if (typeof l.tool !== "string" || !l.tool.length || !isObj(l.args) || !path(l.statusPath) || !path(l.identityPath) || !statuses(l.confirmed) || !statuses(l.failed) || (l.confirmed as string[]).some((s) => (l.failed as string[]).includes(s))) return "reconciliation lookup is malformed or its terminal statuses overlap";
  }
  if (isObj(p.execution.upstream) && typeof p.execution.upstream.provider !== "undefined" && typeof p.execution.upstream.provider !== "string") return "execution.upstream.provider is not a string";
  if (p.resultPolicy !== undefined) {
    const r = p.resultPolicy;
    if (!isObj(r) || (r.decision !== "allow" && r.decision !== "deny") || !Array.isArray(r.reasons) || typeof r.policyDigest !== "string" || (r.enforced !== undefined && typeof r.enforced !== "boolean") || r.provenance !== "observed" || !["delivered", "withheld", "redacted"].includes(r.outcome as string)) return "resultPolicy is not a decision on the result";
    const x = r.redaction;
    if (x !== undefined && (!isObj(x) || !isObj(x.fields) || x.decision !== "allow" || !Array.isArray(x.reasons) || typeof x.policyDigest !== "string")) return "resultPolicy.redaction is not a redaction";
    if (r.facts !== undefined && !isCommitment(r.facts) && (!isObj(r.facts) || Object.values<any>(r.facts).some((f) => !isObj(f) || typeof f.tool !== "string"))) return "resultPolicy.facts is not a map of facts";
    if (isCommitment(r.facts) && !(p.capture?.withheld ?? []).some((w: string[]) => JSON.stringify(w) === JSON.stringify(["resultPolicy", "facts"]))) return "resultPolicy.facts is a commitment that the capture note does not name";
  }
  return labelProblem(p);
}

/** Strict human-approval envelope and payload checks, mirroring src/approval.ts without a runtime dependency. */
async function verifyApprovalStatement(env: any, trusted: PublicKey[], minimum: number): Promise<{ ok: true; approval: any; approverKeyids: string[] } | { ok: false; error: string }> {
  const exact = (v: any, required: string[], optional: string[] = []) => isObj(v) && required.every((k) => Object.hasOwn(v, k)) && Object.keys(v).every((k) => required.includes(k) || optional.includes(k));
  const base64 = (v: unknown) => { try { return typeof v === "string" && v.length > 0 && v.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(v) && btoa(atob(v)) === v; } catch { return false; } };
  const nonempty = (v: unknown) => typeof v === "string" && v.length > 0;
  try {
    if (!exact(env, ["payloadType", "payload", "signatures"]) || env.payloadType !== APPROVAL_TYPE || !base64(env.payload) || !Array.isArray(env.signatures) || !env.signatures.length || !env.signatures.every((s: any) => exact(s, ["keyid", "sig"]) && nonempty(s.keyid) && base64(s.sig) && b64.decode(s.sig).length === 64)) return { ok: false, error: "malformed approval envelope" };
    const approvers = new Set<string>();
    const data = pae(env.payloadType, b64.decode(env.payload));
    for (const s of env.signatures) {
      const k = trusted.find((key) => key.keyid === s.keyid);
      if (k && await subtle().verify({ name: "Ed25519" }, k.key, b64.decode(s.sig), data)) approvers.add(k.keyid);
    }
    if (approvers.size < minimum) return { ok: false, error: `approval requires ${minimum} distinct trusted signature${minimum === 1 ? "" : "s"}` };
    const a = JSON.parse(new TextDecoder().decode(b64.decode(env.payload)));
    const uuid = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$/i;
    if (!exact(a, ["version", "approvalId", "principal", "agent", "tool", "argsDigest", "issuedAt", "expiresAt"], ["amount", "currency", "beneficiary"]) || a.version !== "0.1" || typeof a.approvalId !== "string" || !uuid.test(a.approvalId) || ![a.principal, a.agent, a.tool].every(nonempty) || typeof a.argsDigest !== "string" || !/^[0-9a-f]{64}$/.test(a.argsDigest) || (Object.hasOwn(a, "amount") && !Number.isSafeInteger(a.amount)) || ["currency", "beneficiary"].some((k) => Object.hasOwn(a, k) && !nonempty(a[k])) || !iso(a.issuedAt) || !iso(a.expiresAt) || Date.parse(a.expiresAt) <= Date.parse(a.issuedAt)) return { ok: false, error: "invalid approval payload" };
    return { ok: true, approval: a, approverKeyids: [...approvers] };
  } catch { return { ok: false, error: "invalid approval" }; }
}

/** A public key of the IdP, as its JWKS lists it. */
export interface IdpKey { kty?: unknown; kid?: unknown; use?: unknown; key_ops?: unknown; alg?: unknown; n?: unknown; e?: unknown; crv?: unknown; x?: unknown; y?: unknown }
const IDP_ACTION_TYPE = "application/vnd.agent-custody.approval-action+json";
const LAST_TIME = 253_402_300_799;
const jwsSegment = (s: unknown): s is string => typeof s === "string" && /^[A-Za-z0-9_-]+$/.test(s) && s.length % 4 !== 1;
const b64url = (s: string): Bytes => b64.decode(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));

/** Mirrors `usable` in src/approval-idp.ts: a key with a small RSA exponent or modulus, or off the P-256 curve, would let a forger sign. */
function idpKeyUsable(k: IdpKey, alg: "RS256" | "ES256", kid: string | undefined): boolean {
  if (!isObj(k) || (k.use !== undefined && k.use !== "sig") || (k.alg !== undefined && k.alg !== alg)) return false;
  if (k.key_ops !== undefined && !(Array.isArray(k.key_ops) && k.key_ops.includes("verify"))) return false;
  if (kid !== undefined && k.kid !== kid) return false;
  if (alg === "RS256") {
    if (k.kty !== "RSA" || k.e !== "AQAB" || !jwsSegment(k.n)) return false;
    const n = b64url(k.n);
    const first = n.findIndex((b) => b !== 0);
    return first >= 0 && (n.length - first - 1) * 8 + 32 - Math.clz32(n[first]!) >= 2048;
  }
  return k.kty === "EC" && k.crv === "P-256" && jwsSegment(k.x) && jwsSegment(k.y) && b64url(k.x).length === 32 && b64url(k.y).length === 32;
}

async function idpVerifies(k: IdpKey, alg: "RS256" | "ES256", input: Bytes, signature: Bytes): Promise<boolean> {
  try {
    if (alg === "RS256") {
      const key = await subtle().importKey("jwk", { kty: "RSA", n: k.n as string, e: k.e as string }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
      return await subtle().verify("RSASSA-PKCS1-v1_5", key, signature, input);
    }
    if (signature.length !== 64) return false;
    const key = await subtle().importKey("jwk", { kty: "EC", crv: "P-256", x: k.x as string, y: k.y as string }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await subtle().verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, input);
  } catch { return false; }
}

/** Mirrors `verifyIdpToken` in src/approval-idp.ts: the signature under one of the IdP's keys (RS256 or ES256 only), the issuer, the audience, the subject, and the times. */
async function verifyIdpToken(token: unknown, keys: IdpKey[], expect: { issuer: unknown; clientId: unknown }): Promise<{ ok: true; claims: any; kid?: string; issuedAt: string; expiresAt: string } | { ok: false; error: string }> {
  try {
    if (typeof token !== "string") return { ok: false, error: "the IdP approval carries no token" };
    const parts = token.split(".");
    if (parts.length !== 3 || !parts.every(jwsSegment)) return { ok: false, error: "the IdP token is not a compact JWS" };
    const [h, p, s] = parts as [string, string, string];
    const header = JSON.parse(new TextDecoder().decode(b64url(h)));
    if (!isObj(header) || (header.alg !== "RS256" && header.alg !== "ES256")) return { ok: false, error: "the IdP token is not signed with RS256 or ES256" };
    if (header.crit !== undefined) return { ok: false, error: "the IdP token names critical header parameters" };
    if (header.kid !== undefined && typeof header.kid !== "string") return { ok: false, error: "the IdP token's kid is not a string" };
    const alg = header.alg as "RS256" | "ES256";
    const kid = header.kid as string | undefined;
    const input = enc.encode(`${h}.${p}`);
    let verified = false;
    for (const k of keys) if (!verified && idpKeyUsable(k, alg, kid)) verified = await idpVerifies(k, alg, input, b64url(s));
    if (!verified) return { ok: false, error: keys.length ? "no key of the IdP verifies the token" : "no key of the IdP was given" };
    const claims = JSON.parse(new TextDecoder().decode(b64url(p)));
    if (!isObj(claims)) return { ok: false, error: "the IdP token's claims are not an object" };
    if (claims.iss !== expect.issuer) return { ok: false, error: "the IdP token names another issuer" };
    const aud = typeof claims.aud === "string" ? [claims.aud] : claims.aud;
    if (!Array.isArray(aud) || !aud.includes(expect.clientId)) return { ok: false, error: "the IdP token's audience is not the gateway's client" };
    if (aud.length > 1 && claims.azp !== expect.clientId) return { ok: false, error: "the IdP token has several audiences, and its azp is not the gateway's client" };
    if (typeof claims.sub !== "string" || !claims.sub) return { ok: false, error: "the IdP token has no subject" };
    const { iat, exp } = claims;
    if (typeof iat !== "number" || typeof exp !== "number" || !(iat >= 0) || !(exp > iat) || !(exp <= LAST_TIME)) return { ok: false, error: "the IdP token has no valid iat and exp" };
    return { ok: true, claims, ...(kid !== undefined ? { kid } : {}), issuedAt: new Date((iat - 60) * 1000).toISOString(), expiresAt: new Date(exp * 1000).toISOString() };
  } catch { return { ok: false, error: "the IdP token is malformed" }; }
}

/** Mirrors `idpApprovalToken` in src/verify.ts. */
async function idpApprovalToken(a: any, p: any, times: string[], opts: Options) {
  const pin = opts.idp;
  const t = !pin ? { ok: false as const, error: "no IdP is trusted; give its issuer and public keys (--idp-issuer, --idp-keys) to check it" }
    : a.idp.issuer !== pin.issuer ? { ok: false as const, error: "the approval names another IdP than the trusted one" }
    : pin.clientId !== undefined && a.idp.clientId !== pin.clientId ? { ok: false as const, error: "the approval names another client than the trusted one" }
    : await verifyIdpToken(a.idp.token, pin.keys, { issuer: pin.issuer, clientId: pin.clientId ?? a.idp.clientId });
  const names = [p.principal.id ?? "", p.agent.id].flatMap((x: string) => (x.startsWith("oauth:") ? [x, x.slice("oauth:".length)] : [x])).map((x: string) => x.toLowerCase());
  const isCaller = t.ok && [a.idp.approver, t.claims.sub].some((x) => typeof x === "string" && names.includes(x.toLowerCase()));
  const otherSubject = t.ok && a.idp.subject !== undefined && t.claims.sub !== a.idp.subject;
  const inWindow = t.ok && times.every((time) => Date.parse(time) >= Date.parse(t.issuedAt) && Date.parse(time) < Date.parse(t.expiresAt));
  const detail = !t.ok ? t.error : isCaller ? "the approver is the caller" : otherSubject ? "the IdP's token names another subject than the rule's"
    : `attested by the IdP's key${t.kid ? ` ${t.kid}` : ""} at ${a.idp.issuer}, not by the approver's own key; ${String(t.claims.sub)} approved`;
  return { token: t, signed: t.ok && !isCaller && !otherSubject, inWindow, detail };
}

/** Mirrors `idpBinding` in src/verify.ts, with the action digest of `approvalActionDigest` in src/approval.ts. */
async function idpBinding(a: any, claims: any, p: any): Promise<{ name: string; ok: boolean; detail: string }> {
  const name = "approval payload binding";
  const nonempty = (v: unknown) => typeof v === "string" && v.length > 0;
  const args = p.request.args;
  let digest: string | undefined;
  if ([p.principal.id, p.agent.id, p.tool.name].every(nonempty) && isObj(args)) {
    const action: Record<string, unknown> = { type: IDP_ACTION_TYPE, principal: p.principal.id, agent: p.agent.id, tool: p.tool.name, argsDigest: await digestOf(args) };
    let valid = true;
    for (const field of ["amount", "currency", "beneficiary"]) {
      const name = a.fields?.[field] ?? field;
      if (!Object.hasOwn(args, name)) continue;
      const v = args[name];
      if (field === "amount" ? !Number.isSafeInteger(v) : !nonempty(v)) valid = false;
      action[field] = v;
    }
    if (valid) digest = await digestOf(action);
  }
  if (digest === undefined || digest !== a.idp.actionDigest) return { name, ok: false, detail: "the IdP approval is for another action" };
  if (Object.hasOwn(claims, "authorization_details")) {
    const carried = Array.isArray(claims.authorization_details) && claims.authorization_details.some((d: unknown) => isObj(d) && d.actionDigest === digest);
    if (!carried) return { name, ok: false, detail: "the IdP's token names another action" };
    return { name, ok: true, detail: "the IdP's token carries the action digest: principal, agent, tool, full arguments, amount, currency, and beneficiary match" };
  }
  if (a.idp.binding === "authorization_details") return { name, ok: false, detail: "the IdP's token does not carry the action digest that the gateway asked about in authorization_details" };
  return { name: `${name} not checked`, ok: true, detail: "under binding_message the IdP's token does not carry the action digest, so it cannot prove what was approved; only the gateway's record names this call's action" };
}

/** The same checks, in the same order, with the same names, as the reference verifyBundle. */
export async function verifyBundle(bundle: Bundle, opts: Options): Promise<Result> {
  const checks: Check[] = [];
  const add = (name: string, ok: boolean, detail?: string) => { checks.push(detail === undefined ? { name, ok } : { name, ok, detail }); return ok; };
  let treeHeadSigner: Result["treeHeadSigner"] = null;
  const done = (statement: any | null): Result => ({ ok: checks.every((c) => c.ok), checks, statement, issuerNote: statement ? issuerNote(statement.predicate.issuer) : null, treeHeadSigner });

  const sig = await dsseVerify(bundle.envelope, opts.issuerKeys);
  if (!sig.ok) { add("receipt signature (issuer key)", false, sig.error); return done(null); }
  add("receipt signature (issuer key)", true, `keyid ${short(sig.keyid)}`);
  const st = sig.payload;
  if (!add("receipt payload type", bundle.envelope.payloadType === RECEIPT_TYPE && st.predicateType === PREDICATE_TYPE)) return done(null);
  const broken = structuralProblem(st.predicate);
  if (!add("structural parts in clear", !broken, broken ?? undefined)) return done(null);
  const p = st.predicate;
  add("issuer kind is known", p.issuer.kind === "gateway" || p.issuer.kind === "sdk" || p.issuer.kind === "door" || p.issuer.kind === "egress" || p.issuer.kind === "guardian", `${p.issuer.kind}${p.issuer.framework ? ` / ${p.issuer.framework}` : ""}`);
  add("issuer keyid matches signer", p.issuer.keyid === sig.keyid);
  if (opts.requireStrict) {
    await strictChecks(p.issuer, bundle.treeHead, opts, add);
    // under strict mode every call is precommitted; a provider read the operator ran is a lookup, not a call
    const forwarded = p.execution.status === "executed" || p.execution.status === "failed" || p.execution.status === "error";
    add("strict: call precommitted before forwarding", !forwarded || !!p.reconciliation || !!p.authorization, forwarded && !p.reconciliation && !p.authorization ? `the call was ${p.execution.status} with no authorization committed first` : undefined);
  }
  if (p.operation) {
    add("operation observed by gateway", p.issuer.kind === "gateway" && p.operation.provenance === "observed");
    if (!p.reconciliation) {
      // A retry of an existing operation has a receipt of its own. It is withheld (never forwarded again) and names the original.
      const retry = p.operation.originalReceiptId !== p.receiptId;
      add("operation names this original receipt", !retry || p.execution.status === "withheld");
      const refused = p.execution.status === "withheld" || p.execution.status === "denied";
      add("operation awaits provider reconciliation", retry || ["submitted", "pending", "unknown"].includes(p.operation.status) || refused && p.operation.status === "failed");
      add("operation carries committed authorization", refused || !!p.authorization);
    }
  }

  if (p.issuer.kind === "gateway") {
    // mirrors src/verify.ts: an access token's checks below stand in for the delegation's
    if (!p.token) add("gateway receipt carries a delegation", p.delegation !== undefined);
    add("gateway receipt carries a policy decision", p.policy !== null);
  }
  if (p.issuer.kind === "door") add("door receipt carries a policy decision", p.policy !== null);
  // In authz mode the door answers a proxy's check and relays nothing: the receipt is a decision, never a result.
  if (p.issuer.kind === "door" && p.issuer.framework === "authz") {
    const decided = p.execution.status === "withheld" || (p.execution.status === "denied" && p.policy?.decision === "deny");
    add("door authz decided, relayed nothing", decided, decided ? `${p.policy?.decision}; a decision for the proxy, which relays: the door saw neither the body nor the origin's answer` : `the receipt says ${p.execution.status} with a policy ${p.policy?.decision ?? "absent"}`);
  }
  // An egress witness saw a connection that went around the gateway: where it went and how much, never what was sent.
  // Its destination is its own observation; its agent is only as good as the proxy credential it checked.
  if (p.issuer.kind === "egress") {
    add("egress receipt carries a policy decision", p.policy !== null);
    const dest = Object.hasOwn(p.facts, "destination") ? p.facts.destination : undefined;
    const seen = dest?.value as { host?: unknown; port?: unknown } | undefined;
    const name = typeof seen?.host === "string" && typeof seen.port === "number" ? `${seen.host.includes(":") ? `[${seen.host}]` : seen.host}:${seen.port}` : undefined;
    add("egress destination observed", p.tool.provenance === "observed" && dest?.provenance === "observed" && name === p.tool.name, name === p.tool.name ? `${p.tool.name}; an observed bypass of the gateway, not a record of what was sent` : `the destination fact names ${name ?? "nothing"}, the receipt ${p.tool.name}`);
    const relayed = p.execution.status === "executed" || p.execution.status === "failed" || p.execution.status === "error";
    add("egress relayed only for a checked agent", !relayed || p.agent.provenance === "observed", p.agent.provenance === "observed" ? `${p.agent.id}, by the proxy credential the witness checked` : relayed ? `the connection was ${p.execution.status} for an agent the witness did not check` : "no agent was checked and nothing was relayed");
    add("egress open committed before relaying", !relayed || !!p.authorization, relayed ? (p.authorization ? "the connection was in the log before any byte moved" : `the connection was ${p.execution.status} with nothing committed first`) : "nothing was relayed");
    // An IP literal is the action itself: the peer must be that very address. A host name must have led to a public address.
    const host = typeof seen?.host === "string" ? seen.host : "";
    const literal = isAddressLiteral(host);
    const reached = p.execution.status === "executed" || p.execution.status === "failed";
    const peer = p.execution.status === "executed" || p.execution.status === "failed" ? (p.execution.result as { peer?: unknown } | null)?.peer : undefined;
    const peerOk = typeof peer === "string" && (literal ? sameAddress(peer, host) : !internalAddress(peer));
    add("egress peer matches the destination", !reached || peerOk, !reached ? "no connection was made" : literal ? `${host}, an address the policy named, reached ${typeof peer === "string" ? peer : "no recorded peer"}` : `${host} reached ${typeof peer === "string" ? peer : "no recorded peer"}${peerOk ? ", a public address" : ""}`);
  }
  // A Guardian decides and carries out nothing: an allow is withheld (nothing forwarded), a deny is denied.
  if (p.issuer.kind === "guardian") {
    add("guardian receipt carries a policy decision", !!p.policy && typeof p.policy === "object" && !Array.isArray(p.policy));
    const decided = p.execution.status === "denied" ? p.policy?.decision === "deny" : p.execution.status === "withheld" && p.policy?.decision === "allow";
    add("guardian decided, executed nothing", decided, decided ? `${p.policy?.decision}; the agent asked, reports the call itself, and is trusted to honor the answer` : `the receipt says ${p.execution.status} with a policy ${p.policy?.decision ?? "absent"}`);
  }

  if (p.delegation) {
    const del = await verifyDelegationChain(p.delegation.envelope, opts.principalKeys);
    const d = del.ok ? del.delegation : null;
    const shape = !!d;
    add("delegation signature (principal key)", del.ok, del.ok ? `signed by ${short(del.keyid)}` : del.error);
    if (delegationHasParent(p.delegation.envelope)) add("delegation chain to the principal", del.ok, del.ok ? `${[del.chain[0].principal, ...del.chain.map((c) => c.agent)].join(" → ")} (${del.chain.length - 1} delegation(s))` : del.error);
    if (del.ok && shape) {
      const principalKeyid = p.principal.provenance === "attested" ? p.principal.keyid : null;
      add("delegation binds principal and agent", d.principal === p.principal.id && d.agent === p.agent.id && del.keyid === principalKeyid);
      const at = Date.parse(p.timestamp);
      const inScope = d.scopes.includes(p.tool.name);
      const executed = p.execution.status === "executed" || p.execution.status === "failed";
      // mirrors src/verify.ts: a call refused after the grant ran out is a true record; only a forwarded call must sit inside the window
      const valid = !Number.isNaN(at) && Date.parse(d.issuedAt) <= at && at < Date.parse(d.expiresAt);
      const forwarded = executed || p.execution.status === "error";
      add("delegation valid at receipt time", valid || !forwarded || !!p.reconciliation, valid ? `${d.issuedAt} .. ${d.expiresAt}` : p.reconciliation ? "operator reconciliation; the original authorization's grant window is checked separately" : `${d.issuedAt} .. ${d.expiresAt}; the call was ${p.execution.status}, so the grant ${forwarded ? "had to be" : "need not have been"} in force`);
      add("executed tool within delegated scope", !executed || inScope, inScope ? p.tool.name : `${p.tool.name} not in [${d.scopes.join(", ")}]`);
    }
    await buildChecks(p, p.execution.status === "executed" || p.execution.status === "failed" || p.execution.status === "error", del.ok ? { build: del.delegation.build, delegated: del.chain.length > 1 } : null, opts, add);
  } else if (p.token) {
    // mirrors src/verify.ts: the gateway or the door checked the authorisation server's signature, which the receipt cannot repeat
    const t = p.token;
    await buildChecks(p, p.execution.status === "executed" || p.execution.status === "failed" || p.execution.status === "error", null, opts, add);
    const binds = tokenBinds(p);
    add("access token binds principal and agent", binds, binds ? `subject ${t.subject}, client ${t.clientId}, from ${t.issuer}: the ${p.issuer.kind} checked the authorisation server's signature (key ${short(t.keyid)}), and the receipt does not hold the token, so the check cannot be repeated` : "on a gateway or door receipt, the principal and the agent must be oauth: and the token's subject and client, observed");
    const executed = p.execution.status === "executed" || p.execution.status === "failed";
    const forwarded = executed || p.execution.status === "error";
    const valid = tokenValidAt(t, p.timestamp);
    const window = `${t.notBefore ?? "issued"} .. ${t.expiresAt}, ${t.clockSkewSeconds} s allowed for clock skew`;
    add("access token valid at receipt time", valid || !forwarded || !!p.reconciliation, valid ? window : p.reconciliation ? "operator reconciliation; the original authorization's token window is checked separately" : `${window}; the call was ${p.execution.status}, so the token ${forwarded ? "had to be" : "need not have been"} in force`);
    const scope = tokenScopeOf(t, p.tool.name);
    const inScope = t.scopes.includes(scope);
    add("executed tool within token scope", !executed || inScope, inScope ? scope : `${scope} not in [${t.scopes.join(", ")}]`);
  } else {
    add("principal is claimed, not attested", p.principal.provenance === "claimed", "no signed delegation in this receipt");
    await buildChecks(p, p.execution.status === "executed" || p.execution.status === "failed" || p.execution.status === "error", null, opts, add);
  }
  // Private evidence (mirrors src/verify.ts): the signed capture note names every path whose value is withheld behind
  // a commitment. The browser has no key and takes no disclosure, so a digest over withheld values passes as committed
  // and says so; a digest over values the receipt carries in clear is recomputed, with the salt the statement carries.
  // The note decides, never the shape of the data: a path it names must hold a commitment (else the check fails), and
  // commitment-shaped data it does not name is ordinary data, inside the digest.
  type Path = string[];
  const note = p.capture as { mode: string; withheld: Path[] } | undefined;
  const under = (w: Path, prefix: Path) => prefix.length <= w.length && prefix.every((s, i) => w[i] === s);
  const getAt = (root: any, path: Path) => path.reduce((v, k) => (v && typeof v === "object" && !Array.isArray(v) && Object.prototype.hasOwnProperty.call(v, k) ? v[k] : undefined), root);
  const pathText = (w: Path) => w.map((s) => (/^[A-Za-z0-9_$-]+$/.test(s) ? s : JSON.stringify(s))).join(".");
  const committedNote = (paths: Path[]) => {
    const encrypted = paths.filter((w) => getAt(p, w)?.$custody === "encrypted").length;
    return `committed, not recomputed: ${paths.length} value(s) withheld${encrypted ? ` (${encrypted} encrypted)` : ""}; ${encrypted ? "give the capture key or " : ""}disclose them with the command-line verifier to recompute`;
  };
  const claimed = new Set<string>();
  /** the withheld paths under a prefix, and the first one the receipt bears no commitment for */
  const region = (prefix: Path) => {
    const paths = (note?.withheld ?? []).filter((w) => under(w, prefix));
    for (const w of paths) claimed.add(JSON.stringify(w));
    const bad = paths.find((w) => !isCommitment(getAt(p, w)));
    return { paths, problem: bad ? `the capture note says ${pathText(bad)} is withheld, but the receipt carries no commitment for it` : null };
  };
  const subjectOk = st.subject[0]?.digest.sha256 === p.request.argsDigest;
  const args = region(["request", "args"]);
  if (args.problem) add("request args digest", false, args.problem);
  else if (args.paths.length) add("request args digest", subjectOk, committedNote(args.paths));
  else add("request args digest", (await digestOf(p.request.args)) === p.request.argsDigest && subjectOk);
  const forwarded = ["executed", "failed", "error"].includes(p.execution.status);
  if (p.approval) {
    const a = p.approval;
    const consumed = a.consumedAt !== undefined && Date.parse(a.consumedAt) >= Date.parse(a.checkedAt) && Date.parse(a.checkedAt) >= Date.parse(p.timestamp);
    // each approver key id counts once, as in the Python verifier; an IdP's token is signed by no approver key
    const distinct = Array.isArray(a.approverKeyids) && (a.channel ? a.approverKeyids.length === 0 && a.channel.answeredBy.length >= a.requiredApprovers : a.idp ? a.approverKeyids.length === 0 && typeof a.idp.token === "string" : new Set(a.approverKeyids).size === a.approverKeyids.length && a.approverKeyids.length >= a.requiredApprovers);
    add("approval consistent with execution", !forwarded || (a.status === "approved" && consumed && distinct), a.status === "denied" ? `approval refused: ${typeof a.reason === "string" ? a.reason : "not approved"}` : "single use is enforced by the gateway's persistent store; one receipt cannot prove absence of reuse elsewhere");
    // Only a forwarded call must rest on a valid approval; a refusal is an authentic record whatever its approval was.
    if (forwarded && a.status === "approved" && a.channel) {
      const at = a.consumedAt ?? a.checkedAt;
      const c = a.channel;
      add(CHANNEL_ANSWER_CHECK, c.answeredBy.length >= a.requiredApprovers, c.answeredBy.length >= a.requiredApprovers ? channelAnswerDetail(c) : "fewer people answered than the approval requires");
      add(CHANNEL_BINDING_CHECK, true, CHANNEL_BINDING_DETAIL);
      add("approval valid at forward time", channelInWindow(c, [a.checkedAt, at]), `${c.askedAt} .. ${c.expiresAt}; checked at ${at}`);
    } else if (forwarded && a.status === "approved" && a.idp) {
      const at = a.consumedAt ?? a.checkedAt;
      const { token, signed, inWindow, detail } = await idpApprovalToken(a, p, [a.checkedAt, at], opts);
      add("approval signature (IdP key)", signed, detail);
      if (token.ok) {
        add("approval valid at forward time", inWindow, `${token.issuedAt} .. ${token.expiresAt}; checked at ${at}`);
        if (args.problem) add("approval payload binding", false, args.problem);
        else if (args.paths.length) add("approval payload binding", false, "the arguments are withheld, so the action digest cannot be recomputed");
        else {
          const binding = await idpBinding(a, token.claims, p);
          add(binding.name, binding.ok, binding.detail);
        }
      }
    } else if (forwarded && a.status === "approved") {
      const sealed = region(["approval", "envelope"]);
      if (sealed.problem) add("approval signatures (human keys)", false, sealed.problem);
      // The issuer withholds the envelope only when it withholds the arguments. With the arguments in clear, a withheld
      // envelope would let an issuer skip the binding check, so it fails rather than passes as committed.
      else if (sealed.paths.length && !args.paths.length) add("approval signatures (human keys)", false, "the approval envelope is withheld but the arguments are in clear; the binding cannot be checked");
      else if (sealed.paths.length) add("approval signatures (human keys)", true, committedNote(sealed.paths));
      else {
        const signed = await verifyApprovalStatement(a.envelope, opts.approvalKeys ?? [], a.requiredApprovers);
        const reported = signed.ok && new Set(a.approverKeyids).size >= a.requiredApprovers && a.approverKeyids.every((id: string) => signed.approverKeyids.includes(id));
        add("approval signatures (human keys)", signed.ok && reported, signed.ok ? `${signed.approverKeyids.length} distinct trusted signature(s)` : signed.error);
        if (signed.ok) {
          const at = a.consumedAt ?? a.checkedAt;
          const atValid = Date.parse(at) >= Date.parse(signed.approval.issuedAt) && Date.parse(at) < Date.parse(signed.approval.expiresAt);
          const valid = [a.checkedAt, at].every((time) => Date.parse(time) >= Date.parse(signed.approval.issuedAt) && Date.parse(time) < Date.parse(signed.approval.expiresAt));
          add("approval valid at forward time", valid, `${signed.approval.issuedAt} .. ${signed.approval.expiresAt}; checked at ${at}`);
          if (args.problem) add("approval payload binding", false, args.problem);
          else if (args.paths.length) add("approval payload binding", true, committedNote(args.paths));
          else {
            const mismatch = await approvalMismatch(signed.approval, p, a.fields);
            add("approval payload binding", !mismatch && atValid, mismatch ? `approval ${mismatch} does not match this call` : atValid ? "principal, agent, tool, full arguments, amount, currency, and beneficiary match" : "approval has expired or is not yet valid");
          }
        }
      }
    }
  }
  for (const name of Object.keys(p.facts)) {
    for (const part of ["value", "args"]) {
      const r = region(["facts", name, part]);
      if (!r.paths.length) continue;
      add(`fact ${name} ${part}`, !r.problem, r.problem ?? committedNote(r.paths));
    }
  }
  const executedOrFailed = p.execution.status === "executed" || p.execution.status === "failed";
  let resultInClear = false;
  if (executedOrFailed) {
    const r = region(["execution", "result"]);
    if (r.problem) add("execution result digest", false, r.problem);
    else if (r.paths.length) {
      add("execution result digest", true, committedNote(r.paths));
      // the upstream checks read the content, isError, and structuredContent, never _meta, which carries what the
      // upstream wrote and is withheld beside a result the rule leaves in clear: with only _meta withheld they still run
      if (r.paths.every((w) => JSON.stringify(w) === JSON.stringify(["execution", "result", "_meta"]))) resultInClear = true;
    } else {
      add("execution result digest", (await digestOf(p.execution.result)) === p.execution.resultDigest);
      resultInClear = true;
    }
  }
  // every other withheld path gets its own line: a message, a denial reason, a provider's delivery body, a part added later
  for (const w of note?.withheld ?? []) {
    if (claimed.has(JSON.stringify(w))) continue;
    const ok = isCommitment(getAt(p, w));
    add(`withheld ${pathText(w)}`, ok, ok ? committedNote([w]) : `the capture note says ${pathText(w)} is withheld, but the receipt carries no commitment for it`);
  }
  const stringOrCommitment = (v: unknown) => typeof v === "string" || isCommitment(v);
  const isProvider = (v: any) => !!v && (v.provider === "stripe-webhook" || v.provider === "github-delivery") && stringOrCommitment(v.rawBody) && stringOrCommitment(v.signature) && stringOrCommitment(v.bind);
  // a check is skipped only for a part the signed note declares withheld; a part that is simply not there, or commitment-shaped without the note saying so, fails
  const declared = (path: Path) => (note?.withheld ?? []).some((w) => JSON.stringify(w) === JSON.stringify(path));
  // a fact its source signed (the door's partner verdict), marked attested by the issuer: checked again under the key the reader trusts for that source
  await attestedFactChecks(p, opts, add);
  await resultFactChecks(p, opts, add);
  await attestedPolicyCheck(p, opts, add);
  if (executedOrFailed && p.execution.upstream && isProvider(p.execution.upstream)) {
    if (opts.providerSecrets) {
      const parts = ["rawBody", "signature", "bind"];
      if (!resultInClear || parts.some((f) => declared(["execution", "upstream", f]))) add("upstream signature not checked", true, "the result, the delivery body, its signature, or its bind is withheld; disclose them with the command-line verifier to check the provider's delivery");
      else if (parts.some((f) => typeof p.execution.upstream[f] !== "string")) add("upstream signature (provider secret)", false, "the receipt carries no delivery body, signature, or bind to check, and the capture note does not say they are withheld");
      else {
        const u = await checkProvider(p.execution.upstream, opts.providerSecrets, p.timestamp, p.execution.result);
        add("upstream signature (provider secret)", u.ok, u.detail);
      }
    }
  } else if (executedOrFailed && p.execution.upstream && (opts.upstreamKeys?.length ?? 0) > 0) {
    const env = p.execution.upstream.envelope;
    const wellFormed = !!env && typeof env === "object" && typeof env.payload === "string" && Array.isArray(env.signatures);
    if (!resultInClear) add("upstream signature not checked", true, "the result is withheld; disclose it with the command-line verifier to check the upstream's signature against it");
    else if (declared(["execution", "upstream", "envelope"])) add("upstream signature (upstream key)", false, "the result is in clear but the upstream's signature is withheld; disclose it or give the capture key to check it");
    else if (!wellFormed) add("upstream signature (upstream key)", false, "the receipt carries no upstream envelope to check, and the capture note does not say it is withheld");
    else {
      const u = await dsseVerify(p.execution.upstream.envelope, opts.upstreamKeys!);
      let ok = u.ok && p.execution.upstream.envelope.payloadType === UPSTREAM_TYPE;
      // the attestation covers content and isError only
      const unsigned = p.execution.result.structuredContent !== undefined ? "; it does not cover structuredContent" : "";
      let detail = u.ok ? `keyid ${short(u.keyid)}${unsigned}` : u.error;
      if (u.ok) {
        const expectedDigest = await digestOf({ content: p.execution.result.content, isError: !!p.execution.result.isError });
        if (u.payload.receiptId !== p.receiptId) { ok = false; detail = "signed for a different receipt"; }
        else if (u.payload.tool !== p.tool.name) { ok = false; detail = `signed for tool ${u.payload.tool}`; }
        else if (u.payload.contentDigest !== expectedDigest) { ok = false; detail = "signed content differs from the result in the receipt"; }
      }
      add("upstream signature (upstream key)", ok, detail);
    }
  }
  if (p.policy) {
    // a deny that was not enforced (observe mode, enforced: false on the receipt) may sit beside an executed call; an enforced one never does
    const consistent = p.policy.decision === "allow" ? p.execution.status !== "denied" : p.policy.enforced === false ? p.execution.status !== "denied" : p.execution.status === "denied";
    add("policy decision consistent with execution", consistent, `${p.policy.decision}${p.policy.enforced === false ? " (observe mode, not enforced)" : ""} -> ${p.execution.status}`);
    // a withheld error list is a non-empty one: the issuer leaves an empty list in clear
    const errors = isCommitment(p.policy.errors) || (Array.isArray(p.policy.errors) && p.policy.errors.length > 0);
    add("no policy errors on an allow", !(p.policy.decision === "allow" && errors));
  }
  if (p.resultPolicy) {
    // A result is decided on only once the call ran. The agent got the result on an allow, or on a deny that observe
    // mode did not enforce; an enforced deny withheld it, or removed at least one field before the policy allowed the rest.
    const r = p.resultPolicy;
    const errors = isCommitment(r.errors) || (Array.isArray(r.errors) && r.errors.length > 0);
    const removed = r.redaction ? Object.keys(r.redaction.fields).length : 0;
    const consistent = executedOrFailed && (r.outcome === "delivered" ? !r.redaction && (r.decision === "allow" ? !errors : r.enforced === false) : r.decision === "deny" && r.enforced !== false && (r.outcome === "withheld" ? !r.redaction : removed > 0));
    add("result decision consistent with outcome", consistent, `${r.decision}${r.enforced === false ? " (observe mode, not enforced)" : ""} -> ${r.outcome}${removed ? ` without ${removed} field(s)` : ""}, ${p.execution.status}`);
    // What the agent did not get is a commitment the note names, never in clear: the result but for its error flag, what
    // the upstream wrote beside it but for the provider's name, the decision's error text, and each removed field.
    if (r.outcome === "withheld" || r.outcome === "redacted") {
      const named = new Set((note?.withheld ?? []).map((w) => JSON.stringify(w)));
      const valueAt = (path: string[]) => path.reduce<any>((o, k) => (isObj(o) && Object.hasOwn(o, k) ? o[k] : undefined), p);
      const committed = (path: string[]) => named.has(JSON.stringify(path)) && isCommitment(valueAt(path));
      const res = p.execution.result;
      const upstream = p.execution.upstream;
      const inClear = [
        ...(committed(["execution", "result"]) ? [] : isObj(res) ? Object.entries(res).filter(([k, v]) => (k === "isError" ? typeof v !== "boolean" : !committed(["execution", "result", k]))).map(([k]) => `execution.result.${k}`) : ["execution.result"]),
        ...(isObj(upstream) ? Object.keys(upstream).filter((k) => k !== "provider" && !committed(["execution", "upstream", k])).map((k) => `execution.upstream.${k}`) : []),
        ...(Array.isArray(r.errors) && r.errors.length === 0 || committed(["resultPolicy", "errors"]) ? [] : ["resultPolicy.errors"]),
        ...(r.redaction ? Object.keys(r.redaction.fields).filter((f) => !committed(["resultPolicy", "redaction", "fields", f])).map((f) => `resultPolicy.redaction.fields.${f}`) : []),
        ...(r.facts !== undefined && !committed(["resultPolicy", "facts"]) ? ["resultPolicy.facts"] : []),
      ];
      add("result kept from the agent is withheld", inClear.length === 0, inClear.length ? `in clear: ${inClear.join(", ")}` : `the result${removed ? ` and ${removed} removed field(s)` : ""} committed`);
    }
  }
  if (p.reconciliation) {
    const r = p.reconciliation;
    // Refuse nesting before the recursive verifier is called; the original must be the first operation attempt.
    const osig = await dsseVerify(r.original.envelope, opts.issuerKeys);
    const ost = osig.ok ? osig.payload as any : null;
    const original = ost?.predicate;
    const eligible = isObj(original) && !("reconciliation" in original);
    let originalOk = false;
    if (eligible && ost) {
      try {
        const nested = ost.predicateType === PREDICATE_TYPE
          ? await verifyBundle(r.original, opts)
          : await verifyOriginalAuthorization(r.original, opts);
        originalOk = nested.ok;
        for (const c of nested.checks) add(`reconciliation original ${c.name}`, c.ok, c.detail);
      } catch {
        add("reconciliation original bundle is well formed", false);
      }
    }
    add("reconciliation original evidence verifies", eligible && originalOk);
    const o = original?.operation;
    const op = p.operation;
    const linked = !!o && !!op && !operationProblem(o) && ["submitted", "pending", "unknown"].includes(o.status) && o.originalReceiptId === original!.receiptId && op.originalReceiptId === original!.receiptId && p.receiptId !== original!.receiptId && (op.id === undefined || o.id === undefined || op.id === o.id) && op.idempotencyKey === o.idempotencyKey && op.lookupDigest === o.lookupDigest && canonicalize(op.budget) === canonicalize(o.budget) && canonicalize(p.principal) === canonicalize(original!.principal) && canonicalize(p.agent) === canonicalize(original!.agent) && canonicalize(p.tool) === canonicalize(original!.tool) && canonicalize(p.delegation) === canonicalize(original!.delegation) && canonicalize(p.token) === canonicalize(original!.token) && p.issuer.keyid === original!.issuer.keyid && Date.parse(p.timestamp) >= Date.parse(original!.timestamp);
    add("reconciliation links the original operation", linked);
    add("reconciliation lookup matches authorization", !!o && (await digestOf(r.lookup)) === o.lookupDigest);
    const lookupArgs = region(["request", "args"]);
    add("reconciliation lookup args match request", !lookupArgs.problem && (lookupArgs.paths.length > 0 || canonicalize(p.request.args) === canonicalize(r.lookup.args)), lookupArgs.paths.length > 0 ? "request arguments committed under the capture rule" : undefined);
    const before = r.original.inclusion.leafIndex < bundle.inclusion.leafIndex && r.original.inclusion.treeSize <= bundle.inclusion.treeSize;
    const oth = await dsseVerify(r.original.treeHead, headKeys(opts));
    const cth = await dsseVerify(bundle.treeHead, headKeys(opts));
    add("reconciliation logged after original", before && oth.ok && cth.ok && isObj(oth.payload) && isObj(cth.payload) && oth.payload.log === cth.payload.log);
    const terminal = op?.status === "confirmed" || op?.status === "failed";
    add("reconciliation records a terminal provider outcome", terminal && p.execution.status === "executed" && p.execution.provenance === "observed");
    const rr = region(["execution", "result"]);
    if (rr.problem) add("reconciliation provider status", false, rr.problem);
    else if (rr.paths.some((w) => JSON.stringify(w) !== JSON.stringify(["execution", "result", "_meta"]))) add("reconciliation provider status", true, "provider result withheld; disclose it or give the capture key to recompute the gateway-observed status");
    else {
      const ex = p.execution as { result?: unknown };
      const status = providerValue(ex.result, r.lookup.statusPath);
      const mapped = typeof status === "string" ? r.lookup.confirmed.includes(status) ? "confirmed" : r.lookup.failed.includes(status) ? "failed" : null : null;
      const identity = providerValue(ex.result, r.lookup.identityPath);
      add("reconciliation provider status", terminal && mapped === op?.status && identity === op?.idempotencyKey && !(isObj(ex.result) && ex.result.isError === true), "provider read observed by the gateway and bound to its idempotency key; no independent provider signature is implied");
    }
  }

  const logKeys = opts.logKeys ?? [];
  if (p.authorization) {
    const a = p.authorization;
    const asig = await dsseVerify(a.envelope, opts.issuerKeys);
    const ast = asig.ok ? asig.payload : null;
    const typed = !!ast && a.envelope.payloadType === RECEIPT_TYPE && ast.predicateType === AUTHORIZATION_TYPE;
    add("authorization signature (issuer key)", asig.ok && typed && asig.keyid === sig.keyid, asig.ok ? (typed ? `keyid ${short(asig.keyid)}` : "not an authorization statement") : asig.error);
    if (ast && typed) {
      const ap = ast.predicate;
      const same = ap.receiptId === p.receiptId && ap.tool?.name === p.tool.name && ap.request?.argsDigest === p.request.argsDigest && ap.agent?.id === p.agent.id && ap.principal?.id === p.principal.id && (ap.policy?.decision === "allow" || ap.policy?.decision === "deny" && ap.policy.enforced === false);
      add("authorization names this call", same, same ? `${ap.tool.name} for receipt ${short(ap.receiptId)}` : "committed for a different receipt, tool, arguments, agent, or decision");
      if (ap.build || p.build) add("authorization names this build", ap.build?.digest === p.build?.digest && (!forwarded || ap.build?.status === "tested"));
      if (ap.approval || p.approval) {
        const stable = (approval: any) => approval ? { envelope: approval.envelope, idp: approval.idp, channel: approval.channel, requiredApprovers: approval.requiredApprovers, fields: approval.fields } : null;
        add("authorization carries this approval", canonicalize(stable(ap.approval)) === canonicalize(stable(p.approval)), "approval envelope or IdP token, signer requirement, and argument mapping must match the precommit");
        // A refusal needs no human keys, so the precommit's approval is checked for a forwarded call only.
        if (forwarded) {
          const ac = ap.approval;
          // both read from the authorization's own note, as the Python verifier does; a malformed note names nothing
          const named = notePaths(ap);
          const { valid, sealed } = await precommitApproval(ac, declaresEnvelope(named), named.some((w) => w[0] === "request" && w[1] === "args"), p.timestamp, p.approval?.checkedAt ?? "", opts, p);
          add("authorization approval was valid", valid, sealed ? APPROVAL_SEALED_DETAIL : APPROVAL_VALID_DETAIL);
        }
      }
      if (p.operation || ap.operation) {
        const o = p.operation;
        const aop = ap.operation;
        add("authorization names this operation", !!o && !!aop && !operationProblem(aop) && aop.status === "submitted" && (aop.id === undefined || o.id === undefined || aop.id === o.id) && aop.idempotencyKey === o.idempotencyKey && aop.lookupDigest === o.lookupDigest && aop.originalReceiptId === o.originalReceiptId && canonicalize(aop.budget) === canonicalize(o.budget));
      }
      const ath = await dsseVerify(a.treeHead, headKeys(opts));
      add("authorization tree head signature", ath.ok && a.treeHead.payloadType === TREEHEAD_TYPE, ath.ok ? `keyid ${short(ath.keyid)}` : ath.error);
      if (ath.ok) {
        const ahead = ath.payload;
        if (opts.logId !== undefined) add("authorization tree head names the expected log", ahead.log === opts.logId, ahead.log ? `log ${ahead.log}` : "tree head names no log");
        const included = ahead.treeSize === a.inclusion.treeSize && (await verifyInclusion(await leafHash(canonicalize(a.envelope)), a.inclusion, ahead.rootHash));
        add("authorization log inclusion proof", included, `leaf ${a.inclusion.leafIndex} of ${a.inclusion.treeSize}`);
        const before = a.inclusion.leafIndex < bundle.inclusion.leafIndex && a.inclusion.treeSize <= bundle.inclusion.treeSize;
        add("authorization logged before execution", before, `authorization leaf ${a.inclusion.leafIndex}, receipt leaf ${bundle.inclusion.leafIndex}`);
        if (opts.logLeaves) {
          const hashes: Bytes[] = [];
          for (const l of opts.logLeaves) hashes.push(typeof l === "string" ? await leafHash(l) : unhex((l.pruned ?? l.hash)!));
          const root = isSize(ahead.treeSize) && ahead.treeSize <= hashes.length ? await rootOf(hashes, ahead.treeSize) : "";
          add("authorization log file root matches tree head", !!root && root === ahead.rootHash, root ? `recomputed at tree size ${ahead.treeSize}` : "the log copy has no root at the authorization's tree size");
        }
      }
    }
  }
  const th = await dsseVerify(bundle.treeHead, headKeys(opts));
  const byLog = th.ok && logKeys.some((k) => k.keyid === th.keyid);
  treeHeadSigner = th.ok ? (byLog ? "log key" : "issuer key") : null;
  const sized = th.ok && isSize(th.payload?.treeSize);
  add("tree head signature", sized && bundle.treeHead.payloadType === TREEHEAD_TYPE, !th.ok ? th.error : sized ? `${byLog ? "log key" : "issuer key"} ${short(th.keyid)}` : "the tree size is not a count");
  if (th.ok && sized) {
    const head = th.payload;
    if (opts.logId !== undefined) add("tree head names the expected log", head.log === opts.logId, head.log ? `log ${head.log}` : "tree head names no log");
    add("tree head matches inclusion proof size", head.treeSize === bundle.inclusion.treeSize);
    const included = await verifyInclusion(await leafHash(canonicalize(bundle.envelope)), bundle.inclusion, head.rootHash);
    add("log inclusion proof", included, `leaf ${bundle.inclusion.leafIndex} of ${bundle.inclusion.treeSize}, root ${short(head.rootHash)}`);
    if (opts.logLeaves) {
      const hashes: Bytes[] = [];
      // a log copy holds leaf strings, or {pruned} and {hash} lines that already are the leaf hash
      for (const l of opts.logLeaves) hashes.push(typeof l === "string" ? await leafHash(l) : unhex((l.pruned ?? l.hash)!));
      if (head.treeSize > hashes.length) add("log file root matches tree head", false, `log copy has ${hashes.length} leaves, tree head is at ${head.treeSize}`);
      else { const root = await rootOf(hashes, head.treeSize); add("log file root matches tree head", root === head.rootHash, `recomputed ${short(root)}`); }
    }
  }
  return done(st);
}

async function rootOf(hashes: Bytes[], size: number): Promise<string> {
  const split = (n: number) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
  const mth = async (lo: number, hi: number): Promise<Bytes> => {
    const n = hi - lo;
    if (n === 0) return sha256(new Uint8Array(0));
    if (n === 1) return hashes[lo]!;
    const k = split(n);
    return nodeHash(await mth(lo, lo + k), await mth(lo + k, hi));
  };
  return hex(await mth(0, size));
}

export interface AuditResult { ok: boolean; checks: Check[] }
export async function auditExtends(older: Envelope, newer: Envelope, proof: string[], keys: PublicKey[], logId?: string, opts: { witnessKeys?: PublicKey[] } = {}): Promise<AuditResult> {
  const checks: Check[] = [];
  const add = (name: string, ok: boolean, detail?: string) => { checks.push(detail === undefined ? { name, ok } : { name, ok, detail }); return ok; };
  const decode = async (label: string, env: Envelope) => { const v = await dsseVerify(env, keys); add(`${label} tree head signature`, v.ok && env.payloadType === TREEHEAD_TYPE, v.ok ? `keyid ${short(v.keyid)}` : v.error); return v.ok ? v.payload : null; };
  const a = await decode("older", older);
  const b = await decode("newer", newer);
  if (!a || !b) return { ok: false, checks };
  if (logId !== undefined) add("both tree heads name the expected log", a.log === logId && b.log === logId, `expected ${logId}, got ${a.log ?? "none"} and ${b.log ?? "none"}`);
  else if (a.log !== b.log) add("both tree heads name the same log", false, `${a.log ?? "none"} and ${b.log ?? "none"}`);
  if (!add("older is not larger than newer", a.treeSize <= b.treeSize, `${a.treeSize} -> ${b.treeSize}`)) return { ok: false, checks };
  const consistent = await verifyConsistency(a.treeSize, a.rootHash, b.treeSize, b.rootHash, proof);
  add("newer log extends older log", consistent, consistent ? `${proof.length} proof hashes` : "history was rewritten, or the proof is for other tree heads");
  if (opts.witnessKeys && opts.witnessKeys.length > 0) {
    // every witness key whose signature on the newer head verifies
    const by: string[] = [];
    for (const s of newer.signatures) {
      const k = opts.witnessKeys.find((w) => w.keyid === s.keyid);
      if (!k) continue;
      const payload = b64.decode(newer.payload);
      if (await subtle().verify({ name: "Ed25519" }, k.key, b64.decode(s.sig), pae(newer.payloadType, payload))) by.push(s.keyid);
    }
    add("newer tree head countersigned by a witness", by.length > 0, by.length ? `witness ${short(by[0]!)}` : "no witness signature on the newer head");
  }
  return { ok: checks.every((c) => c.ok), checks };
}

// a copy of packages/receipts/src/one-line.ts: this file imports nothing
/** Shows each control character, a line break and a bidirectional control too, as an escape, so that a value cannot start a line of its own or change the order of the text around it. */
const oneLine = (s: string): string => s.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

/** The human-readable report, the same shape the CLI prints. */
export function formatReport(r: Result): string {
  const lines = r.checks.map((c) => `${c.ok ? "PASS" : "FAIL"}  ${c.name}${c.detail ? `  (${c.detail})` : ""}`);
  lines.push("", r.ok ? "RESULT: VERIFIED" : "RESULT: NOT VERIFIED");
  if (!r.statement) return lines.map(oneLine).join("\n");
  const p = r.statement.predicate;
  lines.push("", `ISSUER: ${p.issuer.kind}${p.issuer.framework ? ` (${p.issuer.framework})` : ""}${p.issuer.strict ? ", strict mode" : ""}, ${r.issuerNote}`, "", "field           provenance  value");
  const row = (f: string, prov: string, v: unknown) => lines.push(`${f.padEnd(15)} ${prov.padEnd(11)} ${typeof v === "string" ? v : JSON.stringify(v)}`);
  row("principal", p.principal.provenance, p.principal.id ?? "(none)");
  row("agent", p.agent.provenance, p.agent.id);
  const idText = (v: unknown) => (typeof v === "string" ? v : v === null || v === undefined ? "-" : "(withheld under the capture rule)");
  if (p.session.id || p.session.toolUseId) row("session", p.session.provenance, `${idText(p.session.id)} / ${idText(p.session.toolUseId)}`);
  row("model", p.model.provenance, p.model.id === null ? "(none supplied)" : idText(p.model.id));
  row("tool", p.tool.provenance, p.tool.name);
  row("args", p.request.provenance, p.request.args);
  for (const [k, f] of Object.entries<any>(p.facts)) {
    if (f.provenance !== "attested") {
      row(`fact.${k}`, f.provenance, f.value);
      continue;
    }
    const signed = r.checks.find((c) => c.name === `fact ${k} signature (upstream key)`);
    row(`fact.${k}`, f.provenance, `${JSON.stringify(f.value)}${signed ? (signed.ok ? ` (signed by ${signed.detail})` : " (signature FAILED)") : " (signature not checked)"}`);
  }
  if (p.reconciliation) row("policy", "-", "(none evaluated: a provider read, not a call)");
  else if (p.policy) {
    const signed = p.policy.provenance === "attested" ? r.checks.find((c) => c.name === "policy signature (policy key)") : undefined;
    const note = p.policy.provenance !== "attested" ? "" : signed ? (signed.ok ? ` (signed by ${signed.detail})` : " (signature FAILED)") : " (signature not checked)";
    row("policy", p.policy.provenance, `${p.policy.decision}${p.policy.enforced === false ? " (observe mode, not enforced)" : ""} [${p.policy.reasons.join(",")}] policy ${short(p.policy.policyDigest)}${note}`);
  } else row("policy", "-", "(none evaluated)");
  if (p.consumed) row("consumed", p.consumed.provenance, !Array.isArray(p.consumed.factIds) ? "(withheld under the capture rule)" : p.consumed.factIds.length === 0 ? "(no facts shown before this call)" : p.consumed.factIds);
  if (p.approval) {
    const a = p.approval;
    const shown = a.idp ? r.checks.find((c) => c.name.startsWith("approval payload binding"))?.detail : undefined;
    const who = a.channel ? `${a.channel.answeredBy.length ? `answered in ${CHANNEL_NAMES[a.channel.via]} (${a.channel.ref}) by ${a.channel.answeredBy.join(", ")}` : `asked in ${CHANNEL_NAMES[a.channel.via]} (${a.channel.ref}); no answer by a listed approver is recorded`}, observed by the gateway only: no approver's or IdP's signature` : a.idp ? `through the IdP ${a.idp.issuer}, attested by the IdP's key, not the approver's own; ${a.idp.approver} was asked${shown ? `; ${shown}` : ""}` : `${a.requiredApprovers} approver(s) required`;
    row("approval", a.provenance, `${a.status}; ${who}${a.consumedAt ? `; consumed ${a.consumedAt}` : ""}${typeof a.reason === "string" ? `; ${a.reason}` : ""}`);
  }
  const upstreamCheck = r.checks.find((c) => c.name === "upstream signature (upstream key)" || c.name === "upstream signature (provider secret)");
  const hasUpstream = (p.execution.status === "executed" || p.execution.status === "failed") && !!p.execution.upstream;
  const byProvider = hasUpstream && !!(p.execution.upstream as any).provider;
  const attestedAs = upstreamCheck?.ok ? (byProvider ? "attested (shared secret)" : "attested") : p.execution.provenance;
  const note = !hasUpstream ? "" : upstreamCheck ? (upstreamCheck.ok ? ` (${byProvider ? upstreamCheck.detail : `signed by upstream ${upstreamCheck.detail}`})` : " (upstream signature FAILED)") : byProvider ? " (carries a provider delivery; add the provider secret to check it)" : " (carries an upstream signature; add the upstream key to check it)";
  row("execution", attestedAs, `${p.reconciliation ? "provider read, " : ""}${p.execution.status}${note}`);
  if (p.resultPolicy) row("result policy", p.resultPolicy.provenance, `${p.resultPolicy.decision}${p.resultPolicy.enforced === false ? " (observe mode, not enforced)" : ""} [${p.resultPolicy.reasons.join(",")}] -> ${p.resultPolicy.outcome}${p.resultPolicy.redaction ? ` without ${Object.keys(p.resultPolicy.redaction.fields).join(", ")}` : ""}`);
  const resultFacts = p.resultPolicy?.facts;
  if (resultFacts !== undefined && isCommitment(resultFacts)) row("result facts", "-", "(withheld under the capture rule)");
  else if (resultFacts !== undefined) {
    for (const [k, f] of Object.entries<any>(resultFacts)) {
      const signed = f.provenance === "attested" ? r.checks.find((c) => c.name === `result fact ${k} signature (upstream key)`) : undefined;
      const note = f.provenance !== "attested" ? "" : signed ? (signed.ok ? ` (signed by ${signed.detail})` : " (signature FAILED)") : " (signature not checked)";
      row(`result.${k}`, f.provenance, `${JSON.stringify(f.value)}${note}`);
    }
  }
  return lines.map(oneLine).join("\n");
}
