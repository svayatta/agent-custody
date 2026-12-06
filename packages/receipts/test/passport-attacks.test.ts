// What a stranger can send at the passport's checks. Each case is an attack found in review: a key whose signatures
// anyone can forge, an envelope or a signature that made a check throw (a 500 with no receipt), a time that does not
// parse, a replayable signature, and one signer filling the nonce store that every other agent shares.
import { createPublicKey, sign as edSign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { dsseVerify, dsseVerifiers, generateKeyPair, publicKeyFromPem, weakEd25519Fault, type Envelope, type KeyPair } from "../src/crypto.ts";
import { base58btcEncode, didKeyOf, publicKeyFromDidKey } from "../src/did-key.ts";
import { classifyArrival, type DoorRequest } from "../src/door.ts";
import { PASSPORT_HEADER, PASSPORT_TYPE, passportHeader, verifyPassport } from "../src/passport.ts";
import { issuePassport, registrationMessage } from "../src/registry.ts";
import { localSigner } from "../src/signer.ts";
import { createMemoryNonceStore, createWebBotAuthVerifier, type WebBotAuthOptions } from "../src/web-bot-auth.ts";

const P = 2n ** 255n - 19n;
const le = (y: bigint, signBit = false) => {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((y >> BigInt(8 * i)) & 0xffn);
  if (signBit) out[31]! |= 0x80;
  return out;
};
const didOf = (raw: Uint8Array) => `did:key:z${base58btcEncode(Uint8Array.from([0xed, 0x01, ...raw]))}`;
// the neutral point: R = the same point and S = 0 is a valid signature of every message under it
const NEUTRAL = le(1n);
const FORGED = Buffer.concat([Buffer.from(NEUTRAL), Buffer.alloc(32)]);
const WEAK = {
  "the neutral point": NEUTRAL,
  "the neutral point with the sign bit set": le(1n, true),
  "the point of order 2": le(P - 1n),
  "a point of order 4": le(0n),
  "a point of order 8": le(0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n),
  "the neutral point encoded as y = p + 1": le(P + 1n),
  "a y that is not on the curve": le(2n),
};

const AUTHORITY = "shop.example";
const REGISTRY = "https://registry.example/";
const wbaOptions = (over: Partial<WebBotAuthOptions> = {}): WebBotAuthOptions => ({ agents: [], authorities: [AUTHORITY], requireNonce: true, maxAgeSeconds: 300, clockSkewSeconds: 30, timeoutMs: 1000, maxDirectoryBytes: 65536, cacheSeconds: 60, maxNonces: 1000, ...over });
const noFetch = (() => {
  throw new Error("these tests make no request");
}) as unknown as typeof fetch;

const COVERED = ["@authority", "@method", "@path", "@query", PASSPORT_HEADER];
function signedGet(target: string, fields: Record<string, string>, did: string, sign: (base: Buffer) => Buffer, params: { nonce?: string | null; created?: number; expires?: number } = {}) {
  const created = params.created ?? Math.floor(Date.now() / 1000);
  const expires = params.expires ?? created + 60;
  const nonce = params.nonce === undefined ? `n-${Math.random()}` : params.nonce;
  const inner = `(${COVERED.map((c) => `"${c}"`).join(" ")});created=${created};expires=${expires};keyid="${did}";alg="ed25519"${nonce === null ? "" : `;nonce="${nonce}"`};tag="web-bot-auth"`;
  const [path, query] = target.split("?");
  const value = (c: string) => (c === "@authority" ? AUTHORITY : c === "@method" ? "GET" : c === "@path" ? path! : c === "@query" ? `?${query ?? ""}` : fields[c]!);
  const base = [...COVERED.map((c) => `"${c}": ${value(c)}`), `"@signature-params": ${inner}`].join("\n");
  const headers: Record<string, string> = { ...fields, host: AUTHORITY, "signature-input": `sig1=${inner}`, signature: `sig1=:${sign(Buffer.from(base)).toString("base64")}:` };
  return { method: "GET", target, authority: AUTHORITY, headers, header: (n: string) => (headers[n] !== undefined ? [headers[n]!] : undefined) };
}
const agentSign = (kp: KeyPair) => (base: Buffer) => edSign(null, base, kp.privateKey);

async function passportFor(registry: KeyPair, agent: string): Promise<Envelope> {
  const now = Date.now();
  return issuePassport(localSigner(registry), REGISTRY, { id: "agt_00000000000000aa", owner: "acme", name: "Shopper", contact: "a@acme.example", capabilities: ["refunds"], agent, createdAt: new Date(now).toISOString(), expiresAt: new Date(now + 30 * 86400e3).toISOString(), revokedAt: null }, 3600, now);
}

describe("Ed25519 keys whose signatures anyone can forge", () => {
  for (const [name, raw] of Object.entries(WEAK)) {
    it(`refuses ${name} as a did:key and as a PEM key`, () => {
      expect(weakEd25519Fault(raw)).not.toBeNull();
      expect(() => publicKeyFromDidKey(didOf(raw))).toThrow(/did:key's Ed25519 key/);
      const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(raw)]);
      let pem: string;
      try {
        pem = createPublicKey({ key: der, format: "der", type: "spki" }).export({ type: "spki", format: "pem" }).toString();
      } catch {
        return; // a key the platform will not even load cannot be trusted either
      }
      expect(() => publicKeyFromPem(pem)).toThrow(/Ed25519 public key/);
    });
  }

  it("accepts ordinary keys", () => {
    for (let i = 0; i < 20; i++) {
      const kp = generateKeyPair();
      expect(publicKeyFromDidKey(didKeyOf(kp.publicKey)).keyid).toBe(kp.keyid);
    }
  });

  it("gives a stranger no verified request for an agent registered with the neutral point", async () => {
    const did = didOf(NEUTRAL);
    // the constant is what made a registration proof pass without any private key; the key itself is now refused
    expect(() => publicKeyFromDidKey(did)).toThrow();
    expect(registrationMessage(REGISTRY, "acme", did, new Date().toISOString()).length).toBeGreaterThan(0);
    const registry = generateKeyPair();
    const env = await passportFor(registry, did);
    expect(verifyPassport(env, [registry], new Date().toISOString())).toMatchObject({ ok: false, error: expect.stringMatching(/agent key does not decode/) });
    const v = createWebBotAuthVerifier(wbaOptions(), noFetch);
    const check = await v.verify(signedGet("/refunds?id=1", { [PASSPORT_HEADER]: passportHeader(env) }, did, () => FORGED), [did]);
    expect(check.outcome).toBe("invalid");
  });
});

describe("envelopes that made the checks throw", () => {
  const trusted = generateKeyPair();
  const env = (signatures: unknown, payloadType: unknown = PASSPORT_TYPE) => ({ payloadType, payload: "e30=", signatures }) as unknown as Envelope;
  const shapes: [string, Envelope][] = [
    ["a null signature", env([null])],
    ["an empty signature", env([{}])],
    ["a keyid that is a number", env([{ keyid: 1, sig: "AA==" }])],
    ["a trusted keyid with a sig that is a number", env([{ keyid: trusted.keyid, sig: 5 }])],
    ["a payloadType that is not a string", env([{ keyid: trusted.keyid, sig: "AA==" }], 7)],
  ];
  for (const [name, e] of shapes) {
    it(`refuses ${name} without throwing`, () => {
      expect(dsseVerify(e, [trusted])).toEqual({ ok: false, error: "malformed envelope" });
      expect(dsseVerifiers(e, [trusted])).toEqual([]);
    });
  }

  it("records a malformed passport as invalid at the door, rather than failing the request", () => {
    const registry = generateKeyPair();
    const header = Buffer.from(JSON.stringify(env([null]))).toString("base64url");
    const req = { method: "GET", url: "/orders", headers: { host: AUTHORITY, [PASSPORT_HEADER]: header }, socket: { remoteAddress: "203.0.113.9" } } as unknown as DoorRequest;
    const a = classifyArrival(req, [], "orders", false, new Date().toISOString(), undefined, undefined, [registry]).arrival;
    expect(a).toMatchObject({ class: "claimed", passport: { outcome: "invalid" } });
  });
});

describe("times a stranger chooses", () => {
  it("does not pass an expired passport when the time to check at does not parse", async () => {
    const registry = generateKeyPair();
    const kp = generateKeyPair();
    const env = await passportFor(registry, didKeyOf(kp.publicKey));
    for (const at of ["", "not a date", String(Date.now())]) expect(verifyPassport(env, [registry], at).ok).toBe(false);
    expect(verifyPassport(env, [registry], new Date().toISOString()).ok).toBe(true);
  });

  it("answers a signature far outside the range of a date as invalid, without throwing", async () => {
    const kp = generateKeyPair();
    const did = didKeyOf(kp.publicKey);
    const v = createWebBotAuthVerifier(wbaOptions(), noFetch);
    const check = await v.verify(signedGet("/", {}, did, agentSign(kp), { created: -999999999999999, expires: -999999999999998 }), [did]);
    expect(check.outcome).toBe("invalid");
  });
});

describe("replay and the shared nonce store", () => {
  it("does not admit a passport under a signature with no nonce, even where the door does not require one", async () => {
    const registry = generateKeyPair();
    const kp = generateKeyPair();
    const did = didKeyOf(kp.publicKey);
    const env = await passportFor(registry, did);
    const v = createWebBotAuthVerifier(wbaOptions({ requireNonce: false }), noFetch);
    const signed = signedGet("/refunds?id=1", { [PASSPORT_HEADER]: passportHeader(env) }, did, agentSign(kp), { nonce: null });
    const sig = await v.verify(signed, [did]);
    expect(sig).toMatchObject({ outcome: "verified", nonce: false });
    const req = { method: "GET", url: "/refunds?id=1", headers: signed.headers, socket: { remoteAddress: "203.0.113.9" } } as unknown as DoorRequest;
    const a = classifyArrival(req, [], "refund", false, new Date().toISOString(), sig, undefined, [registry]).arrival;
    expect(a).toMatchObject({ class: "claimed", passport: { outcome: "unbound", error: expect.stringMatching(/no nonce/) } });
  });

  it("stops one signer at its share of the store, and keeps room for every other agent", () => {
    const store = createMemoryNonceStore(200);
    const until = Date.now() + 60_000;
    expect(store.claim("did:key:zA did:key:zA n1", until)).toBe("claimed");
    expect(store.claim("did:key:zA did:key:zA n2", until)).toBe("claimed");
    expect(store.claim("did:key:zA did:key:zA n3", until)).toBe("full");
    expect(store.check!("did:key:zA did:key:zA n4")).toBe("full");
    expect(store.claim("did:key:zB did:key:zB n1", until)).toBe("claimed");
    expect(store.claim("did:key:zA did:key:zA n1", until)).toBe("replayed");
  });

  it("gives a signer room again once its nonces expire", () => {
    let t = 1_000_000;
    const store = createMemoryNonceStore(100, () => t);
    expect(store.claim("a k n1", t + 10)).toBe("claimed");
    expect(store.claim("a k n2", t + 10)).toBe("full");
    t += 11;
    expect(store.claim("a k n2", t + 10)).toBe("claimed");
  });
});
