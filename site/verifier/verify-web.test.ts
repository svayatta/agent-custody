// The browser verifier must agree with the reference on every published vector. This is the conformance suite in use.
import { createHash, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { auditExtends, canonicalize, digestOf, dsseVerify, formatReport, publicKeyFromPem, verifyBundle, verifyConsistency, verifyInclusion } from "./verify-web.ts";
import { canonicalize as cliCanonicalize, digestOf as cliDigestOf, dsseSign, generateKeyPair, publicKeyFromPem as cliKeyFromPem } from "../../packages/receipts/src/crypto.ts";
import { signResult, upstreamSignatureOf } from "../../packages/receipts/src/upstream.ts";
import { formatReport as cliFormatReport, verifyBundle as cliVerifyBundle } from "../../packages/receipts/src/verify.ts";

const dir = join(import.meta.dirname, "..", "..", "packages", "receipts", "vectors");
const load = (f: string) => JSON.parse(readFileSync(join(dir, f), "utf8"));
const receipts = load("receipts.json");
const audit = load("audit.json");
const merkle = load("merkle.json");
const canonical = load("canonical.json");
const keyOf = (name: string) => publicKeyFromPem(receipts.keys[name].publicKeyPem);
const all = (names: string[]) => Promise.all(names.map(keyOf));

describe("browser verifier against the conformance vectors", () => {
  it("keyids", async () => {
    for (const [name, k] of Object.entries<any>(receipts.keys)) expect((await publicKeyFromPem(k.publicKeyPem)).keyid, name).toBe(k.keyid);
  });
  for (const c of receipts.cases as any[]) {
    it(`receipts: ${c.name}`, async () => {
      const r = await verifyBundle(c.bundle, { issuerKeys: await all(c.issuerKeys), principalKeys: await all(c.principalKeys), logKeys: await all(c.logKeys), ...(c.approvalKeys ? { approvalKeys: await all(c.approvalKeys) } : {}), ...(c.idp ? { idp: { ...c.idp, keys: c.idp.keys.map((n: string) => receipts.idpKeys[n]) } } : {}), ...(c.upstreamKeys ? { upstreamKeys: await all(c.upstreamKeys) } : {}), ...(c.policyKeys ? { policyKeys: await all(c.policyKeys) } : {}), ...(c.findingsKeys ? { findingsKeys: await all(c.findingsKeys) } : {}), ...(c.evaluatorKeys ? { evaluatorKeys: await all(c.evaluatorKeys) } : {}), ...(c.providerSecrets ? { providerSecrets: c.providerSecrets } : {}), ...(c.logId ? { logId: c.logId } : {}), ...(c.requireStrict ? { requireStrict: true } : {}), ...(c.log ? { logLeaves: c.log } : {}) });
      expect({ ok: r.ok, failing: r.checks.filter((x) => !x.ok).map((x) => x.name) }).toEqual(c.expected);
    });
  }
  it("prints the same ISSUER line as the CLI verifier for every vector", async () => {
    const line = (report: string) => report.split("\n").find((l) => l.startsWith("ISSUER: "));
    const cliKey = (name: string) => cliKeyFromPem(receipts.keys[name].publicKeyPem);
    for (const c of receipts.cases as any[]) {
      const web = await verifyBundle(c.bundle, { issuerKeys: await all(c.issuerKeys), principalKeys: await all(c.principalKeys), logKeys: await all(c.logKeys) });
      const cli = cliVerifyBundle(c.bundle, { issuerKeys: c.issuerKeys.map(cliKey), principalKeys: c.principalKeys.map(cliKey), logKeys: c.logKeys.map(cliKey) });
      expect(line(formatReport(web)), c.name).toBe(line(cliFormatReport(cli)));
    }
  });
  it("labels an approval answered in a channel as the CLI does", async () => {
    const cliKey = (name: string) => cliKeyFromPem(receipts.keys[name].publicKeyPem);
    const row = (report: string) => report.split("\n").find((l) => /^approval\s/.test(l));
    const of = (r: { checks: { name: string; ok: boolean; detail?: string }[] }) => r.checks.filter((x) => /^approval (answer|payload binding|valid at forward)/.test(x.name));
    let seen = 0;
    for (const c of (receipts.cases as any[]).filter((x) => x.name.includes("channel"))) {
      const web = await verifyBundle(c.bundle, { issuerKeys: await all(c.issuerKeys), principalKeys: await all(c.principalKeys), logKeys: await all(c.logKeys) });
      const cli = cliVerifyBundle(c.bundle, { issuerKeys: c.issuerKeys.map(cliKey), principalKeys: c.principalKeys.map(cliKey), logKeys: c.logKeys.map(cliKey) });
      expect(of(web), c.name).toEqual(of(cli));
      expect(row(formatReport(web)), c.name).toBe(row(cliFormatReport(cli)));
      if (c.name === "gateway-channel-waiting") expect(row(formatReport(web))).toContain("no answer by a listed approver is recorded");
      if (c.name === "gateway-channel-approved") {
        seen++;
        expect(of(cli).find((x) => x.name === "approval answer (observed by the gateway)")?.detail).toMatch(/^answered in Slack by U0ALICE; observed by the gateway only: no approver's or IdP's signature attests it$/);
      }
    }
    expect(seen).toBe(1);
  });
  it("gives the grant window check the same detail as the CLI verifier, and a failing one says the grant had to be in force", async () => {
    const window = (r: { checks: { name: string; ok: boolean; detail?: string }[] }) => r.checks.find((x) => x.name === "delegation valid at receipt time");
    const cliKey = (name: string) => cliKeyFromPem(receipts.keys[name].publicKeyPem);
    let failing = 0;
    for (const c of receipts.cases as any[]) {
      const web = window(await verifyBundle(c.bundle, { issuerKeys: await all(c.issuerKeys), principalKeys: await all(c.principalKeys), logKeys: await all(c.logKeys) }));
      const cli = window(cliVerifyBundle(c.bundle, { issuerKeys: c.issuerKeys.map(cliKey), principalKeys: c.principalKeys.map(cliKey), logKeys: c.logKeys.map(cliKey) }));
      expect(web, c.name).toEqual(cli);
      if (cli && !cli.ok) failing++, expect(cli.detail, c.name).toMatch(/so the grant had to be in force$/);
    }
    expect(failing).toBeGreaterThan(0);
  });
  for (const c of audit.cases as any[]) {
    it(`audit: ${c.name}`, async () => {
      const r = await auditExtends(c.older, c.newer, c.proof, await all(c.keys), c.logId, c.witnessKeys ? { witnessKeys: await all(c.witnessKeys) } : {});
      expect({ ok: r.ok, failing: r.checks.filter((x) => !x.ok).map((x) => x.name) }).toEqual(c.expected);
    });
  }
  it("merkle consistency", async () => {
    for (const c of merkle.consistency) expect(await verifyConsistency(c.oldSize, c.oldRoot, c.newSize, c.newRoot, c.hashes), `${c.oldSize}->${c.newSize}`).toBe(c.expected);
  });
  it("merkle inclusion", async () => {
    const h = (x: string) => Uint8Array.from(Buffer.from(x, "hex"));
    for (const p of merkle.inclusion) expect(await verifyInclusion(h(p.leafHash ?? merkle.leafHashes[p.leafIndex]), p, p.root), p.description ?? `${p.leafIndex}`).toBe(p.expected);
  });
  it("merkle inclusion reads only 32-byte hashes from strings, as the reference does", async () => {
    const h = (x: string) => Uint8Array.from(Buffer.from(x, "hex"));
    const leaf = h(merkle.leafHashes[0]);
    const proof = merkle.inclusion[0];
    expect(await verifyInclusion(leaf, proof, proof.root)).toBe(true);
    expect(await verifyInclusion(leaf, { ...proof, hashes: proof.hashes.map((x: string) => x.toUpperCase()) }, proof.root)).toBe(false);
    // sha256(0x01 || n01 || n23), the root of four leaves, split as 31 bytes || 33 bytes "proves" a 31-byte leaf
    const n01 = merkle.roots[2] as string;
    const n23 = merkle.inclusion[0].hashes[1] as string;
    const split = { leafIndex: 0, treeSize: 2, hashes: [n01.slice(62) + n23] };
    expect(await verifyInclusion(h(n01).subarray(0, 31), split, merkle.roots[4])).toBe(false);
    // a one-element array matches the pattern once stringified; it is not a hash
    const wrap = (x: string) => [x] as unknown as string;
    expect(await verifyInclusion(leaf, { ...proof, hashes: [wrap(proof.hashes[0]), ...proof.hashes.slice(1)] }, proof.root)).toBe(false);
    expect(await verifyInclusion(leaf, proof, wrap(proof.root))).toBe(false);
    expect(await verifyConsistency(0, wrap(merkle.roots[0]), 7, merkle.roots[7], [])).toBe(false);
  });
  it("an old size of 2^32 + 1 is not a power of two: an honest proof from it verifies", async () => {
    // the same case as log.test.ts: with every leaf the same, the tree of 2^32 + 1 leaves is node(MTH(2^32), L)
    const node = (l: Buffer, r: Buffer) => createHash("sha256").update(Buffer.from([1])).update(l).update(r).digest();
    const L = createHash("sha256").update(Buffer.from([0])).update("same").digest();
    let top = L;
    for (let i = 0; i < 32; i++) top = node(top, top);
    const oldRoot = node(top, L).toString("hex");
    const newRoot = node(top, node(L, L)).toString("hex");
    const proof = [L, L, top].map((b) => b.toString("hex"));
    expect(await verifyConsistency(2 ** 32 + 1, oldRoot, 2 ** 32 + 2, newRoot, proof)).toBe(true);
    expect(await verifyConsistency(2 ** 32 + 1, oldRoot, 2 ** 32 + 2, newRoot, [oldRoot, ...proof])).toBe(false);
  });
  it("canonical JSON, digests, DSSE", async () => {
    for (const v of canonical.values) { expect(canonicalize(v.value)).toBe(v.canonical); expect(await digestOf(v.value)).toBe(v.digest); }
    expect((await publicKeyFromPem(canonical.keyid.publicKeyPem)).keyid).toBe(canonical.keyid.keyid);
    expect((await dsseVerify(canonical.dsse.envelope, [await publicKeyFromPem(canonical.dsse.publicKeyPem)])).ok).toBe(canonical.dsse.expected);
  });
  it("loads no Ed25519 key of small order, which verifies a signature that no private key made, and no key of another type", async () => {
    const pem = (der: Buffer) => `-----BEGIN PUBLIC KEY-----\n${der.toString("base64")}\n-----END PUBLIC KEY-----\n`;
    const ed25519 = (raw: Buffer) => pem(Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]));
    // little-endian y with the sign of x in the top bit: the points of order 1, 2, 4 and 8, the same with the sign bit set,
    // a y that is not below p, and a y that is not on the curve
    const WEAK = ["01" + "00".repeat(31), "01" + "00".repeat(30) + "80", "ec" + "ff".repeat(30) + "7f", "00".repeat(32), "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", "ee" + "ff".repeat(30) + "7f", "02" + "00".repeat(31)];
    for (const raw of WEAK) await expect(publicKeyFromPem(ed25519(Buffer.from(raw, "hex"))), raw).rejects.toThrow();
    const identity = Buffer.from(WEAK[0]!, "hex");
    await expect(publicKeyFromPem(ed25519(identity))).rejects.toThrow(/small order/);
    for (const key of [generateKeyPairSync("ed448").publicKey, generateKeyPairSync("x25519").publicKey]) await expect(publicKeyFromPem(key.export({ type: "spki", format: "pem" }).toString()), key.asymmetricKeyType).rejects.toThrow();
    // the reference verifier refuses the same keys
    expect(() => cliKeyFromPem(ed25519(identity))).toThrow(/small order/);
    expect(() => cliKeyFromPem(generateKeyPairSync("ed448").publicKey.export({ type: "spki", format: "pem" }).toString())).toThrow(/not an Ed25519 public key/);
    const ordinary = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }).toString();
    expect((await publicKeyFromPem(ordinary)).keyid).toBe(cliKeyFromPem(ordinary).keyid);
  });
  it("reports a reconciliation receipt as a provider read", async () => {
    const c = receipts.cases.find((x: any) => x.expected.ok && x.bundle.envelope);
    const r = await verifyBundle(c.bundle, { issuerKeys: await all(c.issuerKeys), principalKeys: await all(c.principalKeys), logKeys: await all(c.logKeys) });
    expect(formatReport(r)).toMatch(/policy\s+\S+\s+(allow|deny)/);
    const predicate = { ...r.statement!.predicate, reconciliation: {} };
    const text = formatReport({ ...r, statement: { ...r.statement!, predicate } as any });
    expect(text).toMatch(/policy\s+-\s+\(none evaluated: a provider read, not a call\)/);
    expect(text).toMatch(/execution\s+\S+\s+provider read, executed/);
  });
  // The copy of the address rules in this verifier has no export of its own. So one receipt, a connection to a host name
  // with its peer rewritten and the envelope signed again, goes through both verifiers for each form of an address.
  it("judges the peer of a host name as the reference does, in each form of an internal address", async () => {
    const kp = generateKeyPair();
    const webKey = await publicKeyFromPem(kp.publicKey.export({ type: "spki", format: "pem" }) as string);
    const vector = receipts.cases.find((x: any) => x.name === "resigned-egress-internal-peer").bundle;
    const st = JSON.parse(Buffer.from(vector.envelope.payload, "base64").toString());
    const peerPasses = async (peer: string) => {
      const ex = st.predicate.execution;
      ex.result = { ...ex.result, peer };
      ex.resultDigest = cliDigestOf(ex.result);
      const bundle = { ...vector, envelope: dsseSign(vector.envelope.payloadType, st, kp) };
      const check = (r: { checks: { name: string; ok: boolean }[] }) => r.checks.find((c) => c.name === "egress peer matches the destination")!.ok;
      return [check(await verifyBundle(bundle, { issuerKeys: [webKey], principalKeys: [], logKeys: [] })), check(cliVerifyBundle(bundle, { issuerKeys: [kp], principalKeys: [], logKeys: [] }))];
    };
    for (const peer of ["169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "2002:7f00:1::", "fec0::1", "::10.0.0.1"]) expect(await peerPasses(peer), peer).toEqual([false, false]);
    for (const peer of ["104.16.1.1", "2606:4700::1111", "2002:808:808::1"]) expect(await peerPasses(peer), peer).toEqual([true, true]);
  });
  // An upstream signs `content` and `isError`. A gateway could change the structured copy beside them, so the report must
  // not let the signature stand for it.
  it("both reports say when an upstream's signature leaves a structured result uncovered", async () => {
    const vector = receipts.cases.find((c: any) => c.name === "gateway-executed").bundle;
    const [issuer, upstream] = [generateKeyPair(), generateKeyPair()];
    const web = (kp: typeof issuer) => publicKeyFromPem(kp.publicKey.export({ type: "spki", format: "pem" }) as string);
    const rows = async (structuredContent?: unknown) => {
      const st = JSON.parse(Buffer.from(vector.envelope.payload, "base64").toString());
      const p = st.predicate;
      p.issuer.keyid = issuer.keyid;
      const result = { content: [{ type: "text" as const, text: "refunded 50" }], ...(structuredContent ? { structuredContent } : {}) };
      p.execution = { ...p.execution, result, resultDigest: cliDigestOf(result), upstream: { envelope: upstreamSignatureOf(signResult(result as any, upstream, p.receiptId, p.tool.name)) } };
      const bundle = { ...vector, envelope: dsseSign(vector.envelope.payloadType, st, issuer) };
      const row = (report: string) => report.split("\n").find((l) => l.startsWith("execution "))!;
      return [row(formatReport(await verifyBundle(bundle, { issuerKeys: [await web(issuer)], principalKeys: [], logKeys: [], upstreamKeys: [await web(upstream)] }))), row(cliFormatReport(cliVerifyBundle(bundle, { issuerKeys: [issuer], principalKeys: [], logKeys: [], upstreamKeys: [upstream] })))];
    };
    const [webRow, cliRow] = await rows({ refunded: 5_000_000 });
    expect(webRow).toBe(cliRow);
    expect(cliRow).toMatch(/^execution +attested +executed \(signed by upstream keyid \w+; it does not cover structuredContent\)$/);
    expect((await rows()).join()).not.toContain("structuredContent");
  });
  // A digest, and a memory write compared with what the gateway observed, hold only if both encoders write the same bytes for a value.
  it("the browser encoder and the reference encoder write the same bytes: every vector file, and the keys an encoder is most likely to lose", () => {
    // JSON.parse makes a key named __proto__ an own property; an encoder that assigns it to a plain object drops it
    const special = [
      JSON.parse(`{"b":1,"__proto__":{"z":1,"a":[{"__proto__":null}]},"a":2}`),
      { constructor: 1, toString: 2, hasOwnProperty: 3, prototype: 4 },
      { "10": "ten", "9": "nine", a: { c: undefined, b: [undefined, null, -0, 1e21] } },
    ];
    for (const v of [receipts, audit, merkle, canonical, ...canonical.values.map((x: any) => x.value), ...special]) expect(canonicalize(v)).toBe(cliCanonicalize(v));
    expect(canonicalize(special[0])).toBe(`{"__proto__":{"a":[{"__proto__":null}],"z":1},"a":2,"b":1}`);
  });
});
