// What the reference verifier trusts: which key vouches for a tree head, which keys it loads at all, and what binds
// a provider's delivery to a result. Each rule here is mirrored in the WebCrypto and the Python verifier.
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.ts";
import { canonicalize, dsseSign, dsseVerify, generateKeyPair, loadPrivateKey, loadPublicKey, publicKeyFromPem, writeKeyPair, type Envelope, type KeyPair } from "../src/crypto.ts";
import { createGatewayHost, RECEIPT_META_KEY } from "../src/gateway.ts";
import { inclusionProof, leafHash, rootOf } from "../src/log.ts";
import { fileLog, type LogSink } from "../src/log-sink.ts";
import { RECEIPT_TYPE, TREEHEAD_TYPE, type ReceiptBundle, type ReceiptStatement } from "../src/receipt.ts";
import { verifyOrphanAuthorization } from "../src/simulate.ts";
import { checkProvider, githubSignature, stripeSignature, type ProviderAttestation } from "../src/upstream.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture } from "../scripts/fixture.ts";

const decode = (env: Envelope) => JSON.parse(Buffer.from(env.payload, "base64").toString()) as ReceiptStatement;
const failing = (r: { checks: { name: string; ok: boolean }[] }) => r.checks.filter((c) => !c.ok).map((c) => c.name);

/** One precommitted call through a strict gateway. Its log is a file that the gateway's own key signs, reached as if over HTTP. */
async function strictCall() {
  const f = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-trust-")));
  const raw = JSON.parse(readFileSync(f.configFile, "utf8"));
  delete raw.logFile;
  writeFileSync(f.configFile, JSON.stringify({ ...raw, strict: true, log: { url: "https://log.invalid", hashOnly: true, keys: [f.gatewayPub] } }));
  const key = loadPrivateKey(join(f.dir, "keys", "gateway.key"));
  const file = fileLog(f.logFile, key);
  const log: LogSink = { kind: "http", where: "https://log.invalid", append: (leaf) => file.append(leaf) };
  const cfg = loadConfig(f.configFile);
  const host = await createGatewayHost(cfg, { log });
  const res = await host.open(JSON.parse(readFileSync(cfg.grantFile!, "utf8")) as Envelope).handleCall({ name: "customer.lookup", arguments: { customer_id: "cust_123" } });
  await host.close();
  const bundle = JSON.parse(readFileSync(join(f.receiptsDir, `${String(res._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
  return { f, key, bundle, keys: { issuerKeys: [loadPublicKey(f.gatewayPub)], principalKeys: [loadPublicKey(f.principalPub)] } };
}

/**
 * The same call in a log that the signer builds itself: the authorization at leaf 0 under its own tree head, the
 * receipt after `before` other leaves. `log` and `authLog` are the log names that the two tree heads carry.
 */
function ownLog(bundle: ReceiptBundle, signer: KeyPair, names: { log?: string; authLog?: string; authSize?: unknown }, before: string[] = []) {
  const head = (hashes: Buffer[], log?: string, size: unknown = hashes.length) => dsseSign(TREEHEAD_TYPE, { treeSize: size, rootHash: rootOf(hashes), timestamp: new Date().toISOString(), ...(log ? { log } : {}) }, signer);
  const st = decode(bundle.envelope);
  const authorization = st.predicate.authorization!.envelope;
  const first = [leafHash(canonicalize(authorization))];
  st.predicate.authorization = { envelope: authorization, treeHead: head(first, names.authLog, names.authSize), inclusion: inclusionProof(first, 0) };
  const envelope = dsseSign(RECEIPT_TYPE, st, signer);
  const receiptLeaf = canonicalize(envelope);
  const all = [...(before.length ? before.map(leafHash) : first), leafHash(receiptLeaf)];
  return { bundle: { envelope, treeHead: head(all, names.log), inclusion: inclusionProof(all, all.length - 1) } as ReceiptBundle, leaves: [...(before.length ? before : [canonicalize(authorization)]), receiptLeaf] };
}

describe("the key that vouches for a tree head", () => {
  it("with no log key, a local log's tree heads verify under the issuer key, as before", async () => {
    const s = await strictCall();
    const r = verifyBundle(s.bundle, { ...s.keys, logFile: s.f.logFile });
    expect(failing(r)).toEqual([]);
    expect(r.checks.find((c) => c.name === "tree head signature")?.detail).toMatch(/^issuer key /);
  });

  it("with a log key given, an issuer key vouches for no tree head: the receipt's, or the authorization's", async () => {
    const s = await strictCall();
    const remote = generateKeyPair();
    expect(failing(verifyBundle(s.bundle, { ...s.keys, logKeys: [remote] }))).toEqual(["authorization tree head signature", "tree head signature"]);
    // the key that did sign them, given as the log's key
    const r = verifyBundle(s.bundle, { ...s.keys, logKeys: [loadPublicKey(s.f.gatewayPub)] });
    expect(failing(r)).toEqual([]);
    expect(r.checks.find((c) => c.name === "tree head signature")?.detail).toMatch(/^log key /);
  });

  it("an authorization that has no receipt is held to the same rule", async () => {
    const s = await strictCall();
    const authorization = decode(s.bundle.envelope).predicate.authorization!;
    expect(verifyOrphanAuthorization(authorization, s.keys.issuerKeys, []).tool.name).toBe("customer.lookup");
    expect(verifyOrphanAuthorization(authorization, s.keys.issuerKeys, [loadPublicKey(s.f.gatewayPub)]).tool.name).toBe("customer.lookup");
    expect(() => verifyOrphanAuthorization(authorization, s.keys.issuerKeys, [generateKeyPair()])).toThrow(/authorization tree head signature/);
  });

  it("tree heads that the issuer signed itself do not pass for a remote log's, whatever log they name", async () => {
    const s = await strictCall();
    const remote = generateKeyPair();
    const own = ownLog(s.bundle, s.key, { log: "acme-remote", authLog: "acme-remote" });
    // without a log key the issuer's own log is all that is claimed, and it verifies
    expect(failing(verifyBundle(own.bundle, s.keys))).toEqual([]);
    const r = verifyBundle(own.bundle, { ...s.keys, logKeys: [remote], logId: "acme-remote", requireStrict: true });
    expect(r.ok).toBe(false);
    expect(failing(r)).toEqual(["strict: tree head signed by a log key", "authorization tree head signature", "tree head signature"]);
  });

  it("strict mode required and no log key given fails closed", async () => {
    const s = await strictCall();
    const none = verifyBundle(s.bundle, { ...s.keys, requireStrict: true });
    expect(failing(none)).toEqual(["strict: tree head signed by a log key"]);
    expect(none.checks.find((c) => c.name === "strict: tree head signed by a log key")?.detail).toMatch(/--log-key/);
    expect(failing(verifyBundle(s.bundle, { ...s.keys, logKeys: [loadPublicKey(s.f.gatewayPub)], requireStrict: true }))).toEqual([]);
  });

  it("with a log id given, the authorization's tree head must name that log too", async () => {
    const s = await strictCall();
    const logKeys = [loadPublicKey(s.f.gatewayPub)];
    const named = ownLog(s.bundle, s.key, { log: "acme", authLog: "acme" });
    expect(failing(verifyBundle(named.bundle, { ...s.keys, logKeys, logId: "acme" }))).toEqual([]);
    for (const authLog of ["another-tenant", undefined]) {
      const other = ownLog(s.bundle, s.key, { log: "acme", ...(authLog ? { authLog } : {}) });
      expect(failing(verifyBundle(other.bundle, { ...s.keys, logKeys, logId: "acme" }))).toEqual(["authorization tree head names the expected log"]);
    }
  });

  it("with a log copy given, the authorization's tree head must be a head of that log", async () => {
    const s = await strictCall();
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-trust-log-"));
    const copy = (name: string, leaves: string[]) => { const file = join(dir, name); writeFileSync(file, leaves.map((l) => JSON.stringify(l)).join("\n") + "\n"); return file; };
    const honest = ownLog(s.bundle, s.key, {});
    expect(failing(verifyBundle(honest.bundle, { ...s.keys, logFile: copy("honest.jsonl", honest.leaves) }))).toEqual([]);
    // the log holds another leaf where the authorization claims to be
    const absent = ownLog(s.bundle, s.key, {}, ["some other leaf"]);
    expect(failing(verifyBundle(absent.bundle, { ...s.keys, logFile: copy("absent.jsonl", absent.leaves) }))).toEqual(["authorization log file root matches tree head"]);
    // a tree size is a count: a tree head with a size of another type is a head of no log copy
    const text = ownLog(s.bundle, s.key, { authSize: "1" });
    expect(failing(verifyBundle(text.bundle, { ...s.keys, logFile: copy("text.jsonl", text.leaves) }))).toEqual(["authorization log inclusion proof", "authorization log file root matches tree head"]);
  });

  it("audit holds two tree heads to the same rule: with a log key given, an issuer key vouches for neither", () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-trust-"));
    const issuer = generateKeyPair();
    const lines = ["first leaf", "second leaf"];
    const logFile = join(dir, "log.jsonl");
    writeFileSync(logFile, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
    const head = (size: number) => {
      const file = join(dir, `head-${size}.json`);
      writeFileSync(file, JSON.stringify({ treeHead: dsseSign(TREEHEAD_TYPE, { treeSize: size, rootHash: rootOf(lines.slice(0, size).map(leafHash)), timestamp: new Date().toISOString() }, issuer) }));
      return file;
    };
    const audit = (...keys: string[]) => spawnSync(process.execPath, [join(import.meta.dirname, "..", "src", "cli.ts"), "audit", "--older", head(1), "--newer", head(2), "--log", logFile, ...keys], { encoding: "utf8" });
    const issuerPub = writeKeyPair(issuer, dir, "issuer").pubFile;
    expect(audit("--issuer-key", issuerPub).status).toBe(0);
    const withLogKey = audit("--issuer-key", issuerPub, "--log-key", writeKeyPair(generateKeyPair(), dir, "log").pubFile);
    expect(withLogKey.status).toBe(1);
    expect(withLogKey.stdout).toMatch(/FAIL {2}older tree head signature/);
  });
});

describe("the public keys a verifier loads", () => {
  const pem = (der: Buffer) => `-----BEGIN PUBLIC KEY-----\n${der.toString("base64")}\n-----END PUBLIC KEY-----\n`;
  const ed25519 = (raw: Buffer) => pem(Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]));
  // little-endian y with the sign of x in the top bit: the points of order 1, 2, 4 and 8, the same with the sign bit set,
  // a y that is not below p, and a y that is not on the curve
  const WEAK = ["01" + "00".repeat(31), "01" + "00".repeat(30) + "80", "ec" + "ff".repeat(30) + "7f", "00".repeat(32), "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", "ee" + "ff".repeat(30) + "7f", "02" + "00".repeat(31)];

  it("refuses an Ed25519 key of small order, which verifies a signature that no private key made, and a key that is not a canonical point", () => {
    for (const raw of WEAK) expect(() => publicKeyFromPem(ed25519(Buffer.from(raw, "hex"))), raw).toThrow(/small order|not canonically encoded|not a point on the curve/);
  });

  it("refuses every key that is not Ed25519", () => {
    const others = [generateKeyPairSync("ed448").publicKey, generateKeyPairSync("x25519").publicKey, generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey];
    for (const key of others) expect(() => publicKeyFromPem(key.export({ type: "spki", format: "pem" }).toString()), key.asymmetricKeyType).toThrow(/not an Ed25519 public key/);
    const kp = generateKeyPair();
    expect(dsseVerify(dsseSign("t", { a: 1 }, kp), [publicKeyFromPem(kp.publicKey.export({ type: "spki", format: "pem" }).toString())]).ok).toBe(true);
  });
});

describe("what binds a provider's delivery to a result", () => {
  const now = () => new Date().toISOString();
  const t = Math.floor(Date.now() / 1000);
  const stripe = (body: unknown, bind: string) => { const rawBody = JSON.stringify(body); return { provider: "stripe-webhook" as const, rawBody, signature: stripeSignature(rawBody, "whsec_1", t), bind }; };
  const check = (att: ProviderAttestation, result: unknown) => checkProvider(att, { stripe: "whsec_1", github: "gh_1" }, { timestamp: now(), result });
  const text = (value: unknown) => ({ content: [{ type: "text", text: JSON.stringify(value) }] });
  const event = { id: "evt_1", livemode: false, data: { object: { id: "re_3MtwBw", object: "refund", amount: 500, paid: true, tags: ["re_tagged"] } } };

  it("the bound value is a string or an integer, never a boolean, an object, or a list", () => {
    const result = { ...text({ refund_id: "re_3MtwBw", amount: 500, paid: true }), isError: false };
    expect(check(stripe(event, "data.object.id"), result)).toMatchObject({ ok: true });
    for (const bind of ["livemode", "data.object.paid", "data.object", "data.object.tags"]) {
      expect(check(stripe(event, bind), result), bind).toMatchObject({ ok: false, error: /is not a string or an integer/ });
    }
  });

  it("the value has no minimum length, and the check does not know which field identifies the object", () => {
    // a short number, as a GitHub issue or pull request has
    const numbered = { provider: "github-delivery" as const, rawBody: JSON.stringify({ pull_request: { number: 4242 } }), signature: "", bind: "pull_request.number" };
    numbered.signature = githubSignature(numbered.rawBody, "gh_1");
    expect(check(numbered, text("Merged pull request #4242"))).toMatchObject({ ok: true });
    expect(check(numbered, text("Merged pull request #14242"))).toMatchObject({ ok: false, error: /does not appear/ });
    // the limit: a value that many objects share binds as an id does
    expect(check(stripe(event, "data.object.amount"), text({ refund_id: "re_another", amount: 500 }))).toMatchObject({ ok: true });
    expect(check(stripe(event, "data.object.id"), text({ refund_id: "re_another", amount: 500 }))).toMatchObject({ ok: false, error: /does not appear/ });
  });

  it("the path reads own properties only, and a list by its index", () => {
    const result = text({ refund_id: "re_tagged" });
    expect(check(stripe(event, "data.object.tags.0"), result)).toMatchObject({ ok: true });
    for (const bind of ["__proto__.toString", "data.constructor.name", "data.object.tags.length", "data.object.tags.00", "data.object.id.length", "toString.name", "", "data..id"]) {
      expect(check(stripe(event, bind), result), bind).toMatchObject({ ok: false, error: /no value at/ });
    }
  });

  it("the value appears as a whole value or word in what the agent received, not in the name of a field of the result and not inside a longer word", () => {
    const att = stripe(event, "data.object.id");
    expect(check(att, { content: [], structuredContent: { refund: { id: "re_3MtwBw" } } })).toMatchObject({ ok: true });
    expect(check(att, text("refund re_3MtwBw succeeded"))).toMatchObject({ ok: true });
    expect(check(att, { content: [], structuredContent: { re_3MtwBw: true } })).toMatchObject({ ok: false, error: /does not appear/ });
    expect(check(att, text({ refund_id: "re_3MtwBwLkdIwHu7ix" }))).toMatchObject({ ok: false, error: /does not appear/ });
    expect(check(att, { content: [], _meta: { delivery: "re_3MtwBw" } })).toMatchObject({ ok: false, error: /does not appear/ });
    // an integer id matches a number, or the same digits in a text
    const numbered = stripe({ data: { object: { id: 1234567890 } } }, "data.object.id");
    expect(check(numbered, { content: [], structuredContent: { id: 1234567890 } })).toMatchObject({ ok: true });
    expect(check(numbered, text({ id: 1234567890 }))).toMatchObject({ ok: true });
    expect(check(numbered, text({ id: 91234567890 }))).toMatchObject({ ok: false, error: /does not appear/ });
  });

  it("no result and no signature header makes the check throw", () => {
    const att = stripe(event, "data.object.id");
    for (const result of [null, undefined, "re_3MtwBw", 7, [], { content: null }]) expect(check(att, result)).toMatchObject({ ok: false, error: /does not appear/ });
    const hex = att.signature.split("v1=")[1]!;
    // as many characters as the digest, and more bytes
    for (const v1 of ["é".repeat(64), `${hex.slice(0, 63)}é`, "", "v1"]) expect(check({ ...att, signature: `t=${t},v1=${v1}` }, text(event))).toMatchObject({ ok: false });
    const body = JSON.stringify({ pull_request: { merge_commit_sha: "abc123" } });
    expect(check({ provider: "github-delivery", rawBody: body, signature: `sha256=${"é".repeat(64)}`, bind: "pull_request.merge_commit_sha" }, text({ sha: "abc123" }))).toMatchObject({ ok: false, error: /does not verify/ });
    expect(check({ provider: "github-delivery", rawBody: body, signature: githubSignature(body, "gh_1"), bind: "pull_request.merge_commit_sha" }, text({ sha: "abc123" }))).toMatchObject({ ok: true });
  });

  it("stripe: any v1 signature in the header may be the one that verifies, as when a secret rolls", () => {
    const att = stripe(event, "data.object.id");
    const good = att.signature.split("v1=")[1]!;
    const result = text({ refund_id: "re_3MtwBw" });
    expect(check({ ...att, signature: `t=${t},v1=${good},v1=${"0".repeat(64)}` }, result)).toMatchObject({ ok: true });
    expect(check({ ...att, signature: `t=${t},v1=${"0".repeat(64)},v1=${good},v0=x` }, result)).toMatchObject({ ok: true });
    expect(check({ ...att, signature: `t=${t},v1=${"0".repeat(64)}` }, result)).toMatchObject({ ok: false, error: /does not verify/ });
    expect(check({ ...att, signature: `t=${t},t=${t + 1},v1=${good}` }, result)).toMatchObject({ ok: false });
  });
});
