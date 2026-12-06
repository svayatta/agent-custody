// The witness exists so a verifier does not have to trust the log's operator either. It countersigns a checkpoint
// only after proving it extends the last head it signed; a log that rewrites history, or shows a second history at
// the same size, gets an alarm instead of a signature. Everything here runs in-process: a log with published
// checkpoints, a static server for them, and a witness pointed at both.
import { spawnSync } from "node:child_process";
import { createServer, type Server } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { dirCheckpoints } from "../src/checkpoints.ts";
import { dsseSign, dsseVerifiers, generateKeyPair, loadPublicKey, writeKeyPair, type Envelope, type KeyPair } from "../src/crypto.ts";
import { leafHash, rootOf } from "../src/log.ts";
import { CheckpointPublisher, fileResolver, serveLog, type RunningLog } from "../src/log-sink.ts";
import { TREEHEAD_TYPE } from "../src/receipt.ts";
import { localSigner } from "../src/signer.ts";
import { auditExtends } from "../src/verify.ts";
import { fetchWitnessKeys, Witness } from "../src/witness.ts";

/** The witness's fetch: refuses a call that carries no abort signal, because every outbound fetch needs a timeout. */
const timedFetch: typeof fetch = async (input, init) => {
  if (!(init?.signal instanceof AbortSignal)) throw new Error(`fetch without a timeout signal: ${String(input)}`);
  return fetch(input, init);
};

/** Serves a directory the way the checkpoints host does. */
function staticHost(dir: string): Promise<{ server: Server; url: string }> {
  const server = createServer((req, res) => {
    const file = join(dir, decodeURIComponent(new URL(req.url ?? "/", "http://x").pathname));
    if (!existsSync(file)) {
      res.writeHead(404);
      return res.end();
    }
    try {
      const body = readFileSync(file);
      res.writeHead(200, { "content-type": extname(file) === ".json" ? "application/json" : "text/plain" });
      res.end(body);
    } catch {
      res.writeHead(404);
      res.end();
    }
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${(server.address() as { port: number }).port}/` })));
}

describe("the witness", () => {
  let dir: string;
  let log: RunningLog;
  let host: { server: Server; url: string };
  let publisher: CheckpointPublisher;
  let logKp: { keyFile: string; pubFile: string };
  let witnessKp: { keyFile: string; pubFile: string };
  let witness: Witness;
  const cpDir = () => join(dir, "checkpoints");
  const post = (leaf: string) => fetch(new URL("append", log.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ leaf }) });
  const witnessed = (name = "latest.json") => JSON.parse(readFileSync(join(dir, "witness", "default", name), "utf8")) as { treeSize: number; envelope: Envelope; witness: { keyid: string } };

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "witness-"));
    logKp = writeKeyPair(generateKeyPair(), join(dir, "keys"), "log");
    witnessKp = writeKeyPair(generateKeyPair(), join(dir, "keys"), "witness");
    const { loadPrivateKey } = await import("../src/crypto.ts");
    const signer = localSigner(loadPrivateKey(logKp.keyFile));
    const store = dirCheckpoints(cpDir());
    const resolver = fileResolver(join(dir, "log.jsonl"), { logId: "watched-log" });
    log = await serveLog(resolver, signer, { port: 0, checkpoints: store });
    publisher = new CheckpointPublisher(resolver, signer, store, 60_000);
    host = await staticHost(cpDir());
    witness = new Witness({ logUrl: log.url, checkpointsUrl: host.url, tenants: ["default"], key: loadPrivateKey(witnessKp.keyFile), outDir: join(dir, "witness"), fetch: timedFetch, warn: () => {} });
  });
  afterAll(async () => {
    await log.close();
    host.server.close();
  });

  it("publishes its own key document, waits while there is nothing to sign, then countersigns the first checkpoint", async () => {
    const keys = (JSON.parse(readFileSync(join(dir, "witness", ".well-known", "agent-custody-witness.json"), "utf8")) as { keys: { keyid: string }[] }).keys;
    expect(keys[0]?.keyid).toBe(loadPublicKey(witnessKp.pubFile).keyid);
    expect(await witness.runOnce()).toEqual([{ tenant: "default", outcome: "unavailable", reason: "no checkpoint published yet" }]);
    await post("a");
    await post("b");
    await publisher.publishOnce();
    expect(await witness.runOnce()).toEqual([{ tenant: "default", outcome: "countersigned", treeSize: 2 }]);
    const w = witnessed();
    expect(w.treeSize).toBe(2);
    expect(w.envelope.signatures.map((s) => s.keyid).sort()).toEqual([loadPublicKey(logKp.pubFile).keyid, loadPublicKey(witnessKp.pubFile).keyid].sort());
    expect(dsseVerifiers(w.envelope, [loadPublicKey(logKp.pubFile), loadPublicKey(witnessKp.pubFile)])).toHaveLength(2);
    expect(await witness.runOnce()).toEqual([{ tenant: "default", outcome: "unchanged", treeSize: 2 }]);
  });

  it("countersigns a later checkpoint only after the log proves it extends the earlier one, and an audit can require the witness", async () => {
    await post("c");
    await publisher.publishOnce();
    expect(await witness.runOnce()).toEqual([{ tenant: "default", outcome: "countersigned", treeSize: 3 }]);
    const older = witnessed("2.json").envelope;
    const newer = witnessed("3.json").envelope;
    const proof = (await (await fetch(new URL("consistency?old=2&new=3", log.url))).json()) as { hashes: string[] };
    const keys = [loadPublicKey(logKp.pubFile)];
    const both = auditExtends(older, newer, proof.hashes, keys, "watched-log", { witnessKeys: [loadPublicKey(witnessKp.pubFile)] });
    expect(both.checks.filter((c) => !c.ok)).toEqual([]);
    expect(both.checks.map((c) => c.name)).toContain("newer tree head countersigned by a witness");
    // the log's own checkpoint, without the witness's signature, fails a verifier who requires one
    const unwitnessed = (JSON.parse(readFileSync(join(cpDir(), "default", "3.json"), "utf8")) as { envelope: Envelope }).envelope;
    const alone = auditExtends(older, unwitnessed, proof.hashes, keys, "watched-log", { witnessKeys: [loadPublicKey(witnessKp.pubFile)] });
    expect(alone.checks.filter((c) => !c.ok).map((c) => c.name)).toEqual(["newer tree head countersigned by a witness"]);
    // a verifier fetches the witness's keys from its host, the way it fetches the log's
    const wHost = await staticHost(join(dir, "witness"));
    try {
      expect((await fetchWitnessKeys(wHost.url, timedFetch)).map((k) => k.keyid)).toEqual([loadPublicKey(witnessKp.pubFile).keyid]);
    } finally {
      wHost.server.close();
    }
  });

  it("a second history at the same size, a rewritten history, and a stranger's key each get an alarm and no signature; the last good head is kept", async () => {
    const { loadPrivateKey } = await import("../src/crypto.ts");
    const logKey = loadPrivateKey(logKp.keyFile);
    const publish = (treeSize: number, rootHash: string, key = logKey) =>
      writeFileSync(join(cpDir(), "default", "latest.json"), JSON.stringify({ tenant: "default", logId: "watched-log", treeSize, rootHash, signedAt: "t", envelope: dsseSign(TREEHEAD_TYPE, { treeSize, rootHash, timestamp: "t", log: "watched-log" }, key) }));
    // same size, different root: the log is showing two histories
    publish(3, "ee".repeat(32));
    const [split] = await witness.runOnce();
    expect(split).toMatchObject({ tenant: "default", outcome: "refused" });
    expect((split as { reason: string }).reason).toMatch(/two histories/);
    expect(existsSync(join(dir, "witness", "default", "ALARM.json"))).toBe(true);
    // the log grows to 4 honestly, but the published checkpoint at 4 carries a root that is not the log's: the proof from the log refutes it
    await post("d");
    publish(4, "ff".repeat(32));
    const [rewritten] = await witness.runOnce();
    expect(rewritten).toMatchObject({ outcome: "refused" });
    expect((rewritten as { reason: string }).reason).toMatch(/does not extend|history was rewritten/);
    expect(existsSync(join(dir, "witness", "default", "4.json"))).toBe(false);
    expect(witnessed().treeSize).toBe(3);
    // a checkpoint signed by a key the log does not publish is refused too
    publish(4, "aa".repeat(32), generateKeyPair());
    const [stranger] = await witness.runOnce();
    expect(stranger).toMatchObject({ outcome: "refused" });
    expect((stranger as { reason: string }).reason).toMatch(/pinned keys/);
    // the honest log carries on: the next real checkpoint extends the last good head and is countersigned
    await post("e");
    await publisher.publishOnce();
    expect(await witness.runOnce()).toEqual([{ tenant: "default", outcome: "countersigned", treeSize: 5 }]);
    expect(readdirSync(join(dir, "witness", "default")).filter((n) => n.startsWith("ALARM-")).length).toBe(3);
  });
});

// A witness that signs when it cannot check is worse than no witness. Each failure here must end in an outcome that
// says so, with no signature on disk, and the next good run must carry on from the last head that was signed.
describe("the witness, when the log or its hosts fail", () => {
  let dir: string;
  let log: RunningLog;
  let host: { server: Server; url: string };
  let publisher: CheckpointPublisher;
  let logKey: KeyPair;
  const witnessKey = generateKeyPair();
  /** a part of a request path, and the HTTP status that requests with it get */
  const failing = new Map<string, number>();
  const warnings: string[] = [];
  const faultyFetch: typeof fetch = async (input, init) => {
    const path = new URL(String(input)).pathname;
    for (const [part, status] of failing) if (path.includes(part)) return new Response(null, { status });
    return timedFetch(input, init);
  };
  const cpFile = (tenant: string) => join(dir, "checkpoints", tenant, "latest.json");
  const post = (leaf: string) => fetch(new URL("append", log.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ leaf }) });
  const make = (name: string, tenants = ["default"]) => new Witness({ logUrl: log.url, checkpointsUrl: host.url, tenants, key: witnessKey, outDir: join(dir, name), fetch: faultyFetch, warn: (m) => warnings.push(m) });
  const publish = (tenant: string, head: { treeSize: number; rootHash: string; log: string }) => {
    mkdirSync(join(dir, "checkpoints", tenant), { recursive: true });
    writeFileSync(cpFile(tenant), JSON.stringify({ tenant, envelope: dsseSign(TREEHEAD_TYPE, { ...head, timestamp: "t" }, logKey) }));
  };
  const files = (name: string, tenant = "default") => (existsSync(join(dir, name, tenant)) ? readdirSync(join(dir, name, tenant)).sort() : []);
  const alarms = (name: string) => files(name).filter((n) => n.startsWith("ALARM-"));
  const signedSize = (name: string) => (JSON.parse(readFileSync(join(dir, name, "default", "latest.json"), "utf8")) as { treeSize: number }).treeSize;
  /** runs `body` with a forged checkpoint in place of the log's, then puts the log's back */
  const withForged = async (head: { treeSize: number; rootHash: string; log: string }, body: () => Promise<void>) => {
    const honest = readFileSync(cpFile("default"));
    publish("default", head);
    try {
      await body();
    } finally {
      writeFileSync(cpFile("default"), honest);
    }
  };

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "witness-faults-"));
    const { loadPrivateKey } = await import("../src/crypto.ts");
    logKey = loadPrivateKey(writeKeyPair(generateKeyPair(), join(dir, "keys"), "log").keyFile);
    const signer = localSigner(logKey);
    const store = dirCheckpoints(join(dir, "checkpoints"));
    const resolver = fileResolver(join(dir, "log.jsonl"), { logId: "watched-log" });
    log = await serveLog(resolver, signer, { port: 0, checkpoints: store });
    publisher = new CheckpointPublisher(resolver, signer, store, 60_000);
    host = await staticHost(join(dir, "checkpoints"));
    await post("a");
    await post("b");
    await publisher.publishOnce();
    publish("acme", { treeSize: 9, rootHash: "cd".repeat(32), log: "acme-log" });
  });
  afterEach(() => {
    failing.clear();
    warnings.length = 0;
    vi.useRealTimers();
  });
  afterAll(async () => {
    await log.close();
    host.server.close();
  });

  it("gives every tenant an unavailable outcome and signs nothing while the log's key document cannot be fetched", async () => {
    const w = make("no-keys", ["default", "acme"]);
    failing.set("agent-custody-log.json", 503);
    expect(await w.runOnce()).toEqual([
      { tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/serves no key document: 503/) },
      { tenant: "acme", outcome: "unavailable", reason: expect.stringMatching(/serves no key document: 503/) },
    ]);
    expect(files("no-keys")).toEqual([]);
    expect(files("no-keys", "acme")).toEqual([]);
    expect(warnings).toHaveLength(1);
    failing.clear();
    expect(await w.runOnce()).toEqual([
      { tenant: "default", outcome: "countersigned", treeSize: 2 },
      { tenant: "acme", outcome: "countersigned", treeSize: 9 },
    ]);
  });

  it("signs nothing under a key document that lists a key under another key's id", async () => {
    const relabelled: typeof fetch = async (input, init) => {
      const res = await timedFetch(input, init);
      if (!String(input).endsWith("agent-custody-log.json")) return res;
      const doc = (await res.json()) as { keys: { keyid: string }[] };
      doc.keys[0]!.keyid = "00".repeat(32);
      return Response.json(doc);
    };
    const w = new Witness({ logUrl: log.url, checkpointsUrl: host.url, tenants: ["default"], key: witnessKey, outDir: join(dir, "relabelled-key"), fetch: relabelled, warn: () => {} });
    expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/whose pem has keyid/) }]);
    expect(files("relabelled-key")).toEqual([]);
  });

  const keyDoc = (keys: KeyPair[]) => Response.json({ keys: keys.map((k) => ({ keyid: k.keyid, alg: "ed25519", publicKeyPem: k.publicKey.export({ type: "spki", format: "pem" }), validFrom: "2026-01-01T00:00:00.000Z" })) });
  const stateOf = (name: string) => JSON.parse(readFileSync(join(dir, name, "default", "state.json"), "utf8")) as { treeSize: number; logKeyids?: string[] };

  it("pins the log's keys at the first head it signs, and refuses a key document that drops them or a head under a key added later", async () => {
    let served: KeyPair[] | null = null;
    const swapping: typeof fetch = async (input, init) => (served && String(input).endsWith("agent-custody-log.json") ? keyDoc(served) : timedFetch(input, init));
    const w = new Witness({ logUrl: log.url, checkpointsUrl: host.url, tenants: ["default"], key: witnessKey, outDir: join(dir, "pinned"), fetch: swapping, warn: (m) => warnings.push(m) });
    expect((await w.runOnce())[0]).toMatchObject({ outcome: "countersigned" });
    expect(stateOf("pinned").logKeyids).toEqual([logKey.keyid]);
    const state = readFileSync(join(dir, "pinned", "default", "state.json"), "utf8");
    // the log grows, and its next head is signed again under a key that the log's host now serves
    await post("k");
    await publisher.publishOnce();
    const honest = readFileSync(cpFile("default"));
    const head = JSON.parse(Buffer.from((JSON.parse(honest.toString()) as { envelope: Envelope }).envelope.payload, "base64").toString()) as { treeSize: number };
    const stranger = generateKeyPair();
    writeFileSync(cpFile("default"), JSON.stringify({ tenant: "default", envelope: dsseSign(TREEHEAD_TYPE, head, stranger) }));
    try {
      for (const [keys, reason] of [
        [[stranger], /does not list the pinned key/],
        [[logKey, stranger], /does not verify against the log's pinned keys/],
      ] as const) {
        served = [...keys];
        expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "refused", reason: expect.stringMatching(reason) }]);
        expect(readFileSync(join(dir, "pinned", "default", "state.json"), "utf8")).toBe(state);
        expect(files("pinned")).not.toContain(`${head.treeSize}.json`);
      }
    } finally {
      writeFileSync(cpFile("default"), honest);
      served = null;
    }
    expect(warnings.filter((m) => m.includes("REFUSED"))).toHaveLength(2);
    expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "countersigned", treeSize: head.treeSize }]);
  });

  it("with --log-key, verifies heads only under the keys given, reads no key document, and pins those keys for later runs", async () => {
    const other = generateKeyPair();
    const noDoc: typeof fetch = async (input, init) => (String(input).endsWith("agent-custody-log.json") ? new Response(null, { status: 503 }) : timedFetch(input, init));
    const run = async (logKeys?: KeyPair[]) => (await new Witness({ logUrl: log.url, checkpointsUrl: host.url, tenants: ["default"], key: witnessKey, outDir: join(dir, "configured"), fetch: logKeys ? noDoc : timedFetch, warn: () => {}, ...(logKeys ? { logKeys } : {}) }).runOnce())[0];
    expect(await run([other])).toMatchObject({ outcome: "refused", reason: expect.stringMatching(/does not verify against the log's pinned keys/) });
    expect(await run([logKey])).toMatchObject({ outcome: "countersigned" });
    // the operator's keys are pinned at an unchanged head too, and a run without them keeps that pin
    expect(await run([logKey, other])).toMatchObject({ outcome: "unchanged" });
    expect(stateOf("configured").logKeyids).toEqual([logKey.keyid, other.keyid].sort());
    expect(await run()).toMatchObject({ outcome: "refused", reason: expect.stringMatching(/does not list the pinned key/) });
    // a state from before keys were pinned takes the key document's keys at the next run
    const { logKeyids: _, ...older } = stateOf("configured");
    writeFileSync(join(dir, "configured", "default", "state.json"), JSON.stringify(older));
    expect(await run()).toMatchObject({ outcome: "unchanged" });
    expect(stateOf("configured").logKeyids).toEqual([logKey.keyid]);
  });

  it("leaves one tenant unavailable when its checkpoint cannot be fetched, and still countersigns the others", async () => {
    failing.set("/default/latest.json", 500);
    expect(await make("checkpoint-error", ["default", "acme"]).runOnce()).toEqual([
      { tenant: "default", outcome: "unavailable", reason: "checkpoint for default: 500" },
      { tenant: "acme", outcome: "countersigned", treeSize: 9 },
    ]);
    expect(files("checkpoint-error")).toEqual([]);
  });

  it("does not countersign a larger checkpoint while the log gives no consistency proof, and raises no alarm for it", async () => {
    const w = make("proof-error");
    const [first] = await w.runOnce();
    expect(first).toMatchObject({ outcome: "countersigned" });
    const size = (first as { treeSize: number }).treeSize;
    await post("c");
    await publisher.publishOnce();
    failing.set("/consistency", 500);
    expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "unavailable", reason: "consistency proof for default: 500" }]);
    expect(signedSize("proof-error")).toBe(size);
    expect(files("proof-error")).not.toContain(`${size + 1}.json`);
    expect(alarms("proof-error")).toEqual([]);
    failing.clear();
    expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "countersigned", treeSize: size + 1 }]);
  });

  it("refuses a checkpoint that names another log than the one it signed before, and writes an alarm", async () => {
    const w = make("log-id");
    const [first] = await w.runOnce();
    const size = (first as { treeSize: number }).treeSize;
    // signed by the log's own key, and larger, so only the log id tells it from an honest checkpoint
    await withForged({ treeSize: size + 1, rootHash: "ab".repeat(32), log: "another-log" }, async () => {
      expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "refused", reason: "checkpoint names log another-log, the last one signed named watched-log" }]);
    });
    expect(alarms("log-id")).toHaveLength(1);
    const alarm = JSON.parse(readFileSync(join(dir, "log-id", "default", alarms("log-id")[0]!), "utf8")) as { reason: string; checkpoint: Envelope };
    expect(alarm.reason).toMatch(/names log another-log/);
    expect(alarm.checkpoint.payloadType).toBe(TREEHEAD_TYPE);
    expect(files("log-id")).toContain("ALARM.json");
    expect(files("log-id")).not.toContain(`${size + 1}.json`);
    expect(signedSize("log-id")).toBe(size);
  });

  it("puts a head into its state before it publishes the signature, and publishes on the next run when a stop came between the two", async () => {
    const w = make("stopped");
    const [first] = await w.runOnce();
    const next = (first as { treeSize: number }).treeSize + 1;
    await post("s");
    await publisher.publishOnce();
    // the temporary copy of the next file cannot be written, so the run stops after the state
    const blocked = join(dir, "stopped", "default", `${next}.json.${process.pid}.tmp`);
    mkdirSync(blocked);
    expect((await w.runOnce())[0]).toMatchObject({ outcome: "unavailable" });
    // no signature at that size is published, and the state already holds the head
    expect(files("stopped")).not.toContain(`${next}.json`);
    expect(signedSize("stopped")).toBe(next - 1);
    expect((JSON.parse(readFileSync(join(dir, "stopped", "default", "state.json"), "utf8")) as { treeSize: number }).treeSize).toBe(next);
    // so a second history at that size is refused from here on
    await withForged({ treeSize: next, rootHash: "ee".repeat(32), log: "watched-log" }, async () => {
      expect((await w.runOnce())[0]).toMatchObject({ outcome: "refused", reason: expect.stringMatching(/two histories/) });
    });
    rmSync(blocked, { recursive: true });
    expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "countersigned", treeSize: next }]);
    expect(signedSize("stopped")).toBe(next);
    expect(files("stopped")).toContain(`${next}.json`);
    expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "unchanged", treeSize: next }]);
  });

  it("signs nothing while its state file does not hold the last head it signed, and does not start again from nothing", async () => {
    const w = make("bad-state");
    const [first] = await w.runOnce();
    const size = (first as { treeSize: number }).treeSize;
    const file = join(dir, "bad-state", "default", "state.json");
    const good = readFileSync(file);
    // a second history at the signed size: a witness that forgot its last head would sign it
    await withForged({ treeSize: size, rootHash: "ee".repeat(32), log: "watched-log" }, async () => {
      for (const bad of ["{ cut off", "null", JSON.stringify({ treeSize: String(size), rootHash: "ee".repeat(32) })]) {
        writeFileSync(file, bad);
        expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/does not hold a head/) }]);
      }
      // a state that is there and cannot be read is not a state that does not exist
      rmSync(file);
      mkdirSync(file);
      expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/cannot be read/) }]);
      // and a state that does not exist, beside a head that the witness published, is not "nothing signed"
      rmSync(file, { recursive: true });
      expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/state\.json is absent, and the witness published size/) }]);
      writeFileSync(file, good);
      expect((await w.runOnce())[0]).toMatchObject({ outcome: "refused", reason: expect.stringMatching(/two histories/) });
    });
    expect(signedSize("bad-state")).toBe(size);
    expect((JSON.parse(readFileSync(join(dir, "bad-state", "default", "latest.json"), "utf8")) as { rootHash: string }).rootHash).not.toBe("ee".repeat(32));
    expect(alarms("bad-state")).toHaveLength(1);
  });

  // A log that shows two histories, each with its own true proof: one leaf, then a second leaf that differs by view.
  // The real log in these tests cannot prove a forged root, so these tests give the witness a log that can.
  const twoFaced = () => {
    const key = generateKeyPair();
    const first = leafHash("first");
    const shown = { size: 1 };
    const view = (second: string, gate?: { reached: () => void; open: Promise<void> }) => {
      const other = leafHash(second);
      const root = rootOf([first, other]);
      const f = (async (input: string | URL | Request) => {
        const url = String(input);
        if (url.endsWith("agent-custody-log.json")) return Response.json({ keys: [{ keyid: key.keyid, alg: "ed25519", publicKeyPem: key.publicKey.export({ type: "spki", format: "pem" }), validFrom: "2026-01-01T00:00:00.000Z" }] });
        if (url.includes("consistency")) {
          gate?.reached();
          await gate?.open;
          return Response.json({ hashes: [other.toString("hex")] });
        }
        const head = shown.size === 1 ? { treeSize: 1, rootHash: first.toString("hex") } : { treeSize: 2, rootHash: root };
        return Response.json({ envelope: dsseSign(TREEHEAD_TYPE, { ...head, timestamp: "t", log: "two-faced" }, key) });
      }) as typeof fetch;
      return { root, witness: (name: string) => new Witness({ logUrl: "http://log.test/", checkpointsUrl: "http://checkpoints.test/", tenants: ["default"], key: witnessKey, outDir: join(dir, name), fetch: f, warn: () => {} }) };
    };
    return { shown, view };
  };
  const rootIn = (name: string, file: string) => (JSON.parse(readFileSync(join(dir, name, "default", file), "utf8")) as { rootHash: string }).rootHash;

  it("lets one run at a time sign for a log, so two processes on one directory do not sign two roots at one size", async () => {
    const log2 = twoFaced();
    let reached!: () => void;
    let open!: () => void;
    const atProof = new Promise<void>((r) => (reached = r));
    const a = log2.view("a", { reached, open: new Promise<void>((r) => (open = r)) });
    const b = log2.view("b");
    const [wa, wb] = [a.witness("two-processes"), b.witness("two-processes")];
    expect(await wa.runOnce()).toEqual([{ tenant: "default", outcome: "countersigned", treeSize: 1 }]);
    expect(await wb.runOnce()).toEqual([{ tenant: "default", outcome: "unchanged", treeSize: 1 }]);
    log2.shown.size = 2;
    // the first run has read the state and waits for its proof; the log shows the second run its other history
    const slow = wa.runOnce();
    await atProof;
    expect(await wb.runOnce()).toEqual([{ tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/another witness run holds/) }]);
    open();
    expect(await slow).toEqual([{ tenant: "default", outcome: "countersigned", treeSize: 2 }]);
    expect((await wb.runOnce())[0]).toMatchObject({ outcome: "refused", reason: expect.stringMatching(/two histories/) });
    expect(rootIn("two-processes", "2.json")).toBe(a.root);
    expect(rootIn("two-processes", "latest.json")).toBe(a.root);
    expect(files("two-processes").filter((n) => n.endsWith(".tmp") || n.endsWith(".lock"))).toEqual([]);
  });

  it("does not go on from a state that is behind the head it published", async () => {
    const log2 = twoFaced();
    const a = log2.view("a");
    const wa = a.witness("behind");
    const state = join(dir, "behind", "default", "state.json");
    expect((await wa.runOnce())[0]).toMatchObject({ outcome: "countersigned", treeSize: 1 });
    const atOne = readFileSync(state);
    log2.shown.size = 2;
    expect((await wa.runOnce())[0]).toMatchObject({ outcome: "countersigned", treeSize: 2 });
    // a restore puts the state back to size 1, and the log shows its other history, with a true proof from size 1
    writeFileSync(state, atOne);
    const wb = log2.view("b").witness("behind");
    expect(await wb.runOnce()).toEqual([{ tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/holds size 1, and the witness published size 2/) }]);
    expect(rootIn("behind", "2.json")).toBe(a.root);
    // with latest.json lost too, the file of that size still shows what the witness signed there
    rmSync(join(dir, "behind", "default", "latest.json"));
    expect((await wb.runOnce())[0]).toMatchObject({ outcome: "refused", reason: expect.stringMatching(/than the one this witness published/) });
    expect(rootIn("behind", "2.json")).toBe(a.root);
  });

  it("takes no log name that is the directory itself or the one above it, and one run exits 1 for a log that it could not check", () => {
    for (const tenant of ["..", ".", ""]) expect(() => make("names", [tenant])).toThrow(/is not the name of a log/);
    const key = writeKeyPair(generateKeyPair(), join(dir, "cli-keys"), "witness");
    const cli = join(import.meta.dirname, "..", "src", "cli.ts");
    const r = spawnSync(process.execPath, ["--import", "tsx", cli, "witness", "--key", key.keyFile, "--log-url", "http://127.0.0.1:9/", "--checkpoints-url", "http://127.0.0.1:9/", "--out", join(dir, "cli-out"), "--once"], { encoding: "utf8", timeout: 60_000 });
    expect(r.stdout).toMatch(/^default\s+unavailable/);
    expect(r.status).toBe(1);
  });

  it("refuses a signed checkpoint whose size is not a count, before the size reaches a file name", async () => {
    const w = make("bad-size");
    for (const treeSize of ["../../escaped", -1, 1.5, 2 ** 60]) {
      await withForged({ treeSize: treeSize as number, rootHash: "ab".repeat(32), log: "watched-log" }, async () => {
        expect(await w.runOnce()).toEqual([{ tenant: "default", outcome: "refused", reason: expect.stringMatching(/not a tree head/) }]);
      });
    }
    expect(existsSync(join(dir, "escaped.json"))).toBe(false);
    expect(files("bad-size").filter((n) => !n.startsWith("ALARM"))).toEqual([]);
    expect(alarms("bad-size")).toHaveLength(4);
  });

  it("overlapping runs share one pass, and a run does not reject when its warning cannot be written", async () => {
    let keyFetches = 0;
    const down = (async () => {
      keyFetches++;
      return new Response(null, { status: 503 });
    }) as typeof fetch;
    const closed = () => {
      throw new Error("stderr is closed");
    };
    const w = new Witness({ logUrl: "http://log.test/", checkpointsUrl: "http://checkpoints.test/", tenants: ["default"], key: witnessKey, outDir: join(dir, "shared"), fetch: down, warn: closed });
    const [a, b] = await Promise.all([w.runOnce(), w.runOnce()]);
    expect(a).toBe(b);
    expect(a).toEqual([{ tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/serves no key document: 503/) }]);
    expect(keyFetches).toBe(1);
  });

  it("keeps both alarms when two refusals fall in the same millisecond", async () => {
    const w = make("same-instant");
    const [first] = await w.runOnce();
    const size = (first as { treeSize: number }).treeSize;
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-01-02T03:04:05.006Z"));
    await withForged({ treeSize: size, rootHash: "ee".repeat(32), log: "watched-log" }, async () => {
      expect((await w.runOnce())[0]).toMatchObject({ outcome: "refused" });
      expect((await w.runOnce())[0]).toMatchObject({ outcome: "refused" });
    });
    expect(alarms("same-instant")).toEqual(["ALARM-2026-01-02T03-04-05-006Z-2.json", "ALARM-2026-01-02T03-04-05-006Z.json"]);
  });

  it("start runs at once and then on its interval, a second start adds nothing, and stop ends the runs", async () => {
    vi.useFakeTimers();
    let runs = 0;
    // each run asks for the key document once; this log never answers, so a run is one request
    const down = (async () => {
      runs++;
      return new Response(null, { status: 503 });
    }) as typeof fetch;
    const w = new Witness({ logUrl: "http://log.test/", checkpointsUrl: "http://checkpoints.test/", tenants: ["default"], key: witnessKey, outDir: join(dir, "scheduled"), fetch: down, warn: () => {} });
    w.start(1000);
    w.start(1000);
    expect(runs).toBe(1);
    expect(vi.getTimerCount()).toBe(1);
    await vi.advanceTimersByTimeAsync(3000);
    expect(runs).toBe(4);
    w.stop();
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(3000);
    expect(runs).toBe(4);
    // a stopped witness can start again
    w.start(1000);
    expect(runs).toBe(5);
    w.stop();
  });

  it("a verifier gets an error, not an empty key list, from a witness host with no key document or no keys", async () => {
    const empty = join(dir, "witness-host");
    mkdirSync(join(empty, ".well-known"), { recursive: true });
    const wHost = await staticHost(empty);
    try {
      await expect(fetchWitnessKeys(wHost.url, timedFetch)).rejects.toThrow(/serves no key document: 404/);
      for (const doc of [{ keys: [] }, {}]) {
        writeFileSync(join(empty, ".well-known", "agent-custody-witness.json"), JSON.stringify(doc));
        await expect(fetchWitnessKeys(wHost.url, timedFetch)).rejects.toThrow(/lists no keys/);
      }
      // a key listed under another key's id is not the key that id pins
      const publicKeyPem = witnessKey.publicKey.export({ type: "spki", format: "pem" });
      writeFileSync(join(empty, ".well-known", "agent-custody-witness.json"), JSON.stringify({ keys: [{ keyid: "00".repeat(32), alg: "ed25519", publicKeyPem }] }));
      await expect(fetchWitnessKeys(wHost.url, timedFetch)).rejects.toThrow(/whose pem has keyid/);
      writeFileSync(join(empty, ".well-known", "agent-custody-witness.json"), JSON.stringify({ keys: [{ keyid: witnessKey.keyid, alg: "ed25519", publicKeyPem }] }));
      expect((await fetchWitnessKeys(wHost.url, timedFetch)).map((k) => k.keyid)).toEqual([witnessKey.keyid]);
    } finally {
      wHost.server.close();
    }
  });
});
