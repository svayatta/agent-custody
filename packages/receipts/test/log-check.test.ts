// The probe is the alert. It must pass on a healthy log with a witness, and fail for exactly the reason things go
// wrong: a checkpoint that stopped following the head, a witness that stopped countersigning or raised an alarm,
// a head that does not verify. Everything runs in-process.
import { createServer, type Server } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PGlite } from "@electric-sql/pglite";
import { dirCheckpoints, postgresCheckpoints } from "../src/checkpoints.ts";
import { dsseCountersign, dsseSign, generateKeyPair, loadPrivateKey, loadPublicKey, publicKeyToPem, writeKeyPair } from "../src/crypto.ts";
import { leafHash, rootOf } from "../src/log.ts";
import { consistencyProof } from "../src/merkle.ts";
import { checkLog, checkStoredHeads, formatLogCheck } from "../src/log-check.ts";
import { CheckpointPublisher, fileResolver, serveLog, type RunningLog } from "../src/log-sink.ts";
import { fileBackend, PostgresTenancy } from "../src/log-store.ts";
import { TREEHEAD_TYPE } from "../src/receipt.ts";
import { localSigner } from "../src/signer.ts";
import { Witness } from "../src/witness.ts";

function staticHost(dir: string): Promise<{ server: Server; url: string }> {
  const server = createServer((req, res) => {
    const file = join(dir, decodeURIComponent(new URL(req.url ?? "/", "http://x").pathname));
    if (!existsSync(file)) {
      res.writeHead(404);
      return res.end();
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(readFileSync(file));
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${(server.address() as { port: number }).port}/` })));
}

const failing = (r: { checks: { name: string; ok: boolean; tenant: string | null }[] }) => r.checks.filter((c) => !c.ok).map((c) => c.name);

describe("log-check", () => {
  let dir: string;
  let log: RunningLog;
  let cpHost: { server: Server; url: string };
  let wHost: { server: Server; url: string };
  let publisher: CheckpointPublisher;
  let witness: Witness;
  let logPub: string;
  const post = (leaf: string) => fetch(new URL("append", log.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ leaf }) });

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "logcheck-"));
    const logKp = writeKeyPair(generateKeyPair(), join(dir, "keys"), "log");
    logPub = logKp.pubFile;
    const wKp = writeKeyPair(generateKeyPair(), join(dir, "keys"), "witness");
    const signer = localSigner(loadPrivateKey(logKp.keyFile));
    const store = dirCheckpoints(join(dir, "checkpoints"));
    const resolver = fileResolver(join(dir, "log.jsonl"), { logId: "probed" });
    log = await serveLog(resolver, signer, { port: 0, checkpoints: store });
    publisher = new CheckpointPublisher(resolver, signer, store, 60_000);
    cpHost = await staticHost(join(dir, "checkpoints"));
    witness = new Witness({ logUrl: log.url, checkpointsUrl: cpHost.url, tenants: ["default"], key: loadPrivateKey(wKp.keyFile), outDir: join(dir, "witnessed"), warn: () => {} });
    wHost = await staticHost(join(dir, "witnessed"));
  });
  afterAll(async () => {
    await log.close();
    cpHost.server.close();
    wHost.server.close();
  });

  it("passes on a healthy log whose checkpoint and witness are current, and /health answers", async () => {
    await post("a");
    await publisher.publishOnce();
    await witness.runOnce();
    const r = await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, witnessUrl: wHost.url });
    expect(failing(r)).toEqual([]);
    expect(r.checks.map((c) => c.name)).toEqual(["key document served", "witness key document served", "head verifies against the trusted keys", "latest checkpoint verifies", "checkpoint keeps up with the head", "head extends the checkpoint", "witness has countersigned", "witness keeps up with the checkpoints", "head extends the witnessed checkpoint", "witness has raised no alarm"]);
    expect(formatLogCheck(r)).toMatch(/RESULT: LOG HEALTHY/);
    const health = await (await fetch(new URL("health", log.url))).json();
    expect(health).toMatchObject({ ok: true, checkpoints: true });
  });

  it("with --log-key, verifies heads and checkpoints only under the pinned keys, and fails when the key document does not list them", async () => {
    const pinned = await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, logKeys: [loadPublicKey(logPub)] });
    expect(failing(pinned)).toEqual([]);
    expect(pinned.checks.map((c) => c.name)).toContain("key document lists the pinned keys");
    expect(failing(await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, logKeys: [generateKeyPair()] }))).toEqual(["key document lists the pinned keys", "head verifies against the trusted keys"]);
  });

  it("fails when the checkpoint stops following the head for longer than the allowed lag, and passes again once it catches up", async () => {
    await post("b");
    const late = await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, maxLagMs: 60_000, now: () => Date.now() + 120_000 });
    expect(failing(late)).toEqual(["checkpoint keeps up with the head"]);
    const soon = await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, maxLagMs: 60_000 });
    expect(failing(soon)).toEqual([]); // the head moved seconds ago; the publisher has a minute
    await publisher.publishOnce();
    expect(failing(await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, maxLagMs: 60_000, now: () => Date.now() + 120_000 }))).toEqual([]);
  });

  it("fails when the witness has fallen behind or raised an alarm, and when the log is unreachable", async () => {
    // the witness has not seen size 2 yet
    const behind = await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, witnessUrl: wHost.url, maxLagMs: 1, now: () => Date.now() + 60_000 });
    expect(failing(behind)).toEqual(["witness keeps up with the checkpoints"]);
    await witness.runOnce();
    expect(failing(await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, witnessUrl: wHost.url }))).toEqual([]);
    writeFileSync(join(dir, "witnessed", "default", "ALARM.json"), JSON.stringify({ reason: "test" }));
    expect(failing(await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, witnessUrl: wHost.url }))).toEqual(["witness has raised no alarm"]);
    const dead = await checkLog({ logUrl: "http://127.0.0.1:1/" });
    expect(failing(dead)).toEqual(["key document served"]);
    expect(formatLogCheck(dead)).toMatch(/NEEDS ATTENTION/);
  });
});

// Anyone can read a log's checkpoints, and they grow for as long as the log runs.
describe("GET /checkpoints", () => {
  it("answers in pages of at most 1,000, and since continues after the last one", async () => {
    const key = generateKeyPair();
    const all = Array.from({ length: 1_005 }, (_, i) => ({ tenant: "default", logId: "paged", treeSize: i + 1, rootHash: "ab".repeat(32), signedAt: new Date(0).toISOString(), envelope: dsseSign(TREEHEAD_TYPE, {}, key) }));
    const asked: (number | undefined)[] = [];
    const dir = mkdtempSync(join(tmpdir(), "cp-pages-"));
    const log = await serveLog(fileResolver(join(dir, "log.jsonl")), localSigner(key), { port: 0, checkpoints: { save: async () => {}, latest: async () => null, list: async (_t, since = -1, limit) => (asked.push(limit), all.filter((c) => c.treeSize > since).slice(0, limit)) } });
    const sizes = async (query: string) => ((await (await fetch(new URL(`checkpoints${query}`, log.url))).json()) as { checkpoints: { treeSize: number }[] }).checkpoints.map((c) => c.treeSize);
    try {
      const first = await sizes("");
      expect([first.length, first.at(-1)]).toEqual([1_000, 1_000]);
      expect(await sizes("?since=1000")).toEqual([1_001, 1_002, 1_003, 1_004, 1_005]);
      expect(await sizes("?since=3&limit=2")).toEqual([4, 5]);
      // the store is asked for the page, not for everything
      expect(asked).toEqual([1_000, 1_000, 2]);
      for (const bad of ["0", "1001", "x"]) expect((await fetch(new URL(`checkpoints?limit=${bad}`, log.url))).status).toBe(400);
    } finally { await log.close(); }
  });

  it("both stores return the oldest checkpoints after since, up to the limit", async () => {
    const db = new PGlite();
    const key = generateKeyPair();
    for (const store of [dirCheckpoints(mkdtempSync(join(tmpdir(), "cp-limit-"))), postgresCheckpoints(db)]) {
      for (const treeSize of [30, 4, 200]) await store.save({ tenant: "acme", logId: "acme", treeSize, rootHash: "ab".repeat(32), signedAt: new Date(0).toISOString(), envelope: dsseSign(TREEHEAD_TYPE, {}, key) });
      expect((await store.list("acme", 4, 1)).map((c) => c.treeSize)).toEqual([30]);
      expect((await store.list("acme")).map((c) => c.treeSize)).toEqual([4, 30, 200]);
    }
    await db.close();
  });
});

// The witness is there for a log whose operator cannot be trusted. It must not count as running because the log is
// busy, and what it signed must be compared with the log also after it stopped: that is when a rewrite can pass.
describe("log-check with a witness that has stopped", () => {
  const logKey = generateKeyPair();
  const witnessKey = generateKeyPair();
  const DAY = 24 * 3_600_000;
  const doc = (k: typeof logKey) => ({ keys: [{ keyid: k.keyid, alg: "ed25519", publicKeyPem: publicKeyToPem(k.publicKey), validFrom: new Date(0).toISOString() }] });
  const leaves = (n: number, prefix = "leaf") => Array.from({ length: n }, (_, i) => leafHash(`${prefix}-${i}`));
  /** A log of `now` leaves with a checkpoint one leaf behind, and a witness that last signed `seen` leaves `age` ms ago, or at a time given as text. */
  const probe = (now: Buffer[], seen: Buffer[], age: number | string) => {
    const head = (l: Buffer[], at: number | string) => dsseSign(TREEHEAD_TYPE, { treeSize: l.length, rootHash: rootOf(l), timestamp: typeof at === "string" ? at : new Date(Date.now() - at).toISOString(), log: "watched" }, logKey);
    const answer = (url: URL): unknown => {
      if (url.host === "log.test") {
        if (url.pathname === "/head") return { treeHead: head(now, 0) };
        if (url.pathname === "/consistency") return { hashes: consistencyProof(now, Number(url.searchParams.get("old")), Number(url.searchParams.get("new"))) };
        if (url.pathname.startsWith("/.well-known/")) return doc(logKey);
      }
      if (url.href === "https://checkpoints.test/default/latest.json") return { envelope: head(now.slice(0, -1), 60_000) };
      if (url.href === "https://witness.test/.well-known/agent-custody-witness.json") return doc(witnessKey);
      if (url.href === "https://witness.test/default/latest.json") return { envelope: dsseCountersign(head(seen, age), witnessKey) };
      return undefined;
    };
    const f = (async (input: URL | string) => {
      const body = answer(new URL(String(input)));
      return body === undefined ? new Response("", { status: 404 }) : Response.json(body);
    }) as typeof fetch;
    return checkLog({ logUrl: "https://log.test/", checkpointsUrl: "https://checkpoints.test/", witnessUrl: "https://witness.test/", fetch: f });
  };

  it("fails on a log that keeps growing, however new the log's own checkpoint is", async () => {
    const log = leaves(100);
    expect(failing(await probe(log, log.slice(0, 5), 60_000))).toEqual([]); // the witness has some minutes for the newest checkpoint
    expect(failing(await probe(log, log.slice(0, 5), 365 * DAY))).toEqual(["witness keeps up with the checkpoints"]);
    // a quiet log gives the witness nothing to sign, so an old head at the current size is no failure
    expect(failing(await probe(log, log.slice(0, 99), 365 * DAY))).toEqual([]);
  });

  // The log chooses the time in its head. One that has no age must not make a stopped witness look current for ever.
  it("fails when the time in the witnessed head is in the future or is not a time", async () => {
    const log = leaves(100);
    for (const age of [-365 * DAY, "soon"]) expect(failing(await probe(log, log.slice(0, 5), age))).toEqual(["witness keeps up with the checkpoints"]);
    expect(failing(await probe(log, log.slice(0, 5), -60_000))).toEqual([]); // two clocks may differ by some minutes
  });

  it("fails when the log was rewritten below the head that the witness signed", async () => {
    const seen = leaves(5);
    const rewritten = [...leaves(5, "other"), ...leaves(100).slice(5)];
    const r = await probe(rewritten, seen, 60_000);
    expect(failing(r)).toEqual(["head extends the witnessed checkpoint"]);
    expect(r.checks.find((c) => !c.ok)!.detail).toBe("the head at 100 does not extend the witnessed 5: history was rewritten");
  });
});

// The probe above sees the log as it is now. This check is for the past: a head the log signed and published is held
// by others, the witness among them, and it must be a head of the history the log still has. The operator runs it
// beside the log's storage after anything that could have signed a head from the wrong tree.
describe("the operator's check of stored heads", () => {
  it("passes over every published and every countersigned head, and fails by name for a head the log's history does not contain", async () => {
    const dir = mkdtempSync(join(tmpdir(), "stored-heads-"));
    const key = generateKeyPair();
    const signer = localSigner(key);
    const published = dirCheckpoints(join(dir, "checkpoints"));
    const resolver = fileResolver(join(dir, "log.jsonl"), { logId: "kept" });
    const log = await serveLog(resolver, signer, { port: 0, checkpoints: published });
    const cpHost = await staticHost(join(dir, "checkpoints"));
    const publisher = new CheckpointPublisher(resolver, signer, published, 60_000);
    const witness = new Witness({ logUrl: log.url, checkpointsUrl: cpHost.url, tenants: ["default"], key: generateKeyPair(), outDir: join(dir, "witnessed"), warn: () => {} });
    try {
      for (const leaf of ["a", "b", "c"]) {
        await fetch(new URL("append", log.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ leaf }) });
        await publisher.publishOnce();
        expect((await witness.runOnce()).map((o) => o.outcome)).toEqual(["countersigned"]);
      }
      const backend = fileBackend(join(dir, "log.jsonl"));
      const stores = { published, witnessed: dirCheckpoints(join(dir, "witnessed")) };
      const sound = await checkStoredHeads(async () => backend, ["default"], stores, [key]);
      expect(sound).toEqual({
        ok: true,
        checks: [
          { tenant: "default", name: "published: 3 of 3 stored heads name the log's root at their size", ok: true },
          { tenant: "default", name: "witnessed: 3 of 3 stored heads name the log's root at their size", ok: true },
        ],
      });

      // the log's own key over two leaves it does not hold, and over more leaves than it has: what a head signed from
      // the wrong tree, and a restore that lost leaves, leave behind
      const elsewhere = dirCheckpoints(join(dir, "elsewhere"));
      const other = rootOf([leafHash("a"), leafHash("not b")]);
      for (const [treeSize, rootHash] of [[2, other], [3, rootOf([leafHash("a"), leafHash("b"), leafHash("c")])], [9, other]] as const) {
        const signedAt = new Date().toISOString();
        await elsewhere.save({ tenant: "default", logId: "kept", treeSize, rootHash, signedAt, envelope: await signer.sign(TREEHEAD_TYPE, { treeSize, rootHash, timestamp: signedAt, log: "kept" }) });
      }
      const forked = await checkStoredHeads(async () => backend, ["default"], { ...stores, elsewhere }, [key]);
      expect(forked.ok).toBe(false);
      expect(forked.checks.filter((c) => !c.ok)).toEqual([
        { tenant: "default", name: "elsewhere: the head at size 2 names the log's root at that size", ok: false, detail: `the log's root at that size is ${rootOf([leafHash("a"), leafHash("b")]).slice(0, 12)}, the head names ${other.slice(0, 12)}` },
        { tenant: "default", name: "elsewhere: the head at size 9 names the log's root at that size", ok: false, detail: "the log holds 3 leaves" },
        { tenant: "default", name: "elsewhere: 1 of 3 stored heads name the log's root at their size", ok: false },
      ]);
      expect(formatLogCheck(forked, ["SOUND", "NOT SOUND"])).toMatch(/^FAIL  default {10}elsewhere: the head at size 2 .*\n[^]*RESULT: NOT SOUND$/m);

      // the fields beside an envelope only index it: a head is judged by what was signed
      const relabelled = dirCheckpoints(join(dir, "relabelled"));
      const [first] = await published.list("default");
      await relabelled.save({ ...first!, treeSize: 2, rootHash: rootOf([leafHash("a"), leafHash("b")]) });
      const r = await checkStoredHeads(async () => backend, ["default"], { relabelled }, [key]);
      expect(r.checks.map((c) => [c.ok, c.detail?.replace(/root \w+/g, "root …")])).toEqual([[false, "it is signed as size 1 with root …, and stored as size 2 with root …"], [false, undefined]]);

      // a signature shows who signed a payload, not that it is a tree head: a size that is not a count is not looked up in the log
      const shapeless = dirCheckpoints(join(dir, "shapeless"));
      const rootHash = rootOf([leafHash("a"), leafHash("b")]);
      const signedAt = new Date().toISOString();
      await shapeless.save({ tenant: "default", logId: "kept", treeSize: "2" as unknown as number, rootHash, signedAt, envelope: await signer.sign(TREEHEAD_TYPE, { treeSize: "2", rootHash, timestamp: signedAt, log: "kept" }) });
      const s = await checkStoredHeads(async () => backend, ["default"], { shapeless }, [key]);
      expect(s.checks.map((c) => [c.ok, c.detail])).toEqual([[false, "what is signed is not a tree head"], [false, undefined]]);

      // each of these names the log's root at its size, and none is a head the log can be held to: a payload edited
      // after it was signed, a head that another key signed, and a payload of another type
      const unsigned = dirCheckpoints(join(dir, "unsigned"));
      const [one] = await published.list("default");
      const atTwo = { treeSize: 2, rootHash: rootOf([leafHash("a"), leafHash("b")]), timestamp: one!.signedAt, log: "kept" };
      await unsigned.save({ ...one!, treeSize: 2, rootHash: atTwo.rootHash, envelope: { ...one!.envelope, payload: Buffer.from(JSON.stringify(atTwo)).toString("base64") } });
      const atThree = { treeSize: 3, rootHash: rootOf([leafHash("a"), leafHash("b"), leafHash("c")]), timestamp: signedAt, log: "kept" };
      await unsigned.save({ tenant: "default", logId: "kept", treeSize: 3, rootHash: atThree.rootHash, signedAt, envelope: await localSigner(generateKeyPair()).sign(TREEHEAD_TYPE, atThree) });
      await unsigned.save({ ...one!, envelope: await signer.sign("application/vnd.example+json", { treeSize: 1, rootHash: one!.rootHash, timestamp: signedAt, log: "kept" }) });
      const u = await checkStoredHeads(async () => backend, ["default"], { unsigned }, [key]);
      expect(u.checks.map((c) => [c.name.replace(/^unsigned: /, ""), c.ok, c.detail])).toEqual([
        ["the head at size 1 names the log's root at that size", false, "what is signed is not a tree head"],
        ["the head at size 2 names the log's root at that size", false, "it is not signed by a key of the log"],
        ["the head at size 3 names the log's root at that size", false, "it is not signed by a key of the log"],
        ["0 of 3 stored heads name the log's root at their size", false, undefined],
      ]);
    } finally {
      await log.close();
      cpHost.server.close();
    }
  });

  it("counts a head file or a tenant folder that does not read, and a directory that is not there, as errors with a strict store, not as no heads", async () => {
    const dir = mkdtempSync(join(tmpdir(), "stored-heads-strict-"));
    const backend = fileBackend(join(dir, "log.jsonl"));
    const key = generateKeyPair();
    const check = (stores: Parameters<typeof checkStoredHeads>[2], tenant = "default") => checkStoredHeads(async () => backend, [tenant], stores, [key]);
    mkdirSync(join(dir, "checkpoints", "default"), { recursive: true });
    writeFileSync(join(dir, "checkpoints", "default", "4.json"), '{ "tenant": "default", "treeSi');
    // the log server's listing leaves the file out; the check must not count it as no head
    expect(await dirCheckpoints(join(dir, "checkpoints")).list("default")).toEqual([]);
    await expect(check({ published: dirCheckpoints(join(dir, "checkpoints"), { strict: true }) })).rejects.toThrow(`${join(dir, "checkpoints", "default", "4.json")} does not read as a checkpoint`);
    // a mistyped directory holds no heads because it is not there
    await expect(check({ typo: dirCheckpoints(join(dir, "checkpoint"), { strict: true }) })).rejects.toThrow(`${join(dir, "checkpoint")} is not a directory`);
    // a tenant folder that cannot be read may hold heads; a file in its place stands for one, since root reads past permissions
    writeFileSync(join(dir, "checkpoints", "blocked"), "");
    await expect(check({ published: dirCheckpoints(join(dir, "checkpoints"), { strict: true }) }, "blocked")).rejects.toMatchObject({ code: "ENOTDIR" });
    // a tenant that has no folder in a directory that is there has no heads in it
    expect(await check({ published: dirCheckpoints(join(dir, "checkpoints"), { strict: true }) }, "other")).toEqual({ ok: true, checks: [{ tenant: "other", name: "published: 0 of 0 stored heads name the log's root at their size", ok: true }] });
  });
});

describe("usage metering", () => {
  it("counts appends per tenant per month, total leaves, and live tokens", async () => {
    const db = new PGlite();
    try {
      await db.query("SELECT 1");
      const t = new PostgresTenancy(db);
      await t.addTenant("acme", "acme-eu");
      await t.addTenant("globex");
      await t.addToken("acme", "a");
      await t.addToken("acme", "b");
      const acme = await t.log("acme");
      for (let i = 0; i < 3; i++) await acme.appendHash("ab".repeat(32));
      await (await t.log("globex")).appendHash("cd".repeat(32));
      // move one of acme's leaves into last month
      await db.query("UPDATE log_leaves SET appended_at = now() - interval '35 days' WHERE tenant_id = 'acme' AND seq = 0");
      const month = new Date().toISOString().slice(0, 7);
      const u = await t.usage(month);
      expect(u.month).toBe(month);
      expect(u.tenants.map((x) => [x.id, x.appends, x.totalLeaves, x.liveTokens])).toEqual([["acme", 2, 3, 2], ["globex", 1, 1, 0]]);
      const last = new Date(Date.now() - 35 * 86_400_000).toISOString().slice(0, 7);
      expect((await t.usage(last)).tenants.map((x) => [x.id, x.appends])).toEqual([["acme", 1], ["globex", 0]]);
      await expect(t.usage("2026-13")).rejects.toThrow(/YYYY-MM/);
    } finally {
      await db.close();
    }
  });
});
