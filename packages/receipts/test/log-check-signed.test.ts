// The probe judges a log by what the log signed. A checkpoint's size, root, and time are the ones in its signed tree
// head: the fields beside the envelope are not signed, and the host that serves the file can set them. The time of the
// head is no measure either, because the log signs a head anew for each request. Everything runs in-process.
import { createServer, type Server } from "node:http";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { dirCheckpoints, type CheckpointStore } from "../src/checkpoints.ts";
import { dsseCountersign, dsseSign, generateKeyPair } from "../src/crypto.ts";
import { checkLog, type LogCheckResult } from "../src/log-check.ts";
import { CheckpointPublisher, fileResolver, serveLog, type RunningLog } from "../src/log-sink.ts";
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

const failing = (r: LogCheckResult) => r.checks.filter((c) => !c.ok).map((c) => c.name);
const detail = (r: LogCheckResult, name: string) => r.checks.find((c) => c.name === name)?.detail;

describe("log-check reads what the log signed", () => {
  const logKey = generateKeyPair();
  const witnessKey = generateKeyPair();
  let dir: string;
  let log: RunningLog;
  let store: CheckpointStore;
  let cpHost: { server: Server; url: string };
  let wHost: { server: Server; url: string };
  let publisher: CheckpointPublisher;
  let witness: Witness;
  const post = (leaf: string) => fetch(new URL("append", log.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ leaf }) });
  const hourAgo = () => new Date(Date.now() - 3_600_000).toISOString();
  /** publishes the latest checkpoint again, as the log signed it at another time */
  const signedAt = async (at: string) => {
    const c = (await store.latest("default"))!;
    await store.save({ ...c, signedAt: at, envelope: dsseSign(TREEHEAD_TYPE, { treeSize: c.treeSize, rootHash: c.rootHash, timestamp: at, log: "probed" }, logKey) });
  };
  /** changes the fields beside the envelope of a published file, as its host can, and gives a function that puts the file back */
  const relabel = (file: string, fields: Record<string, unknown>) => {
    const published = readFileSync(file);
    writeFileSync(file, JSON.stringify({ ...(JSON.parse(published.toString()) as object), ...fields }));
    return () => writeFileSync(file, published);
  };

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "logcheck-signed-"));
    const signer = localSigner(logKey);
    store = dirCheckpoints(join(dir, "checkpoints"));
    const resolver = fileResolver(join(dir, "log.jsonl"), { logId: "probed" });
    log = await serveLog(resolver, signer, { port: 0, checkpoints: store });
    publisher = new CheckpointPublisher(resolver, signer, store, 60_000);
    cpHost = await staticHost(join(dir, "checkpoints"));
    witness = new Witness({ logUrl: log.url, checkpointsUrl: cpHost.url, tenants: ["default"], key: witnessKey, outDir: join(dir, "witnessed"), warn: () => {} });
    wHost = await staticHost(join(dir, "witnessed"));
    await post("a");
    await publisher.publishOnce();
    await witness.runOnce();
  });
  afterAll(async () => {
    await log.close();
    cpHost.server.close();
    wHost.server.close();
  });

  it("measures the lag of the checkpoints from the time the log signed the last one, not from the time of the head", async () => {
    // the last checkpoint is an hour old, and the head has moved since: the publisher has stopped
    await signedAt(hourAgo());
    await post("b");
    const stopped = await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url });
    expect(failing(stopped)).toEqual(["checkpoint keeps up with the head"]);
    expect(detail(stopped, "checkpoint keeps up with the head")).toMatch(/^checkpoint at 1 signed 360\ds ago, head at 2$/);
    // a checkpoint signed a moment ago: the publisher still has its time to follow the head
    await signedAt(new Date().toISOString());
    expect(failing(await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url }))).toEqual([]);
    // a signed time that is not a time measures nothing, so it does not pass
    await signedAt("soon");
    expect(failing(await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url }))).toEqual(["checkpoint keeps up with the head"]);
  });

  it("takes the size, the root, and the time of a checkpoint from its signed head, whatever the fields beside it say", async () => {
    await signedAt(hourAgo());
    // the host labels the old checkpoint with the head's size and root, and with the present time
    const head = (await (await fetch(new URL("root", log.url))).json()) as { treeSize: number; rootHash: string };
    const restore = relabel(join(dir, "checkpoints", "default", "latest.json"), { ...head, signedAt: new Date().toISOString() });
    try {
      const r = await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url });
      expect(detail(r, "latest checkpoint verifies")).toMatch(/^size 1 signed /);
      expect(failing(r)).toEqual(["checkpoint keeps up with the head"]);
      expect(detail(r, "head extends the checkpoint")).toBe("1 -> 2");
    } finally {
      restore();
    }
  });

  it("takes the size a witness is at from the head that the witness countersigned", async () => {
    // the checkpoint at size 2 is an hour old, and the witness is still at size 1
    await publisher.publishOnce();
    await signedAt(hourAgo());
    const probe = () => checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, witnessUrl: wHost.url });
    expect(failing(await probe())).toEqual(["witness keeps up with the checkpoints"]);
    const restore = relabel(join(dir, "witnessed", "default", "latest.json"), { treeSize: 2 });
    try {
      const r = await probe();
      expect(failing(r)).toEqual(["witness keeps up with the checkpoints"]);
      expect(detail(r, "witness keeps up with the checkpoints")).toBe("witness at 1, checkpoint at 2");
    } finally {
      restore();
    }
    // a file on the witness's host that the log did not sign as a tree head is not a countersigned checkpoint
    const forged = relabel(join(dir, "witnessed", "default", "latest.json"), { envelope: dsseSign(TREEHEAD_TYPE, { treeSize: 2, rootHash: "ab".repeat(32), timestamp: new Date().toISOString(), log: "probed" }, generateKeyPair()) });
    try {
      expect(failing(await probe())).toEqual(["witness has countersigned", "witness keeps up with the checkpoints"]);
    } finally {
      forged();
    }
  });

  it("does not measure a lag from a signed time that is in the future", async () => {
    // the checkpoint is at the head, the witness is behind it, and the checkpoint is dated far ahead
    await signedAt("2099-01-01T00:00:00.000Z");
    const idle = await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, witnessUrl: wHost.url });
    expect(failing(idle)).toEqual(["checkpoint keeps up with the head", "witness keeps up with the checkpoints"]);
    expect(detail(idle, "checkpoint keeps up with the head")).toMatch(/the signed time 2099-01-01T00:00:00.000Z is in the future$/);
    // the head moves on: the checkpoint that is dated ahead does not keep up for ever
    await post("c");
    const ahead = await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url });
    expect(failing(ahead)).toEqual(["checkpoint keeps up with the head"]);
    expect(detail(ahead, "checkpoint keeps up with the head")).toMatch(/^checkpoint at 2 signed -\d+s ago, head at 3; the signed time .* is in the future$/);
    // a clock that is a minute ahead of this one is no failure
    await signedAt(new Date(Date.now() + 60_000).toISOString());
    expect(failing(await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url }))).toEqual([]);
  });

  it("does not take the head of another log, a head beyond the log's own, or another root, for this log's countersigned checkpoint", async () => {
    await publisher.publishOnce();
    await witness.runOnce();
    const probe = () => checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, witnessUrl: wHost.url });
    expect(failing(await probe())).toEqual([]);
    const cp = (await store.latest("default"))!;
    const at = new Date().toISOString();
    // each head is signed by the log's key and countersigned by the witness: only what it says is wrong
    const cases: [head: { treeSize: number; rootHash: string; log: string }, wrong: RegExp][] = [
      [{ treeSize: 9, rootHash: "cd".repeat(32), log: "another-log" }, /names log another-log, the head names probed/],
      [{ treeSize: 9, rootHash: "cd".repeat(32), log: "probed" }, /at 9 is AHEAD of the head at 3/],
      [{ treeSize: cp.treeSize, rootHash: "cd".repeat(32), log: "probed" }, /different roots at size 3/],
    ];
    for (const [head, wrong] of cases) {
      const restore = relabel(join(dir, "witnessed", "default", "latest.json"), { envelope: dsseCountersign(dsseSign(TREEHEAD_TYPE, { ...head, timestamp: at }, logKey), witnessKey) });
      try {
        const r = await probe();
        expect(failing(r)).toEqual(["witness has countersigned", "witness keeps up with the checkpoints"]);
        expect(detail(r, "witness has countersigned")).toMatch(wrong);
      } finally {
        restore();
      }
    }
    // the checkpoints host serves the checkpoint of another log under the same key
    const restore = relabel(join(dir, "checkpoints", "default", "latest.json"), { envelope: dsseSign(TREEHEAD_TYPE, { treeSize: cp.treeSize, rootHash: cp.rootHash, timestamp: at, log: "another-log" }, logKey) });
    try {
      const r = await probe();
      expect(failing(r)).toEqual(["latest checkpoint verifies"]);
      expect(detail(r, "latest checkpoint verifies")).toBe("the checkpoint names log another-log, the head names probed");
    } finally {
      restore();
    }
    // a log name that is a directory is never a path on a host
    const named = await checkLog({ logUrl: log.url, checkpointsUrl: cpHost.url, tenants: [".."] });
    expect(named.ok).toBe(false);
  });
});
