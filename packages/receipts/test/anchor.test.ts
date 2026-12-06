// The anchor exists so a verifier does not have to trust the log's operator, its checkpoints host, or even the
// anchor's own host: a rewritten tree is caught from the chain alone. These tests run a real log with published
// checkpoints, a static host for them, and an in-process chain that signs-and-recovers real Ethereum transactions,
// so the sender a verifier checks is the one that signed. Nothing reaches the network.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer, type Server } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import { keccak256, parseTransaction, recoverTransactionAddress, toHex } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { Anchor, ANCHOR_CHAINS, anchorCalldata, checkAnchorRecord, resolveAnchorChain, type AnchorChain, type AnchorOptions, type AnchorRecord } from "../src/anchor.ts";
import { evmChain } from "../src/anchor-evm.ts";
import { dirCheckpoints } from "../src/checkpoints.ts";
import { dsseSign, generateKeyPair, loadPrivateKey, writeKeyPair, type Envelope, type KeyPair, type PublicKeyRef } from "../src/crypto.ts";
import { checkLog } from "../src/log-check.ts";
import { CheckpointPublisher, fileResolver, serveLog, type RunningLog } from "../src/log-sink.ts";
import { TREEHEAD_TYPE } from "../src/receipt.ts";
import { fetchLogKeys, localSigner } from "../src/signer.ts";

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

interface Tx {
  hash: string;
  from: string;
  to: string | null;
  input: string;
  nonce: number;
  blockNumber: number | null;
  status: "0x1" | "0x0";
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

/**
 * A chain in a Map: transactions are parsed and their sender recovered from the signature, blocks are mined on demand.
 * Nonces are the chain's: a block takes a sender's transactions in nonce order, and a second transaction at a nonce
 * replaces the one that waits there only when it pays a tenth more.
 */
function devnet(chainId = 1) {
  const txs = new Map<string, Tx>();
  const mined = (from: string) => [...txs.values()].filter((t) => t.from === from && t.blockNumber !== null).length;
  const blocks: { number: number; hash: string; timestamp: number }[] = [{ number: 0, hash: keccak256(toHex(`genesis ${chainId}`)), timestamp: Math.floor(Date.now() / 1000) - 3600 }];
  let forks = 0;
  const net = {
    baseFeeGwei: 2n,
    finalizedLag: 0,
    revertNext: false,
    /** an endpoint that does not show a transaction until it is in a block, as some providers do */
    hideWaiting: false,
    sent: [] as Tx[],
    mine(include = true) {
      const prev = blocks[blocks.length - 1]!;
      const b = { number: prev.number + 1, hash: keccak256(toHex(`block ${prev.number + 1} fork ${forks}`)), timestamp: prev.timestamp + 12 };
      blocks.push(b);
      for (let more = include; more; ) {
        more = false;
        for (const tx of txs.values()) {
          if (tx.blockNumber !== null || tx.nonce !== mined(tx.from)) continue;
          tx.blockNumber = b.number;
          more = true;
        }
      }
      return b.number;
    },
    /** the nodes forget a transaction that waits */
    drop(hash: string) {
      txs.delete(hash);
    },
    /** drops every block from `n` on; their transactions go back to the mempool, or are lost with `drop` */
    reorg(n: number, drop = false) {
      forks++;
      blocks.length = n;
      for (const [hash, tx] of txs) {
        if (tx.blockNumber === null || tx.blockNumber < n) continue;
        if (drop) txs.delete(hash);
        else tx.blockNumber = null;
      }
    },
    /** another sender's transaction, e.g. someone else posting a root that looks like ours */
    inject(tx: Omit<Tx, "blockNumber" | "maxFeePerGas" | "maxPriorityFeePerGas">) {
      txs.set(tx.hash, { ...tx, blockNumber: null, maxFeePerGas: 0n, maxPriorityFeePerGas: 0n });
    },
    blockHash(n: number) {
      return blocks[n]!.hash;
    },
    async request({ method, params }: { method: string; params?: unknown }): Promise<unknown> {
      const p = (params ?? []) as unknown[];
      const head = blocks[blocks.length - 1]!;
      const blockJson = (b: (typeof blocks)[number]) => ({ number: toHex(b.number), hash: b.hash, parentHash: blocks[b.number - 1]?.hash ?? `0x${"00".repeat(32)}`, timestamp: toHex(b.timestamp), baseFeePerGas: toHex(net.baseFeeGwei * 1_000_000_000n), gasLimit: toHex(30_000_000), gasUsed: "0x0", transactions: [], miner: `0x${"00".repeat(20)}`, difficulty: "0x0", extraData: "0x", logsBloom: `0x${"00".repeat(256)}`, nonce: "0x0000000000000000", sha3Uncles: `0x${"00".repeat(32)}`, size: "0x0", stateRoot: `0x${"00".repeat(32)}`, receiptsRoot: `0x${"00".repeat(32)}`, transactionsRoot: `0x${"00".repeat(32)}`, mixHash: `0x${"00".repeat(32)}`, totalDifficulty: "0x0", uncles: [] });
      const txJson = (t: Tx) => ({ hash: t.hash, from: t.from, to: t.to, input: t.input, nonce: toHex(t.nonce), blockNumber: t.blockNumber === null ? null : toHex(t.blockNumber), blockHash: t.blockNumber === null ? null : blocks[t.blockNumber]!.hash, transactionIndex: t.blockNumber === null ? null : "0x0", value: "0x0", gas: toHex(30_000), type: "0x2", chainId: toHex(chainId), maxFeePerGas: toHex(t.maxFeePerGas), maxPriorityFeePerGas: toHex(t.maxPriorityFeePerGas), v: "0x0", r: "0x1", s: "0x1", yParity: "0x0", accessList: [] });
      switch (method) {
        case "eth_chainId":
          return toHex(chainId);
        case "eth_blockNumber":
          return toHex(head.number);
        case "eth_getBlockByNumber": {
          const tag = p[0] as string;
          if (tag === "finalized") return blockJson(blocks[Math.max(0, head.number - net.finalizedLag)]!);
          if (tag === "latest" || tag === "pending" || tag === "safe") return blockJson(head);
          const b = blocks[Number(tag)];
          return b ? blockJson(b) : null;
        }
        case "eth_maxPriorityFeePerGas":
          return toHex(1_000_000_000n);
        case "eth_getTransactionCount": {
          const who = String(p[0]).toLowerCase();
          // "latest" counts mined transactions; "pending" (what a signer asks for its next nonce) counts the mempool too
          return toHex([...txs.values()].filter((t) => t.from === who && (p[1] !== "latest" || t.blockNumber !== null)).length);
        }
        case "eth_estimateGas":
          return toHex(22_000);
        case "eth_sendRawTransaction": {
          const raw = p[0] as `0x${string}`;
          const parsed = parseTransaction(raw);
          if (parsed.chainId !== chainId) throw new Error("wrong chain id");
          const from = (await recoverTransactionAddress({ serializedTransaction: raw as never })).toLowerCase();
          const tx: Tx = { hash: keccak256(raw), from, to: parsed.to?.toLowerCase() ?? null, input: parsed.data ?? "0x", nonce: parsed.nonce ?? 0, blockNumber: null, status: net.revertNext ? "0x0" : "0x1", maxFeePerGas: parsed.maxFeePerGas ?? 0n, maxPriorityFeePerGas: parsed.maxPriorityFeePerGas ?? 0n };
          if (tx.nonce < mined(from)) throw new Error("nonce too low");
          const waiting = [...txs.values()].find((t) => t.from === from && t.nonce === tx.nonce && t.blockNumber === null);
          if (waiting) {
            if (tx.maxFeePerGas * 10n < waiting.maxFeePerGas * 11n || tx.maxPriorityFeePerGas * 10n < waiting.maxPriorityFeePerGas * 11n) throw new Error("replacement transaction underpriced");
            txs.delete(waiting.hash);
          }
          net.revertNext = false;
          txs.set(tx.hash, tx);
          net.sent.push(tx);
          return tx.hash;
        }
        case "eth_getTransactionByHash": {
          const t = txs.get(String(p[0]));
          return t && !(net.hideWaiting && t.blockNumber === null) ? txJson(t) : null;
        }
        case "eth_getTransactionReceipt": {
          const t = txs.get(String(p[0]));
          if (!t || t.blockNumber === null) return null;
          return { transactionHash: t.hash, blockNumber: toHex(t.blockNumber), blockHash: blocks[t.blockNumber]!.hash, status: t.status, from: t.from, to: t.to, transactionIndex: "0x0", gasUsed: toHex(21_700), cumulativeGasUsed: toHex(21_700), effectiveGasPrice: toHex(3_000_000_000n), logs: [], logsBloom: `0x${"00".repeat(256)}`, type: "0x2", contractAddress: null };
        }
        default:
          throw Object.assign(new Error(`method ${method} not supported`), { code: -32601 });
      }
    },
  };
  return net;
}

type Devnet = ReturnType<typeof devnet>;
type Endpoint = { request: Devnet["request"] };

/** The same chain seen through an endpoint that reports another hash for one block, as on the losing side of a fork. */
function forkedAt(net: Devnet, n: number): Endpoint {
  const other = keccak256(toHex(`fork ${n}`));
  return {
    async request(args) {
      const r = (await net.request(args)) as Record<string, unknown> | null;
      if (!r) return r;
      if (args.method === "eth_getBlockByNumber" && Number(r.number) === n) return { ...r, hash: other };
      if (args.method === "eth_getTransactionReceipt" && Number(r.blockNumber) === n) return { ...r, blockHash: other };
      return r;
    },
  };
}

/** The same chain seen through an endpoint that has finalized nothing yet. */
function notFinalized(net: Devnet): Endpoint {
  return {
    async request(args) {
      if (args.method === "eth_getBlockByNumber" && (args.params as unknown[])[0] === "finalized") return net.request({ method: "eth_getBlockByNumber", params: ["0x0", false] });
      return net.request(args);
    },
  };
}

/** The same chain seen through an endpoint that changes its answers to one method. */
function answering(net: Devnet, method: string, answer: (result: unknown, params: unknown[]) => unknown): Endpoint {
  return {
    async request(args) {
      const r = await net.request(args);
      return args.method === method ? answer(r, (args.params ?? []) as unknown[]) : r;
    },
  };
}

/** A fetch that answers JSON-RPC for the given endpoints and passes everything else (the log, the hosts) through. */
function rpcFetch(endpoints: Record<string, Endpoint>): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    const net = endpoints[url];
    if (!net) return fetch(input, init);
    const body = JSON.parse(String(init?.body)) as { id: number; method: string; params: unknown[] };
    try {
      return Response.json({ jsonrpc: "2.0", id: body.id, result: await net.request({ method: body.method, params: body.params }) });
    } catch (e) {
      return Response.json({ jsonrpc: "2.0", id: body.id, error: { code: -32000, message: e instanceof Error ? e.message : String(e) } });
    }
  }) as typeof fetch;
}

describe("anchoring the log's checkpoints on a chain", () => {
  let dir: string;
  let log: RunningLog;
  let host: { server: Server; url: string };
  let anchorHost: { server: Server; url: string };
  let publisher: CheckpointPublisher;
  let logKp: { keyFile: string; pubFile: string };
  let net: Devnet;
  let chain: AnchorChain;
  let anchor: Anchor;
  let logKeys: PublicKeyRef[];
  const RPC = "http://rpc.devnet.test/";
  const cpDir = () => join(dir, "checkpoints");
  const outDir = () => join(dir, "anchor");
  const appendTo = (url: string, leaf: string) => fetch(new URL("append", url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ leaf }) });
  const post = (leaf: string) => appendTo(log.url, leaf);
  const record = (name = "latest.json", tenant = "default", out = outDir()) => JSON.parse(readFileSync(join(out, tenant, name), "utf8")) as AnchorRecord;
  const check = (r: AnchorRecord, extra: Partial<Parameters<typeof checkAnchorRecord>[1]> = {}) => checkAnchorRecord(r, { rpcUrls: [RPC], address: chain.address, chainId: 1, logKeys, fetch: rpcFetch({ [RPC]: net }), ...extra });
  const watch = (extra: Partial<Parameters<typeof checkLog>[0]> = {}) => checkLog({ logUrl: log.url, anchorUrl: anchorHost.url, anchorAddress: chain.address, anchorRpcUrls: [RPC], anchorLogIds: { default: "anchored-log" }, fetch: rpcFetch({ [RPC]: net }), ...extra });
  const named = (r: { checks: { name: string }[] }, name: string) => r.checks.find((c) => c.name === name);
  /** a log under the same key and log id with another history: what an operator rewriting the log would serve */
  const forgedLog = async (leaves: string[]) => {
    const forged = await serveLog(fileResolver(join(dir, `forged-${leaves.join("")}.jsonl`), { logId: "anchored-log" }), localSigner(loadPrivateKey(logKp.keyFile)), { port: 0 });
    for (const leaf of leaves) await appendTo(forged.url, leaf);
    return forged;
  };

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "anchor-"));
    logKp = writeKeyPair(generateKeyPair(), join(dir, "keys"), "log");
    const signer = localSigner(loadPrivateKey(logKp.keyFile));
    const store = dirCheckpoints(cpDir());
    const resolver = fileResolver(join(dir, "log.jsonl"), { logId: "anchored-log" });
    log = await serveLog(resolver, signer, { port: 0, checkpoints: store });
    publisher = new CheckpointPublisher(resolver, signer, store, 60_000);
    host = await staticHost(cpDir());
    net = devnet();
    chain = await evmChain({ rpcUrl: RPC, privateKey: generatePrivateKey(), maxFeeGwei: 20, provider: net });
    anchor = new Anchor({ logUrl: log.url, checkpointsUrl: host.url, tenants: ["default"], chain, outDir: outDir(), waitMs: 0, warn: () => {} });
    anchorHost = await staticHost(outDir());
    logKeys = (await fetchLogKeys(log.url)).keys;
  });
  afterAll(async () => {
    await log.close();
    host.server.close();
    anchorHost.server.close();
  });

  it("sends nothing until there is a checkpoint, then one transaction from its own address to itself, settled only once finalized", async () => {
    expect(await anchor.runOnce()).toEqual({ tenants: [{ tenant: "default", outcome: "unavailable", reason: "no checkpoint published yet" }], tx: { outcome: "none" } });
    expect(net.sent).toHaveLength(0);
    await post("a");
    await post("b");
    await publisher.publishOnce();
    const sent = await anchor.runOnce();
    expect(sent.tenants).toEqual([{ tenant: "default", outcome: "moved", treeSize: 2 }]);
    expect(sent.tx.outcome).toBe("pending");
    expect(net.sent).toHaveLength(1);
    const tx = net.sent[0]!;
    // the sender is recovered from the signature, so this is the key's address, not a field the anchor filled in
    expect(tx.from).toBe(chain.address);
    expect(tx.to).toBe(chain.address);
    expect(tx.input).toMatch(new RegExp(`^${anchorCalldata("00".repeat(32)).slice(0, -64)}[0-9a-f]{64}$`));
    expect(existsSync(join(outDir(), "default", "latest.json"))).toBe(false);
    // in a block but not finalized: the record is published, and the anchor keeps the transaction pending
    net.finalizedLag = 2;
    net.mine();
    expect((await anchor.runOnce()).tx).toMatchObject({ outcome: "included", txHash: tx.hash });
    expect(anchorCalldata(record().anchor.root)).toBe(tx.input);
    expect(await check(record())).toMatchObject({ ok: true, finalized: false, newer: 0 });
    expect(anchor.pending).toBe(true);
    net.mine();
    net.mine();
    expect((await anchor.runOnce()).tx).toMatchObject({ outcome: "anchored", txHash: tx.hash, tenants: ["default"] });
    expect(anchor.pending).toBe(false);
    expect(await check(record())).toMatchObject({ ok: true, finalized: true, blockNumber: record().anchor.blockNumber });
    expect(JSON.parse(readFileSync(join(outDir(), ".well-known", "agent-custody-anchor.json"), "utf8"))).toEqual({ chainId: 1, address: chain.address });
    net.finalizedLag = 0;
  });

  it("finality is the least-finalized endpoint's, and endpoints on two sides of a fork do not agree", async () => {
    const RPC2 = "http://rpc2.devnet.test/";
    expect(await check(record(), { rpcUrls: [RPC, RPC2], fetch: rpcFetch({ [RPC]: net, [RPC2]: net }) })).toMatchObject({ ok: true, finalized: true });
    expect(await check(record(), { rpcUrls: [RPC, RPC2], fetch: rpcFetch({ [RPC]: net, [RPC2]: notFinalized(net) }) })).toMatchObject({ ok: true, finalized: false });
    expect(await check(record(), { rpcUrls: [RPC, RPC2], fetch: rpcFetch({ [RPC]: net, [RPC2]: forkedAt(net, record().anchor.blockNumber) }) })).toMatchObject({ ok: false, error: expect.stringMatching(/disagree on block/) });
  });

  it("with several endpoints, no single endpoint gives the time of the anchor's block", async () => {
    const RPC2 = "http://rpc2.devnet.test/";
    // the same chain and the same block hash, but a time for the block that makes the anchor look a day newer
    const newer = answering(net, "eth_getBlockByNumber", (b, p) => (p[0] === "finalized" ? b : { ...(b as object), timestamp: toHex(Math.floor(Date.now() / 1000) + 86_400) }));
    for (const rpcUrls of [[RPC, RPC2], [RPC2, RPC]]) {
      expect(await check(record(), { rpcUrls, fetch: rpcFetch({ [RPC]: net, [RPC2]: newer }) })).toMatchObject({ ok: false, error: expect.stringMatching(/disagree on block/) });
    }
  });

  it("sends no transaction while no log has grown, so an idle log costs nothing", async () => {
    await publisher.publishOnce();
    const before = net.sent.length;
    expect(await anchor.runOnce()).toEqual({ tenants: [{ tenant: "default", outcome: "unchanged", treeSize: 2 }], tx: { outcome: "none" } });
    expect(net.sent.length).toBe(before);
  });

  it("anchors a later checkpoint only after the log proves it extends the one anchored before", async () => {
    await post("c");
    await publisher.publishOnce();
    expect((await anchor.runOnce()).tenants).toEqual([{ tenant: "default", outcome: "moved", treeSize: 3 }]);
    net.mine();
    expect((await anchor.runOnce()).tx.outcome).toBe("anchored");
    expect(record().treeSize).toBe(3);
    expect(record("2.json").treeSize).toBe(2);
  });

  it("a second history, a rewritten history, and a stranger's key each get an alarm and no transaction", async () => {
    const logKey = loadPrivateKey(logKp.keyFile);
    const publish = (treeSize: number, rootHash: string, key = logKey) =>
      writeFileSync(join(cpDir(), "default", "latest.json"), JSON.stringify({ tenant: "default", logId: "anchored-log", treeSize, rootHash, signedAt: "t", envelope: dsseSign(TREEHEAD_TYPE, { treeSize, rootHash, timestamp: "t", log: "anchored-log" }, key) }));
    const before = net.sent.length;
    publish(3, "ee".repeat(32));
    expect((await anchor.runOnce()).tenants[0]).toMatchObject({ outcome: "refused", reason: expect.stringMatching(/two histories/) });
    await post("d");
    publish(4, "ff".repeat(32));
    expect((await anchor.runOnce()).tenants[0]).toMatchObject({ outcome: "refused", reason: expect.stringMatching(/history was rewritten/) });
    publish(4, "aa".repeat(32), generateKeyPair());
    expect((await anchor.runOnce()).tenants[0]).toMatchObject({ outcome: "refused", reason: expect.stringMatching(/pinned keys/) });
    expect(net.sent.length).toBe(before);
    expect(readdirSync(join(outDir(), "default")).filter((n) => n.startsWith("ALARM-"))).toHaveLength(3);
    expect(record().treeSize).toBe(3);
    // the monitor reads the alarm from the anchor's host: the record alone still checks out against the chain
    const alarmed = await watch();
    expect(named(alarmed, "anchor has raised no alarm")).toMatchObject({ ok: false, detail: expect.stringMatching(/the anchor refused a checkpoint/) });
    expect(named(alarmed, "anchor verifies on chain")).toMatchObject({ ok: true });
    expect(alarmed.ok).toBe(false);
    // a host that does not say "no such file" has not shown that there is no alarm
    const noAnswer: typeof fetch = async (input, init) => (String(input).endsWith("/ALARM.json") ? new Response(null, { status: 503 }) : rpcFetch({ [RPC]: net })(input, init));
    expect(named(await watch({ fetch: noAnswer }), "anchor has raised no alarm")).toMatchObject({ ok: false, detail: "ALARM.json answers 503" });
    // the anchor never removes the alarm: its operator does, once the cause is known
    rmSync(join(outDir(), "default", "ALARM.json"));
    await publisher.publishOnce();
    expect((await anchor.runOnce()).tenants).toEqual([{ tenant: "default", outcome: "moved", treeSize: 4 }]);
    net.mine();
    expect((await anchor.runOnce()).tx.outcome).toBe("anchored");
  });

  it("holds a transaction in flight: overlapping runs share one pass, and nothing new is sent until it is finalized", async () => {
    await post("e");
    await publisher.publishOnce();
    const before = net.sent.length;
    const [a, b] = await Promise.all([anchor.runOnce(), anchor.runOnce()]);
    expect(a).toBe(b);
    expect(net.sent.length).toBe(before + 1);
    await post("f");
    await publisher.publishOnce();
    expect((await anchor.runOnce()).tx.outcome).toBe("pending");
    // in a block, not yet finalized: still held, so one nonce is never used twice
    net.finalizedLag = 1;
    net.mine();
    expect((await anchor.runOnce()).tx.outcome).toBe("included");
    expect(net.sent.length).toBe(before + 1);
    net.finalizedLag = 0;
    expect((await anchor.runOnce()).tx).toMatchObject({ outcome: "anchored" });
    expect(record().treeSize).toBe(5);
    expect((await anchor.runOnce()).tenants).toEqual([{ tenant: "default", outcome: "moved", treeSize: 6 }]);
    net.mine();
    expect((await anchor.runOnce()).tx.outcome).toBe("anchored");
  });

  it("skips a run whose fees are above the cap rather than paying them, and retries a transaction that failed", async () => {
    await post("g");
    await publisher.publishOnce();
    net.baseFeeGwei = 50n;
    const before = net.sent.length;
    expect((await anchor.runOnce()).tx).toMatchObject({ outcome: "failed", reason: expect.stringMatching(/above the cap of 20/) });
    expect(net.sent.length).toBe(before);
    net.baseFeeGwei = 2n;
    net.revertNext = true;
    expect((await anchor.runOnce()).tx.outcome).toBe("pending");
    net.mine();
    expect((await anchor.runOnce()).tx).toMatchObject({ outcome: "failed", reason: expect.stringMatching(/failed in block/) });
    expect((await anchor.runOnce()).tenants).toEqual([{ tenant: "default", outcome: "moved", treeSize: 7 }]);
    net.mine();
    expect((await anchor.runOnce()).tx.outcome).toBe("anchored");
    expect(record().treeSize).toBe(7);
  });

  it("follows a transaction that a reorg moves to another block, and resends one that a reorg drops", async () => {
    await post("h");
    await publisher.publishOnce();
    net.finalizedLag = 3;
    await anchor.runOnce();
    const first = net.mine();
    expect((await anchor.runOnce()).tx).toMatchObject({ outcome: "included", blockNumber: first });
    // the block is reorged away before it is finalized; the transaction goes back to the mempool
    net.reorg(first);
    expect((await anchor.runOnce()).tx.outcome).toBe("pending");
    expect(await check(record())).toMatchObject({ ok: false });
    // the new branch's first block leaves it out; the next one takes it
    net.mine(false);
    net.mine();
    // the record follows the transaction to the block it is in now
    expect((await anchor.runOnce()).tx).toMatchObject({ outcome: "included" });
    expect(record().anchor.blockNumber).not.toBe(first);
    expect(await check(record())).toMatchObject({ ok: true, finalized: false });
    net.finalizedLag = 0;
    expect((await anchor.runOnce()).tx.outcome).toBe("anchored");
    expect(record().treeSize).toBe(8);

    // this time the reorg drops the transaction for good: after resendAfterMs the same root goes out again
    const resending = new Anchor({ logUrl: log.url, checkpointsUrl: host.url, tenants: ["default"], chain, outDir: outDir(), waitMs: 0, resendAfterMs: 60_000, warn: () => {} });
    await post("i");
    await publisher.publishOnce();
    net.finalizedLag = 3;
    await resending.runOnce();
    const lost = net.sent[net.sent.length - 1]!;
    const n = net.mine();
    expect((await resending.runOnce()).tx.outcome).toBe("included");
    net.reorg(n, true);
    const before = net.sent.length;
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      expect((await resending.runOnce()).tx.outcome).toBe("pending");
      vi.setSystemTime(Date.now() + 59_000);
      expect((await resending.runOnce()).tx.outcome).toBe("pending");
      expect(net.sent.length).toBe(before);
      vi.setSystemTime(Date.now() + 1_000);
      expect((await resending.runOnce()).tx.outcome).toBe("pending");
    } finally {
      vi.useRealTimers();
    }
    expect(net.sent.length).toBe(before + 1);
    // the same root at the same nonce, which the dropped transaction left free
    const resent = net.sent[net.sent.length - 1]!;
    expect(resent.input).toBe(lost.input);
    expect(resent.nonce).toBe(lost.nonce);
    net.finalizedLag = 0;
    net.mine();
    expect((await resending.runOnce()).tx).toMatchObject({ outcome: "anchored", txHash: resent.hash });
    expect(await check(record())).toMatchObject({ ok: true, newer: 0 });
  });

  it("a verifier refuses a record that does not match the chain, whoever edited it", async () => {
    const good = record();
    expect((await check(good)).ok).toBe(true);
    expect(await check(good, { address: `0x${"11".repeat(20)}` })).toMatchObject({ ok: false, error: expect.stringMatching(/pinned anchor/) });
    const other = record("2.json");
    expect(await check({ ...good, checkpoint: other.checkpoint })).toMatchObject({ ok: false, error: expect.stringMatching(/not the checkpoint's/) });
    expect(await check({ ...good, anchor: { ...good.anchor, proof: { leafIndex: 0, treeSize: 2, hashes: ["ab".repeat(32)] } } })).toMatchObject({ ok: false, error: expect.stringMatching(/not under the anchored root/) });
    expect(await check({ ...other, anchor: { ...other.anchor, txHash: good.anchor.txHash, blockNumber: good.anchor.blockNumber } })).toMatchObject({ ok: false, error: expect.stringMatching(/does not carry the anchored root/) });
    const fake = { hash: keccak256(toHex("someone else")), from: `0x${"22".repeat(20)}`, to: chain.address, input: anchorCalldata(good.anchor.root), nonce: 0, status: "0x1" as const };
    net.inject(fake);
    const n = net.mine();
    expect(await check({ ...good, anchor: { ...good.anchor, txHash: fake.hash, blockNumber: n } })).toMatchObject({ ok: false, error: expect.stringMatching(/not from the anchor to itself/) });
    const testnet = devnet(11155111);
    expect(await check(good, { fetch: rpcFetch({ [RPC]: testnet }) })).toMatchObject({ ok: false, error: expect.stringMatching(/chain 11155111/) });
    // an older record is still a genuine anchor, but the chain says the address has sent anchors since
    expect(await check(other)).toMatchObject({ ok: true, newer: expect.any(Number) });
    expect(((await check(other)) as { newer: number }).newer).toBeGreaterThan(0);
  });

  it("a verifier refuses a record it cannot check, and a record whose transaction the chain does not confirm", async () => {
    const good = record();
    const a = good.anchor;
    const logKey = loadPrivateKey(logKp.keyFile);
    expect(await check({ ...good, anchor: undefined as never })).toEqual({ ok: false, error: "not an anchor record" });
    expect(await check({ ...good, anchor: { ...a, proof: undefined as never } })).toEqual({ ok: false, error: "not an anchor record" });
    expect(await check(good, { logKeys: [generateKeyPair()] })).toMatchObject({ ok: false, error: expect.stringMatching(/does not verify against the log's keys/) });
    // signed by the log, but not a tree head
    expect(await check({ ...good, checkpoint: dsseSign("application/vnd.example+json", { treeSize: good.treeSize, rootHash: good.rootHash, log: good.logId }, logKey) })).toEqual({ ok: false, error: "checkpoint does not verify against the log's keys: not a tree head" });
    expect(await check(good, { rpcUrls: [] })).toEqual({ ok: false, error: "no JSON-RPC endpoint to check the chain with" });
    // an endpoint URL can carry a provider's key: an error names the host and the method, and nothing else of the URL
    const KEYED = "http://rpc.devnet.test/v2/provider-key";
    expect(await check(good, { rpcUrls: [KEYED], fetch: (async () => new Response(null, { status: 500 })) as typeof fetch })).toEqual({ ok: false, error: "rpc.devnet.test eth_chainId: HTTP 500" });
    const via = (endpoint: Endpoint) => ({ rpcUrls: [KEYED], fetch: rpcFetch({ [KEYED]: endpoint }) });
    const erroring = { request: (args: { method: string; params?: unknown }) => (args.method === "eth_getTransactionByHash" ? Promise.reject(new Error("rate limited")) : net.request(args)) };
    expect(await check(good, via(erroring))).toEqual({ ok: false, error: "rpc.devnet.test eth_getTransactionByHash: rate limited" });
    expect(await check({ ...good, anchor: { ...a, txHash: keccak256(toHex("never sent")) } })).toMatchObject({ ok: false, error: expect.stringMatching(/has no transaction/) });
    expect(await check({ ...good, anchor: { ...a, blockNumber: a.blockNumber + 1 } })).toMatchObject({ ok: false, error: expect.stringMatching(new RegExp(`is not in block ${a.blockNumber + 1}`)) });
    // still in the mempool: no block yet
    expect(await check(good, via(answering(net, "eth_getTransactionByHash", (tx) => ({ ...(tx as object), blockNumber: null }))))).toMatchObject({ ok: false, error: expect.stringMatching(/is not in block/) });
    expect(await check(good, via(answering(net, "eth_getTransactionReceipt", (r) => ({ ...(r as object), status: "0x0" }))))).toMatchObject({ ok: false, error: expect.stringMatching(/did not succeed/) });
    expect(await check(good, via(answering(net, "eth_getTransactionReceipt", () => null)))).toMatchObject({ ok: false, error: expect.stringMatching(/did not succeed/) });
    // the block at that height is another one than the block the receipt names
    const otherBlock = answering(net, "eth_getBlockByNumber", (b, p) => (p[0] === "finalized" ? b : { ...(b as object), hash: keccak256(toHex("another block")) }));
    expect(await check(good, via(otherBlock))).toMatchObject({ ok: false, error: expect.stringMatching(/is not the one the transaction is in/) });
    expect((await check(good, via(net))).ok).toBe(true);
  });

  it("log-check catches a rewritten tree from the chain alone, with the log's checkpoints host out of the picture", async () => {
    const honest = await watch();
    expect(honest.ok).toBe(true);
    expect(honest.checks.map((c) => c.name)).toEqual(["key document served", "head verifies against the published keys", "anchor has raised no alarm", "anchor verifies on chain", "anchor and head name the pinned log", "anchor is the newest from its address", "head extends the anchored checkpoint", "anchor keeps up with the log"]);
    const forged = await forgedLog(["a", "b", "x", "y", "z", "w", "v", "u", "t", "s"]);
    try {
      expect(named(await watch({ logUrl: forged.url }), "head extends the anchored checkpoint")).toMatchObject({ ok: false, detail: expect.stringMatching(/history was rewritten/) });
    } finally {
      await forged.close();
    }
    const short = await forgedLog(["a"]);
    try {
      expect(named(await watch({ logUrl: short.url }), "head extends the anchored checkpoint")).toMatchObject({ ok: false, detail: expect.stringMatching(/rolled back/) });
    } finally {
      await short.close();
    }
  });

  it("log-check refuses an older genuine anchor passed off as the current one, so a rewrite after it is not hidden", async () => {
    // the anchor host serves the size-2 record as latest, and the operator rewrites the log after leaf 2: from the
    // older record alone the forged log extends it, but the chain shows the address has sent anchors since
    const replay = join(dir, "replayed-anchor");
    const { cpSync } = await import("node:fs");
    cpSync(outDir(), replay, { recursive: true });
    writeFileSync(join(replay, "default", "latest.json"), readFileSync(join(outDir(), "default", "2.json")));
    const replayHost = await staticHost(replay);
    const forged = await forgedLog(["a", "b", "x"]);
    try {
      const r = await watch({ logUrl: forged.url, anchorUrl: replayHost.url });
      expect(named(r, "head extends the anchored checkpoint")).toMatchObject({ ok: true });
      expect(named(r, "anchor is the newest from its address")).toMatchObject({ ok: false, detail: expect.stringMatching(/not the current anchor/) });
      expect(r.ok).toBe(false);
    } finally {
      await forged.close();
      replayHost.server.close();
    }
  });

  it("log-check refuses another log's anchor served for this log, and will not check an anchor without a pinned log id", async () => {
    // a second tenant under the same log key and anchor address, anchored at size 0
    const logKey = loadPrivateKey(logKp.keyFile);
    const empty = { treeSize: 0, rootHash: createHash("sha256").update("").digest("hex"), timestamp: new Date().toISOString(), log: "other-tenant" };
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(cpDir(), "other"), { recursive: true });
    writeFileSync(join(cpDir(), "other", "latest.json"), JSON.stringify({ tenant: "other", logId: "other-tenant", ...empty, signedAt: empty.timestamp, envelope: dsseSign(TREEHEAD_TYPE, empty, logKey) }));
    const both = new Anchor({ logUrl: log.url, checkpointsUrl: host.url, tenants: ["default", "other"], chain, outDir: join(dir, "anchor-other"), waitMs: 0, warn: () => {} });
    await both.runOnce();
    net.mine();
    expect((await both.runOnce()).tx.outcome).toBe("anchored");
    // the other tenant's genuine record, served where this log's should be, beside a rewritten history of this log
    const swapped = join(dir, "swapped-anchor");
    const { cpSync } = await import("node:fs");
    cpSync(join(dir, "anchor-other"), swapped, { recursive: true });
    writeFileSync(join(swapped, "default", "latest.json"), readFileSync(join(dir, "anchor-other", "other", "latest.json")));
    const swappedHost = await staticHost(swapped);
    const forged = await forgedLog(["p", "q", "r"]);
    try {
      const r = await watch({ logUrl: forged.url, anchorUrl: swappedHost.url });
      expect(named(r, "anchor and head name the pinned log")).toMatchObject({ ok: false, detail: expect.stringMatching(/pinned anchored-log, anchored other-tenant/) });
      expect(r.ok).toBe(false);
      // and this log's own record beside a head that names another log is refused too
      const imposter = await serveLog(fileResolver(join(dir, "imposter.jsonl"), { logId: "other-tenant" }), localSigner(logKey), { port: 0 });
      try {
        for (const leaf of ["a", "b", "c", "d"]) await appendTo(imposter.url, leaf);
        expect(named(await watch({ logUrl: imposter.url }), "anchor and head name the pinned log")).toMatchObject({ ok: false, detail: expect.stringMatching(/head other-tenant/) });
      } finally {
        await imposter.close();
      }
      const unpinned = await watch({ anchorLogIds: {} });
      expect(unpinned.ok).toBe(false);
      expect(named(unpinned, "anchor verifies on chain")).toMatchObject({ ok: false, detail: expect.stringMatching(/log id of default pinned/) });
    } finally {
      await forged.close();
      swappedHost.server.close();
    }
  });

  it("log-check fails a log that stays ahead of its newest anchor, timed by the anchor's block, not by the anchor's host", async () => {
    // the anchor in this directory is at the head; a log that grows past it is fine until the anchor is older than the lag
    await post("j");
    const ahead = await watch();
    expect(named(ahead, "anchor keeps up with the log")).toMatchObject({ ok: true, detail: expect.stringMatching(/ahead of an anchor/) });
    const later = Date.now() + 14 * 3_600_000;
    expect(named(await watch({ now: () => later }), "anchor keeps up with the log")).toMatchObject({ ok: false });
    // an anchor at the head is never behind, however old
    await publisher.publishOnce();
    await anchor.runOnce();
    net.mine();
    expect((await anchor.runOnce()).tx.outcome).toBe("anchored");
    expect(named(await watch({ now: () => later }), "anchor keeps up with the log")).toMatchObject({ ok: true });
  });

  it("one transaction covers every log, unchanged ones at their last checkpoint, and each record proves only its own", async () => {
    const logKey = loadPrivateKey(logKp.keyFile);
    const acme = { treeSize: 9, rootHash: "cd".repeat(32), timestamp: new Date().toISOString(), log: "acme-log" };
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(cpDir(), "acme"), { recursive: true });
    writeFileSync(join(cpDir(), "acme", "latest.json"), JSON.stringify({ tenant: "acme", logId: "acme-log", ...acme, signedAt: acme.timestamp, envelope: dsseSign(TREEHEAD_TYPE, acme, logKey) }));
    const out = join(dir, "anchor-both");
    const both = new Anchor({ logUrl: log.url, checkpointsUrl: host.url, tenants: ["default", "acme"], chain, outDir: out, waitMs: 0, warn: () => {} });
    const before = net.sent.length;
    expect((await both.runOnce()).tenants.map((t) => t.outcome)).toEqual(["moved", "moved"]);
    expect(net.sent.length).toBe(before + 1);
    net.mine();
    expect((await both.runOnce()).tx).toMatchObject({ outcome: "anchored", tenants: ["default", "acme"] });
    const [d, a] = [record("latest.json", "default", out), record("latest.json", "acme", out)];
    expect(d.anchor.txHash).toBe(a.anchor.txHash);
    expect(JSON.stringify(d)).not.toContain("acme");
    expect((await check(d)).ok).toBe(true);
    expect((await check(a)).ok).toBe(true);
    expect(await check({ ...d, anchor: { ...d.anchor, proof: a.anchor.proof } })).toMatchObject({ ok: false, error: expect.stringMatching(/not under the anchored root/) });
    // only the default log grows; acme is anchored again at its last checkpoint, in the newest transaction
    await post("k");
    await publisher.publishOnce();
    expect((await both.runOnce()).tenants).toEqual([{ tenant: "default", outcome: "moved", treeSize: 11 }, { tenant: "acme", outcome: "unchanged", treeSize: 9 }]);
    net.mine();
    expect((await both.runOnce()).tx).toMatchObject({ outcome: "anchored", tenants: ["default", "acme"] });
    const acmeNow = record("latest.json", "acme", out);
    expect(acmeNow.treeSize).toBe(9);
    expect(acmeNow.anchor.txHash).not.toBe(a.anchor.txHash);
    expect(await check(acmeNow)).toMatchObject({ ok: true, newer: 0 });
  });

  it("an installation can anchor on another EVM chain, and a record is checked against the chain it names", async () => {
    // Base is an OP Stack chain: viem's own definition, with its formatters, signs and reads the transactions
    const base = devnet(8453);
    const onBase = await evmChain({ rpcUrl: RPC, privateKey: generatePrivateKey(), chainId: 8453, maxFeeGwei: ANCHOR_CHAINS.base!.maxFeeGwei, provider: base });
    expect(onBase.chainId).toBe(8453);
    base.baseFeeGwei = 0n;
    const a = new Anchor({ logUrl: log.url, checkpointsUrl: host.url, tenants: ["default"], chain: onBase, outDir: join(dir, "anchor-base"), waitMs: 0, warn: () => {} });
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    expect(base.sent[0]!.from).toBe(onBase.address);
    base.mine();
    expect((await a.runOnce()).tx.outcome).toBe("anchored");
    const r = record("latest.json", "default", join(dir, "anchor-base"));
    expect(r.anchor.chainId).toBe(8453);
    const via = { rpcUrls: [RPC], address: onBase.address, logKeys, fetch: rpcFetch({ [RPC]: base }) };
    expect(await checkAnchorRecord(r, { ...via, chainId: 8453 })).toMatchObject({ ok: true });
    expect(await checkAnchorRecord(r, { ...via, chainId: 1 })).toMatchObject({ ok: false, error: "anchored on chain 8453, expected 1" });
    expect(await checkAnchorRecord(r, { ...via, chainId: 8453, fetch: rpcFetch({ [RPC]: net }) })).toMatchObject({ ok: false, error: expect.stringMatching(/is chain 1, expected 8453/) });
    await post("l");
    await publisher.publishOnce();
    base.baseFeeGwei = 5n;
    expect((await a.runOnce()).tx).toMatchObject({ outcome: "failed", reason: expect.stringMatching(/above the cap of 1$/) });
  });

  it("an anchor URL without a pinned address or an endpoint is a failure, not a silent skip", async () => {
    const r = await checkLog({ logUrl: log.url, anchorUrl: anchorHost.url });
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.name === "anchor verifies on chain")).toMatchObject({ ok: false, detail: expect.stringMatching(/pinned anchor address/) });
  });
});

// An anchor that sends a root when it cannot check the log spends money on a claim nobody proved, and one that loses
// track of a sent transaction leaves the log unanchored. Each failure here must end in an outcome that says so, with
// nothing sent, and the next good run must carry on.
describe("the anchor, when the log, its hosts, or the chain fail", () => {
  const RPC = "http://rpc.devnet.test/";
  let dir: string;
  let log: RunningLog;
  let host: { server: Server; url: string };
  let publisher: CheckpointPublisher;
  let logKey: KeyPair;
  let net: Devnet;
  let chain: AnchorChain;
  /** a part of a request path, and the HTTP status that requests with it get */
  const failing = new Map<string, number>();
  const warnings: string[] = [];
  const faultyFetch: typeof fetch = async (input, init) => {
    const path = new URL(String(input)).pathname;
    for (const [part, status] of failing) if (path.includes(part)) return new Response(null, { status });
    return fetch(input, init);
  };
  const cpFile = (tenant: string) => join(dir, "checkpoints", tenant, "latest.json");
  const post = (leaf: string) => fetch(new URL("append", log.url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ leaf }) });
  const make = (name: string, extra: Partial<AnchorOptions> = {}) => new Anchor({ logUrl: log.url, checkpointsUrl: host.url, tenants: ["default"], chain, outDir: join(dir, name), waitMs: 0, fetch: faultyFetch, warn: (m) => warnings.push(m), ...extra });
  const publish = (tenant: string, head: { treeSize: number; rootHash: string; log: string }) => {
    mkdirSync(join(dir, "checkpoints", tenant), { recursive: true });
    writeFileSync(cpFile(tenant), JSON.stringify({ tenant, envelope: dsseSign(TREEHEAD_TYPE, { ...head, timestamp: "t" }, logKey) }));
  };
  const files = (name: string, tenant = "default") => (existsSync(join(dir, name, tenant)) ? readdirSync(join(dir, name, tenant)).sort() : []);
  const alarms = (name: string) => files(name).filter((n) => n.startsWith("ALARM-"));
  const anchoredSize = (name: string) => (JSON.parse(readFileSync(join(dir, name, "default", "latest.json"), "utf8")) as AnchorRecord).treeSize;
  /** anchors the log's current checkpoint in a finalized block, and gives its size */
  const anchorNow = async (a: Anchor) => {
    const [first] = (await a.runOnce()).tenants;
    net.mine();
    expect((await a.runOnce()).tx.outcome).toBe("anchored");
    return (first as { treeSize: number }).treeSize;
  };

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "anchor-faults-"));
    logKey = loadPrivateKey(writeKeyPair(generateKeyPair(), join(dir, "keys"), "log").keyFile);
    const signer = localSigner(logKey);
    const store = dirCheckpoints(join(dir, "checkpoints"));
    const resolver = fileResolver(join(dir, "log.jsonl"), { logId: "anchored-log" });
    log = await serveLog(resolver, signer, { port: 0, checkpoints: store });
    publisher = new CheckpointPublisher(resolver, signer, store, 60_000);
    host = await staticHost(join(dir, "checkpoints"));
    net = devnet();
    chain = await evmChain({ rpcUrl: RPC, privateKey: generatePrivateKey(), maxFeeGwei: 20, provider: net });
    await post("a");
    await post("b");
    await publisher.publishOnce();
    publish("acme", { treeSize: 9, rootHash: "cd".repeat(32), log: "acme-log" });
  });
  afterEach(() => {
    failing.clear();
    warnings.length = 0;
    net.baseFeeGwei = 2n;
    net.finalizedLag = 0;
    net.hideWaiting = false;
    vi.useRealTimers();
  });
  afterAll(async () => {
    await log.close();
    host.server.close();
  });

  it("gives every tenant an unavailable outcome and sends nothing while the log's key document cannot be fetched", async () => {
    const a = make("no-keys", { tenants: ["default", "acme"] });
    failing.set("agent-custody-log.json", 503);
    const run = await a.runOnce();
    expect(run.tx).toEqual({ outcome: "none" });
    expect(run.tenants).toEqual([
      { tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/serves no key document: 503/) },
      { tenant: "acme", outcome: "unavailable", reason: expect.stringMatching(/serves no key document: 503/) },
    ]);
    expect(net.sent).toHaveLength(0);
    expect(a.pending).toBe(false);
    expect(warnings).toHaveLength(1);
    failing.clear();
    expect((await a.runOnce()).tenants.map((t) => t.outcome)).toEqual(["moved", "moved"]);
    net.mine();
    expect((await a.runOnce()).tx).toMatchObject({ outcome: "anchored", tenants: ["default", "acme"] });
  });

  it("leaves one tenant unavailable when its checkpoint cannot be fetched, and still anchors the others", async () => {
    const a = make("checkpoint-error", { tenants: ["default", "acme"] });
    failing.set("/default/latest.json", 500);
    const run = await a.runOnce();
    expect(run.tenants).toEqual([
      { tenant: "default", outcome: "unavailable", reason: "checkpoint for default: 500" },
      { tenant: "acme", outcome: "moved", treeSize: 9 },
    ]);
    expect(run.tx.outcome).toBe("pending");
    net.mine();
    expect((await a.runOnce()).tx).toMatchObject({ outcome: "anchored", tenants: ["acme"] });
    expect(files("checkpoint-error")).toEqual([]);
  });

  it("sends nothing for a larger checkpoint while the log gives no consistency proof, and raises no alarm for it", async () => {
    const a = make("proof-error");
    const size = await anchorNow(a);
    await post("c");
    await publisher.publishOnce();
    failing.set("/consistency", 500);
    const before = net.sent.length;
    expect(await a.runOnce()).toEqual({ tenants: [{ tenant: "default", outcome: "unavailable", reason: "consistency proof for default: 500" }], tx: { outcome: "none" } });
    expect(net.sent.length).toBe(before);
    expect(anchoredSize("proof-error")).toBe(size);
    expect(alarms("proof-error")).toEqual([]);
    failing.clear();
    expect((await a.runOnce()).tenants).toEqual([{ tenant: "default", outcome: "moved", treeSize: size + 1 }]);
    net.mine();
    expect((await a.runOnce()).tx.outcome).toBe("anchored");
  });

  it("refuses a checkpoint that names another log than the one it anchored before, writes an alarm, and sends nothing", async () => {
    const a = make("log-id");
    const size = await anchorNow(a);
    const honest = readFileSync(cpFile("default"));
    const before = net.sent.length;
    // signed by the log's own key, and larger, so only the log id tells it from an honest checkpoint
    publish("default", { treeSize: size + 1, rootHash: "ab".repeat(32), log: "another-log" });
    try {
      expect(await a.runOnce()).toEqual({ tenants: [{ tenant: "default", outcome: "refused", reason: "checkpoint names log another-log, the last one anchored named anchored-log" }], tx: { outcome: "none" } });
    } finally {
      writeFileSync(cpFile("default"), honest);
    }
    expect(net.sent.length).toBe(before);
    expect(alarms("log-id")).toHaveLength(1);
    const alarm = JSON.parse(readFileSync(join(dir, "log-id", "default", alarms("log-id")[0]!), "utf8")) as { reason: string; checkpoint: Envelope };
    expect(alarm.reason).toMatch(/names log another-log/);
    expect(alarm.checkpoint.payloadType).toBe(TREEHEAD_TYPE);
    expect(files("log-id")).toContain("ALARM.json");
    expect(anchoredSize("log-id")).toBe(size);
  });

  it("pins the log's keys at its first run, and refuses a key document that drops them or a checkpoint under a key added later", async () => {
    let served: KeyPair[] | null = null;
    const keyDoc = (keys: KeyPair[]) => Response.json({ keys: keys.map((k) => ({ keyid: k.keyid, alg: "ed25519", publicKeyPem: k.publicKey.export({ type: "spki", format: "pem" }), validFrom: "2026-01-01T00:00:00.000Z" })) });
    const swapping: typeof fetch = async (input, init) => (served && String(input).endsWith("agent-custody-log.json") ? keyDoc(served) : faultyFetch(input, init));
    const a = make("pinned", { fetch: swapping });
    const size = await anchorNow(a);
    const stateFile = join(dir, "pinned", "state.json");
    expect((JSON.parse(readFileSync(stateFile, "utf8")) as { logKeyids: string[] }).logKeyids).toEqual([logKey.keyid]);
    const state = readFileSync(stateFile, "utf8");
    // the log grows, and its next checkpoint is signed again under a key that the log's host now serves
    await post("k");
    await publisher.publishOnce();
    const honest = readFileSync(cpFile("default"));
    const head = JSON.parse(Buffer.from((JSON.parse(honest.toString()) as { envelope: Envelope }).envelope.payload, "base64").toString()) as { treeSize: number };
    const stranger = generateKeyPair();
    writeFileSync(cpFile("default"), JSON.stringify({ tenant: "default", envelope: dsseSign(TREEHEAD_TYPE, head, stranger) }));
    const before = net.sent.length;
    try {
      for (const [keys, reason] of [
        [[stranger], /does not list the pinned key/],
        [[logKey, stranger], /does not verify against the log's pinned keys/],
      ] as const) {
        served = [...keys];
        expect(await a.runOnce()).toEqual({ tenants: [{ tenant: "default", outcome: "refused", reason: expect.stringMatching(reason) }], tx: { outcome: "none" } });
        expect(readFileSync(stateFile, "utf8")).toBe(state);
      }
    } finally {
      writeFileSync(cpFile("default"), honest);
      served = null;
    }
    expect(net.sent.length).toBe(before);
    expect(alarms("pinned")).toHaveLength(2);
    expect(anchoredSize("pinned")).toBe(size);
    // with the log's key given (--log-key), the key document is not read
    failing.set("agent-custody-log.json", 503);
    const b = make("pinned", { logKeys: [logKey] });
    expect((await b.runOnce()).tenants).toEqual([{ tenant: "default", outcome: "moved", treeSize: head.treeSize }]);
    net.mine();
    expect((await b.runOnce()).tx.outcome).toBe("anchored");
  });

  it("keeps a sent transaction pending while the chain cannot be asked about it, and settles it when the chain answers", async () => {
    let down = false;
    const flaky: AnchorChain = { ...chain, included: (txHash) => (down ? Promise.reject(new Error("rpc is down")) : chain.included(txHash)) };
    const a = make("lookup-error", { chain: flaky });
    const sent = await a.runOnce();
    expect(sent.tx.outcome).toBe("pending");
    const txHash = (sent.tx as { txHash: string }).txHash;
    net.mine();
    down = true;
    expect((await a.runOnce()).tx).toMatchObject({ outcome: "pending", txHash });
    expect(warnings.some((w) => /looking up .*rpc is down/.test(w))).toBe(true);
    expect(a.pending).toBe(true);
    expect(files("lookup-error")).toEqual([]);
    down = false;
    expect((await a.runOnce()).tx).toMatchObject({ outcome: "anchored", txHash });
  });

  it("keeps the root of a transaction that a reorg dropped when the resend fails, and sends it on a later run", async () => {
    const a = make("resend-error", { resendAfterMs: 60_000 });
    net.finalizedLag = 3;
    await a.runOnce();
    const lost = net.sent[net.sent.length - 1]!;
    const n = net.mine();
    expect((await a.runOnce()).tx.outcome).toBe("included");
    net.reorg(n, true);
    vi.useFakeTimers({ toFake: ["Date"] });
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    vi.setSystemTime(Date.now() + 60_000);
    // the fee is above the cap at the time of the resend
    net.baseFeeGwei = 50n;
    const before = net.sent.length;
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    expect(net.sent.length).toBe(before);
    expect(warnings.some((w) => /sending the root of 0x[0-9a-f]+ again: .*above the cap/.test(w))).toBe(true);
    expect(a.pending).toBe(true);
    net.baseFeeGwei = 2n;
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    expect(net.sent.length).toBe(before + 1);
    const resent = net.sent[net.sent.length - 1]!;
    expect(resent.input).toBe(lost.input);
    net.finalizedLag = 0;
    net.mine();
    expect((await a.runOnce()).tx).toMatchObject({ outcome: "anchored", txHash: resent.hash });
  });

  it("sends the same root again in the place of a transaction that no block takes, so one lost transaction does not stop the anchor", async () => {
    const a = make("never-mined", { resendAfterMs: 1_800_000 });
    vi.useFakeTimers({ toFake: ["Date"] });
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    const first = net.sent[net.sent.length - 1]!;
    const before = net.sent.length;
    // blocks go by without it: its fee fell behind. It was never in a block, so no reorg is there to notice
    net.mine(false);
    vi.setSystemTime(Date.now() + 1_799_000);
    expect((await a.runOnce()).tx).toMatchObject({ outcome: "pending", txHash: first.hash });
    expect(net.sent.length).toBe(before);
    vi.setSystemTime(Date.now() + 1_000);
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    expect(net.sent.length).toBe(before + 1);
    const second = net.sent[net.sent.length - 1]!;
    expect(second.hash).not.toBe(first.hash);
    expect(second.input).toBe(first.input);
    // the first one's nonce and a higher fee: the nodes take it in place of the first, and it does not wait behind it
    expect(second.nonce).toBe(first.nonce);
    expect(second.maxFeePerGas).toBeGreaterThan(first.maxFeePerGas);
    expect(warnings.some((w) => w.includes(`transaction ${first.hash} is in no block; sent the same root again as ${second.hash}`))).toBe(true);
    net.mine();
    expect((await a.runOnce()).tx).toMatchObject({ outcome: "anchored", txHash: second.hash });
    // a transaction that the nodes forgot is sent again too, and one that landed after all is not sent twice
    vi.useRealTimers(); // the log counts appends by the clock
    await post("n");
    await publisher.publishOnce();
    vi.useFakeTimers({ toFake: ["Date"] });
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    const forgotten = net.sent[net.sent.length - 1]!;
    net.drop(forgotten.hash);
    vi.setSystemTime(Date.now() + 1_800_000);
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    expect(net.sent[net.sent.length - 1]!.nonce).toBe(forgotten.nonce);
    net.mine();
    const done = await a.runOnce();
    expect(done.tx.outcome).toBe("anchored");
    const sent = net.sent.length;
    const landed = { txHash: (done.tx as { txHash: string }).txHash };
    expect(await chain.send(forgotten.input, landed)).toBe(landed);
    expect(net.sent.length).toBe(sent);
  });

  it("pays more than the transaction it replaces from its own record of the fees, also after a restart and when the endpoint does not show that transaction", async () => {
    const a = make("hidden", { resendAfterMs: 1_800_000 });
    vi.useFakeTimers({ toFake: ["Date"] });
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    const first = net.sent[net.sent.length - 1]!;
    // the nodes hold the transaction, and the endpoint says that it knows no such transaction
    net.hideWaiting = true;
    net.mine(false);
    vi.setSystemTime(Date.now() + 1_800_000);
    // a new process: what it knows of the first send is what the state holds
    const restarted = make("hidden", { resendAfterMs: 1_800_000 });
    expect((await restarted.runOnce()).tx.outcome).toBe("pending");
    expect(warnings.filter((w) => /underpriced/.test(w))).toEqual([]);
    const second = net.sent[net.sent.length - 1]!;
    expect(second.hash).not.toBe(first.hash);
    expect(second.nonce).toBe(first.nonce);
    expect(second.maxFeePerGas * 10n).toBeGreaterThanOrEqual(first.maxFeePerGas * 11n);
    expect(second.maxPriorityFeePerGas * 10n).toBeGreaterThanOrEqual(first.maxPriorityFeePerGas * 11n);
    // and a third send pays more than the second
    net.mine(false);
    vi.setSystemTime(Date.now() + 1_800_000);
    expect((await restarted.runOnce()).tx.outcome).toBe("pending");
    const third = net.sent[net.sent.length - 1]!;
    expect(third.maxFeePerGas * 10n).toBeGreaterThanOrEqual(second.maxFeePerGas * 11n);
    net.mine();
    expect((await restarted.runOnce()).tx).toMatchObject({ outcome: "anchored", txHash: third.hash });
  });

  it("names the fee and the remedy when only the rule for a replacement is above the cap", async () => {
    const a = make("near-cap", { resendAfterMs: 1_800_000 });
    vi.useFakeTimers({ toFake: ["Date"] });
    // the first send pays a fee near the cap, and then the market falls
    net.baseFeeGwei = 15n;
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    const first = net.sent[net.sent.length - 1]!;
    expect(first.maxFeePerGas * 9n).toBeGreaterThan(20_000_000_000n * 8n);
    net.mine(false);
    net.baseFeeGwei = 2n;
    vi.setSystemTime(Date.now() + 1_800_000);
    const before = net.sent.length;
    expect((await a.runOnce()).tx.outcome).toBe("pending");
    expect(net.sent.length).toBe(before);
    expect(warnings.some((w) => /a replacement must pay [0-9.]+ gwei per gas.*above the cap of 20: raise --max-fee-gwei/.test(w))).toBe(true);
    // the earlier transaction lands, and the anchor goes on
    net.mine();
    expect((await a.runOnce()).tx).toMatchObject({ outcome: "anchored", txHash: first.hash });
  });

  it("takes no resend time under a minute and no log name that is a directory, and a run does not reject when a warning or the state cannot be written", async () => {
    expect(() => make("bounds", { resendAfterMs: 0 })).toThrow(/resendAfterMs must be 60000 or more/);
    for (const tenant of ["..", ".", ""]) expect(() => make("bounds", { tenants: [tenant] })).toThrow(/is not the name of a log/);
    const closed = () => {
      throw new Error("stderr is closed");
    };
    const a = make("no-warn", { warn: closed });
    failing.set("agent-custody-log.json", 503);
    expect((await a.runOnce()).tenants).toEqual([{ tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/serves no key document: 503/) }]);
    failing.clear();
    // the state cannot be written after the send: the run says so, and does not reject. A first run pins the log's
    // keys in the state and sends nothing, so the write that fails is the one after the send.
    const b = make("no-state");
    failing.set("/default/latest.json", 500);
    expect((await b.runOnce()).tx).toEqual({ outcome: "none" });
    failing.clear();
    mkdirSync(join(dir, "no-state", `state.json.${process.pid}.tmp`), { recursive: true });
    expect((await b.runOnce()).tx).toMatchObject({ outcome: "failed", reason: expect.stringMatching(/EISDIR|EACCES|EPERM/) });
    // that transaction is in no state, so it must land before the next test sends from this address
    net.mine();
  });

  it("leaves a log that it refused or could not read out of the transaction, so that log's record keeps its older block", async () => {
    const a = make("left-out", { tenants: ["default", "acme"] });
    const rec = (tenant: string) => JSON.parse(readFileSync(join(dir, "left-out", tenant, "latest.json"), "utf8")) as AnchorRecord;
    const onChain = (r: AnchorRecord) => checkAnchorRecord(r, { rpcUrls: [RPC], address: chain.address, chainId: 1, logKeys: [logKey], fetch: rpcFetch({ [RPC]: net }) });
    const grow = async (leaf: string) => {
      await post(leaf);
      await publisher.publishOnce();
    };
    const anchored = async (tenants: string[]) => {
      net.mine();
      expect((await a.runOnce()).tx).toMatchObject({ outcome: "anchored", tenants });
    };
    expect((await a.runOnce()).tenants.map((t) => t.outcome)).toEqual(["moved", "moved"]);
    await anchored(["default", "acme"]);
    const acme = rec("acme");
    const honest = readFileSync(cpFile("acme"));
    // acme shows a second history at the anchored size while the default log grows
    publish("acme", { treeSize: 9, rootHash: "ee".repeat(32), log: "acme-log" });
    await grow("o");
    expect((await a.runOnce()).tenants.map((t) => t.outcome)).toEqual(["moved", "refused"]);
    await anchored(["default"]);
    // acme's record is the one it had, with the block it had: the new transaction gives it no newer time
    expect(rec("acme")).toEqual(acme);
    expect(await onChain(rec("acme"))).toMatchObject({ ok: true, newer: 1 });
    expect(await onChain(rec("default"))).toMatchObject({ ok: true, newer: 0 });
    // acme's checkpoint is the anchored one again: no log moved, but the newest transaction does not cover acme, so one is sent
    writeFileSync(cpFile("acme"), honest);
    expect((await a.runOnce()).tenants.map((t) => t.outcome)).toEqual(["unchanged", "unchanged"]);
    await anchored(["default", "acme"]);
    expect(await onChain(rec("acme"))).toMatchObject({ ok: true, newer: 0 });
    const before = net.sent.length;
    expect((await a.runOnce()).tx).toEqual({ outcome: "none" });
    // a checkpoint that cannot be read is no better than a refused one
    failing.set("/acme/latest.json", 500);
    const covered = rec("acme");
    await grow("p");
    expect((await a.runOnce()).tenants.map((t) => t.outcome)).toEqual(["moved", "unavailable"]);
    await anchored(["default"]);
    expect(rec("acme")).toEqual(covered);
    expect(await onChain(rec("acme"))).toMatchObject({ ok: true, newer: 1 });
    expect(net.sent.length).toBe(before + 1);
  });

  it("sends nothing while its state file does not hold a state, and does not start again from nothing", async () => {
    const a = make("bad-state");
    const size = await anchorNow(a);
    const file = join(dir, "bad-state", "state.json");
    const good = readFileSync(file);
    await post("q");
    await publisher.publishOnce();
    const before = net.sent.length;
    for (const bad of ["{ cut off", "null", "{}"]) {
      writeFileSync(file, bad);
      expect(await a.runOnce()).toEqual({ tenants: [{ tenant: "default", outcome: "unavailable", reason: expect.stringMatching(/does not hold the anchor's state/) }], tx: { outcome: "none" } });
    }
    expect(net.sent.length).toBe(before);
    expect(() => a.pending).toThrow(/does not hold the anchor's state/);
    writeFileSync(file, good);
    expect((await a.runOnce()).tenants).toEqual([{ tenant: "default", outcome: "moved", treeSize: size + 1 }]);
    net.mine();
    expect((await a.runOnce()).tx.outcome).toBe("anchored");
  });

  it("refuses a signed checkpoint whose size is not a count, before the size reaches a file name", async () => {
    const a = make("bad-size");
    const honest = readFileSync(cpFile("default"));
    const before = net.sent.length;
    try {
      for (const treeSize of ["../../escaped", -1, 1.5, 2 ** 60]) {
        publish("default", { treeSize: treeSize as number, rootHash: "ab".repeat(32), log: "anchored-log" });
        expect(await a.runOnce()).toEqual({ tenants: [{ tenant: "default", outcome: "refused", reason: expect.stringMatching(/not a tree head/) }], tx: { outcome: "none" } });
      }
    } finally {
      writeFileSync(cpFile("default"), honest);
    }
    expect(net.sent.length).toBe(before);
    expect(alarms("bad-size")).toHaveLength(4);
    expect(existsSync(join(dir, "escaped.json"))).toBe(false);
  });

  it("one run that is given time to wait looks its transaction up again until the block is finalized", async () => {
    let lookups = 0;
    // the block arrives while the run waits: the third lookup is the first that finds the transaction
    const slow: AnchorChain = {
      ...chain,
      included: (txHash) => {
        if (++lookups === 3) net.mine();
        return chain.included(txHash);
      },
    };
    const a = make("poll", { chain: slow, waitMs: undefined, pollMs: 1 });
    expect((await a.runOnce()).tx.outcome).toBe("anchored");
    expect(lookups).toBe(3);
    expect(a.pending).toBe(false);
  });

  it("start runs at once and then on its timers, a second start adds nothing, and stop ends the runs", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    const tick = () => new Promise((r) => setImmediate(r));
    const until = async (done: () => boolean) => {
      while (!done()) await tick();
      await tick();
    };
    // a log and a chain that count what the anchor asks of them: a run with nothing pending asks for the key
    // document, and a run with a transaction pending asks the chain about it
    let keysDown = true;
    let keyFetches = 0;
    let sends = 0;
    let lookups = 0;
    const keyDoc = { keys: [{ keyid: logKey.keyid, alg: "ed25519", publicKeyPem: logKey.publicKey.export({ type: "spki", format: "pem" }), validFrom: "2026-01-01T00:00:00.000Z" }] };
    const envelope = dsseSign(TREEHEAD_TYPE, { treeSize: 1, rootHash: "ab".repeat(32), timestamp: "t", log: "timed-log" }, logKey);
    const counting = (async (input: string | URL | Request) => {
      if (!String(input).endsWith("agent-custody-log.json")) return Response.json({ envelope });
      keyFetches++;
      return keysDown ? new Response(null, { status: 503 }) : Response.json(keyDoc);
    }) as typeof fetch;
    const never: AnchorChain = {
      chainId: 1,
      address: `0x${"11".repeat(20)}`,
      send: async () => {
        sends++;
        return `0x${"ab".repeat(32)}`;
      },
      included: async () => {
        lookups++;
        return null;
      },
    };
    const a = make("scheduled", { logUrl: "http://log.test/", checkpointsUrl: "http://checkpoints.test/", chain: never, fetch: counting, warn: () => {} });
    a.start(1000, 100);
    a.start(1000, 100);
    expect(vi.getTimerCount()).toBe(2);
    await until(() => keyFetches === 1);
    // nothing is pending, so the settle timer starts no run
    vi.advanceTimersByTime(900);
    await tick();
    expect(keyFetches).toBe(1);
    keysDown = false;
    vi.advanceTimersByTime(100);
    await until(() => lookups === 1);
    expect([keyFetches, sends]).toEqual([2, 1]);
    // a transaction is pending, so the settle timer looks it up, and no run sends a second one
    vi.advanceTimersByTime(100);
    await until(() => lookups === 2);
    expect([keyFetches, sends]).toEqual([2, 1]);
    await a.stop();
    expect(vi.getTimerCount()).toBe(0);
    vi.advanceTimersByTime(5000);
    await tick();
    expect([keyFetches, sends, lookups]).toEqual([2, 1, 2]);
  });

  it("gives no calldata for a root that is not 32 bytes of lowercase hex", () => {
    expect(() => anchorCalldata("AB".repeat(32))).toThrow(/32 bytes of lowercase hex/);
    expect(() => anchorCalldata("ab".repeat(31))).toThrow(/32 bytes of lowercase hex/);
  });
});

describe("choosing the anchor's chain", () => {
  it("names the common EVM chains, defaulting to Ethereum, and takes any other chain by its id", () => {
    expect(resolveAnchorChain("ethereum")).toEqual({ name: "ethereum", chainId: 1, maxFeeGwei: 20 });
    expect(resolveAnchorChain("base")).toMatchObject({ chainId: 8453 });
    expect(resolveAnchorChain("arbitrum")).toMatchObject({ chainId: 42161 });
    expect(resolveAnchorChain("optimism")).toMatchObject({ chainId: 10 });
    expect(resolveAnchorChain("polygon")).toMatchObject({ chainId: 137 });
    // a named chain's id gets that chain's defaults
    expect(resolveAnchorChain("8453")).toEqual(resolveAnchorChain("base"));
    // any other chain id has no default cap: whoever picks the chain picks what an anchor may cost there
    expect(resolveAnchorChain("11155111")).toEqual({ name: undefined, chainId: 11155111, maxFeeGwei: undefined });
    expect(() => resolveAnchorChain("solana")).toThrow(/unknown chain "solana"/);
    expect(() => resolveAnchorChain("constructor")).toThrow(/unknown chain/);
    expect(() => resolveAnchorChain("0x1")).toThrow(/unknown chain/);
  });

  it("the anchor command refuses a chain id with no default cap unless --max-fee-gwei is given", () => {
    const cli = join(import.meta.dirname, "..", "src", "cli.ts");
    const args = ["--import", "tsx", cli, "anchor", "--log-url", "http://127.0.0.1:9/", "--checkpoints-url", "http://127.0.0.1:9/", "--out", mkdtempSync(join(tmpdir(), "anchor-cli-")), "--rpc-url-env", "ANCHOR_TEST_RPC", "--key-env", "ANCHOR_TEST_KEY", "--once"];
    const env = { ...process.env, ANCHOR_TEST_RPC: "http://127.0.0.1:9/", ANCHOR_TEST_KEY: generatePrivateKey() };
    const r = spawnSync(process.execPath, [...args, "--chain", "11155111"], { encoding: "utf8", timeout: 30_000, env });
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/chain 11155111 has no default fee cap; give --max-fee-gwei/);
    const bad = spawnSync(process.execPath, [...args, "--chain", "solana"], { encoding: "utf8", timeout: 30_000, env });
    expect(bad.stderr).toMatch(/unknown chain "solana"/);
  });
});
