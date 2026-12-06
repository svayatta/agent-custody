// The anchor: a public chain as a witness nobody can collude with. It watches a log's published checkpoints the way
// the witness does, and after proving that each new one extends the last one it anchored, it commits a Merkle root
// over the new checkpoints of every watched log in one transaction from a published address. Each log gets a
// record with its checkpoint and its inclusion proof, so it can be checked without seeing the other logs. A rewritten
// tree is then caught from the chain alone, without trusting the log's operator, its checkpoints host, or the anchor's
// own host. What a chain proves is that a checkpoint existed by a block's time; it says nothing about whether the
// receipts under it are true.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalize, dsseVerify, type Envelope, type PublicKeyRef } from "./crypto.ts";
import { inclusionProof, leafHash, rootOf, verifyConsistency, verifyInclusion, type InclusionProof } from "./log.ts";
import { TREEHEAD_TYPE, treeHeadOf } from "./receipt.ts";
import { fetchLogKeys } from "./signer.ts";
import { replaceFile, tenantFolder } from "./witness.ts";

/**
 * EVM chains known by name, with the chain id and a default fee cap in gwei per gas, sized to what one anchor costs
 * there. Any other EVM chain is named by its chain id and needs an explicit cap.
 */
export const ANCHOR_CHAINS: Record<string, { chainId: number; maxFeeGwei: number }> = {
  ethereum: { chainId: 1, maxFeeGwei: 20 },
  base: { chainId: 8453, maxFeeGwei: 1 },
  arbitrum: { chainId: 42161, maxFeeGwei: 1 },
  optimism: { chainId: 10, maxFeeGwei: 1 },
  polygon: { chainId: 137, maxFeeGwei: 1000 },
};

/** A chain name from `ANCHOR_CHAINS`, or a decimal chain id; `maxFeeGwei` is undefined for an id with no known default. */
export function resolveAnchorChain(chain: string): { name: string | undefined; chainId: number; maxFeeGwei: number | undefined } {
  const known = Object.hasOwn(ANCHOR_CHAINS, chain) ? ANCHOR_CHAINS[chain] : undefined;
  if (known) return { name: chain, ...known };
  if (!/^[1-9][0-9]{0,15}$/.test(chain)) throw new Error(`unknown chain "${chain}": use ${Object.keys(ANCHOR_CHAINS).join(", ")}, or a chain id`);
  const chainId = Number(chain);
  const named = Object.entries(ANCHOR_CHAINS).find(([, c]) => c.chainId === chainId);
  return named ? { name: named[0], ...named[1] } : { name: undefined, chainId, maxFeeGwei: undefined };
}

/**
 * A transaction that a chain sent. `fees` is what the chain needs to send another transaction in the place of this
 * one: on an EVM chain, the fees that this one pays, in wei as decimal text. The anchor keeps it in its state, so a
 * resend after a restart still knows it.
 */
export interface AnchorSent {
  txHash: string;
  fees?: Record<string, string>;
}

/** The chain the anchor writes to. `evmChain` in `anchor-evm.ts` is the one this package ships. */
export interface AnchorChain {
  chainId: number;
  /** the anchor's address, lowercase hex; every anchor is a zero-value transaction from it to itself */
  address: string;
  /**
   * Sends `data` as calldata; throws when fees are above the cap. The transaction takes the address's first nonce that
   * is not in a block. `replaces` is an earlier send of the same data that is in no block: the new transaction takes
   * its place, so the two cannot both land, and the new one cannot wait behind it. Resolves to the transaction hash, or
   * to the hash with what the chain needs for a later replacement (`AnchorSent`).
   */
  send(data: string, replaces?: AnchorSent): Promise<string | AnchorSent>;
  /** null while the transaction is not in a block; `finalized` once that block is finalized */
  included(txHash: string): Promise<{ blockNumber: number; ok: boolean; finalized: boolean } | null>;
}

export interface AnchorOptions {
  /** the log's API base; the key document and consistency proofs come from here */
  logUrl: string;
  /**
   * the log's public keys: a checkpoint verifies only under one of them, and the key document is not read. Without
   * them, the first key document read pins its keyids in the state, and later checkpoints verify only under those
   * keys, which the key document must still list.
   */
  logKeys?: PublicKeyRef[];
  /** where the log publishes checkpoints */
  checkpointsUrl: string;
  /** "default" for the root paths, else tenant names */
  tenants: string[];
  chain: AnchorChain;
  /** where anchor records, alarms, the anchor's document, and its state go; serve it read-only */
  outDir: string;
  /** how long a run waits for its transaction to be finalized before leaving it to later runs; default ten minutes */
  waitMs?: number;
  pollMs?: number;
  /**
   * how long a transaction may stay out of every block before the same root is sent again in its place, counted from
   * the reorg that took it out of a block, or from its send when no block took it; default thirty minutes, one minute at least
   */
  resendAfterMs?: number;
  fetch?: typeof fetch;
  warn?: (message: string) => void;
}

export interface AnchorRecord {
  tenant: string;
  logId: string | undefined;
  treeSize: number;
  rootHash: string;
  /** the log's signed checkpoint, exactly as published */
  checkpoint: Envelope;
  anchor: { chainId: number; address: string; txHash: string; blockNumber: number; root: string; proof: InclusionProof; sentAt: string };
}

export type AnchorTenantOutcome =
  | { tenant: string; outcome: "moved"; treeSize: number }
  | { tenant: string; outcome: "unchanged"; treeSize: number }
  | { tenant: string; outcome: "refused"; reason: string }
  | { tenant: string; outcome: "unavailable"; reason: string };

export type AnchorTxOutcome =
  | { outcome: "anchored"; txHash: string; blockNumber: number; tenants: string[] }
  | { outcome: "included"; txHash: string; blockNumber: number }
  | { outcome: "pending"; txHash: string; sentAt: string }
  | { outcome: "none" }
  | { outcome: "failed"; reason: string };

export interface AnchorRun {
  tenants: AnchorTenantOutcome[];
  tx: AnchorTxOutcome;
}

interface Entry {
  tenant: string;
  logId: string | undefined;
  treeSize: number;
  rootHash: string;
  checkpoint: Envelope;
}

interface State {
  /** the last checkpoint anchored in a finalized block, for each log */
  anchored: Record<string, Entry>;
  /** sent and not yet finalized; `blockNumber` once it is in a block, `lostAt` once a reorg took it out again */
  pending?: { txHash: string; root: string; sentAt: string; entries: Entry[]; blockNumber?: number; lostAt?: string; fees?: Record<string, string> };
  /** logs anchored before that the address's newest transaction does not cover: the next run that verifies one sends for it */
  behind?: string[];
  /** the log's keys that checkpoints verify under; absent in a state written before keys were pinned */
  logKeyids?: string[];
}

const sentOf = (sent: string | AnchorSent): AnchorSent => (typeof sent === "string" ? { txHash: sent } : sent);
const slash = (u: string) => (u.endsWith("/") ? u : `${u}/`);
const TAG = Buffer.from("agent-custody/anchor/1:").toString("hex");

/** The calldata of the anchor transaction for a Merkle root: a fixed tag, then the 32-byte root. */
export function anchorCalldata(rootHex: string): string {
  if (!/^[0-9a-f]{64}$/.test(rootHex)) throw new Error("an anchor root is 32 bytes of lowercase hex");
  return `0x${TAG}${rootHex}`;
}

/** The leaf of a checkpoint in the anchor's tree: the canonical bytes of the log's signed envelope. */
export const anchorLeaf = (checkpoint: Envelope): Buffer => leafHash(canonicalize(checkpoint));

export class Anchor {
  private readonly o: AnchorOptions;
  private readonly f: typeof fetch;
  private readonly warn: (m: string) => void;
  private timers: ReturnType<typeof setInterval>[] = [];
  private running: Promise<AnchorRun> | null = null;
  constructor(opts: AnchorOptions) {
    this.o = opts;
    this.f = opts.fetch ?? fetch;
    const warn = opts.warn ?? ((m) => console.error(m));
    // a warning that cannot be written must not end a run
    this.warn = (m) => {
      try {
        warn(m);
      } catch {
        /* the outcome of the run still says what went wrong */
      }
    };
    if (opts.resendAfterMs !== undefined && !(opts.resendAfterMs >= 60_000)) throw new Error("resendAfterMs must be 60000 or more: each resend pays a higher fee");
    for (const tenant of opts.tenants) tenantFolder(tenant);
    mkdirSync(join(opts.outDir, ".well-known"), { recursive: true });
    // for discovery only: a verifier pins the address it was given, never this file's
    writeFileSync(join(opts.outDir, ".well-known", "agent-custody-anchor.json"), JSON.stringify({ chainId: opts.chain.chainId, address: opts.chain.address }, null, 2));
  }

  get address(): string {
    return this.o.chain.address;
  }

  /**
   * Only a state file that does not exist means that nothing is anchored yet. A file that cannot be read, or that does
   * not hold a state, stops the run: an anchor that started again from nothing would forget the transaction in flight
   * and the checkpoints that later ones must extend.
   */
  private load(): State {
    const file = join(this.o.outDir, "state.json");
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return { anchored: {} };
      throw new Error(`the anchor's state cannot be read: ${e instanceof Error ? e.message : String(e)}`);
    }
    let s: State | null = null;
    try {
      s = JSON.parse(text) as State | null;
    } catch {
      /* not JSON: refused below */
    }
    const ids = s?.logKeyids;
    if (!s || typeof s !== "object" || !s.anchored || typeof s.anchored !== "object" || (ids !== undefined && !(Array.isArray(ids) && ids.length > 0 && ids.every((k) => typeof k === "string")))) throw new Error(`${file} does not hold the anchor's state; nothing is sent until it is restored`);
    return s;
  }

  private save(s: State): void {
    // whole and on the disk: a state file that a power loss left empty would stop the anchor
    replaceFile(join(this.o.outDir, "state.json"), JSON.stringify(s, null, 2));
  }

  private async get(url: URL): Promise<Response> {
    return this.f(url, { signal: AbortSignal.timeout(10_000) });
  }

  private async latest(tenant: string): Promise<{ envelope: Envelope } | null> {
    const res = await this.get(new URL(`${tenantFolder(tenant)}/latest.json`, slash(this.o.checkpointsUrl)));
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`checkpoint for ${tenant}: ${res.status}`);
    return (await res.json()) as { envelope: Envelope };
  }

  private async proof(tenant: string, oldSize: number, newSize: number): Promise<string[]> {
    const path = tenant === "default" ? `consistency?old=${oldSize}&new=${newSize}` : `t/${tenant}/consistency?old=${oldSize}&new=${newSize}`;
    const res = await this.get(new URL(path, slash(this.o.logUrl)));
    if (!res.ok) throw new Error(`consistency proof for ${tenant}: ${res.status}`);
    return ((await res.json()) as { hashes: string[] }).hashes;
  }

  /** True while a transaction is sent and not yet finalized. */
  get pending(): boolean {
    return this.load().pending !== undefined;
  }

  /** One pass. Never rejects; runs that overlap share one pass, so two transactions are never in flight at once. */
  runOnce(): Promise<AnchorRun> {
    this.running ??= this.pass()
      .catch((e: unknown): AnchorRun => {
        // what no step below catches, a state that cannot be written for example
        const reason = e instanceof Error ? e.message : String(e);
        this.warn(`agent-custody anchor: ${reason}`);
        return { tenants: this.o.tenants.map((tenant) => ({ tenant, outcome: "unavailable", reason })), tx: { outcome: "failed", reason } };
      })
      .finally(() => {
        this.running = null;
      });
    return this.running;
  }

  private async pass(): Promise<AnchorRun> {
    const unavailable = (reason: string): AnchorRun => {
      this.warn(`agent-custody anchor: ${reason}`);
      return { tenants: this.o.tenants.map((tenant) => ({ tenant, outcome: "unavailable", reason })), tx: { outcome: "none" } };
    };
    let state: State;
    try {
      state = this.load();
    } catch (e) {
      return unavailable(e instanceof Error ? e.message : String(e));
    }
    // a transaction in flight holds the address's nonce: nothing new is sent until it is finalized, or fails and the next run resends
    if (state.pending) return { tenants: [], tx: await this.settle(state) };
    let keys: PublicKeyRef[];
    try {
      keys = this.o.logKeys?.length ? this.o.logKeys : (await fetchLogKeys(slash(this.o.logUrl), this.f)).keys;
    } catch (e) {
      return unavailable(e instanceof Error ? e.message : String(e));
    }
    // Configured keys replace the pin. Otherwise the key document must still list every pinned key, and a key that it
    // lists beside them signs nothing that this anchor accepts: a new log key needs the operator (--log-key).
    const pin = this.o.logKeys?.length ? undefined : state.logKeyids;
    const missing = pin?.filter((id) => !keys.some((k) => k.keyid === id)) ?? [];
    if (missing.length) {
      const reason = `the log's key document does not list the pinned key(s) ${missing.map((id) => id.slice(0, 12)).join(", ")}; nothing is anchored until the operator pins the log's keys again (--log-key)`;
      return { tenants: this.o.tenants.map((tenant) => this.refuse(tenant, reason)), tx: { outcome: "none" } };
    }
    if (pin) keys = keys.filter((k) => pin.includes(k.keyid));
    const logKeyids = keys.map((k) => k.keyid).sort();
    if (String(state.logKeyids) !== String(logKeyids)) {
      state.logKeyids = logKeyids;
      this.save(state);
    }
    const tenants: AnchorTenantOutcome[] = [];
    const entries: Entry[] = [];
    for (const tenant of this.o.tenants) {
      let r: { outcome: AnchorTenantOutcome; entry?: Entry };
      try {
        r = await this.check(tenant, keys, state);
      } catch (e) {
        const reason = e instanceof Error ? e.message : String(e);
        this.warn(`agent-custody anchor: ${tenant}: ${reason}`);
        r = { outcome: { tenant, outcome: "unavailable", reason } };
      }
      tenants.push(r.outcome);
      // A transaction covers each log that this run verified. A log that moved goes in at its new checkpoint, and a
      // log whose checkpoint is still the anchored one goes in at that checkpoint. A verifier requires a record from
      // the address's newest transaction, so an older record cannot be passed off as current. A log that was refused,
      // or that could not be read, stays out: its record keeps the block that it has, and the chain shows that the
      // newest anchor does not cover it.
      const entry = r.entry ?? (r.outcome.outcome === "unchanged" ? state.anchored[tenant] : undefined);
      if (entry) entries.push(entry);
    }
    // a log that an earlier transaction left out, and that verifies again, gets a transaction even if no log moved
    const due = (t: AnchorTenantOutcome) => t.outcome === "moved" || (t.outcome === "unchanged" && (state.behind ?? []).includes(t.tenant));
    if (!tenants.some(due)) return { tenants, tx: { outcome: "none" } };
    const root = rootOf(entries.map((e) => anchorLeaf(e.checkpoint)));
    let sent: AnchorSent;
    try {
      sent = sentOf(await this.o.chain.send(anchorCalldata(root)));
    } catch (e) {
      const reason = e instanceof Error ? e.message : String(e);
      this.warn(`agent-custody anchor: not sent: ${reason}`);
      return { tenants, tx: { outcome: "failed", reason } };
    }
    state.pending = { txHash: sent.txHash, root, sentAt: new Date().toISOString(), entries, ...(sent.fees ? { fees: sent.fees } : {}) };
    state.behind = Object.keys(state.anchored).filter((tenant) => !entries.some((e) => e.tenant === tenant));
    this.save(state);
    const deadline = Date.now() + (this.o.waitMs ?? 600_000);
    for (;;) {
      const tx = await this.settle(state);
      if ((tx.outcome !== "pending" && tx.outcome !== "included") || Date.now() >= deadline) return { tenants, tx };
      await new Promise((r) => setTimeout(r, this.o.pollMs ?? 12_000));
    }
  }

  private async check(tenant: string, keys: PublicKeyRef[], state: State): Promise<{ outcome: AnchorTenantOutcome; entry?: Entry }> {
    const cp = await this.latest(tenant);
    if (!cp) return { outcome: { tenant, outcome: "unavailable", reason: "no checkpoint published yet" } };
    const v = dsseVerify(cp.envelope, keys);
    if (!v.ok || cp.envelope.payloadType !== TREEHEAD_TYPE) return { outcome: this.refuse(tenant, `checkpoint does not verify against the log's pinned keys: ${v.ok ? "not a tree head" : v.error}`, cp.envelope) };
    const head = treeHeadOf(v.payload);
    if (!head) return { outcome: this.refuse(tenant, "the log signed a checkpoint that is not a tree head: its size, root, time, or log id is malformed", cp.envelope) };
    const prev = Object.hasOwn(state.anchored, tenant) ? state.anchored[tenant] : undefined;
    if (prev) {
      if (prev.logId !== head.log) return { outcome: this.refuse(tenant, `checkpoint names log ${head.log ?? "none"}, the last one anchored named ${prev.logId ?? "none"}`, cp.envelope) };
      if (head.treeSize < prev.treeSize) return { outcome: this.refuse(tenant, `checkpoint at size ${head.treeSize} is smaller than the last one anchored at ${prev.treeSize}`, cp.envelope) };
      if (head.treeSize === prev.treeSize) {
        if (head.rootHash !== prev.rootHash) return { outcome: this.refuse(tenant, `a different root at the same size ${head.treeSize}: the log shows two histories`, cp.envelope) };
        return { outcome: { tenant, outcome: "unchanged", treeSize: head.treeSize } };
      }
      const proof = await this.proof(tenant, prev.treeSize, head.treeSize);
      if (!verifyConsistency(prev.treeSize, prev.rootHash, head.treeSize, head.rootHash, proof)) return { outcome: this.refuse(tenant, `the log at ${head.treeSize} does not extend the head anchored at ${prev.treeSize}: history was rewritten`, cp.envelope) };
    }
    return { outcome: { tenant, outcome: "moved", treeSize: head.treeSize }, entry: { tenant, logId: head.log, treeSize: head.treeSize, rootHash: head.rootHash, checkpoint: cp.envelope } };
  }

  /**
   * Looks the pending transaction up once. Records are written as soon as it is in a block, and written again if a
   * reorg moves it to another one; only a finalized block makes its checkpoints the ones later checkpoints must extend.
   */
  private async settle(state: State): Promise<AnchorTxOutcome> {
    const p = state.pending!;
    let inc: { blockNumber: number; ok: boolean; finalized: boolean } | null;
    try {
      inc = await this.o.chain.included(p.txHash);
    } catch (e) {
      this.warn(`agent-custody anchor: looking up ${p.txHash}: ${e instanceof Error ? e.message : String(e)}`);
      return { outcome: "pending", txHash: p.txHash, sentAt: p.sentAt };
    }
    if (inc === null) {
      if (p.blockNumber !== undefined) {
        this.warn(`agent-custody anchor: transaction ${p.txHash} left block ${p.blockNumber} in a reorg; waiting for it to land again`);
        delete p.blockNumber;
        p.lostAt = new Date().toISOString();
        this.save(state);
      } else if (Date.now() - Date.parse(p.lostAt ?? p.sentAt) >= (this.o.resendAfterMs ?? 1_800_000)) {
        // In no block for too long, counted from the reorg that took it out, or from the send when it never got into
        // one: the nodes dropped it, or its fee is too low. The same root goes out again in its place. Without this,
        // a transaction that never lands holds the address, and nothing is anchored again.
        const lost = p.txHash;
        try {
          const sent = sentOf(await this.o.chain.send(anchorCalldata(p.root), { txHash: lost, ...(p.fees ? { fees: p.fees } : {}) }));
          p.txHash = sent.txHash;
          // the fees of the earlier send stay when the chain gives none, so the next resend still pays more than both
          if (sent.fees) p.fees = sent.fees;
          p.sentAt = new Date().toISOString();
          delete p.lostAt;
          this.save(state);
          this.warn(`agent-custody anchor: transaction ${lost} is in no block; sent the same root again as ${p.txHash}`);
        } catch (e) {
          this.warn(`agent-custody anchor: sending the root of ${lost} again: ${e instanceof Error ? e.message : String(e)}`);
        }
      }
      return { outcome: "pending", txHash: p.txHash, sentAt: p.sentAt };
    }
    if (!inc.ok) {
      delete state.pending;
      // the failed transaction is the address's newest, so no record is from the newest any more
      state.behind = Object.keys(state.anchored);
      this.save(state);
      const reason = `transaction ${p.txHash} failed in block ${inc.blockNumber}`;
      this.warn(`agent-custody anchor: ${reason}; the checkpoints go in the next run`);
      return { outcome: "failed", reason };
    }
    if (p.blockNumber !== inc.blockNumber) {
      this.write(p, inc.blockNumber);
      p.blockNumber = inc.blockNumber;
      delete p.lostAt;
      this.save(state);
    }
    if (!inc.finalized) return { outcome: "included", txHash: p.txHash, blockNumber: inc.blockNumber };
    for (const e of p.entries) state.anchored[e.tenant] = e;
    delete state.pending;
    this.save(state);
    return { outcome: "anchored", txHash: p.txHash, blockNumber: inc.blockNumber, tenants: p.entries.map((e) => e.tenant) };
  }

  private write(p: NonNullable<State["pending"]>, blockNumber: number): void {
    const leaves = p.entries.map((e) => anchorLeaf(e.checkpoint));
    p.entries.forEach((e, i) => {
      const record: AnchorRecord = { tenant: e.tenant, logId: e.logId, treeSize: e.treeSize, rootHash: e.rootHash, checkpoint: e.checkpoint, anchor: { chainId: this.o.chain.chainId, address: this.o.chain.address, txHash: p.txHash, blockNumber, root: p.root, proof: inclusionProof(leaves, i), sentAt: p.sentAt } };
      const dir = join(this.o.outDir, tenantFolder(e.tenant));
      mkdirSync(dir, { recursive: true });
      const text = JSON.stringify(record, null, 2);
      replaceFile(join(dir, `${e.treeSize}.json`), text);
      replaceFile(join(dir, "latest.json"), text);
    });
  }

  /** An alarm is written where the records would have gone, so whoever reads the anchor's host sees it. */
  private refuse(tenant: string, reason: string, envelope?: Envelope): AnchorTenantOutcome {
    const dir = join(this.o.outDir, tenantFolder(tenant));
    mkdirSync(dir, { recursive: true });
    const at = new Date().toISOString();
    const stamp = at.replace(/[:.]/g, "-");
    let file = join(dir, `ALARM-${stamp}.json`);
    for (let n = 2; existsSync(file); n++) file = join(dir, `ALARM-${stamp}-${n}.json`);
    replaceFile(file, JSON.stringify({ tenant, at, reason, checkpoint: envelope }, null, 2));
    replaceFile(join(dir, "ALARM.json"), JSON.stringify({ tenant, at, reason }, null, 2));
    this.warn(`agent-custody anchor: REFUSED ${tenant}: ${reason}`);
    return { tenant, outcome: "refused", reason };
  }

  /** Runs every `everyMs`, and every `settleMs` while a transaction is pending, so a record is published soon after it lands. */
  start(everyMs = 21_600_000, settleMs = 60_000): void {
    if (this.timers.length) return;
    this.timers.push(setInterval(() => void this.runOnce(), everyMs));
    this.timers.push(setInterval(() => {
      try {
        if (this.pending) void this.runOnce();
      } catch {
        /* a state that cannot be read: the next full run reports it */
      }
    }, settleMs));
    for (const t of this.timers) t.unref?.();
    void this.runOnce();
  }

  async stop(): Promise<void> {
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
    await this.running;
  }
}

export interface AnchorCheckOptions {
  /** JSON-RPC endpoints of the chain; with more than one, they must all agree */
  rpcUrls: string[];
  /** the anchor's address, pinned from a source other than the anchor's host */
  address: string;
  chainId: number;
  /** the log's published keys */
  logKeys: PublicKeyRef[];
  fetch?: typeof fetch;
}

export type AnchorCheck =
  /** `newer`: transactions the address has sent since this one; 0 means this record is from its newest */
  | { ok: true; blockNumber: number; blockTime: string; finalized: boolean; newer: number }
  | { ok: false; error: string };

async function rpc(f: typeof fetch, url: string, method: string, params: unknown[]): Promise<unknown> {
  // the URL can carry a provider's key, so errors name the host only
  const host = new URL(url).host;
  const res = await f(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error(`${host} ${method}: HTTP ${res.status}`);
  const body = (await res.json()) as { result?: unknown; error?: { message?: string } };
  if (body.error) throw new Error(`${host} ${method}: ${body.error.message ?? "error"}`);
  return body.result;
}

const lower = (s: unknown) => (typeof s === "string" ? s.toLowerCase() : undefined);

/**
 * Checks an anchor record against the chain: the checkpoint is the log's, it is a leaf under the anchored root, and a
 * successful transaction from the pinned address to itself carries exactly that root. Needs no Ethereum library.
 */
export async function checkAnchorRecord(record: AnchorRecord, o: AnchorCheckOptions): Promise<AnchorCheck> {
  const f = o.fetch ?? fetch;
  const address = o.address.toLowerCase();
  const a = record.anchor;
  if (!a || typeof a.txHash !== "string" || typeof a.root !== "string" || !a.proof) return { ok: false, error: "not an anchor record" };
  if (a.chainId !== o.chainId) return { ok: false, error: `anchored on chain ${a.chainId}, expected ${o.chainId}` };
  if (lower(a.address) !== address) return { ok: false, error: `anchored from ${a.address}, the pinned anchor is ${o.address}` };
  const v = dsseVerify(record.checkpoint, o.logKeys);
  if (!v.ok || record.checkpoint.payloadType !== TREEHEAD_TYPE) return { ok: false, error: `checkpoint does not verify against the log's keys: ${v.ok ? "not a tree head" : v.error}` };
  const head = treeHeadOf(v.payload);
  if (!head) return { ok: false, error: "the checkpoint is not a tree head: its size, root, time, or log id is malformed" };
  if (head.treeSize !== record.treeSize || head.rootHash !== record.rootHash || head.log !== record.logId) return { ok: false, error: "the record's size, root, or log id is not the checkpoint's" };
  if (!verifyInclusion(anchorLeaf(record.checkpoint), a.proof, a.root)) return { ok: false, error: "the checkpoint is not under the anchored root" };
  let data: string;
  try {
    data = anchorCalldata(a.root);
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
  if (o.rpcUrls.length === 0) return { ok: false, error: "no JSON-RPC endpoint to check the chain with" };
  let seen: { blockHash: string; blockNumber: number; blockTime: string; finalized: boolean } | undefined;
  let newer = 0;
  for (const url of o.rpcUrls) {
    try {
      const chainId = Number(await rpc(f, url, "eth_chainId", []));
      if (chainId !== o.chainId) return { ok: false, error: `${new URL(url).host} is chain ${chainId}, expected ${o.chainId}` };
      const tx = (await rpc(f, url, "eth_getTransactionByHash", [a.txHash])) as Record<string, unknown> | null;
      if (!tx) return { ok: false, error: `${new URL(url).host} has no transaction ${a.txHash}` };
      if (lower(tx.from) !== address || lower(tx.to) !== address) return { ok: false, error: `transaction ${a.txHash} is not from the anchor to itself` };
      if (lower(tx.input) !== data) return { ok: false, error: `transaction ${a.txHash} does not carry the anchored root` };
      if (tx.blockNumber == null || Number(tx.blockNumber) !== a.blockNumber) return { ok: false, error: `transaction ${a.txHash} is not in block ${a.blockNumber}` };
      // the address's count of mined transactions says, from the chain, whether a later anchor exists
      const sent = Number(await rpc(f, url, "eth_getTransactionCount", [address, "latest"]));
      newer = Math.max(newer, sent - 1 - Number(tx.nonce));
      const receipt = (await rpc(f, url, "eth_getTransactionReceipt", [a.txHash])) as Record<string, unknown> | null;
      if (!receipt || receipt.status !== "0x1") return { ok: false, error: `transaction ${a.txHash} did not succeed` };
      const block = (await rpc(f, url, "eth_getBlockByNumber", [`0x${a.blockNumber.toString(16)}`, false])) as Record<string, unknown> | null;
      if (!block || lower(block.hash) !== lower(receipt.blockHash)) return { ok: false, error: `block ${a.blockNumber} is not the one the transaction is in` };
      const fin = (await rpc(f, url, "eth_getBlockByNumber", ["finalized", false])) as Record<string, unknown> | null;
      const here = { blockHash: String(lower(block.hash)), blockNumber: a.blockNumber, blockTime: new Date(Number(block.timestamp) * 1000).toISOString(), finalized: fin !== null && Number(fin.number) >= a.blockNumber };
      // every endpoint must give the same block and the same time for it, so no single endpoint decides when the anchor was made
      if (seen && (seen.blockHash !== here.blockHash || seen.blockTime !== here.blockTime)) return { ok: false, error: `the endpoints disagree on block ${a.blockNumber}` };
      // finality is only as good as the least-finalized endpoint says
      seen = seen ? { ...here, finalized: seen.finalized && here.finalized } : here;
    } catch (e) {
      return { ok: false, error: e instanceof Error ? e.message : String(e) };
    }
  }
  return { ok: true, blockNumber: seen!.blockNumber, blockTime: seen!.blockTime, finalized: seen!.finalized, newer };
}
