// The witness: a second signer, run by someone who is not the log's operator, that watches a log's published
// checkpoints and countersigns each one only after proving to itself that it extends the last one it signed. A
// verifier who requires the witness's signature on a head is protected against the log showing different histories
// to different people, and against the log's operator rewriting history, because the witness kept the earlier
// head and refuses, loudly, when the new one does not extend it. It is the phase of the hosted log that makes the
// log hold against us. It publishes what it signs as files, to be served from a host of its own.
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { dsseCountersign, dsseVerify, publicKeyFromPem, type Envelope, type KeyPair, type PublicKeyRef } from "./crypto.ts";
import { takeLock } from "./lock.ts";
import { verifyConsistency } from "./log.ts";
import { isSizeAndRoot, TREEHEAD_TYPE, treeHeadOf } from "./receipt.ts";
import { fetchLogKeys, type KeyDocument } from "./signer.ts";

export interface WitnessOptions {
  /** the log's API base, e.g. https://log.example.com/; the key document and consistency proofs come from here */
  logUrl: string;
  /**
   * the log's public keys: a head verifies only under one of them, and the key document is not read. Without them,
   * the first head signed for a log pins the keyids of the key document in that log's state, and later heads verify
   * only under those keys, which the key document must still list.
   */
  logKeys?: PublicKeyRef[];
  /** where the log publishes checkpoints, e.g. https://checkpoints.example.com/ */
  checkpointsUrl: string;
  /** which logs to watch: "default" for the root paths, else tenant names */
  tenants: string[];
  key: KeyPair;
  /** where countersigned checkpoints, alarms, the witness's own key document, and its state go */
  outDir: string;
  fetch?: typeof fetch;
  warn?: (message: string) => void;
}

export interface WitnessedCheckpoint {
  tenant: string;
  logId: string | undefined;
  treeSize: number;
  rootHash: string;
  /** the log's checkpoint envelope with the witness's signature added */
  envelope: Envelope;
  witness: { keyid: string; at: string };
}

export type WitnessOutcome =
  | { tenant: string; outcome: "countersigned"; treeSize: number }
  | { tenant: string; outcome: "unchanged"; treeSize: number }
  | { tenant: string; outcome: "refused"; reason: string }
  | { tenant: string; outcome: "unavailable"; reason: string };

interface State {
  treeSize: number;
  rootHash: string;
  logId: string | undefined;
  /** the log's keys that heads of this log verify under; absent in a state written before keys were pinned */
  logKeyids?: string[];
}

const slash = (u: string) => (u.endsWith("/") ? u : `${u}/`);
/** A lock whose owner is on another host is a leftover after this time: a run under the lock waits for one proof at most. */
const LOCK_STALE_MS = 120_000;

/**
 * The folder of a log under the directory of the witness, the anchor, or the checkpoints host. Each character that is
 * not a letter, a digit, `_`, `.`, or `-` becomes `_`. The empty name, `.`, and `..` name the directory itself or the
 * one above it, so they are refused.
 */
export function tenantFolder(tenant: string): string {
  const name = tenant.replace(/[^A-Za-z0-9_.-]/g, "_");
  if (name === "" || name === "." || name === "..") throw new Error(`"${tenant}" is not the name of a log`);
  return name;
}

/**
 * Replaces a file by a whole copy that is on the disk before the name points at it, and then synchronizes the
 * directory. The name of the temporary copy holds the process id, so two processes never write one temporary file.
 */
export function replaceFile(file: string, text: string): void {
  const sync = (path: string, flags: string, write: (fd: number) => void = () => {}) => {
    const fd = openSync(path, flags);
    try {
      write(fd);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  };
  const tmp = `${file}.${process.pid}.tmp`;
  sync(tmp, "w", (fd) => writeFileSync(fd, text));
  renameSync(tmp, file);
  sync(dirname(file), "r");
}

/** The size and the root in a file that the witness wrote, or null when the file does not exist. Any other file stops the run. */
function headIn(file: string): State | null {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new Error(`${file} cannot be read: ${e instanceof Error ? e.message : String(e)}`);
  }
  let h: State | null = null;
  try {
    h = JSON.parse(text) as State | null;
  } catch {
    /* not JSON: refused below */
  }
  const ids = h?.logKeyids;
  if (!h || typeof h !== "object" || !isSizeAndRoot(h.treeSize, h.rootHash) || (h.logId !== undefined && typeof h.logId !== "string") || (ids !== undefined && !(Array.isArray(ids) && ids.length > 0 && ids.every((k) => typeof k === "string")))) throw new Error(`${file} does not hold a head; nothing is signed until it is restored`);
  return h;
}

export class Witness {
  private readonly o: WitnessOptions;
  private readonly f: typeof fetch;
  private readonly warn: (m: string) => void;
  private timer: ReturnType<typeof setInterval> | null = null;
  private running: Promise<WitnessOutcome[]> | null = null;
  constructor(opts: WitnessOptions) {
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
    for (const tenant of opts.tenants) tenantFolder(tenant);
    mkdirSync(join(opts.outDir, ".well-known"), { recursive: true });
    // The witness's own key document, for verifiers to pin the way they pin the log's.
    const doc: KeyDocument = { keys: [{ keyid: opts.key.keyid, alg: "ed25519", publicKeyPem: opts.key.publicKey.export({ type: "spki", format: "pem" }) as string, validFrom: new Date().toISOString() }] };
    writeFileSync(join(opts.outDir, ".well-known", "agent-custody-witness.json"), JSON.stringify(doc, null, 2));
  }

  get keyid(): string {
    return this.o.key.keyid;
  }

  private folder(tenant: string): string {
    const d = join(this.o.outDir, tenantFolder(tenant));
    mkdirSync(d, { recursive: true });
    return d;
  }

  /**
   * The last head signed, or null when this witness has signed none. Only a state file that does not exist means
   * "none", and only while the witness has published nothing. The state is written before each publication, so it is
   * never behind `latest.json`. A state that cannot be read, that is absent beside a published head, or that is behind
   * or beside the published head, stops the run for that log. A witness that went on from an older head, or from
   * nothing, would sign a history that the head it published is not part of.
   */
  private state(tenant: string): { prev: State | null; published: number | null } {
    const dir = this.folder(tenant);
    const prev = headIn(join(dir, "state.json"));
    const latest = headIn(join(dir, "latest.json"));
    if (latest && (!prev || prev.treeSize < latest.treeSize || (prev.treeSize === latest.treeSize && prev.rootHash !== latest.rootHash))) {
      throw new Error(`${join(dir, "state.json")} ${prev ? `holds size ${prev.treeSize}` : "is absent"}, and the witness published size ${latest.treeSize} in latest.json; nothing is signed until state.json holds the last head signed for ${tenant}`);
    }
    return { prev, published: latest ? latest.treeSize : null };
  }

  private async latest(tenant: string): Promise<{ envelope: Envelope } | null> {
    const res = await this.f(new URL(`${tenantFolder(tenant)}/latest.json`, slash(this.o.checkpointsUrl)), { signal: AbortSignal.timeout(10_000) });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`checkpoint for ${tenant}: ${res.status}`);
    return (await res.json()) as { envelope: Envelope };
  }

  private async proof(tenant: string, oldSize: number, newSize: number): Promise<string[]> {
    const path = tenant === "default" ? `consistency?old=${oldSize}&new=${newSize}` : `t/${tenant}/consistency?old=${oldSize}&new=${newSize}`;
    const res = await this.f(new URL(path, slash(this.o.logUrl)), { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`consistency proof for ${tenant}: ${res.status}`);
    return ((await res.json()) as { hashes: string[] }).hashes;
  }

  /**
   * One pass over every watched log. Never throws; every outcome is returned and the bad ones are also on disk. Calls
   * that overlap on this object share one pass. Across objects and processes that write one directory, a lock file in
   * each log's folder lets one run at a time read the state and sign: the other run gets `unavailable` for that log.
   */
  runOnce(): Promise<WitnessOutcome[]> {
    this.running ??= this.pass().finally(() => {
      this.running = null;
    });
    return this.running;
  }

  private async pass(): Promise<WitnessOutcome[]> {
    const out: WitnessOutcome[] = [];
    let keys: PublicKeyRef[];
    try {
      // each listed key must be the key its keyid names, as for every other reader of the log's key document
      keys = this.o.logKeys?.length ? this.o.logKeys : (await fetchLogKeys(slash(this.o.logUrl), this.f)).keys;
    } catch (e) {
      const reason = e instanceof Error ? e.message : String(e);
      this.warn(`agent-custody witness: ${reason}`);
      return this.o.tenants.map((tenant) => ({ tenant, outcome: "unavailable", reason }));
    }
    for (const tenant of this.o.tenants) {
      try {
        out.push(await this.witnessOne(tenant, keys));
      } catch (e) {
        const reason = e instanceof Error ? e.message : String(e);
        this.warn(`agent-custody witness: ${tenant}: ${reason}`);
        out.push({ tenant, outcome: "unavailable", reason });
      }
    }
    return out;
  }

  private async witnessOne(tenant: string, keys: PublicKeyRef[]): Promise<WitnessOutcome> {
    const cp = await this.latest(tenant);
    if (!cp) return { tenant, outcome: "unavailable", reason: "no checkpoint published yet" };
    const dir = this.folder(tenant);
    // From the read of the state to the last file, one run at a time. Two runs that each read the state and then each
    // signed could sign two roots at one size.
    const release = takeLock(join(dir, ".state.lock"), LOCK_STALE_MS);
    if (!release) throw new Error(`another witness run holds ${join(dir, ".state.lock")}; this run signs nothing for ${tenant}`);
    try {
      return await this.sign(tenant, dir, keys, cp.envelope);
    } finally {
      release();
    }
  }

  private async sign(tenant: string, dir: string, keys: PublicKeyRef[], checkpoint: Envelope): Promise<WitnessOutcome> {
    const { prev, published } = this.state(tenant);
    // Configured keys replace the pin. Otherwise the key document must still list every pinned key, and a key that it
    // lists beside them signs nothing that this witness accepts: a new log key needs the operator (--log-key).
    const pin = this.o.logKeys?.length ? undefined : prev?.logKeyids;
    const missing = pin?.filter((id) => !keys.some((k) => k.keyid === id)) ?? [];
    if (missing.length) return this.refuse(tenant, `the log's key document does not list the pinned key(s) ${missing.map((id) => id.slice(0, 12)).join(", ")}; nothing is signed until the operator pins the log's keys again (--log-key)`, checkpoint);
    const trusted = pin ? keys.filter((k) => pin.includes(k.keyid)) : keys;
    const logKeyids = trusted.map((k) => k.keyid).sort();
    const v = dsseVerify(checkpoint, trusted);
    if (!v.ok || checkpoint.payloadType !== TREEHEAD_TYPE) return this.refuse(tenant, `checkpoint does not verify against the log's pinned keys: ${v.ok ? "not a tree head" : v.error}`, checkpoint);
    const head = treeHeadOf(v.payload);
    if (!head) return this.refuse(tenant, "the log signed a checkpoint that is not a tree head: its size, root, time, or log id is malformed", checkpoint);
    if (prev) {
      if (prev.logId !== head.log) return this.refuse(tenant, `checkpoint names log ${head.log ?? "none"}, the last one signed named ${prev.logId ?? "none"}`, checkpoint);
      if (head.treeSize < prev.treeSize) return this.refuse(tenant, `checkpoint at size ${head.treeSize} is smaller than the last one signed at ${prev.treeSize}`, checkpoint);
      if (head.treeSize === prev.treeSize) {
        if (head.rootHash !== prev.rootHash) return this.refuse(tenant, `a different root at the same size ${head.treeSize}: the log shows two histories`, checkpoint);
        // A stop between the state and the files leaves this head signed and not published. It is published now.
        if (published === head.treeSize) {
          // a state from before the pin, or keys that the operator configured, pins the keys this head verified under
          if (String(prev.logKeyids) !== String(logKeyids)) replaceFile(join(dir, "state.json"), JSON.stringify({ ...prev, logKeyids } satisfies State));
          return { tenant, outcome: "unchanged", treeSize: head.treeSize };
        }
      } else {
        const proof = await this.proof(tenant, prev.treeSize, head.treeSize);
        if (!verifyConsistency(prev.treeSize, prev.rootHash, head.treeSize, head.rootHash, proof)) return this.refuse(tenant, `the log at ${head.treeSize} does not extend the head signed at ${prev.treeSize}: history was rewritten`, checkpoint);
      }
    }
    // a file of this size with another root is a head that this witness signed before: the state does not know of it
    const before = headIn(join(dir, `${head.treeSize}.json`));
    if (before && before.rootHash !== head.rootHash) return this.refuse(tenant, `a different root at size ${head.treeSize} than the one this witness published: the log shows two histories`, checkpoint);
    const envelope = dsseCountersign(checkpoint, this.o.key);
    const at = new Date().toISOString();
    const record: WitnessedCheckpoint = { tenant, logId: head.log, treeSize: head.treeSize, rootHash: head.rootHash, envelope, witness: { keyid: this.o.key.keyid, at } };
    const text = JSON.stringify(record, null, 2);
    // The state goes first, and is on the disk before a signature is published. A witness that published first and
    // then stopped would start again from the older head, and could sign a second history at this size.
    replaceFile(join(dir, "state.json"), JSON.stringify({ treeSize: head.treeSize, rootHash: head.rootHash, logId: head.log, logKeyids } satisfies State));
    replaceFile(join(dir, `${head.treeSize}.json`), text);
    // written last: while it is not at this size, the next run publishes this head again
    replaceFile(join(dir, "latest.json"), text);
    return { tenant, outcome: "countersigned", treeSize: head.treeSize };
  }

  /** A refusal is written where the countersignatures would have gone, so whoever reads the witness's host sees it. */
  private refuse(tenant: string, reason: string, envelope: Envelope): WitnessOutcome {
    const dir = this.folder(tenant);
    const at = new Date().toISOString();
    // one file per alarm, never overwritten: two refusals in the same millisecond get distinct names
    const stamp = at.replace(/[:.]/g, "-");
    let file = join(dir, `ALARM-${stamp}.json`);
    for (let n = 2; existsSync(file); n++) file = join(dir, `ALARM-${stamp}-${n}.json`);
    replaceFile(file, JSON.stringify({ tenant, at, reason, checkpoint: envelope }, null, 2));
    replaceFile(join(dir, "ALARM.json"), JSON.stringify({ tenant, at, reason }, null, 2));
    this.warn(`agent-custody witness: REFUSED ${tenant}: ${reason}`);
    return { tenant, outcome: "refused", reason };
  }

  start(everyMs = 300_000): void {
    if (this.timer) return;
    // a run that is still going when the next one is due is shared, not started again, and no run rejects unhandled
    const run = () => void this.runOnce().catch((e: unknown) => this.warn(`agent-custody witness: ${e instanceof Error ? e.message : String(e)}`));
    this.timer = setInterval(run, everyMs);
    this.timer.unref?.();
    run();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }
}

/** For verifiers: the witness's published keys, fetched from its host and pinned by keyid. */
export async function fetchWitnessKeys(witnessUrl: string, f: typeof fetch = fetch): Promise<PublicKeyRef[]> {
  const res = await f(new URL("/.well-known/agent-custody-witness.json", witnessUrl), { signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error(`witness ${witnessUrl} serves no key document: ${res.status}`);
  const doc = (await res.json()) as KeyDocument;
  if (!Array.isArray(doc.keys) || doc.keys.length === 0) throw new Error(`witness ${witnessUrl} lists no keys`);
  return doc.keys.map((k) => {
    const ref = publicKeyFromPem(k.publicKeyPem);
    if (ref.keyid !== k.keyid) throw new Error(`witness ${witnessUrl} lists key ${String(k.keyid).slice(0, 12)} whose pem has keyid ${ref.keyid.slice(0, 12)}`);
    return ref;
  });
}
