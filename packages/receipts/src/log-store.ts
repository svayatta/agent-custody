// Where a log server keeps its logs. The file backend is the reference server as it was: one JSONL file per log,
// read into memory. The Postgres backend is a log run for other people: leaves in one table keyed by tenant, the
// hashes of their complete subtrees in another, one writer per tenant at a time by an advisory lock, tenants and
// their tokens in tables of their own, and rate limits per token. No instance keeps a tenant's tree in memory: an
// append is answered from what its own transaction read and wrote under the lock, and a root or a proof from the
// rows it is made of, so a second instance, or a second process such as `log-admin import`, is safe.
import { sha256Hex } from "./crypto.ts";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { leafHash, logLocked, MerkleLog, SubtreeCache, type InclusionProof } from "./log.ts";

export interface AppendResult extends InclusionProof {
  rootHash: string;
}

/** A tree head as a log keeps it: the size and the root, with no signature. */
export interface LogHead {
  treeSize: number;
  rootHash: string;
}

/** One log, as the server sees it: everything a Merkle log answers, asynchronously, so a database can stand behind it. */
export interface LogBackend {
  size(): Promise<number>;
  append(leaf: string): Promise<AppendResult>;
  appendHash(leafHashHex: string): Promise<AppendResult>;
  root(size?: number): Promise<string>;
  consistencyProof(oldSize: number, newSize?: number): Promise<string[]>;
  /** leaf hashes from (inclusive) to (exclusive), hex */
  leafHashes(from: number, to: number): Promise<string[]>;
  /**
   * The largest head recorded as signed for this log, or null when none is. The record is kept with the log, so it
   * outlives the process, and every process that serves the log reads the same one.
   */
  lastSigned(): Promise<LogHead | null>;
  /**
   * Records a head that is about to be signed. A head that is not larger than the recorded one changes nothing, and
   * of two processes that record at once the larger head stays.
   */
  recordSigned(head: LogHead): Promise<void>;
}

/** The record of the last signed head of the log in `file`, or null when there is no record. */
function readSignedHead(file: string): LogHead | null {
  const record = `${file}.signed-head`;
  let text: string;
  try {
    text = readFileSync(record, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw e;
  }
  let head: Partial<LogHead> | null = null;
  try {
    head = JSON.parse(text) as Partial<LogHead> | null;
  } catch {
    // not JSON: the error below names the file
  }
  if (!head || typeof head.treeSize !== "number" || !Number.isSafeInteger(head.treeSize) || head.treeSize < 1 || typeof head.rootHash !== "string" || !/^[0-9a-f]{64}$/.test(head.rootHash)) throw new Error(`${record} does not hold a tree size and a root hash, so the last signed head of this log is not known`);
  return { treeSize: head.treeSize, rootHash: head.rootHash };
}

/** The JSONL file log behind the asynchronous interface. The last signed head is in `<file>.signed-head`. */
export function fileBackend(file: string): LogBackend {
  const log = new MerkleLog(file);
  return {
    async size() {
      return log.size;
    },
    async append(leaf) {
      return log.append(leaf);
    },
    async appendHash(hex) {
      return log.appendHash(hex);
    },
    async root(size) {
      return log.root(size);
    },
    async leafHashes(from, to) {
      return log.leafHashes(from, to);
    },
    async consistencyProof(oldSize, newSize) {
      return log.consistencyProof(oldSize, newSize);
    },
    async lastSigned() {
      return readSignedHead(file);
    },
    async recordSigned(head) {
      // under the log's lock, so that of two processes that record at once the larger head stays
      logLocked(file, () => {
        const last = readSignedHead(file);
        if (last && last.treeSize >= head.treeSize) return;
        // a whole file under the name, or the file that was there
        const record = `${file}.signed-head`;
        writeFileSync(`${record}.tmp`, JSON.stringify({ treeSize: head.treeSize, rootHash: head.rootHash }));
        renameSync(`${record}.tmp`, record);
      });
    },
  };
}

/**
 * What the Postgres backend needs from a client: the query method of a `pg` Pool and of PGlite, and, for a pool,
 * `connect` so a transaction runs on one connection. A store never closes a client it was given.
 */
export interface PostgresLike {
  query(text: string, values?: unknown[]): Promise<{ rows: unknown[] }>;
  connect?(): Promise<{ query(text: string, values?: unknown[]): Promise<{ rows: unknown[] }>; release(): void }>;
}

const ident = (s: string, what: string) => {
  if (!/^[a-z_][a-z0-9_]*$/.test(s)) throw new Error(`${what} must be a plain lowercase identifier; got "${s}"`);
  return s;
};

export interface PostgresLogOptions {
  /** table name prefix; default "log_", giving log_leaves, log_tenants, log_tokens */
  prefix?: string;
}

/**
 * A client without `connect` is one connection (PGlite, a single pg Client), so its transactions must not interleave:
 * they are queued per client. A pool hands out a connection per transaction and the advisory lock does the rest.
 */
const queues = new WeakMap<PostgresLike, Promise<unknown>>();
function queued<T>(client: PostgresLike, fn: () => Promise<T>): Promise<T> {
  const prev = queues.get(client) ?? Promise.resolve();
  const next = prev.then(fn, fn);
  queues.set(client, next.catch(() => {}));
  return next;
}

/** Runs `fn` inside one transaction on one connection, whichever kind of client this is. */
export async function transaction<T>(client: PostgresLike, fn: (q: PostgresLike["query"]) => Promise<T>): Promise<T> {
  if (!client.connect) return queued(client, () => singleConnectionTransaction(client, fn));
  {
    const c = await client.connect();
    try {
      await c.query("BEGIN");
      const out = await fn((t, v) => c.query(t, v));
      await c.query("COMMIT");
      return out;
    } catch (e) {
      await c.query("ROLLBACK").catch(() => {});
      throw e;
    } finally {
      c.release();
    }
  }
}

async function singleConnectionTransaction<T>(client: PostgresLike, fn: (q: PostgresLike["query"]) => Promise<T>): Promise<T> {
  await client.query("BEGIN");
  try {
    const out = await fn((t, v) => client.query(t, v));
    await client.query("COMMIT");
    return out;
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    throw e;
  }
}

type Query = PostgresLike["query"];
type Range = [lo: number, hi: number];
const keyOf = ([lo, hi]: Range) => `${lo}:${hi}`;
const bytes = (v: Uint8Array | Buffer | string): Buffer => (typeof v === "string" ? Buffer.from(v.replace(/^\\x/, ""), "hex") : Buffer.from(v));
const PLACEHOLDER = Buffer.alloc(32);
/** How many leaves `fill` reads at a time. */
const FILL_PAGE = 4096;

/** The perfect subtrees a computation over the tree reads, without computing anything. */
function plan(compute: (tree: SubtreeCache) => unknown): Range[] {
  const asked = new Map<string, Range>();
  compute(new SubtreeCache([], (lo, hi) => (asked.set(keyOf([lo, hi]), [lo, hi]), PLACEHOLDER)));
  return [...asked.values()];
}

/** The subtrees of two or more leaves that the leaf at `index` completes, smallest first. */
function completedBy(index: number): Range[] {
  const out: Range[] = [];
  for (let size = 2; (index + 1) % size === 0; size *= 2) out.push([index + 1 - size, index + 1]);
  return out;
}

/**
 * One tenant's log in Postgres. Leaves are hashes only; the table never holds a receipt. No process keeps the tree:
 * the hash of every complete subtree is a row of the nodes table, written in the transaction that appends the leaf
 * which completes it, and a root or a proof reads the few rows it is made of.
 */
export class PostgresLog implements LogBackend {
  readonly tenant: string;
  private readonly client: PostgresLike;
  private readonly leaves: string;
  private readonly nodes: string;
  private readonly signed: string;
  private ready: Promise<void> | null = null;
  private chain: Promise<unknown> = Promise.resolve();

  constructor(client: PostgresLike, tenant: string, opts: PostgresLogOptions = {}) {
    this.client = client;
    this.tenant = tenant;
    const prefix = ident(opts.prefix ?? "log_", "prefix");
    this.leaves = `${prefix}leaves`;
    this.nodes = `${prefix}nodes`;
    this.signed = `${prefix}signed_heads`;
  }

  static async ensureSchema(client: PostgresLike, prefix = "log_"): Promise<void> {
    const p = ident(prefix, "prefix");
    await client.query(`CREATE TABLE IF NOT EXISTS ${p}leaves (tenant_id TEXT NOT NULL, seq BIGINT NOT NULL, leaf_hash BYTEA NOT NULL, appended_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (tenant_id, seq))`);
    // node (level, idx) is the hash of the leaves from idx * 2^level up to (idx + 1) * 2^level; level 0 is the leaves table
    await client.query(`CREATE TABLE IF NOT EXISTS ${p}nodes (tenant_id TEXT NOT NULL, level SMALLINT NOT NULL, idx BIGINT NOT NULL, hash BYTEA NOT NULL, PRIMARY KEY (tenant_id, level, idx))`);
    // the largest head recorded as signed for each log: what the server proves a new head against before it signs
    await client.query(`CREATE TABLE IF NOT EXISTS ${p}signed_heads (tenant_id TEXT PRIMARY KEY, tree_size BIGINT NOT NULL, root_hash BYTEA NOT NULL, recorded_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
  }

  /** Statements outside a transaction. On a single connection they wait their turn, so none runs inside an append's transaction. */
  private run<T>(fn: (q: Query) => Promise<T>): Promise<T> {
    const direct = () => fn((t, v) => this.client.query(t, v));
    return this.client.connect ? direct() : queued(this.client, direct);
  }

  private init(): Promise<void> {
    if (!this.ready) this.ready = this.run(() => PostgresLog.ensureSchema(this.client, this.leaves.slice(0, -"leaves".length)));
    return this.ready;
  }

  private async count(q: Query): Promise<number> {
    return Number(((await q(`SELECT COALESCE(MAX(seq) + 1, 0) AS n FROM ${this.leaves} WHERE tenant_id = $1`, [this.tenant])).rows[0] as { n: string | number }).n);
  }

  /** The stored hashes of these perfect subtrees: a single leaf from the leaves table, anything larger from the nodes table. */
  private async stored(q: Query, ranges: Range[]): Promise<Map<string, Buffer>> {
    const out = new Map<string, Buffer>();
    const leaves = ranges.filter(([lo, hi]) => hi - lo === 1).map(([lo]) => lo);
    const nodes = ranges.filter(([lo, hi]) => hi - lo > 1).map(([lo, hi]) => [Math.log2(hi - lo), lo / (hi - lo)]);
    if (leaves.length) {
      const rows = (await q(`SELECT seq, leaf_hash FROM ${this.leaves} WHERE tenant_id = $1 AND seq IN (SELECT value::bigint FROM jsonb_array_elements_text($2::jsonb))`, [this.tenant, JSON.stringify(leaves)])).rows as { seq: string | number; leaf_hash: Uint8Array | Buffer | string }[];
      for (const r of rows) out.set(keyOf([Number(r.seq), Number(r.seq) + 1]), bytes(r.leaf_hash));
    }
    if (nodes.length) {
      const rows = (await q(`SELECT level, idx, hash FROM ${this.nodes} WHERE tenant_id = $1 AND (level, idx) IN (SELECT (value->>0)::int, (value->>1)::bigint FROM jsonb_array_elements($2::jsonb))`, [this.tenant, JSON.stringify(nodes)])).rows as { level: string | number; idx: string | number; hash: Uint8Array | Buffer | string }[];
      for (const r of rows) {
        const size = 2 ** Number(r.level);
        out.set(keyOf([Number(r.idx) * size, (Number(r.idx) + 1) * size]), bytes(r.hash));
      }
    }
    return out;
  }

  private async storeNodes(q: Query, created: { range: Range; hash: Buffer }[]): Promise<void> {
    if (!created.length) return;
    const rows = created.map(({ range: [lo, hi], hash }) => [Math.log2(hi - lo), lo / (hi - lo), hash.toString("hex")]);
    await q(`INSERT INTO ${this.nodes} (tenant_id, level, idx, hash) SELECT $1, (value->>0)::int, (value->>1)::bigint, decode(value->>2, 'hex') FROM jsonb_array_elements($2::jsonb) ON CONFLICT DO NOTHING`, [this.tenant, JSON.stringify(rows)]);
  }

  /**
   * Stores the subtrees of leaves that have none: a log written by a release that kept the tree in memory, or leaves
   * such a release appended beside this one. Each page of leaves is a transaction of its own under the tenant's lock,
   * so a fill that stops keeps the pages it stored, and no transaction is as long as the log. True when it stored a page.
   */
  private async fill(): Promise<boolean> {
    let stored = false;
    for (;;) {
      const more = await transaction(this.client, async (q) => {
        await q("SELECT pg_advisory_xact_lock(hashtext($1))", [this.tenant]);
        const size = await this.count(q);
        // nodes are written in leaf order, so the pairs of leaves that have their node are the first ones
        const pairs = Number(((await q(`SELECT COALESCE(MAX(idx) + 1, 0) AS n FROM ${this.nodes} WHERE tenant_id = $1 AND level = 1`, [this.tenant])).rows[0] as { n: string | number }).n);
        const at = 2 * pairs;
        // a last leaf with no pair completes no subtree
        if (at + 1 >= size) return false;
        const want = Math.min(FILL_PAGE, size - at);
        const rows = (await q(`SELECT leaf_hash FROM ${this.leaves} WHERE tenant_id = $1 AND seq >= $2 AND seq < $3 ORDER BY seq`, [this.tenant, at, at + want])).rows as { leaf_hash: Uint8Array | Buffer | string }[];
        if (rows.length !== want) throw new Error(`log ${this.tenant}: no leaf at ${at + rows.length}, below the size ${size}`);
        // what the page builds on: the subtrees along the right edge of the leaves before it
        const have = await this.stored(q, plan((t) => t.mth(0, at)));
        rows.forEach((r, i) => have.set(keyOf([at + i, at + i + 1]), bytes(r.leaf_hash)));
        const tree = new SubtreeCache([], (lo, hi) => have.get(keyOf([lo, hi])));
        const created: { range: Range; hash: Buffer }[] = [];
        for (let i = at; i < at + rows.length; i++) for (const range of completedBy(i)) created.push({ range, hash: tree.mth(...range) });
        await this.storeNodes(q, created);
        return true;
      });
      if (!more) return stored;
      stored = true;
    }
  }

  /** Runs a computation over the tree from the stored subtrees it reads. */
  private async read<T>(compute: (tree: SubtreeCache) => T): Promise<T> {
    const ranges = plan(compute);
    const missing = (have: Map<string, Buffer>) => ranges.find((r) => !have.has(keyOf(r)));
    let have = await this.run((q) => this.stored(q, ranges));
    if (missing(have)) {
      await this.fill();
      have = await this.run((q) => this.stored(q, ranges));
    }
    const absent = missing(have);
    if (absent) throw new Error(`log ${this.tenant}: the subtree of leaves ${absent[0]} to ${absent[1]} is not stored`);
    const known = have;
    return compute(new SubtreeCache([], (lo, hi) => known.get(keyOf([lo, hi]))));
  }

  async size(): Promise<number> {
    await this.init();
    return this.run((q) => this.count(q));
  }

  private commit(hash: Buffer): Promise<AppendResult> {
    const run = async (): Promise<AppendResult> => {
      await this.init();
      // a fill that stored nothing is not why a second try would find the subtrees
      let filled = true;
      for (;;) {
        // One writer per tenant: the advisory lock serialises appends across instances. Everything the answer is made of
        // is read and written under the lock, so it describes the tree this transaction commits and no other.
        const tried = await transaction(this.client, async (q): Promise<AppendResult | { absent: Range }> => {
          await q("SELECT pg_advisory_xact_lock(hashtext($1))", [this.tenant]);
          const n = await this.count(q);
          const edge = plan((t) => t.mth(0, n));
          const have = await this.stored(q, edge);
          // leaves without their subtrees: `fill` stores them in transactions of its own, and then the append runs again
          const absent = edge.find((r) => !have.has(keyOf(r)));
          if (absent) return { absent };
          await q(`INSERT INTO ${this.leaves} (tenant_id, seq, leaf_hash) VALUES ($1, $2, $3)`, [this.tenant, n, hash]);
          have.set(keyOf([n, n + 1]), hash);
          const tree = new SubtreeCache([], (lo, hi) => have.get(keyOf([lo, hi])));
          await this.storeNodes(q, completedBy(n).map((range) => ({ range, hash: tree.mth(...range) })));
          return { leafIndex: n, treeSize: n + 1, hashes: tree.path(n, 0, n + 1).map((b) => b.toString("hex")), rootHash: tree.mth(0, n + 1).toString("hex") };
        });
        if (!("absent" in tried)) return tried;
        if (!filled) throw new Error(`log ${this.tenant}: the subtree of leaves ${tried.absent[0]} to ${tried.absent[1]} is not stored; the leaf was not appended`);
        filled = await this.fill();
      }
    };
    // appends of one process take turns, so they wait in memory and not on connections of the pool
    const next = this.chain.then(run, run);
    this.chain = next.catch(() => {});
    return next;
  }

  async append(leaf: string): Promise<AppendResult> {
    return this.commit(leafHash(leaf));
  }

  async appendHash(leafHashHex: string): Promise<AppendResult> {
    if (!/^[0-9a-f]{64}$/.test(leafHashHex)) throw new Error("leafHash must be 64 lowercase hex characters");
    return this.commit(Buffer.from(leafHashHex, "hex"));
  }

  async leafHashes(from: number, to: number): Promise<string[]> {
    await this.init();
    const rows = (await this.run((q) => q(`SELECT leaf_hash FROM ${this.leaves} WHERE tenant_id = $1 AND seq >= $2 AND seq < $3 ORDER BY seq`, [this.tenant, Math.max(0, from), Math.min(to, Number.MAX_SAFE_INTEGER)]))).rows as { leaf_hash: Uint8Array | Buffer | string }[];
    return rows.map((r) => bytes(r.leaf_hash).toString("hex"));
  }

  async root(size?: number): Promise<string> {
    const current = await this.size();
    const n = size ?? current;
    if (!Number.isInteger(n) || n < 0 || n > current) throw new Error("size out of range");
    return (await this.read((t) => t.mth(0, n))).toString("hex");
  }

  async consistencyProof(oldSize: number, newSize?: number): Promise<string[]> {
    const current = await this.size();
    const n = newSize ?? current;
    if (!Number.isInteger(oldSize) || !Number.isInteger(n) || oldSize < 0 || oldSize > n || n > current) throw new Error("sizes out of range");
    if (oldSize === 0 || oldSize === n) return [];
    return (await this.read((t) => t.subproof(oldSize, 0, n, true))).map((b) => b.toString("hex"));
  }

  async lastSigned(): Promise<LogHead | null> {
    await this.init();
    const row = (await this.run((q) => q(`SELECT tree_size, root_hash FROM ${this.signed} WHERE tenant_id = $1`, [this.tenant]))).rows[0] as { tree_size: string | number; root_hash: Uint8Array | Buffer | string } | undefined;
    return row ? { treeSize: Number(row.tree_size), rootHash: bytes(row.root_hash).toString("hex") } : null;
  }

  async recordSigned(head: LogHead): Promise<void> {
    await this.init();
    // one statement, so two processes that record at once leave the larger head
    await this.run((q) => q(`INSERT INTO ${this.signed} AS s (tenant_id, tree_size, root_hash) VALUES ($1, $2, decode($3, 'hex')) ON CONFLICT (tenant_id) DO UPDATE SET tree_size = EXCLUDED.tree_size, root_hash = EXCLUDED.root_hash, recorded_at = now() WHERE s.tree_size < EXCLUDED.tree_size`, [this.tenant, head.treeSize, head.rootHash]));
  }
}

/** A tenant's plan decides its monthly append quota; enterprise has none. The names are what the pricing page sells. */
export type Plan = "free" | "team" | "enterprise";
export const PLANS: readonly Plan[] = ["free", "team", "enterprise"];
export const PLAN_QUOTAS: Readonly<Record<Plan, number | null>> = { free: 10_000, team: 1_000_000, enterprise: null };

export interface Tenant {
  id: string;
  logId: string;
  plan: Plan;
  createdAt: string;
  disabledAt: string | null;
}

export interface QuotaState {
  plan: Plan;
  /** appends so far this calendar month, UTC */
  used: number;
  /** the plan's monthly allowance, or null for none */
  quota: number | null;
}

export interface TokenRecord {
  tenantId: string;
  label: string;
  /** hex sha256 of the token; the token itself is shown once, at creation */
  tokenHash: string;
  createdAt: string;
  revokedAt: string | null;
  /** the last append with this token, to within a minute; null when never used since the column came */
  lastUsedAt: string | null;
}

const sha256hex = (s: string) => createHash("sha256").update(s).digest("hex");

export const AUDIT_ACTIONS = ["tenant.add", "tenant.disable", "tenant.enable", "tenant.plan", "token.add", "token.revoke", "policy.add", "policy.remove", "sso.set", "sso.remove", "user.mfa-reset", "user.mfa-on", "user.mfa-off", "user.mfa-recovery", "member.invite", "member.uninvite", "member.join", "member.role", "member.remove", "agent.register", "agent.update", "agent.revoke", "operator.add", "operator.revoke", "admin.denied"] as const;

/** One administrative action: who did what to which tenant, when. Written by every mutation and never deleted. */
export interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  action: (typeof AUDIT_ACTIONS)[number];
  tenantId: string | null;
  detail: Record<string, unknown>;
}

/** An operator: a named person who runs the log, with a token of their own for the admin surface. */
export interface OperatorRecord {
  name: string;
  /** hex sha256 of the token; the token itself is shown once, at creation */
  tokenHash: string;
  createdAt: string;
  revokedAt: string | null;
}

/** A policy version a tenant published: a name for the digest that receipts carry. Never read by the gateway. */
export interface PolicyRecord { id: string; tenantId: string; name: string; digest: string; bytes: number; createdAt: string; createdBy: string }

/** A tenant that the database does not have. `disableTenant` and `enableTenant` throw it: they ask the database in the statement that changes the row, not the cache of `tenant`. */
export class UnknownTenant extends Error {}

/** Tenants and their tokens, in Postgres. Tokens are stored hashed; a lookup hashes what the caller presented. */
export class PostgresTenancy {
  private readonly client: PostgresLike;
  private readonly prefix: string;
  private readonly logs = new Map<string, PostgresLog>();
  private readonly tenantCache = new Map<string, { at: number; tenant: Tenant }>();
  private readonly tokenCache = new Map<string, number>();
  private readonly tokenUseNoted = new Map<string, number>();
  private readonly quotaCache = new Map<string, { at: number; used: number }>();
  private readonly quotas: Readonly<Record<Plan, number | null>>;
  private ready: Promise<void> | null = null;

  constructor(client: PostgresLike, opts: PostgresLogOptions & { quotas?: Partial<Record<Plan, number | null>> } = {}) {
    this.client = client;
    this.prefix = ident(opts.prefix ?? "log_", "prefix");
    this.quotas = { ...PLAN_QUOTAS, ...(opts.quotas ?? {}) };
  }

  private init(): Promise<void> {
    if (!this.ready) {
      const p = this.prefix;
      this.ready = (async () => {
        await PostgresLog.ensureSchema(this.client, p);
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}tenants (id TEXT PRIMARY KEY, log_id TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), disabled_at TIMESTAMPTZ)`);
        await this.client.query(`ALTER TABLE ${p}tenants ADD COLUMN IF NOT EXISTS plan TEXT NOT NULL DEFAULT 'free'`);
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}tokens (token_hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES ${p}tenants(id), label TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), revoked_at TIMESTAMPTZ)`);
        await this.client.query(`ALTER TABLE ${p}tokens ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ`);
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}audit (id BIGSERIAL PRIMARY KEY, at TIMESTAMPTZ NOT NULL DEFAULT now(), actor TEXT NOT NULL, action TEXT NOT NULL, tenant_id TEXT, detail JSONB NOT NULL DEFAULT '{}')`);
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}operators (name TEXT PRIMARY KEY, token_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), revoked_at TIMESTAMPTZ)`);
        // named policy versions a tenant chose to publish, so a receipt's policy digest can be read as a name; enforcement never reads this table
        await this.client.query(`CREATE TABLE IF NOT EXISTS ${p}policies (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES ${p}tenants(id), name TEXT NOT NULL, digest TEXT NOT NULL, text TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), created_by TEXT NOT NULL, UNIQUE (tenant_id, digest))`);
      })();
    }
    return this.ready;
  }

  /** Writes one audit entry; through `q`, inside the caller's transaction on the same database, when given. `detail` never holds a secret or a token. */
  async record(actor: string | undefined, action: AuditEntry["action"], tenantId: string | null, detail: Record<string, unknown>, q: PostgresLike["query"] = (t, v) => this.client.query(t, v)): Promise<void> {
    await this.init();
    await q(`INSERT INTO ${this.prefix}audit (actor, action, tenant_id, detail) VALUES ($1, $2, $3, $4)`, [actor ?? "unattributed", action, tenantId, JSON.stringify(detail)]);
  }

  /** Administrative actions, newest first; for one tenant when given, and only entries older than the id `before` when given. What the admin page shows and a tenant's export carries. */
  async audit(opts: { tenant?: string; limit?: number; before?: number } = {}): Promise<AuditEntry[]> {
    await this.init();
    const limit = Math.min(Math.max(1, Math.trunc(opts.limit ?? 200)), 1000);
    const rows = (await this.client.query(`SELECT id, at, actor, action, tenant_id, detail FROM ${this.prefix}audit WHERE ($1::text IS NULL OR tenant_id = $1) AND ($2::bigint IS NULL OR id < $2) ORDER BY id DESC LIMIT ${limit}`, [opts.tenant ?? null, opts.before ?? null])).rows as Record<string, unknown>[];
    return rows.map((r) => ({ id: Number(r.id), at: new Date(r.at as string).toISOString(), actor: String(r.actor), action: r.action as AuditEntry["action"], tenantId: r.tenant_id === null || r.tenant_id === undefined ? null : String(r.tenant_id), detail: (typeof r.detail === "string" ? JSON.parse(r.detail) : r.detail) as Record<string, unknown> }));
  }

  private row(r: Record<string, unknown>): Tenant {
    return { id: String(r.id), logId: String(r.log_id), plan: (PLANS as readonly string[]).includes(String(r.plan)) ? (String(r.plan) as Plan) : "free", createdAt: new Date(r.created_at as string).toISOString(), disabledAt: r.disabled_at ? new Date(r.disabled_at as string).toISOString() : null };
  }

  /** The tenant, or null. Answers from a ten-second cache, so a disabled tenant is refused within that. Never decide from a null here that an id is free: `createTenant` decides. */
  async tenant(id: string): Promise<Tenant | null> {
    await this.init();
    const hit = this.tenantCache.get(id);
    if (hit && Date.now() - hit.at < 10_000) return hit.tenant;
    const rows = (await this.client.query(`SELECT id, log_id, plan, created_at, disabled_at FROM ${this.prefix}tenants WHERE id = $1`, [id])).rows as Record<string, unknown>[];
    if (!rows[0]) return null; // not kept: anyone can ask for any id, and the cache must hold no more than the tenants
    const tenant = this.row(rows[0]);
    this.tenantCache.set(id, { at: Date.now(), tenant });
    return tenant;
  }

  /**
   * Whether the tenant exists and is not disabled, read from the database, not the cache. Through `q`, inside the
   * caller's transaction, it locks the tenant's row until that transaction ends: a disable then waits for the
   * transaction, or the transaction sees the disable. Without `q` it is a plain read, since a lock would end with it.
   */
  async enabled(id: string, q?: PostgresLike["query"]): Promise<boolean> {
    await this.init();
    const sql = `SELECT disabled_at FROM ${this.prefix}tenants WHERE id = $1${q ? " FOR SHARE" : ""}`;
    const rows = (await (q ?? ((t, v) => this.client.query(t, v)))(sql, [id])).rows as Record<string, unknown>[];
    return !!rows[0] && !rows[0].disabled_at;
  }

  /** Whether the presented token is a live token of this tenant. Positive answers are cached for thirty seconds. */
  async authorize(tenantId: string, token: string | null): Promise<boolean> {
    if (!token) return false;
    await this.init();
    const hash = sha256hex(token);
    const key = `${tenantId}:${hash}`;
    const at = this.tokenCache.get(key);
    if (!(at && Date.now() - at < 30_000)) {
      const rows = (await this.client.query(`SELECT 1 FROM ${this.prefix}tokens WHERE token_hash = $1 AND tenant_id = $2 AND revoked_at IS NULL`, [hash, tenantId])).rows;
      if (rows.length === 0) return false;
      this.tokenCache.set(key, Date.now());
    }
    this.noteTokenUse(hash);
    return true;
  }

  // At most one write a minute per token per process, off the append's path: a failure costs only the "last used" time.
  private noteTokenUse(hash: string): void {
    const now = Date.now();
    if (now - (this.tokenUseNoted.get(hash) ?? 0) < 60_000) return;
    this.tokenUseNoted.set(hash, now);
    this.client.query(`UPDATE ${this.prefix}tokens SET last_used_at = now() WHERE token_hash = $1`, [hash]).catch(() => this.tokenUseNoted.delete(hash));
  }

  /** The tenant's log, one instance per tenant per process. */
  async log(tenantId: string): Promise<PostgresLog> {
    let l = this.logs.get(tenantId);
    if (!l) {
      l = new PostgresLog(this.client, tenantId, { prefix: this.prefix });
      this.logs.set(tenantId, l);
    }
    return l;
  }

  /**
   * Runs `write` when no other tenant has `id` or `logId` as its id or its log id, and returns null otherwise. All
   * tenants sign with one key, so the log id is what tells their logs apart: two tenants must never share one. An id is
   * compared as well as a log id, because a tenant that gives no log id signs under its id. The lock keeps every other
   * writer of the table out until the transaction ends, so two callers cannot both find the names free. Reads go on.
   */
  private async withFreeNames<T>(id: string, logId: string, write: (q: PostgresLike["query"]) => Promise<T>): Promise<T | null> {
    return transaction(this.client, async (q) => {
      await q(`LOCK TABLE ${this.prefix}tenants IN SHARE ROW EXCLUSIVE MODE`);
      const taken = (await q(`SELECT 1 FROM ${this.prefix}tenants WHERE id <> $1 AND (id = $2 OR log_id = $1 OR log_id = $2) LIMIT 1`, [id, logId])).rows;
      return taken.length > 0 ? null : write(q);
    });
  }

  /**
   * Creates a tenant and never changes one that exists: null when the id is taken, or when another tenant has the id
   * or the log id as either of its names. The database decides, never the cache of `tenant`, so two callers cannot
   * both get the id. For a caller that is not the operator, such as the portal.
   */
  async createTenant(id: string, logId = id, by?: string): Promise<Tenant | null> {
    if (!/^[A-Za-z0-9_.-]+$/.test(id)) throw new Error(`tenant id must be a plain identifier; got "${id}"`);
    if (!/^[A-Za-z0-9_.-]+$/.test(logId)) throw new Error(`log id must be a plain identifier; got "${logId}"`);
    await this.init();
    const rows = await this.withFreeNames(id, logId, async (q) => (await q(`INSERT INTO ${this.prefix}tenants (id, log_id) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING RETURNING id, log_id, plan, created_at, disabled_at`, [id, logId])).rows as Record<string, unknown>[]);
    this.tenantCache.delete(id);
    if (!rows?.[0]) return null;
    await this.record(by, "tenant.add", id, { logId });
    return this.row(rows[0]);
  }

  /**
   * Creates a tenant, or renames its log id: for the operator only. Throws when another tenant has the id or the log id
   * as either of its names. `by` names who did it in the audit trail.
   */
  async addTenant(id: string, logId = id, by?: string): Promise<Tenant> {
    if (!/^[A-Za-z0-9_.-]+$/.test(id)) throw new Error(`tenant id must be a plain identifier; got "${id}"`);
    if (!/^[A-Za-z0-9_.-]+$/.test(logId)) throw new Error(`log id must be a plain identifier; got "${logId}"`);
    await this.init();
    const rows = await this.withFreeNames(id, logId, async (q) => (await q(`INSERT INTO ${this.prefix}tenants (id, log_id) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET log_id = EXCLUDED.log_id RETURNING id, log_id, plan, created_at, disabled_at`, [id, logId])).rows as Record<string, unknown>[]);
    if (!rows) throw new Error(`the tenant ${id} with the log id ${logId} is refused: another tenant has one of these names as its id or its log id, and a log id must name one log`);
    this.tenantCache.delete(id);
    await this.record(by, "tenant.add", id, { logId });
    return this.row(rows[0]!);
  }

  /**
   * Moves a tenant to a plan; the quota applies from the next append. Sets the plan and writes its audit row, in one transaction that locks the tenant's row. `allow`, when given, gets
   * the current plan and the actor of the last plan change under that lock, and can refuse the change: the tenant
   * then comes back as it is.
   */
  async setPlan(id: string, plan: Plan, by?: string, allow?: (current: Plan, lastBy: string | null) => boolean): Promise<Tenant> {
    if (!PLANS.includes(plan)) throw new Error(`unknown plan ${plan}; one of ${PLANS.join(", ")}`);
    await this.init();
    const row = await transaction(this.client, async (q) => {
      const current = (await q(`SELECT id, log_id, plan, created_at, disabled_at FROM ${this.prefix}tenants WHERE id = $1 FOR UPDATE`, [id])).rows[0] as Record<string, unknown> | undefined;
      if (!current) throw new Error(`unknown tenant ${id}`);
      if (allow) {
        const last = (await q(`SELECT actor FROM ${this.prefix}audit WHERE tenant_id = $1 AND action = 'tenant.plan' ORDER BY id DESC LIMIT 1`, [id])).rows[0] as { actor: string } | undefined;
        if (!allow(current.plan as Plan, last?.actor ?? null)) return current;
      }
      const rows = (await q(`UPDATE ${this.prefix}tenants SET plan = $2 WHERE id = $1 RETURNING id, log_id, plan, created_at, disabled_at`, [id, plan])).rows as Record<string, unknown>[];
      await this.record(by, "tenant.plan", id, { plan }, q);
      return rows[0]!;
    });
    this.tenantCache.delete(id);
    return this.row(row);
  }

  /** The tenant's plan, appends this month, and the plan's quota. Cached ten seconds, so a burst may overshoot slightly. */
  async quota(id: string): Promise<QuotaState> {
    const t = await this.tenant(id);
    if (!t) throw new Error(`unknown tenant ${id}`);
    const cached = this.quotaCache.get(id);
    let used: number;
    if (cached && Date.now() - cached.at < 10_000) {
      used = cached.used;
    } else {
      const start = `${new Date().toISOString().slice(0, 7)}-01T00:00:00Z`;
      const rows = (await this.client.query(`SELECT COUNT(*) AS n FROM ${this.prefix}leaves WHERE tenant_id = $1 AND appended_at >= $2::timestamptz`, [id, start])).rows as { n: string | number }[];
      used = Number(rows[0]?.n ?? 0);
      this.quotaCache.set(id, { at: Date.now(), used });
    }
    return { plan: t.plan, used, quota: this.quotas[t.plan] };
  }

  /** Called after an append lands, so the cached count stays honest between refreshes. */
  noteAppend(id: string): void {
    const c = this.quotaCache.get(id);
    if (c) c.used += 1;
  }

  /** Refuses the tenant's appends from now on; its log stays readable. Throws `UnknownTenant` for a tenant that does not exist. */
  async disableTenant(id: string, by?: string): Promise<void> {
    await this.setDisabled(id, true, by);
  }

  /** Lets a disabled tenant append again. Throws `UnknownTenant` for a tenant that does not exist. */
  async enableTenant(id: string, by?: string): Promise<void> {
    await this.setDisabled(id, false, by);
  }

  // The trail gets an entry when the state changed, and none for a tenant that was already there. One statement says
  // whether the row changed and whether the tenant was there, both about one moment: a tenant that is made after it
  // was not changed by this call, and the call does not end as if it had been.
  private async setDisabled(id: string, disabled: boolean, by?: string): Promise<void> {
    await this.init();
    const tenants = `${this.prefix}tenants`;
    const [row] = (await this.client.query(
      `WITH changed AS (UPDATE ${tenants} SET disabled_at = ${disabled ? "now()" : "NULL"} WHERE id = $1 AND disabled_at IS ${disabled ? "" : "NOT "}NULL RETURNING id)
       SELECT EXISTS (SELECT 1 FROM changed) AS changed, EXISTS (SELECT 1 FROM ${tenants} WHERE id = $1) AS present`,
      [id],
    )).rows as { changed: boolean; present: boolean }[];
    this.tenantCache.delete(id);
    if (row!.changed) return this.record(by, disabled ? "tenant.disable" : "tenant.enable", id, {});
    if (!row!.present) throw new UnknownTenant(`unknown tenant ${id}`);
  }

  /**
   * Creates an operator account, or gives a revoked one a new token. The token is returned once and stored only as its
   * hash. An operator with a live token is refused: one person, one token, and a second one is a revocation first.
   */
  async addOperator(name: string, by?: string): Promise<{ token: string; tokenHash: string }> {
    if (!/^[A-Za-z0-9_.@-]{1,64}$/.test(name)) throw new Error(`an operator name is 1 to 64 letters, digits, ".", "_", "@", or "-"; got "${name}"`);
    await this.init();
    const token = randomBytes(32).toString("hex");
    const tokenHash = sha256hex(token);
    const t = `${this.prefix}operators`;
    const rows = (await this.client.query(`INSERT INTO ${t} (name, token_hash) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET token_hash = EXCLUDED.token_hash, created_at = now(), revoked_at = NULL WHERE ${t}.revoked_at IS NOT NULL RETURNING name`, [name, tokenHash])).rows;
    if (rows.length === 0) throw new Error(`operator ${name} has a live token; revoke it first`);
    await this.record(by, "operator.add", null, { name, tokenHash: tokenHash.slice(0, 12) });
    return { token, tokenHash };
  }

  async listOperators(): Promise<OperatorRecord[]> {
    await this.init();
    const rows = (await this.client.query(`SELECT name, token_hash, created_at, revoked_at FROM ${this.prefix}operators ORDER BY created_at, name`)).rows as Record<string, unknown>[];
    return rows.map((r) => ({ name: String(r.name), tokenHash: String(r.token_hash), createdAt: new Date(r.created_at as string).toISOString(), revokedAt: r.revoked_at ? new Date(r.revoked_at as string).toISOString() : null }));
  }

  /** Revokes an operator's token; false when the operator had no live one. */
  async revokeOperator(name: string, by?: string): Promise<boolean> {
    await this.init();
    const revoked = (await this.client.query(`UPDATE ${this.prefix}operators SET revoked_at = now() WHERE name = $1 AND revoked_at IS NULL RETURNING name`, [name])).rows.length > 0;
    if (revoked) await this.record(by, "operator.revoke", null, { name });
    return revoked;
  }

  /** The operator whose live token this is, or null. Asked of the table every time, so a revocation holds at once. */
  async operatorOf(token: string | null): Promise<string | null> {
    if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
    await this.init();
    const rows = (await this.client.query(`SELECT name FROM ${this.prefix}operators WHERE token_hash = $1 AND revoked_at IS NULL`, [sha256hex(token)])).rows as { name: string }[];
    return rows[0]?.name ?? null;
  }

  async listTenants(): Promise<Tenant[]> {
    await this.init();
    return ((await this.client.query(`SELECT id, log_id, plan, created_at, disabled_at FROM ${this.prefix}tenants ORDER BY created_at`)).rows as Record<string, unknown>[]).map((r) => this.row(r));
  }

  /** Mints a token for a tenant. The token is returned once and stored only as its hash. */
  async addToken(tenantId: string, label: string, by?: string): Promise<{ token: string; tokenHash: string }> {
    await this.init();
    if (!(await this.tenant(tenantId))) throw new Error(`unknown tenant ${tenantId}`);
    const token = randomBytes(32).toString("hex");
    const tokenHash = sha256hex(token);
    await this.client.query(`INSERT INTO ${this.prefix}tokens (token_hash, tenant_id, label) VALUES ($1, $2, $3)`, [tokenHash, tenantId, label]);
    await this.record(by, "token.add", tenantId, { label, tokenHash: tokenHash.slice(0, 12) });
    return { token, tokenHash };
  }

  /** Revokes the tokens of a tenant whose hash starts with the prefix; returns how many. */
  async revokeToken(tenantId: string, hashPrefix: string, by?: string): Promise<number> {
    await this.init();
    if (hashPrefix.length < 8) throw new Error("give at least eight characters of the token hash");
    const rows = (await this.client.query(`UPDATE ${this.prefix}tokens SET revoked_at = now() WHERE tenant_id = $1 AND token_hash LIKE $2 AND revoked_at IS NULL RETURNING token_hash`, [tenantId, `${hashPrefix}%`])).rows as { token_hash: string }[];
    for (const r of rows) this.tokenCache.delete(`${tenantId}:${r.token_hash}`);
    const revoked = rows.length;
    await this.record(by, "token.revoke", tenantId, { hashPrefix: hashPrefix.slice(0, 12), revoked });
    return revoked;
  }

  /**
   * Appends per tenant for one month, YYYY-MM in UTC, plus each tenant's total leaves and live tokens: the numbers
   * any pricing rests on. Tenants with no appends that month show zero. With `tenant`, only that tenant's rows are
   * read: what a tenant asks about itself must not cost more as the others grow.
   */
  async usage(month: string, tenant?: string): Promise<{ month: string; tenants: { id: string; logId: string; plan: Plan; quota: number | null; appends: number; totalLeaves: number; liveTokens: number; disabled: boolean }[] }> {
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) throw new Error("month must be YYYY-MM");
    await this.init();
    const start = `${month}-01T00:00:00Z`;
    const [y, m] = month.split("-").map(Number) as [number, number];
    const end = `${m === 12 ? y + 1 : y}-${String(m === 12 ? 1 : m + 1).padStart(2, "0")}-01T00:00:00Z`;
    const p = this.prefix;
    const rows = (await this.client.query(
      `SELECT t.id, t.log_id, t.plan, t.disabled_at,
              (SELECT COUNT(*) FROM ${p}leaves l WHERE l.tenant_id = t.id AND l.appended_at >= $1::timestamptz AND l.appended_at < $2::timestamptz) AS appends,
              (SELECT COUNT(*) FROM ${p}leaves l WHERE l.tenant_id = t.id) AS total,
              (SELECT COUNT(*) FROM ${p}tokens k WHERE k.tenant_id = t.id AND k.revoked_at IS NULL) AS live
       FROM ${p}tenants t WHERE $3::text IS NULL OR t.id = $3 ORDER BY t.created_at`,
      [start, end, tenant ?? null],
    )).rows as Record<string, unknown>[];
    return { month, tenants: rows.map((r) => { const plan = (PLANS as readonly string[]).includes(String(r.plan)) ? (String(r.plan) as Plan) : "free"; return { id: String(r.id), logId: String(r.log_id), plan, quota: this.quotas[plan], appends: Number(r.appends), totalLeaves: Number(r.total), liveTokens: Number(r.live), disabled: !!r.disabled_at }; }) };
  }

  /**
   * Publish a policy version under a name. The digest is the same sha256 of the text the gateway writes into every
   * receipt as policyDigest, so the text must be byte-for-byte the file the gateway loads. The same text twice is
   * refused, naming the version it already is.
   */
  async addPolicy(tenantId: string, name: string, text: string, by?: string): Promise<PolicyRecord> {
    await this.init();
    if (!(await this.tenant(tenantId))) throw new Error(`unknown tenant ${tenantId}`);
    const digest = sha256Hex(text);
    const dup = await this.policyByDigest(tenantId, digest);
    if (dup) throw new Error(`this exact policy text is already published as "${dup.name}" (${dup.digest.slice(0, 12)})`);
    const id = `pol_${sha256Hex(`${tenantId}\n${digest}\n${Date.now()}`).slice(0, 16)}`;
    const rows = (await this.client.query(`INSERT INTO ${this.prefix}policies (id, tenant_id, name, digest, text, created_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, tenant_id, name, digest, length(text) AS bytes, created_at, created_by`, [id, tenantId, name, digest, text, by ?? "unattributed"])).rows as Record<string, unknown>[];
    await this.record(by, "policy.add", tenantId, { policy: id, name, digest });
    return this.policyRow(rows[0]!);
  }
  async listPolicies(tenantId: string): Promise<PolicyRecord[]> {
    await this.init();
    return ((await this.client.query(`SELECT id, tenant_id, name, digest, octet_length(text) AS bytes, created_at, created_by FROM ${this.prefix}policies WHERE tenant_id = $1 ORDER BY created_at DESC`, [tenantId])).rows as Record<string, unknown>[]).map((r) => this.policyRow(r));
  }
  /** one version with its text */
  async policy(tenantId: string, id: string): Promise<(PolicyRecord & { text: string }) | null> {
    await this.init();
    const rows = (await this.client.query(`SELECT id, tenant_id, name, digest, octet_length(text) AS bytes, created_at, created_by, text FROM ${this.prefix}policies WHERE tenant_id = $1 AND id = $2`, [tenantId, id])).rows as Record<string, unknown>[];
    return rows[0] ? { ...this.policyRow(rows[0]), text: String(rows[0].text) } : null;
  }
  /** the version a receipt's policyDigest names, if the tenant published it */
  async policyByDigest(tenantId: string, digest: string): Promise<PolicyRecord | null> {
    await this.init();
    const rows = (await this.client.query(`SELECT id, tenant_id, name, digest, octet_length(text) AS bytes, created_at, created_by FROM ${this.prefix}policies WHERE tenant_id = $1 AND digest = $2`, [tenantId, digest.toLowerCase()])).rows as Record<string, unknown>[];
    return rows[0] ? this.policyRow(rows[0]) : null;
  }
  async removePolicy(tenantId: string, id: string, by?: string): Promise<boolean> {
    await this.init();
    const rows = (await this.client.query(`DELETE FROM ${this.prefix}policies WHERE tenant_id = $1 AND id = $2 RETURNING name, digest`, [tenantId, id])).rows as Record<string, unknown>[];
    if (!rows[0]) return false;
    await this.record(by, "policy.remove", tenantId, { policy: id, name: rows[0].name, digest: rows[0].digest });
    return true;
  }
  private policyRow(r: Record<string, unknown>): PolicyRecord {
    return { id: String(r.id), tenantId: String(r.tenant_id), name: String(r.name), digest: String(r.digest), bytes: Number(r.bytes), createdAt: new Date(r.created_at as string).toISOString(), createdBy: String(r.created_by) };
  }
  async listTokens(tenantId: string): Promise<TokenRecord[]> {
    await this.init();
    return ((await this.client.query(`SELECT tenant_id, label, token_hash, created_at, revoked_at, last_used_at FROM ${this.prefix}tokens WHERE tenant_id = $1 ORDER BY created_at`, [tenantId])).rows as Record<string, unknown>[]).map((r) => ({ tenantId: String(r.tenant_id), label: String(r.label), tokenHash: String(r.token_hash), createdAt: new Date(r.created_at as string).toISOString(), revokedAt: r.revoked_at ? new Date(r.revoked_at as string).toISOString() : null, lastUsedAt: r.last_used_at ? new Date(r.last_used_at as string).toISOString() : null }));
  }
}

/**
 * Copies a JSONL log file into a backend as hashes: leaf strings are hashed, {pruned} and {hash} lines are taken as
 * they are. Skips the leaves the backend already has, so it can be re-run. Returns how many were added. The file is
 * read as the file log reads it, a line at a time, so a log too large for one string is copied too.
 */
export async function importLogFile(file: string, into: LogBackend): Promise<{ added: number; total: number }> {
  // a file that is not there is an error, not an empty log
  statSync(file);
  const log = new MerkleLog(file);
  const have = await into.size();
  let added = 0;
  for (let from = have; from < log.size; from += 10_000) {
    for (const hex of log.leafHashes(from, from + 10_000)) {
      await into.appendHash(hex);
      added++;
    }
  }
  return { added, total: log.size };
}

export interface RateLimitOptions {
  /** sustained appends per second per key; default 50 */
  perSecond?: number;
  /** how many may arrive at once before the limit bites; default 100 */
  burst?: number;
}

/** A token bucket per key, in memory: enough to keep one tenant from crowding out the rest on one instance. */
export class RateLimiter {
  private readonly perSecond: number;
  private readonly burst: number;
  private readonly buckets = new Map<string, { tokens: number; at: number }>();
  constructor(opts: RateLimitOptions = {}) {
    this.perSecond = opts.perSecond ?? 50;
    this.burst = opts.burst ?? 100;
  }
  private level(b: { tokens: number; at: number }, now: number): number {
    return Math.min(this.burst, b.tokens + ((now - b.at) / 1000) * this.perSecond);
  }
  /**
   * Takes one unit for the key; false when the key must wait. A new key always gets its allowance. At most 10,000
   * keys are kept: at the limit, the tenth of the keys whose allowance is nearest to full is forgotten, so a key that
   * must wait goes only after the keys that are fuller.
   */
  take(key: string, now = Date.now()): boolean {
    let b = this.buckets.get(key);
    if (!b) {
      // ponytail: one sort of the kept keys per thousand new keys at the limit; a heap ordered by refill time if it shows in a profile
      if (this.buckets.size >= RateLimiter.MAX_KEYS) {
        const fullest = [...this.buckets].map(([k, v]) => [k, this.level(v, now)] as const).sort((x, y) => y[1] - x[1]);
        for (const [k] of fullest.slice(0, RateLimiter.MAX_KEYS / 10)) this.buckets.delete(k);
      }
      b = { tokens: this.burst, at: now };
      this.buckets.set(key, b);
    }
    b.tokens = this.level(b, now);
    b.at = now;
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }
  static readonly MAX_KEYS = 10_000;
}
