// Checkpoints: signed tree heads published on a schedule to a place the log's own API does not have to be up to
// serve. A verifier who kept a head can fetch a later checkpoint and the consistency proof between them, and
// learn that nothing was rewritten while nobody was watching. On disk they are plain files, one per tree size,
// meant to be served statically from a second host; in Postgres they are rows, so the API can list them too.
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Envelope } from "./crypto.ts";
import type { PostgresLike } from "./log-store.ts";

export interface Checkpoint {
  tenant: string;
  logId: string | undefined;
  treeSize: number;
  rootHash: string;
  signedAt: string;
  envelope: Envelope;
}

export interface CheckpointStore {
  save(c: Checkpoint): Promise<void>;
  /** checkpoints of a tenant with treeSize > since, oldest first, at most `limit` of them */
  list(tenant: string, since?: number, limit?: number): Promise<Checkpoint[]>;
  latest(tenant: string): Promise<Checkpoint | null>;
}

const safe = (s: string) => s.replace(/[^A-Za-z0-9_.-]/g, "_");

/**
 * Files: <dir>/<tenant>/<treeSize>.json and <dir>/<tenant>/latest.json. Serve the directory read-only from the checkpoints host.
 * `list` leaves out a `<treeSize>.json` that does not read, and finds nothing in a directory that is not there or in a
 * tenant folder that does not read. With `strict` it throws for each, for a check that must not count a head it could not
 * read as no head: a tenant has no heads only when the directory is there and the tenant's folder is not.
 */
export function dirCheckpoints(dir: string, options: { strict?: boolean } = {}): CheckpointStore {
  const folder = (tenant: string) => join(dir, safe(tenant));
  const unreadable = (tenant: string, n: number): null => {
    if (options.strict) throw new Error(`${join(folder(tenant), `${n}.json`)} does not read as a checkpoint`);
    return null;
  };
  const read = (tenant: string, name: string): Checkpoint | null => {
    try {
      return JSON.parse(readFileSync(join(folder(tenant), name), "utf8")) as Checkpoint;
    } catch {
      return null;
    }
  };
  return {
    async save(c) {
      mkdirSync(folder(c.tenant), { recursive: true });
      const text = JSON.stringify(c, null, 2);
      writeFileSync(join(folder(c.tenant), `${c.treeSize}.json`), text);
      writeFileSync(join(folder(c.tenant), "latest.json"), text);
    },
    async list(tenant, since = -1, limit = Infinity) {
      let names: string[];
      try {
        names = readdirSync(folder(tenant));
      } catch (e) {
        // a tenant with no heads here has no folder
        if (options.strict && !statSync(dir, { throwIfNoEntry: false })?.isDirectory()) throw new Error(`${dir} is not a directory`);
        if (options.strict && (e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
        return [];
      }
      const sizes = names
        .filter((n) => /^\d+\.json$/.test(n))
        .map((n) => Number(n.slice(0, -5)))
        .filter((n) => n > since)
        .sort((a, b) => a - b);
      const out: Checkpoint[] = [];
      for (const n of sizes) {
        if (out.length >= limit) break;
        const c = read(tenant, `${n}.json`) ?? unreadable(tenant, n);
        if (c) out.push(c);
      }
      return out;
    },
    async latest(tenant) {
      return read(tenant, "latest.json");
    },
  };
}

/** Rows in <prefix>heads, one per tenant and tree size. */
export function postgresCheckpoints(client: PostgresLike, prefix = "log_"): CheckpointStore {
  if (!/^[a-z_][a-z0-9_]*$/.test(prefix)) throw new Error(`prefix must be a plain lowercase identifier; got "${prefix}"`);
  const table = `${prefix}heads`;
  let ready: Promise<void> | null = null;
  const init = () => (ready ??= client.query(`CREATE TABLE IF NOT EXISTS ${table} (tenant_id TEXT NOT NULL, tree_size BIGINT NOT NULL, log_id TEXT, root_hash TEXT NOT NULL, signed_at TIMESTAMPTZ NOT NULL, envelope TEXT NOT NULL, PRIMARY KEY (tenant_id, tree_size))`).then(() => {}));
  const row = (r: Record<string, unknown>): Checkpoint => ({ tenant: String(r.tenant_id), logId: r.log_id ? String(r.log_id) : undefined, treeSize: Number(r.tree_size), rootHash: String(r.root_hash), signedAt: new Date(r.signed_at as string).toISOString(), envelope: JSON.parse(String(r.envelope)) as Envelope });
  return {
    async save(c) {
      await init();
      await client.query(`INSERT INTO ${table} (tenant_id, tree_size, log_id, root_hash, signed_at, envelope) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (tenant_id, tree_size) DO UPDATE SET signed_at = EXCLUDED.signed_at, envelope = EXCLUDED.envelope WHERE ${table}.root_hash = EXCLUDED.root_hash`, [c.tenant, c.treeSize, c.logId ?? null, c.rootHash, c.signedAt, JSON.stringify(c.envelope)]);
    },
    async list(tenant, since = -1, limit) {
      await init();
      return ((await client.query(`SELECT tenant_id, tree_size, log_id, root_hash, signed_at, envelope FROM ${table} WHERE tenant_id = $1 AND tree_size > $2 ORDER BY tree_size LIMIT $3`, [tenant, since, limit ?? null])).rows as Record<string, unknown>[]).map(row);
    },
    async latest(tenant) {
      await init();
      const rows = (await client.query(`SELECT tenant_id, tree_size, log_id, root_hash, signed_at, envelope FROM ${table} WHERE tenant_id = $1 ORDER BY tree_size DESC LIMIT 1`, [tenant])).rows as Record<string, unknown>[];
      return rows[0] ? row(rows[0]) : null;
    },
  };
}

/**
 * Writes every checkpoint to each store: the directory the checkpoints host serves and the database the API lists
 * from. `latest` is the store that is furthest behind, so a store that missed a write (a directory that was not yet
 * writable, say) is caught up on the next publication; saves are idempotent in every store.
 */
export function bothCheckpoints(...stores: CheckpointStore[]): CheckpointStore {
  return {
    async save(c) {
      for (const s of stores) await s.save(c);
    },
    list: (t, since, limit) => stores[0]!.list(t, since, limit),
    async latest(t) {
      let behind: Checkpoint | undefined;
      for (const s of stores) {
        const l = await s.latest(t);
        if (l === null) return null;
        if (behind === undefined || l.treeSize < behind.treeSize) behind = l;
      }
      return behind ?? null;
    },
  };
}
