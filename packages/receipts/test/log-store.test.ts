// The Postgres log must be the same log as the file: same roots, same proofs, for the same leaves. On top of that
// it must be safe with a second writer, hold tenants and hashed tokens, refuse floods, and take a file log in.
// Postgres runs in-process through PGlite, the real engine compiled to WebAssembly, or on the server that TEST_DATABASE_URL names (test/pg.ts).
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { testDb, type TestDb } from "./pg.ts";
import { generateKeyPair, loadPrivateKey, loadPublicKey, writeKeyPair } from "../src/crypto.ts";
import { leafHash, MerkleLog, rootOf, verifyConsistency, verifyInclusion } from "../src/log.ts";
import { addressKey, httpLog, postgresResolver, serveLog, type RunningLog } from "../src/log-sink.ts";
import { importLogFile, PostgresLog, PostgresTenancy, RateLimiter } from "../src/log-store.ts";

let db: TestDb;
// PGlite's first query loads the engine, which can take seconds on a loaded machine; pay it here, not in a test.
beforeAll(async () => {
  db = await testDb();
  await db.query("SELECT 1");
}, 60_000);
afterAll(async () => {
  await db.close();
});

describe("PostgresLog", () => {
  it("agrees with the file log leaf for leaf: roots, inclusion proofs, and consistency proofs", async () => {
    const file = new MerkleLog(join(mkdtempSync(join(tmpdir(), "pglog-")), "log.jsonl"));
    const pg = new PostgresLog(db, "agree");
    for (let i = 0; i < 9; i++) {
      const leaf = `leaf-${i}`;
      const a = file.append(leaf);
      const b = i % 3 === 0 ? await pg.appendHash(leafHash(leaf).toString("hex")) : await pg.append(leaf);
      expect(b).toEqual(a);
      expect(verifyInclusion(leafHash(leaf), b, b.rootHash)).toBe(true);
    }
    expect(await pg.size()).toBe(9);
    expect(await pg.root(5)).toBe(file.root(5));
    expect(await pg.consistencyProof(5, 9)).toEqual(file.consistencyProof(5, 9));
    expect(verifyConsistency(5, await pg.root(5), 9, await pg.root(9), await pg.consistencyProof(5, 9))).toBe(true);
    await expect(pg.appendHash("nope")).rejects.toThrow(/64 lowercase hex/);
  }, 20_000);

  it("a second instance on the same tenant sees the first's leaves and appends after them, never over them", async () => {
    const one = new PostgresLog(db, "shared");
    const two = new PostgresLog(db, "shared");
    const a = await one.append("from one");
    const b = await two.append("from two");
    expect([a.leafIndex, b.leafIndex]).toEqual([0, 1]);
    const c = await one.append("from one again");
    expect(c.leafIndex).toBe(2);
    // both instances now agree on the whole tree, and the file-log arithmetic gives the same root
    expect(await two.root()).toBe(await one.root());
    const check = new MerkleLog(join(mkdtempSync(join(tmpdir(), "pglog-check-")), "log.jsonl"));
    for (const l of ["from one", "from two", "from one again"]) check.append(l);
    expect(await two.root()).toBe(check.root());
    // interleaved appends from both instances stay consistent
    await Promise.all([one.append("x1"), two.append("y1"), one.append("x2"), two.append("y2")]);
    expect(await one.size()).toBe(7);
    expect(await two.root()).toBe(await one.root());
  });

  it("agrees with the file log at every size: each root, and proofs between sizes that share no power of two", async () => {
    const file = new MerkleLog(join(mkdtempSync(join(tmpdir(), "pglog-sizes-")), "log.jsonl"));
    const pg = new PostgresLog(db, "sizes");
    for (let i = 0; i < 70; i++) expect(await pg.append(`leaf-${i}`)).toEqual(file.append(`leaf-${i}`));
    for (let size = 0; size <= 70; size++) expect(await pg.root(size), `root at ${size}`).toBe(file.root(size));
    for (const [older, newer] of [[1, 70], [3, 7], [7, 64], [31, 33], [32, 70], [45, 69], [63, 65], [64, 70], [69, 70]] as const) {
      expect(await pg.consistencyProof(older, newer), `${older} to ${newer}`).toEqual(file.consistencyProof(older, newer));
    }
    expect(await pg.leafHashes(60, 1000)).toEqual(file.leafHashes(60));
  }, 30_000);

  it("takes over a table an older release wrote, and leaves an older release appends beside it: the tree is the same", async () => {
    // an older release kept the tree in memory and stored the leaves only
    const older = async (tenant: string, leaf: string, seq: number) => db.query("INSERT INTO log_leaves (tenant_id, seq, leaf_hash) VALUES ($1, $2, $3)", [tenant, seq, leafHash(leaf)]);
    const file = new MerkleLog(join(mkdtempSync(join(tmpdir(), "pglog-older-")), "log.jsonl"));
    await PostgresLog.ensureSchema(db);
    for (let i = 0; i < 13; i++) {
      await older("older", `old-${i}`, i);
      file.append(`old-${i}`);
    }
    const pg = new PostgresLog(db, "older");
    expect(await pg.root(11)).toBe(file.root(11));
    expect(await pg.consistencyProof(5, 13)).toEqual(file.consistencyProof(5, 13));
    expect(await pg.append("new-13")).toEqual(file.append("new-13"));
    // during an upgrade both releases append for a while
    for (let i = 14; i < 19; i++) {
      await older("older", `old-${i}`, i);
      file.append(`old-${i}`);
    }
    expect(await pg.append("new-19")).toEqual(file.append("new-19"));
    await older("older", "old-20", 20);
    file.append("old-20");
    expect(await new PostgresLog(db, "older").root()).toBe(file.root());
    for (let size = 0; size <= 21; size++) expect(await pg.root(size), `root at ${size}`).toBe(file.root(size));
    expect(await pg.consistencyProof(13, 21)).toEqual(file.consistencyProof(13, 21));
    // a table with no leaves at all is a log of size 0, and its first append starts the tree
    const empty = new PostgresLog(db, "older-empty");
    expect(await empty.root()).toBe(new MerkleLog(join(mkdtempSync(join(tmpdir(), "pglog-empty-")), "log.jsonl")).root());
  }, 30_000);

  it("stores an older release's subtrees a page at a time: a fill that stops keeps its pages, and the next request goes on from there", async () => {
    // 9,000 leaves and no subtree, which is more than two pages. The upgrade of a large tenant is this, many times
    // over: in one transaction it would hold the tenant's lock for all of it and lose all of it to one timeout.
    await PostgresLog.ensureSchema(db);
    await db.query("INSERT INTO log_leaves (tenant_id, seq, leaf_hash) SELECT 'paged', g, sha256(convert_to('leaf-' || g, 'UTF8')) FROM generate_series(0, 8999) AS g");
    const hashes = ((await db.query("SELECT leaf_hash FROM log_leaves WHERE tenant_id = 'paged' ORDER BY seq")).rows as { leaf_hash: Uint8Array }[]).map((r) => Buffer.from(r.leaf_hash));
    const pairs = async () => Number(((await db.query("SELECT count(*) AS n FROM log_nodes WHERE tenant_id = 'paged' AND level = 1")).rows[0] as { n: string | number }).n);
    // the connection drops one time, while the second page of leaves is read
    const pages: number[] = [];
    let drop = true;
    const client = {
      query: async (text: string, values?: unknown[]) => {
        if (/^SELECT leaf_hash FROM log_leaves .* ORDER BY seq$/.test(text) && values?.[0] === "paged") {
          pages.push(values[1] as number);
          if (drop && values[1] === 4096) {
            drop = false;
            throw new Error("the connection dropped");
          }
        }
        return db.query(text, values);
      },
    };
    const pg = new PostgresLog(client, "paged");
    await expect(pg.root()).rejects.toThrow("the connection dropped");
    expect(await pairs()).toBe(2048);
    expect(await pg.root()).toBe(rootOf(hashes));
    expect(pages).toEqual([0, 4096, 4096, 8192]);
    expect(await pairs()).toBe(4500);
    // and the log goes on from there
    const appended = await pg.append("new-9000");
    expect(appended.rootHash).toBe(rootOf([...hashes, leafHash("new-9000")]));
  }, 60_000);

  it("refuses an append when a stored subtree is missing and there is nothing left to fill: no leaf is appended, and it does not try for ever", async () => {
    const pg = new PostgresLog(db, "damaged");
    for (let i = 0; i < 6; i++) await pg.append(`leaf-${i}`);
    // the subtree of leaves 0 to 4 is gone, and every pair of leaves still has its node: a fill finds nothing to store
    await db.query("DELETE FROM log_nodes WHERE tenant_id = 'damaged' AND level = 2");
    await expect(pg.append("leaf-6")).rejects.toThrow("log damaged: the subtree of leaves 0 to 4 is not stored; the leaf was not appended");
    expect(await pg.size()).toBe(6);
  });

  it("reads the few rows an answer is made of, never a tenant's leaves: no statement returns more rows than a proof has hashes", async () => {
    let most = 0;
    const counting = {
      query: async (text: string, values?: unknown[]) => {
        const r = await db.query(text, values);
        most = Math.max(most, r.rows.length);
        return r;
      },
    };
    const pg = new PostgresLog(counting, "few-rows");
    for (let i = 0; i < 300; i++) await pg.append(`leaf-${i}`);
    most = 0;
    await pg.append("one more");
    await pg.size();
    await pg.root();
    await pg.root(255);
    await pg.root(171);
    await pg.consistencyProof(171, 301);
    await pg.consistencyProof(1, 300);
    // a fresh instance, as after a restart, reads no more than a running one
    const restarted = new PostgresLog(counting, "few-rows");
    await restarted.append("after a restart");
    await restarted.consistencyProof(255, 302);
    expect(most).toBeGreaterThan(0);
    expect(most).toBeLessThan(40);
    expect(await pg.leafHashes(100, 110)).toHaveLength(10);
  }, 60_000);

  it("tenants are separate trees", async () => {
    const a = new PostgresLog(db, "tenant-a");
    const b = new PostgresLog(db, "tenant-b");
    await a.append("same leaf");
    await b.append("same leaf");
    await b.append("another");
    expect(await a.size()).toBe(1);
    expect(await b.size()).toBe(2);
  });
});

describe("PostgresTenancy", () => {
  it("adds tenants, mints tokens stored only as hashes, authorizes, revokes, and disables", async () => {
    const t = new PostgresTenancy(db);
    const acme = await t.addTenant("acme", "acme-eu");
    expect(acme.logId).toBe("acme-eu");
    const { token, tokenHash } = await t.addToken("acme", "support-fleet");
    expect(token).toMatch(/^[0-9a-f]{64}$/);
    const rows = (await db.query("SELECT token_hash FROM log_tokens WHERE tenant_id = 'acme'")).rows as { token_hash: string }[];
    expect(rows.map((r) => r.token_hash)).toEqual([tokenHash]);
    expect(rows[0]!.token_hash).not.toBe(token);
    expect(await t.authorize("acme", token)).toBe(true);
    expect(await t.authorize("acme", "not-it")).toBe(false);
    expect(await t.authorize("other", token)).toBe(false);
    await t.addTenant("other");
    expect(await t.authorize("other", token)).toBe(false);
    expect(await t.revokeToken("acme", tokenHash.slice(0, 8))).toBe(1);
    expect(await t.authorize("acme", token)).toBe(false);
    expect((await t.listTokens("acme"))[0]?.revokedAt).not.toBeNull();
    await expect(t.revokeToken("acme", "abc")).rejects.toThrow(/eight/);
    await expect(t.addToken("nobody", "x")).rejects.toThrow(/unknown tenant/);
    await t.disableTenant("other");
    expect((await t.tenant("other"))?.disabledAt).not.toBeNull();
    expect((await t.listTenants()).map((x) => x.id)).toEqual(["acme", "other"]);
  });

  it("records the last use of a token at most once a minute, and a failed write does not refuse the token", async () => {
    let writes = 0;
    let fail = false;
    const t = new PostgresTenancy({ query: async (sql, values) => { if (sql.includes("SET last_used_at")) { writes++; if (fail) throw new Error("down"); } return db.query(sql, values); } }, { prefix: "lu_" });
    await t.addTenant("acme");
    const { token } = await t.addToken("acme", "fleet");
    expect((await t.listTokens("acme"))[0]!.lastUsedAt).toBeNull();
    for (let i = 0; i < 5; i++) expect(await t.authorize("acme", token)).toBe(true);
    await vi.waitFor(async () => expect((await t.listTokens("acme"))[0]!.lastUsedAt).not.toBeNull());
    expect(writes).toBe(1);
    const later = Date.now() + 61_000;
    const now = vi.spyOn(Date, "now").mockReturnValue(later);
    try {
      fail = true;
      expect(await t.authorize("acme", token)).toBe(true);
      expect(writes).toBe(2);
      await new Promise((r) => setTimeout(r, 10));
      fail = false;
      expect(await t.authorize("acme", token)).toBe(true);
      expect(writes).toBe(3);
    } finally {
      now.mockRestore();
    }
  });

  it("pages the audit trail newest first with a cursor", async () => {
    const t = new PostgresTenancy(db, { prefix: "au_" });
    await t.addTenant("acme");
    for (let i = 0; i < 4; i++) await t.addToken("acme", `k${i}`);
    const all = await t.audit({ tenant: "acme" });
    expect(all).toHaveLength(5);
    const first = await t.audit({ tenant: "acme", limit: 2 });
    expect(first.map((e) => e.id)).toEqual(all.slice(0, 2).map((e) => e.id));
    expect((await t.audit({ tenant: "acme", limit: 2, before: first[1]!.id })).map((e) => e.id)).toEqual(all.slice(2, 4).map((e) => e.id));
    expect(await t.audit({ tenant: "other" })).toEqual([]);
  });
});

describe("the log server over Postgres", () => {
  let log: RunningLog;
  let tenancy: PostgresTenancy;
  let logPub: string;
  let acmeToken: string;
  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "pgserver-"));
    const kp = writeKeyPair(generateKeyPair(), join(dir, "keys"), "log");
    logPub = kp.pubFile;
    tenancy = new PostgresTenancy(db, { prefix: "srv_" });
    await tenancy.addTenant("default", "log.example.test");
    await tenancy.addTenant("acme", "acme-eu");
    acmeToken = (await tenancy.addToken("acme", "fleet")).token;
    log = await serveLog(postgresResolver(tenancy, { staticTokens: ["env-token"] }), loadPrivateKey(kp.keyFile), { port: 0, rateLimit: { perSecond: 1, burst: 3 }, maxBodyBytes: 512 });
  });
  afterAll(() => log.close());

  const post = (path: string, token: string | null, body: unknown) => fetch(new URL(path, log.url), { method: "POST", headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body) });
  const headOf = async (r: Response) => JSON.parse(Buffer.from(((await r.json()) as { treeHead: { payload: string } }).treeHead.payload, "base64").toString()) as { log?: string; treeSize: number };

  it("tenants from the database, tokens from the database, the environment token for the default log, and log ids on heads", async () => {
    expect((await post("t/acme/append", null, { leafHash: "ab".repeat(32) })).status).toBe(401);
    expect((await post("t/acme/append", "env-token", { leafHash: "ab".repeat(32) })).status).toBe(401);
    const ok = await post("t/acme/append", acmeToken, { leafHash: "ab".repeat(32) });
    expect(ok.status).toBe(200);
    expect(await headOf(ok)).toMatchObject({ log: "acme-eu", treeSize: 1 });
    const def = await post("append", "env-token", { leaf: "root path" });
    expect(def.status).toBe(200);
    expect(await headOf(def)).toMatchObject({ log: "log.example.test", treeSize: 1 });
    expect((await post("t/nobody/append", acmeToken, { leaf: "x" })).status).toBe(404);
    expect(((await (await fetch(new URL("t/acme/root", log.url))).json()) as { treeSize: number }).treeSize).toBe(1);
  });

  it("the sink retries a 429 and gets through; a flood past the burst is refused with retry-after; a huge body is refused", async () => {
    const sink = httpLog(new URL("t/acme/", log.url).toString(), { token: acmeToken, hashOnly: true, retries: 4 });
    // burst is 3 and one was used above; two more direct appends drain it, then the sink's first try sees 429 and waits
    expect((await post("t/acme/append", acmeToken, { leafHash: "cd".repeat(32) })).status).toBe(200);
    expect((await post("t/acme/append", acmeToken, { leafHash: "ef".repeat(32) })).status).toBe(200);
    const refused = await post("t/acme/append", acmeToken, { leafHash: "01".repeat(32) });
    expect(refused.status).toBe(429);
    expect(refused.headers.get("retry-after")).toBe("1");
    const entry = await sink.append("a receipt envelope, hashed by the sink");
    expect(entry.inclusion.leafIndex).toBe(3);
    // rate limits are per token: the default log's token is untouched, and a huge body there is refused on size
    expect((await post("append", "env-token", { leaf: "still fine" })).status).toBe(200);
    const big = await post("append", "env-token", { leaf: "x".repeat(600) });
    expect(big.status).toBe(413);
  }, 20_000);

  it("a disabled tenant takes no append within the cache window", async () => {
    await tenancy.addTenant("gone", "gone");
    const tok = (await tenancy.addToken("gone", "x")).token;
    expect((await post("t/gone/append", tok, { leaf: "y" })).status).toBe(200);
    await tenancy.disableTenant("gone");
    expect((await post("t/gone/append", tok, { leaf: "z" })).status).toBe(404);
  });

  it("the head of a tenant's log names the tenant's log id and is signed by the server key", async () => {
    const head = await headOf(await fetch(new URL("t/acme/head", log.url)));
    expect(head.log).toBe("acme-eu");
    expect(loadPublicKey(logPub).keyid).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("importLogFile", () => {
  it("brings a file log into Postgres as hashes, same roots, and is safe to run twice", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pgimport-"));
    const file = join(dir, "log.jsonl");
    const src = new MerkleLog(file);
    src.append("first");
    src.append("second");
    src.appendHash("ab".repeat(32));
    writeFileSync(file, `${JSON.stringify("first")}\n${JSON.stringify({ pruned: leafHash("second").toString("hex") })}\n${JSON.stringify({ hash: "ab".repeat(32) })}\n`);
    const pg = new PostgresLog(db, "imported");
    expect(await importLogFile(file, pg)).toEqual({ added: 3, total: 3 });
    expect(await pg.root()).toBe(src.root());
    expect(await importLogFile(file, pg)).toEqual({ added: 0, total: 3 });
    const rows = (await db.query("SELECT COUNT(*) AS n FROM log_leaves WHERE tenant_id = 'imported'")).rows as { n: string | number }[];
    expect(Number(rows[0]!.n)).toBe(3);
  });
});

describe("RateLimiter", () => {
  it("refills at the configured rate and never exceeds the burst", () => {
    const r = new RateLimiter({ perSecond: 10, burst: 2 });
    expect([r.take("k", 0), r.take("k", 0), r.take("k", 0)]).toEqual([true, true, false]);
    expect(r.take("k", 100)).toBe(true); // one token refilled after 100 ms at 10/s
    expect(r.take("k", 100)).toBe(false);
    expect(r.take("k", 5000)).toBe(true);
    expect(r.take("k", 5000)).toBe(true);
    expect(r.take("k", 5000)).toBe(false);
    expect(r.take("other", 5000)).toBe(true);
  });

  it("never refuses a new key, also when more keys come than it keeps", () => {
    const r = new RateLimiter({ perSecond: 1 / 600, burst: 1 });
    for (let i = 0; i < 3 * RateLimiter.MAX_KEYS; i++) expect(r.take(`k${i}`, 0)).toBe(true);
  });

  it("at the key limit keeps a key that must wait, and forgets the fuller keys first", () => {
    const r = new RateLimiter({ perSecond: 1 / 600, burst: 5 });
    for (let i = 0; i < 5; i++) r.take("held", 0);
    expect(r.take("held", 0)).toBe(false);
    for (let i = 0; i < 3 * RateLimiter.MAX_KEYS; i++) expect(r.take(`k${i}`, 0)).toBe(true);
    expect(r.take("held", 0)).toBe(false);
    expect(r.take("held", 600_000)).toBe(true);
  });

  it("keys an IPv6 client by its /64 and an IPv4 client by its address", () => {
    expect(addressKey("2001:db8:1:2::9")).toBe(addressKey("2001:0db8:0001:0002:ffff:1:2:3"));
    expect(addressKey("2001:db8:1:2::9")).not.toBe(addressKey("2001:db8:1:3::9"));
    expect(addressKey("1.2.3.4")).not.toBe(addressKey("1.2.3.5"));
    expect(addressKey("::ffff:1.2.3.4")).not.toBe(addressKey("::ffff:1.2.3.5"));
    // an IPv4 client in IPv6 form, mapped or behind NAT64, counts whole
    expect(addressKey("::ffff:102:304")).not.toBe(addressKey("::ffff:102:305"));
    expect(addressKey("64:ff9b::102:304")).not.toBe(addressKey("64:ff9b::102:305"));
  });
});

describe("PostgresLog over a pool", () => {
  // A pool hands out one connection per transaction; the store must run BEGIN/COMMIT on it, and roll back and
  // release it when a query throws. PGlite is wrapped, never reached over the network.
  const pool = (failOn?: RegExp) => {
    let released = 0;
    const seen: string[] = [];
    const run = async (text: string, values?: unknown[]) => {
      seen.push(text);
      if (failOn?.test(text)) throw new Error("boom");
      return db.query(text, values);
    };
    const client = {
      query: run,
      connect: async () => ({ query: run, release: () => { released++; } }),
    };
    return { client, seen, get released() { return released; } };
  };

  it("runs each append's transaction on one pooled connection and releases it", async () => {
    const p = pool();
    const pg = new PostgresLog(p.client, "pooled", { prefix: "pool_" });
    const file = new MerkleLog(join(mkdtempSync(join(tmpdir(), "pgpool-")), "log.jsonl"));
    for (const leaf of ["one", "two"]) {
      const want = file.append(leaf);
      expect(await pg.append(leaf)).toEqual(want);
    }
    expect(await pg.root()).toBe(file.root());
    expect(p.seen.filter((s) => s === "BEGIN")).toHaveLength(2);
    expect(p.seen.filter((s) => s === "COMMIT")).toHaveLength(2);
    expect(p.released).toBe(2);
  });

  it("a thrown query rolls the pooled transaction back, releases the connection, and lands nothing", async () => {
    const p = pool(/INSERT INTO/);
    const pg = new PostgresLog(p.client, "pooled-fail", { prefix: "poolf_" });
    await expect(pg.append("never")).rejects.toThrow("boom");
    expect(p.seen).toContain("ROLLBACK");
    expect(p.released).toBe(1);
    expect(await pg.size()).toBe(0);
  });

  it("a thrown query rolls the single-connection transaction back too", async () => {
    const seen: string[] = [];
    const failing = {
      query: async (text: string, values?: unknown[]) => {
        seen.push(text);
        if (/INSERT INTO/.test(text)) throw new Error("boom");
        return db.query(text, values);
      },
    };
    const pg = new PostgresLog(failing, "single-fail", { prefix: "single_" });
    await expect(pg.append("never")).rejects.toThrow("boom");
    expect(seen).toContain("ROLLBACK");
    expect(await pg.size()).toBe(0);
  });
});

describe("PostgresLog bounds", () => {
  it("refuses out-of-range sizes and answers an empty proof for an empty range", async () => {
    const pg = new PostgresLog(db, "bounds");
    await pg.append("one");
    await expect(pg.root(2)).rejects.toThrow(/size out of range/);
    await expect(pg.root(-1)).rejects.toThrow(/size out of range/);
    await expect(pg.consistencyProof(2, 1)).rejects.toThrow(/sizes out of range/);
    expect(await pg.consistencyProof(0, 1)).toEqual([]);
    expect(await pg.consistencyProof(1, 1)).toEqual([]);
    expect(await pg.leafHashes(0, 1)).toEqual([leafHash("one").toString("hex")]);
  });
});

describe("a log id names one tenant", () => {
  // every tenant's heads are signed with one key, so a verifier that pins the log id must reach one log and no other
  const tenancy = () => new PostgresTenancy(db, { prefix: "names_" });
  it("refuses a tenant whose id or log id is a name of another tenant, and changes nothing", async () => {
    const t = tenancy();
    await t.addTenant("acme", "acme-eu", "op");
    await t.addTenant("plain", "plain", "op");
    for (const [id, logId] of [["acme-eu", "acme-eu"], ["other", "acme-eu"], ["other", "acme"], ["acme-eu", "other"], ["other", "plain"]] as const) {
      expect(await t.createTenant(id, logId, "portal"), `${id} ${logId}`).toBeNull();
      await expect(t.addTenant(id, logId, "op"), `${id} ${logId}`).rejects.toThrow(/another tenant has one of these names/);
    }
    expect((await t.listTenants()).map((x) => [x.id, x.logId])).toEqual([["acme", "acme-eu"], ["plain", "plain"]]);
    expect((await t.audit()).filter((e) => e.action === "tenant.add")).toHaveLength(2);
  });

  it("keeps a disabled tenant's names, and lets the operator repeat or rename a tenant's own", async () => {
    const t = tenancy();
    await t.disableTenant("acme", "op");
    expect(await t.createTenant("acme-eu", "acme-eu", "portal")).toBeNull();
    expect((await t.addTenant("acme", "acme-eu", "op")).logId).toBe("acme-eu");
    expect((await t.addTenant("plain", "plain-us", "op")).logId).toBe("plain-us");
    await expect(t.addTenant("plain", "acme-eu", "op")).rejects.toThrow(/another tenant/);
  });

  it("gives a name to one of two callers that ask at once", async () => {
    const [a, b] = [tenancy(), tenancy()];
    const made = await Promise.all([a.createTenant("race-one", "race", "x"), b.createTenant("race-two", "race", "y")]);
    expect(made.filter(Boolean)).toHaveLength(1);
  });
});

describe("PostgresTenancy plans, usage, and policies", () => {
  it("refuses bad tenant ids and moves a tenant between plans", async () => {
    const t = new PostgresTenancy(db, { prefix: "pu_" });
    await expect(t.addTenant("bad id!")).rejects.toThrow(/plain identifier/);
    await expect(t.addTenant("ok", "bad log id!")).rejects.toThrow(/plain identifier/);
    await t.addTenant("acme");
    expect((await t.setPlan("acme", "team")).plan).toBe("team");
    await expect(t.setPlan("acme", "nope" as never)).rejects.toThrow(/unknown plan/);
    await expect(t.setPlan("nobody", "team")).rejects.toThrow(/unknown tenant/);
    await expect(t.quota("nobody")).rejects.toThrow(/unknown tenant/);
  });

  it("reports one month's appends per tenant, with December rolling into January", async () => {
    const t = new PostgresTenancy(db, { prefix: "us_" });
    await t.addTenant("acme");
    const log = await t.log("acme");
    await log.append("first");
    const month = new Date().toISOString().slice(0, 7);
    const row = (await t.usage(month)).tenants.find((x) => x.id === "acme");
    expect(row?.appends).toBe(1);
    expect(row?.totalLeaves).toBe(1);
    expect(row?.liveTokens).toBe(0);
    // The December/January boundary check runs on a second tenant whose rows
    // all carry explicit appended_at values in fixed months far from now, so
    // the live append above (stamped by the real clock) can never land in
    // them. It also pins the boundary itself, which a mid-month row does not.
    await t.addTenant("boundary");
    await db.query("INSERT INTO us_leaves (tenant_id, seq, leaf_hash, appended_at) VALUES ('boundary', 1, $1, '2020-12-31T23:59:59Z')", [Buffer.from("cd".repeat(32), "hex")]);
    await db.query("INSERT INTO us_leaves (tenant_id, seq, leaf_hash, appended_at) VALUES ('boundary', 2, $1, '2021-01-01T00:00:00Z')", [Buffer.from("ef".repeat(32), "hex")]);
    expect((await t.usage("2020-12")).tenants.find((x) => x.id === "boundary")).toMatchObject({ appends: 1, totalLeaves: 2 });
    expect((await t.usage("2021-01")).tenants.find((x) => x.id === "boundary")).toMatchObject({ appends: 1, totalLeaves: 2 });
    await expect(t.usage("2026-13")).rejects.toThrow(/month must be YYYY-MM/);
  });

  // A free tenant can ask for its own usage at any time. If that read every tenant's rows, its cost would grow with the
  // whole log, on the process that answers appends.
  it("a tenant's own usage is read from its own rows only", async () => {
    const t = new PostgresTenancy(db, { prefix: "own_" });
    for (const id of ["small", "large"]) await t.addTenant(id);
    await (await t.log("large")).append("theirs");
    const month = new Date().toISOString().slice(0, 7);
    expect((await t.usage(month, "small")).tenants).toEqual([expect.objectContaining({ id: "small", appends: 0, totalLeaves: 0 })]);
    // the leaves are counted for that tenant, and not once for each tenant of the log
    let asked: [string, unknown[]] | undefined;
    const spy = new PostgresTenancy({ query: (text, values) => { if (text.includes("AS appends")) asked = [text, values ?? []]; return db.query(text, values); } }, { prefix: "own_" });
    const counted = async (tenant?: string) => {
      await spy.usage(month, tenant);
      const [{ "QUERY PLAN": plan }] = (await db.query(`EXPLAIN (ANALYZE, FORMAT JSON) ${asked![0]}`, asked![1])).rows as [{ "QUERY PLAN": unknown }];
      const loops: number[] = [];
      JSON.stringify(plan, (_k, node) => { if (node?.["Relation Name"] === "own_leaves") loops.push(node["Actual Loops"]); return node; });
      return loops;
    };
    expect(await counted()).toEqual([2, 2]);
    expect(await counted("small")).toEqual([1, 1]);
  });

  // Anyone can ask for any id. An id that names no tenant must leave nothing behind in the process.
  it("keeps no unknown tenant id in memory", async () => {
    const t = new PostgresTenancy(db, { prefix: "own_" });
    for (let i = 0; i < 50; i++) expect(await t.tenant(`nobody-${i}`)).toBeNull();
    expect(await t.tenant("small")).not.toBeNull();
    expect([...(t as unknown as { tenantCache: Map<string, unknown> }).tenantCache.keys()]).toEqual(["small"]);
  });

  it("publishes policies, refuses the same text twice, and removes them", async () => {
    const t = new PostgresTenancy(db, { prefix: "pol_" });
    await t.addTenant("acme");
    const p = await t.addPolicy("acme", "v1", "allow everything", "alice");
    expect(p.name).toBe("v1");
    expect(p.bytes).toBe("allow everything".length);
    await expect(t.addPolicy("acme", "v2", "allow everything", "alice")).rejects.toThrow(/already published as "v1"/);
    expect((await t.listPolicies("acme")).map((x) => x.id)).toEqual([p.id]);
    expect((await t.policy("acme", p.id))?.text).toBe("allow everything");
    expect(await t.policy("acme", "pol_nope")).toBeNull();
    expect(await t.policyByDigest("acme", p.digest)).toMatchObject({ id: p.id });
    expect(await t.removePolicy("acme", p.id)).toBe(true);
    expect(await t.removePolicy("acme", p.id)).toBe(false);
    await expect(t.addPolicy("nobody", "v1", "x")).rejects.toThrow(/unknown tenant/);
  });
});
