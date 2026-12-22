// The Postgres log on a real Postgres, for what PGlite cannot give: connections that overlap. Two log servers share
// one database, as two instances of the hosted log would, each with its own pool. Clients append to both at once while
// others poll GET /head. Afterwards every answer is measured against the table: an append's head is the table's root at
// that size and its leaf is where the answer says, and every polled head is a root the table had. A head that fails
// would be a log that signed two histories. The portal's member changes run here too, for the same reason: two
// instances that change the owners of one tenant at once.
// Postgres runs in Docker (the image the state package's pgvector test uses; any Postgres would do). Without a Docker
// daemon the suite says so and skips, the way the language examples skip a missing toolchain; it never passes vacuously.
import { execSync, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { dsseVerify, generateKeyPair, type Envelope } from "../src/crypto.ts";
import { leafHash, rootOf, verifyConsistency, verifyInclusion } from "../src/log.ts";
import { postgresResolver, serveLog, type RunningLog } from "../src/log-sink.ts";
import { PostgresLog, PostgresTenancy, type PostgresLike } from "../src/log-store.ts";
import { PortalStore } from "../src/portal.ts";
import type { TreeHead } from "../src/receipt.ts";

const dockerUp = (() => {
  try {
    return spawnSync("docker", ["info"], { encoding: "utf8", timeout: 10_000 }).status === 0;
  } catch {
    return false;
  }
})();

type Pool = PostgresLike & { end(): Promise<void> };
const TOKEN = "postgres-test-token";
const headOf = (env: Envelope) => JSON.parse(Buffer.from(env.payload, "base64").toString()) as TreeHead;

describe.skipIf(!dockerUp)("the log on Postgres in Docker: two instances, concurrent appends, heads polled meanwhile", () => {
  let container = "";
  const pools: Pool[] = [];
  const servers: RunningLog[] = [];
  const key = generateKeyPair();

  beforeAll(async () => {
    container = `agent-custody-log-${process.pid}`;
    execSync(`docker run -d --rm --name ${container} -e POSTGRES_PASSWORD=pw -p 127.0.0.1:0:5432 pgvector/pgvector:pg16`, { stdio: "ignore", timeout: 120_000 });
    const port = execSync(`docker port ${container} 5432/tcp`, { encoding: "utf8" }).trim().split(":").pop();
    for (let i = 0; i < 60; i++) {
      if (spawnSync("docker", ["exec", container, "pg_isready", "-U", "postgres"], { encoding: "utf8" }).status === 0) break;
      await new Promise((r) => setTimeout(r, 1000));
    }
    // pg is an optional peer with no bundled types; loaded the way the CLI loads it
    const { Pool } = createRequire(import.meta.url)("pg") as { Pool: new (o: { connectionString: string; max: number }) => Pool };
    for (let i = 0; i < 2; i++) pools.push(new Pool({ connectionString: `postgres://postgres:pw@127.0.0.1:${port}/postgres`, max: 8 }));
    for (let i = 0; i < 30; i++) {
      try {
        await pools[0]!.query("SELECT 1");
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
    await new PostgresTenancy(pools[0]!).addTenant("default", "log.example.test");
    // each server has its own pool and its own tenancy, and so its own PostgresLog: two processes in all but name
    for (const pool of pools) servers.push(await serveLog(postgresResolver(new PostgresTenancy(pool), { staticTokens: [TOKEN] }), key, { port: 0, rateLimit: { perSecond: 10_000, burst: 10_000 } }));
  }, 180_000);

  afterAll(async () => {
    for (const s of servers) await s.close();
    for (const p of pools) await p.end();
    if (container) spawnSync("docker", ["rm", "-f", container], { stdio: "ignore" });
  });

  const tableLeaves = async (tenant: string): Promise<Buffer[]> => ((await pools[0]!.query("SELECT leaf_hash FROM log_leaves WHERE tenant_id = $1 ORDER BY seq", [tenant])).rows as { leaf_hash: Buffer }[]).map((r) => Buffer.from(r.leaf_hash));

  it("signs one history: every append's head and every polled head is the table's root at its size", async () => {
    const append = async (server: RunningLog, leaf: string) => {
      const r = await fetch(new URL("append", server.url), { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` }, body: JSON.stringify({ leafHash: leafHash(leaf).toString("hex") }) });
      expect(r.status, await r.clone().text()).toBe(200);
      return { leaf, ...((await r.json()) as { inclusion: { leafIndex: number; treeSize: number; hashes: string[] }; treeHead: Envelope }) };
    };
    let appending = true;
    const polled: TreeHead[] = [];
    const pollers = servers.map(async (s) => {
      while (appending) {
        const r = await fetch(new URL("head", s.url));
        expect(r.status).toBe(200);
        polled.push(headOf(((await r.json()) as { treeHead: Envelope }).treeHead));
      }
    });
    const answers: Awaited<ReturnType<typeof append>>[] = [];
    for (let wave = 0; wave < 4; wave++) {
      answers.push(...(await Promise.all(Array.from({ length: 20 }, (_, i) => append(servers[i % 2]!, `wave-${wave}-leaf-${i}`)))));
    }
    appending = false;
    await Promise.all(pollers);

    const leaves = await tableLeaves("default");
    expect(leaves).toHaveLength(80);
    expect(answers.map((a) => a.inclusion.leafIndex).sort((x, y) => x - y)).toEqual(Array.from({ length: 80 }, (_, i) => i));
    for (const a of answers) {
      expect(dsseVerify(a.treeHead, [key]).ok).toBe(true);
      const head = headOf(a.treeHead);
      expect(head.treeSize).toBe(a.inclusion.treeSize);
      expect(leaves[a.inclusion.leafIndex]!.toString("hex"), `leaf ${a.leaf} is at index ${a.inclusion.leafIndex}`).toBe(leafHash(a.leaf).toString("hex"));
      expect(head.rootHash, `the head an append signed at size ${head.treeSize}`).toBe(rootOf(leaves, head.treeSize));
      expect(verifyInclusion(leafHash(a.leaf), a.inclusion, head.rootHash)).toBe(true);
    }
    expect(polled.length).toBeGreaterThan(0);
    for (const head of polled) expect(head.rootHash, `a polled head at size ${head.treeSize}`).toBe(rootOf(leaves, head.treeSize));
    // and the servers prove it themselves, each from the other's appends
    const proof = (await (await fetch(new URL("consistency?old=37&new=80", servers[1]!.url))).json()) as { hashes: string[] };
    expect(verifyConsistency(37, rootOf(leaves, 37), 80, rootOf(leaves, 80), proof.hashes)).toBe(true);
  }, 120_000);

  it("takes over a tenant's leaves that have no stored subtrees while two instances append to it", async () => {
    await new PostgresTenancy(pools[0]!).addTenant("older", "older.example.test");
    // what a release that kept the tree in memory left behind: leaves, and nothing else
    for (let i = 0; i < 50; i++) await pools[0]!.query("INSERT INTO log_leaves (tenant_id, seq, leaf_hash) VALUES ($1, $2, $3)", ["older", i, leafHash(`old-${i}`)]);
    const [one, two] = pools.map((p) => new PostgresLog(p, "older")) as [PostgresLog, PostgresLog];
    const answers = await Promise.all(Array.from({ length: 24 }, (_, i) => (i % 2 ? one : two).append(`new-${i}`).then((a) => ({ leaf: `new-${i}`, ...a }))));
    const [rootAt40, proof] = await Promise.all([one.root(40), two.consistencyProof(40, 74)]);
    const leaves = await tableLeaves("older");
    expect(leaves).toHaveLength(74);
    for (const a of answers) {
      expect(leaves[a.leafIndex]!.toString("hex")).toBe(leafHash(a.leaf).toString("hex"));
      expect(a.rootHash).toBe(rootOf(leaves, a.treeSize));
      expect(verifyInclusion(leafHash(a.leaf), a, a.rootHash)).toBe(true);
    }
    expect(rootAt40).toBe(rootOf(leaves, 40));
    expect(verifyConsistency(40, rootAt40, 74, rootOf(leaves, 74), proof)).toBe(true);
  }, 120_000);

  it("gives a log id to one tenant when two instances add tenants at once, while a tenant's appends go on", async () => {
    const [one, two] = pools.map((p) => new PostgresTenancy(p)) as [PostgresTenancy, PostgresTenancy];
    await one.addTenant("busy", "busy.example.test");
    const appends = Promise.all(Array.from({ length: 10 }, (_, i) => new PostgresLog(pools[0]!, "busy").append(`leaf-${i}`)));
    for (let i = 0; i < 10; i++) {
      // the log id of one is the id of the other: no unique column would refuse it
      const made = await Promise.all([one.createTenant(`own-${i}`, `shared-${i}`), two.createTenant(`shared-${i}`)]);
      expect(made.filter(Boolean), String(i)).toHaveLength(1);
    }
    expect(await appends).toHaveLength(10);
  }, 60_000);

  it("keeps an owner when two instances demote and remove the two owners of a tenant at once", async () => {
    await new PostgresTenancy(pools[0]!).addTenant("two-owners", "two-owners.example.test");
    const [one, two] = pools.map((p) => new PortalStore(p)) as [PortalStore, PortalStore];
    const owners: string[] = [];
    for (const email of ["a@two-owners.example", "b@two-owners.example"]) {
      const u = await one.createUser(email, "a-long-enough-password");
      await one.addMember(u.id, "two-owners", "owner");
      owners.push(u.id);
    }
    expect(await two.members("two-owners")).toHaveLength(2);
    // a third connection holds the table until both changes wait, so each starts before the other ends
    const hold = await (pools[0] as Pool & { connect(): Promise<PostgresLike & { release(): void }> }).connect();
    await hold.query("BEGIN");
    await hold.query("LOCK TABLE portal_members IN SHARE MODE");
    const changes = Promise.all([one.setRole("two-owners", owners[0]!, "admin"), two.removeMember("two-owners", owners[1]!)]);
    for (let i = 0; i < 200; i++) {
      const waiting = Number(((await pools[1]!.query("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")).rows[0] as { n: string }).n);
      if (waiting >= 2) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    await hold.query("COMMIT");
    hold.release();
    expect((await changes).sort()).toEqual([false, true]);
    expect((await one.members("two-owners")).filter((m) => m.role === "owner")).toHaveLength(1);
  }, 60_000);
});
