// The operator's takeover-relevant commands leave an audit entry with the actor cli:<user>@<host>, like the other
// log-admin commands. The CLI runs as a child process on a PGlite directory (test/pg-standin.cjs stands in for `pg`).
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { hostname, tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { dirCheckpoints, postgresCheckpoints, type CheckpointStore } from "../src/checkpoints.ts";
import { generateKeyPair } from "../src/crypto.ts";
import { leafHash, rootOf } from "../src/log.ts";
import { PostgresTenancy } from "../src/log-store.ts";
import { PortalStore } from "../src/portal.ts";
import { TREEHEAD_TYPE } from "../src/receipt.ts";
import { localSigner } from "../src/signer.ts";

const cli = join(import.meta.dirname, "..", "src", "cli.ts");
const standin = join(import.meta.dirname, "pg-standin.cjs");
const SECRET = "oidc-client-secret-for-this-test";
const actor = `cli:${userInfo().username}@${hostname()}`;
let dir: string;

const run = (...args: string[]) =>
  spawnSync(process.execPath, ["--require", standin, cli, "log-admin", "--db-env", "DB_URL", ...args], { encoding: "utf8", timeout: 60_000, env: { ...process.env, DB_URL: "standin", PG_STANDIN_DIR: dir, ACME_OIDC_SECRET: SECRET } });
const audit = async () => {
  const db = new PGlite(dir);
  try {
    return await new PostgresTenancy(db).audit({ tenant: "acme" });
  } finally {
    await db.close();
  }
};

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "log-admin-cli-"));
  const db = new PGlite(dir);
  await new PostgresTenancy(db).addTenant("acme", "acme", "test");
  const portal = new PortalStore(db);
  const ada = await portal.createUser("ada@acme.example", "a-long-enough-password");
  await portal.addMember(ada.id, "acme", "owner");
  await portal.setMfaSecret(ada.id, Buffer.from("a".repeat(20)).toString("hex"));
  await portal.enableMfa(ada.id);
  await db.close();
}, 60_000);
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("log-admin audit entries for single sign-on and MFA", () => {
  it("sso set, user mfa-reset, and sso remove each write an entry with the operator as the actor, and none holds the secret", async () => {
    const set = run("sso", "set", "acme", "--oidc-issuer", "https://login.acme.example", "--oidc-client-id", "portal-client", "--oidc-secret-env", "ACME_OIDC_SECRET", "--domains", "acme.example,corp.acme.example", "--default-role", "reviewer", "--enforce");
    expect([set.status, set.stderr]).toEqual([0, ""]);
    const reset = run("user", "mfa-reset", "Ada@Acme.example");
    expect([reset.status, reset.stderr]).toEqual([0, ""]);
    const remove = run("sso", "remove", "acme");
    expect([remove.status, remove.stderr]).toEqual([0, ""]);

    const entries = (await audit()).filter((e) => e.action !== "tenant.add");
    expect(entries.map((e) => [e.action, e.actor, e.tenantId])).toEqual([["sso.remove", actor, "acme"], ["user.mfa-reset", actor, "acme"], ["sso.set", actor, "acme"]]);
    expect(entries[1]!.detail).toEqual({ email: "ada@acme.example" });
    expect(entries[2]!.detail).toEqual({ protocol: "oidc", issuer: "https://login.acme.example", domains: ["acme.example", "corp.acme.example"], defaultRole: "reviewer", enforced: true });
    expect(JSON.stringify(entries)).not.toContain(SECRET);
  }, 120_000);

  it("a reset for an address with no account fails and writes no entry", async () => {
    const before = (await audit()).length;
    const r = run("user", "mfa-reset", "nobody@acme.example");
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/no portal account/);
    expect((await audit()).length).toBe(before);
  }, 60_000);
});

// A checkpoint is a head the log signed and gave away. After anything that could have signed one from the wrong tree,
// the operator needs one command that says whether every head kept, in the database and in the directories others
// read, is a head of the history the table still holds, with the exit status as the answer.
describe("log-admin heads check", () => {
  it("exits 0 while every stored head is the table's root at its size, and 1 naming tenant and size once one is not", async () => {
    const checkpointDir = join(dir, "checkpoints");
    const signer = localSigner(generateKeyPair());
    const save = async (store: CheckpointStore, treeSize: number, rootHash: string) => {
      const signedAt = new Date().toISOString();
      await store.save({ tenant: "kept", logId: "kept", treeSize, rootHash, signedAt, envelope: await signer.sign(TREEHEAD_TYPE, { treeSize, rootHash, timestamp: signedAt, log: "kept" }) });
    };
    const db = new PGlite(dir);
    const tenancy = new PostgresTenancy(db);
    await tenancy.addTenant("kept", "kept", "test");
    const log = await tenancy.log("kept");
    for (const leaf of ["a", "b", "c", "d", "e"]) await log.append(leaf);
    for (const size of [2, 5]) {
      await save(postgresCheckpoints(db), size, await log.root(size));
      await save(dirCheckpoints(checkpointDir), size, await log.root(size));
    }
    await db.close();

    const sound = run("heads", "check", "--checkpoint-dir", checkpointDir);
    expect([sound.status, sound.stderr]).toEqual([0, ""]);
    expect(sound.stdout).toMatch(/PASS {2}kept {13}database: 2 of 2 stored heads name the log's root at their size/);
    expect(sound.stdout).toContain(`${checkpointDir}: 2 of 2 stored heads`);
    expect(sound.stdout).toMatch(/PASS {2}acme {13}database: 0 of 0 stored heads/);
    expect(sound.stdout.trimEnd()).toMatch(/RESULT: EVERY STORED HEAD IS IN THE LOG'S HISTORY$/);

    // a head over leaves the table does not hold, in the directory others read
    await save(dirCheckpoints(checkpointDir), 3, rootOf([leafHash("a"), leafHash("b"), leafHash("not c")]));
    const forked = run("heads", "check", "kept", "--checkpoint-dir", checkpointDir);
    expect(forked.status).toBe(1);
    expect(forked.stdout).toMatch(/FAIL {2}kept {13}.*checkpoints: the head at size 3 names the log's root at that size {2}\(the log's root at that size is \w{12}, the head names \w{12}\)/);
    expect(forked.stdout.trimEnd()).toMatch(/RESULT: A STORED HEAD IS NOT IN THE LOG'S HISTORY$/);
    expect(forked.stdout).not.toContain("acme");
    // the database's own heads are still sound, and a tenant that does not exist is an error, not a pass
    expect(run("heads", "check", "kept").status).toBe(0);
    const unknown = run("heads", "check", "nobody");
    expect(unknown.status).not.toBe(0);
    expect(unknown.stderr).toMatch(/unknown tenant nobody/);
  }, 120_000);
});
