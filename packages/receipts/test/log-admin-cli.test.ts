// The operator's takeover-relevant commands leave an audit entry with the actor cli:<user>@<host>, like the other
// log-admin commands. The CLI runs as a child process on a PGlite directory (test/pg-standin.cjs stands in for `pg`).
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { hostname, tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { dirCheckpoints, postgresCheckpoints, type CheckpointStore } from "../src/checkpoints.ts";
import { generateKeyPair, writeKeyPair } from "../src/crypto.ts";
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
    const key = generateKeyPair();
    const signer = localSigner(key);
    const logKey = ["--log-key", writeKeyPair(key, join(dir, "keys"), "log").pubFile];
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

    const sound = run("heads", "check", ...logKey, "--checkpoint-dir", checkpointDir);
    expect([sound.status, sound.stderr]).toEqual([0, ""]);
    expect(sound.stdout).toMatch(/PASS {2}kept {13}database: 2 of 2 stored heads name the log's root at their size/);
    expect(sound.stdout).toContain(`${checkpointDir}: 2 of 2 stored heads`);
    expect(sound.stdout).toMatch(/PASS {2}acme {13}database: 0 of 0 stored heads/);
    expect(sound.stdout.trimEnd()).toMatch(/RESULT: EVERY STORED HEAD IS IN THE LOG'S HISTORY$/);

    // a head over leaves the table does not hold, in the directory others read
    await save(dirCheckpoints(checkpointDir), 3, rootOf([leafHash("a"), leafHash("b"), leafHash("not c")]));
    const forked = run("heads", "check", "kept", ...logKey, "--checkpoint-dir", checkpointDir);
    expect(forked.status).toBe(1);
    expect(forked.stdout).toMatch(/FAIL {2}kept {13}.*checkpoints: the head at size 3 names the log's root at that size {2}\(the log's root at that size is \w{12}, the head names \w{12}\)/);
    expect(forked.stdout.trimEnd()).toMatch(/RESULT: A STORED HEAD IS NOT IN THE LOG'S HISTORY$/);
    expect(forked.stdout).not.toContain("acme");
    // the database's own heads are still sound, and a tenant that does not exist is an error, not a pass
    expect(run("heads", "check", "kept", ...logKey).status).toBe(0);
    const unknown = run("heads", "check", "nobody", ...logKey);
    expect(unknown.status).not.toBe(0);
    expect(unknown.stderr).toMatch(/unknown tenant nobody/);
    // a head counts only under the log's key, and a directory that is not there is an error, not a directory of no heads
    const keyless = run("heads", "check", "kept");
    expect([keyless.status, keyless.stderr]).toEqual([1, "error: heads check needs --log-url <url> or --log-key <pub>: a stored head counts only when a key of the log signed it\n"]);
    const typo = run("heads", "check", "kept", ...logKey, "--checkpoint-dir", `${checkpointDir}-typo`);
    expect([typo.status, typo.stderr]).toEqual([1, `error: ${checkpointDir}-typo is not a directory\n`]);
  }, 120_000);
});

// Who may use the admin page is decided on the server's command line, where the operator already has the database:
// an account has a name the audit trail records and a token printed once, and it can be taken away.
describe("log-admin operator and tenant enable", () => {
  it("operator add prints a token once and stores its hash, list shows the account, revoke ends it, and each is in the trail with the operator of the command", async () => {
    const add = run("operator", "add", "dana@ops.example");
    expect(add.status).toBe(0);
    const token = add.stdout.trim();
    expect(token).toMatch(/^[0-9a-f]{64}$/);
    expect(add.stderr).toMatch(/shown once, stored as hash [0-9a-f]{12}/);
    const again = run("operator", "add", "dana@ops.example");
    expect(again.status).not.toBe(0);
    expect(again.stderr).toMatch(/has a live token; revoke it first/);
    const list = run("operator", "list");
    expect(list.stdout).toMatch(/^dana@ops\.example\s+[0-9a-f]{12}  created \d{4}-/m);
    expect(list.stdout).not.toContain(token);

    let db = new PGlite(dir);
    expect(await new PostgresTenancy(db).operatorOf(token)).toBe("dana@ops.example");
    await db.close();
    expect([run("operator", "revoke", "dana@ops.example").status, run("operator", "revoke", "dana@ops.example").status !== 0]).toEqual([0, true]);
    expect(run("operator", "list").stdout).toMatch(/dana@ops\.example.*REVOKED/);
    db = new PGlite(dir);
    const tenancy = new PostgresTenancy(db);
    expect(await tenancy.operatorOf(token)).toBeNull();
    const trail = (await tenancy.audit({ limit: 50 })).filter((e) => e.action.startsWith("operator."));
    await db.close();
    expect(trail.map((e) => [e.action, e.actor, e.detail.name])).toEqual([["operator.revoke", actor, "dana@ops.example"], ["operator.add", actor, "dana@ops.example"]]);
    expect(JSON.stringify(trail)).not.toContain(token);
  }, 120_000);

  it("tenant enable undoes tenant disable, and either one fails for a tenant that does not exist", async () => {
    const state = async () => {
      const db = new PGlite(dir);
      try {
        return (await new PostgresTenancy(db).listTenants()).find((t) => t.id === "acme")!.disabledAt;
      } finally {
        await db.close();
      }
    };
    expect(run("tenant", "disable", "acme").stdout).toBe("tenant acme disabled\n");
    expect(await state()).not.toBeNull();
    expect(run("tenant", "enable", "acme").stdout).toBe("tenant acme enabled\n");
    expect(await state()).toBeNull();
    for (const verb of ["disable", "enable"]) {
      const r = run("tenant", verb, "nobody");
      expect(r.status).not.toBe(0);
      expect(r.stderr).toMatch(/unknown tenant nobody/);
    }
    expect((await audit()).filter((e) => e.action === "tenant.disable" || e.action === "tenant.enable").map((e) => [e.action, e.actor])).toEqual([["tenant.enable", actor], ["tenant.disable", actor]]);
  }, 120_000);
});

// A shared admin token signed nobody in by name. A deployment that still passes one must hear that it does nothing
// now, at start and in words, and not come up with an admin page that silently differs from the one it asked for.
describe("the log command and the admin page", () => {
  it("refuses the retired --admin-token-env with what replaced it, and --admin-host without a database", () => {
    const log = (...args: string[]) => spawnSync(process.execPath, ["--require", standin, cli, "log", ...args], { encoding: "utf8", timeout: 60_000, env: { ...process.env, DB_URL: "standin", PG_STANDIN_DIR: dir, ADMIN_TOKEN: "a-shared-token" } });
    const retired = log("--db-env", "DB_URL", "--admin-token-env", "ADMIN_TOKEN");
    expect(retired.status).not.toBe(0);
    expect(retired.stderr).toMatch(/--admin-token-env is gone: the admin page is served for --admin-host <name>, and each operator signs in with a token of their own \(log-admin operator add <name>\)/);
    const noDatabase = log("--file", join(dir, "log.jsonl"), "--key", writeKeyPair(generateKeyPair(), join(dir, "keys"), "log").keyFile, "--admin-host", "admin.example.test");
    expect(noDatabase.status).not.toBe(0);
    expect(noDatabase.stderr).toMatch(/the admin page needs --db-env/);
  }, 120_000);
});
