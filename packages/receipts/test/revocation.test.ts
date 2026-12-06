// A revocation reads the list, adds a digest, and writes the list back. Two revocations at the same time must both
// stay in the file: a lost one is a grant that is in force again, with no sign of it.
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { writeRevokedGrants } from "../src/revocation.ts";

it("loses no revocation when many processes revoke at the same time", async () => {
  const file = join(mkdtempSync(join(tmpdir(), "revoked-")), "revoked.json");
  const module = join(import.meta.dirname, "..", "src", "revocation.ts");
  const startAt = Date.now() + 1500;
  const revoker = (w: number) =>
    new Promise<void>((done, fail) => {
      const script = `import { createRevocationList } from ${JSON.stringify(module)}; const list = createRevocationList(${JSON.stringify(file)}); await new Promise((r) => setTimeout(r, ${startAt} - Date.now())); for (let k = 0; k < 50; k++) list.add("w${w}-" + k);`;
      const child = spawn(process.execPath, ["--input-type=module", "-e", script], { stdio: ["ignore", "ignore", "inherit"] });
      child.on("exit", (code) => (code === 0 ? done() : fail(new Error(`revoker ${w} exited ${code}`))));
    });
  await Promise.all(Array.from({ length: 8 }, (_, w) => revoker(w)));
  const listed = JSON.parse(readFileSync(file, "utf8")) as string[];
  expect(listed.sort()).toEqual(Array.from({ length: 8 }, (_, w) => Array.from({ length: 50 }, (_, k) => `w${w}-${k}`)).flat().sort());
}, 60_000);

it("leaves no temporary file when the list cannot be written", () => {
  const dir = mkdtempSync(join(tmpdir(), "revoked-"));
  // a directory that is not empty cannot be replaced by a file, so the rename fails
  const file = join(dir, "revoked.json");
  mkdirSync(file);
  writeFileSync(join(file, "keep"), "");
  expect(() => writeRevokedGrants(file, ["a".repeat(64)])).toThrow();
  expect(readdirSync(dir)).toEqual(["revoked.json"]);
});
