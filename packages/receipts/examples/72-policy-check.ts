// Aspect: checking a draft policy against the configured tools before it is saved. Source: src/policy-check.ts, src/cli.ts
// Run:    node examples/72-policy-check.ts
//
// The gateway config shipped in deploy/gateway/example describes two REST tools with an inputSchema, a fact lookup, and
// a precommitted refund tool. `policy check` builds a Cedar schema from them and runs Cedar's own validator on a policy.
// The shipped policy passes; a draft that permits a refund of any amount is flagged; a draft that reads a misspelt
// argument fails. Nothing is called: no upstream, no gateway, and no model.
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { loadConfig } from "../src/config.ts";
import { checkPolicy } from "../src/policy-check.ts";
import { out, step } from "./_out.ts";

const dir = out("72-policy-check");
const configFile = resolve(import.meta.dirname, "..", "..", "..", "deploy", "gateway", "example", "config", "gateway.json");
const shipped = readFileSync(join(dirname(configFile), "policy.cedar"), "utf8");
const check = (...args: string[]) => spawnSync(process.execPath, [resolve(import.meta.dirname, "..", "src", "cli.ts"), "policy", "check", "--config", configFile, ...args], { encoding: "utf8" });

step(1, "the shipped policy against the shipped config: nothing to report");
const clean = check();
console.log(clean.stdout.trim());
if (clean.status !== 0 || !clean.stdout.includes("0 errors, 0 warnings")) throw new Error(clean.stderr || "the shipped policy should check clean");

step(2, "a draft that permits orders.refund for any amount: Cedar accepts it, and the check flags it");
const wide = join(dir, "any-amount.cedar");
writeFileSync(wide, shipped.replace(/permit\(principal == Agent::"support-agent"[\s\S]*\};/, 'permit(principal == Agent::"support-agent", action == Action::"orders.refund", resource);'));
const flagged = check("--policy", wide);
console.log(flagged.stdout.trim());
if (flagged.status !== 0 || !flagged.stdout.includes("orders.refund (precommit) with no condition")) throw new Error(flagged.stderr || "the refund of any amount should be flagged");

step(3, "a draft that reads context.args.amonut: it fails validation, so the command exits 1");
const misspelt = join(dir, "misspelt.cedar");
writeFileSync(misspelt, shipped.replace("context.args.amount > 0", "context.args.amonut > 0"));
const failed = check("--policy", misspelt);
console.log(failed.stdout.trim());
if (failed.status !== 1 || !failed.stdout.includes("did you mean `amount`?")) throw new Error(failed.stderr || "the misspelt argument should fail validation");

step(4, "the same check from code, as the console runs it before it saves");
const errors = checkPolicy(readFileSync(misspelt, "utf8"), loadConfig(configFile)).filter((f) => f.level === "error");
console.log(`   ${errors.length} error: ${errors[0]?.message}`);
console.log("\nOK");
