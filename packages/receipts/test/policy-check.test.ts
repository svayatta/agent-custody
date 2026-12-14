// policy check: a draft policy against the tools a gateway config describes, before it is saved. A replay of recorded
// calls cannot show a permit that is wider than meant for calls not made yet, an argument name the tool does not have,
// or a tool that no rule reaches. Each test is one of those mistakes, made in the config shipped for people to copy, and
// shows what the mistake would do at run time before it shows that the check reports it.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildFixture, POLICY } from "../scripts/fixture.ts";
import { loadConfig } from "../src/config.ts";
import { checkPolicy } from "../src/policy-check.ts";
import { evaluate } from "../src/policy.ts";
import { initRefunds } from "../src/refunds-init.ts";

const example = join(import.meta.dirname, "..", "..", "..", "deploy", "gateway", "example", "config");
const cfg = loadConfig(join(example, "gateway.json"));
const shipped = readFileSync(join(example, "policy.cedar"), "utf8");
const cli = join(import.meta.dirname, "..", "src", "cli.ts");
const flagged = (text: string, c = cfg) => checkPolicy(text, c).filter((f) => f.level !== "ok");
const lineOf = (text: string, part: string) => text.slice(0, text.indexOf(part)).split("\n").length;
const refund = (amount: number) => ({ agentId: "support-agent", tool: "orders.refund", context: { args: { order_id: "ord_1", amount }, facts: { order: { status: "delivered", total: 4200 } } } });

// the refund rule as someone might write it in a hurry: the right agent and the right tool, and nothing else
const anyAmount = shipped.replace(/permit\(principal == Agent::"support-agent"[\s\S]*\};/, 'permit(principal == Agent::"support-agent", action == Action::"orders.refund", resource);');

describe("policy check", () => {
  it("finds nothing to report in the policies the project writes for people, so a finding is worth reading", () => {
    expect(flagged(shipped)).toEqual([]);
    const dir = join(mkdtempSync(join(tmpdir(), "policy-check-init-")), "refunds");
    const init = initRefunds({ dir, limit: 5000, currency: "gbp", ttlHours: 24, print: () => {} });
    const initCfg = loadConfig(init.configFile);
    expect(flagged(readFileSync(initCfg.policyFile!, "utf8"), initCfg)).toEqual([]);
    const fx = buildFixture(join(mkdtempSync(join(tmpdir(), "policy-check-fx-")), "fx"));
    expect(flagged(POLICY, loadConfig(fx.configFile))).toEqual([]);
  });

  it("flags a draft that permits orders.refund for any amount, which Cedar alone accepts and a replay of past calls cannot show", () => {
    expect(anyAmount).not.toBe(shipped);
    // what the draft would do: a refund far over the order's total, which the shipped policy refuses, is allowed
    expect(evaluate(shipped, refund(10_000_000)).decision).toBe("deny");
    expect(evaluate(anyAmount, refund(10_000_000)).decision).toBe("allow");
    const findings = flagged(anyAmount);
    expect(findings).toEqual([{ level: "warn", check: "precommit", message: expect.stringContaining('permits orders.refund (precommit) with no condition, for Agent::"support-agent"') }]);
    expect(findings[0]!.message).toContain(`(line ${lineOf(anyAmount, 'permit(principal == Agent::"support-agent"')})`);
    // a permit with no condition on a tool that is not precommitted is what the shipped policy does for orders.get
    expect(flagged('permit(principal, action, resource);\n').map((f) => f.message)).toEqual([expect.stringMatching(/permits orders\.refund \(precommit\) with no condition, for every agent/)]);
  });

  it("fails a draft that reads an argument the tool does not have, at its line and with Cedar's suggestion", () => {
    const misspelt = shipped.replace("context.args.amount > 0", "context.args.amonut > 0");
    // what the draft would do: every refund fails to evaluate, so the gateway denies each one, however small
    const decided = evaluate(misspelt, refund(100));
    expect(decided.decision).toBe("deny");
    expect(decided.errors.join(" ")).toContain("amonut");
    expect(evaluate(shipped, refund(100)).decision).toBe("allow");
    expect(flagged(misspelt)).toEqual([{ level: "error", check: "validation", message: `policy1 (line ${lineOf(misspelt, "amonut")}): attribute \`args.amonut\` in context for Action::"orders.refund" not found; did you mean \`amount\`?` }]);
  });

  it("reports a rule that can never apply: a guard on a fact that no lookup gives the tool", () => {
    const misspelt = shipped.replace("context.facts has order", "context.facts has ordr");
    expect(evaluate(misspelt, refund(100)).decision).toBe("deny");
    expect(flagged(misspelt)).toEqual([{ level: "warn", check: "validation", message: expect.stringMatching(/^policy1 \(line \d+\): policy is impossible/) }]);
  });

  it("reports a tool that no permit reaches, and fails a rule on a tool the config does not have", () => {
    const misnamed = shipped.replace('Action::"orders.refund"', 'Action::"orders.refnd"');
    const findings = flagged(misnamed);
    expect(findings).toContainEqual({ level: "error", check: "validation", message: expect.stringContaining('unrecognized action `Action::"orders.refnd"`; did you mean `Action::"orders.refund"`?') });
    expect(findings).toContainEqual({ level: "warn", check: "reach", message: "no permit rule reaches orders.refund, so every call to it is denied" });
  });

  it("for an MCP server, which lists its own tools, checks the tools the config and the policy name, and says so", () => {
    const fx = buildFixture(join(mkdtempSync(join(tmpdir(), "policy-check-mcp-")), "fx"));
    const mcp = loadConfig(fx.configFile);
    const all = checkPolicy(POLICY, mcp);
    expect(all.find((f) => f.check === "schema" && f.message.includes("lists its own tools"))?.level).toBe("ok");
    expect(all.find((f) => f.check === "schema")?.message).toContain("2 tools (customer.lookup, stripe.refund)");
    expect(flagged(POLICY.replace("context.facts has customer", "context.facts has custmer"), mcp)).toEqual([{ level: "warn", check: "validation", message: expect.stringContaining("policy is impossible") }]);
  });

  it("types what a tool leaves open from the rules on that tool only, so two MCP tools may read one argument name as different types", () => {
    const fx = buildFixture(join(mkdtempSync(join(tmpdir(), "policy-check-types-")), "fx"));
    const text = 'permit(principal, action == Action::"customer.lookup", resource) when { context.args.ref like "cus_*" };\npermit(principal, action == Action::"stripe.refund", resource) when { context.args.ref > 0 && context.facts has customer && context.facts.customer.verified == true };\n';
    expect(flagged(text, loadConfig(fx.configFile))).toEqual([]);
  });

  it("is a command: exit 1 when the draft does not validate, 0 otherwise, and Rego is refused", () => {
    const dir = mkdtempSync(join(tmpdir(), "policy-check-cli-"));
    const run = (...args: string[]) => spawnSync(process.execPath, [cli, "policy", "check", "--config", join(example, "gateway.json"), ...args], { encoding: "utf8", timeout: 30_000 });
    const clean = run();
    expect(clean.status, clean.stderr).toBe(0);
    expect(clean.stdout).toContain("0 errors, 0 warnings");
    writeFileSync(join(dir, "misspelt.cedar"), shipped.replace("context.args.amount > 0", "context.args.amonut > 0"));
    const bad = run("--policy", join(dir, "misspelt.cedar"));
    expect(bad.status).toBe(1);
    expect(bad.stdout).toContain("ERROR validation: policy1");
    expect(bad.stdout).toContain("did you mean `amount`?");
    writeFileSync(join(dir, "any-amount.cedar"), anyAmount);
    const wide = run("--policy", join(dir, "any-amount.cedar"), "--json");
    expect(wide.status).toBe(0);
    expect(JSON.parse(wide.stdout)).toContainEqual({ level: "warn", check: "precommit", message: expect.stringContaining("orders.refund (precommit)") });
    writeFileSync(join(dir, "draft.rego"), "package agent_custody\n");
    const rego = run("--policy", join(dir, "draft.rego"));
    expect(rego.status).toBe(1);
    expect(rego.stderr).toContain("is Rego");
    const none = spawnSync(process.execPath, [cli, "policy", "check"], { encoding: "utf8", timeout: 30_000 });
    expect(none.status).toBe(1);
    expect(none.stderr).toContain("--config");
  });
});
