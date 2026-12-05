// Aspect: Claude Code and Claude Agent SDK hooks. Source: src/sdk/claude.ts, src/claude-hook.ts, src/hook.ts
// Run:    node examples/08-claude-code-hook.ts
//
// Claude Code runs a command hook with the event as JSON on stdin. The same handler serves the Agent SDK in-process.
import { spawnSync } from "node:child_process";
import { renameSync } from "node:fs";
import { join, resolve } from "node:path";
import { loadSdkConfig } from "../src/config.ts";
import { claudeAgentHooks, handleHookEvent } from "../src/sdk/claude.ts";
import { createSdkIssuer } from "../src/sdk/index.ts";
import { buildSdkFixture } from "../scripts/fixture.ts";
import { out, step } from "./_out.ts";

const fx = buildSdkFixture(out("08-hook"), undefined, "claude-code");
const issuer = createSdkIssuer(loadSdkConfig(fx.configFile));

step(1, "register the hook in .claude/settings.json (one command for all three events)");
console.log(
  JSON.stringify(
    { hooks: { PreToolUse: [{ matcher: "mcp__.*", hooks: [{ type: "command", command: "node /abs/agent-custody/src/cli.ts hook --config /abs/sdk.json" }] }], PostToolUse: [{ hooks: [{ type: "command", command: "node /abs/agent-custody/src/cli.ts hook --config /abs/sdk.json" }] }] } },
    null,
    2,
  )
    .split("\n")
    .map((l) => "   " + l)
    .join("\n"),
);

step(2, "PreToolUse with a call the policy allows: no decision, so Claude Code's own permission prompt still applies");
console.log("   output:", JSON.stringify(await handleHookEvent(issuer, { hook_event_name: "PreToolUse", session_id: "s1", tool_use_id: "t1", tool_name: "stripe.refund", tool_input: { amount: 100 } })));

step(3, "PreToolUse with a call the policy denies: blocked, with the receipt id in the reason");
console.log("   output:", JSON.stringify(await handleHookEvent(issuer, { hook_event_name: "PreToolUse", session_id: "s1", tool_use_id: "t2", tool_name: "stripe.refund", tool_input: { amount: 999999 } })));

step(4, "PostToolUse: the executed receipt, carrying tool_response");
console.log("   output:", JSON.stringify(await handleHookEvent(issuer, { hook_event_name: "PostToolUse", session_id: "s1", tool_use_id: "t1", tool_name: "stripe.refund", tool_input: { amount: 100 }, tool_response: { refund_id: "re_1" } })));

step(5, "the real command path: the CLI reads the event from stdin");
const r = spawnSync(process.execPath, [resolve(import.meta.dirname, "..", "src", "cli.ts"), "hook", "--config", fx.configFile], {
  input: JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "stripe.refund", tool_input: { amount: 999999 } }),
  encoding: "utf8",
});
console.log("   exit:", r.status, "stdout:", r.stdout.trim());

step(6, "a hook that cannot decide refuses: the policy file is gone, and the call the policy would allow gets a deny, not exit code 1");
// src/hook.ts is the hook alone, which `init claude-code` registers; --enforce in the command is the mode
const hook = [resolve(import.meta.dirname, "..", "src", "hook.ts"), "--enforce", "--config", fx.configFile];
renameSync(join(fx.dir, "policy.cedar"), join(fx.dir, "policy.cedar.away"));
const refused = spawnSync(process.execPath, hook, { input: JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "stripe.refund", tool_input: { amount: 100 } }), encoding: "utf8" });
console.log("   exit:", refused.status, "stdout:", refused.stdout.trim());
const check = spawnSync(process.execPath, [...hook, "--check"], { encoding: "utf8" });
console.log("   hook --check, exit", check.status);
console.log(check.stdout.trimEnd().split("\n").map((l) => "   " + l).join("\n"));
renameSync(join(fx.dir, "policy.cedar.away"), join(fx.dir, "policy.cedar"));
if (refused.status !== 0 || !refused.stdout.includes('"permissionDecision":"deny"') || check.status !== 1) throw new Error("the hook did not refuse");

step(7, "the Claude Agent SDK takes the same handler in-process: query({ options: { hooks: claudeAgentHooks(issuer) } })");
console.log("   events registered:", Object.keys(claudeAgentHooks(issuer)).join(", "));

console.log("\nOK");
