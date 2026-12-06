// One call, one policy decision: each in-process adapter keeps the decision it made before a call for the record after
// it, and decides again only when the call that ran is not the call it decided on.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { loadSdkConfig } from "../src/config.ts";
import { claudeAgentHooks } from "../src/sdk/claude.ts";
import { deepseekHarnessHooks } from "../src/sdk/deepseek-harness.ts";
import { createSdkIssuer, type SdkIssuer } from "../src/sdk/index.ts";
import { openclawHooks } from "../src/sdk/openclaw.ts";
import { buildSdkFixture } from "../scripts/fixture.ts";

const fx = buildSdkFixture(mkdtempSync(join(tmpdir(), "kept-decisions-")));
afterAll(() => rmSync(fx.dir, { recursive: true, force: true }));

/** An issuer that keeps the arguments of each decision, and the decision each record carries. */
function counted() {
  const real = createSdkIssuer(loadSdkConfig(fx.configFile));
  const decided: unknown[] = [];
  const recorded: (string | undefined)[] = [];
  const issuer: SdkIssuer = {
    ...real,
    decide: (ev) => (decided.push(ev.args), real.decide(ev)),
    record: (ev, outcome, policy) => (recorded.push(policy?.decision), real.record(ev, outcome, policy)),
  };
  return { issuer, decided, recorded };
}

/** One call through an adapter: its before hook sees `before`, its after hook sees `after`, under the same call id. */
type Call = (issuer: SdkIssuer, before: Record<string, unknown>, after: Record<string, unknown>) => Promise<unknown>;

const adapters: [string, Call][] = [
  [
    "Claude Agent SDK",
    async (issuer, before, after) => {
      const [cb] = claudeAgentHooks(issuer).PreToolUse[0]!.hooks;
      const call = { session_id: "s1", tool_use_id: "toolu_1", tool_name: "stripe.refund" };
      await cb!({ ...call, hook_event_name: "PreToolUse", tool_input: before });
      return cb!({ ...call, hook_event_name: "PostToolUse", tool_input: after, tool_response: { refund_id: "re_1" } });
    },
  ],
  [
    "OpenClaw",
    async (issuer, before, after) => {
      const hooks = openclawHooks(issuer);
      const ctx = { sessionId: "s1" };
      await hooks.before_tool_call({ toolName: "stripe.refund", params: before, toolCallId: "call-1" }, ctx);
      return hooks.after_tool_call({ toolName: "stripe.refund", params: after, toolCallId: "call-1", result: { refund_id: "re_1" } }, ctx);
    },
  ],
  [
    "DeepSeek harness",
    async (issuer, before, after) => {
      const hooks = deepseekHarnessHooks(issuer);
      const exec = (args: Record<string, unknown>) => ({ name: "stripe.refund", arguments: args, callId: "call-1", agent: { session: { header: { id: "s1" } } } });
      await hooks.preExecute(exec(before), async () => ({ kind: "allow" }));
      return hooks.postExecute(exec(after), { isError: false, content: [{ type: "text", text: "re_1" }] }, async () => ({ kind: "accept" }));
    },
  ],
];

describe.each(adapters)("the %s adapter", (_, call) => {
  it("makes one decision for a call, and its receipt records that decision", async () => {
    const { issuer, decided, recorded } = counted();
    await call(issuer, { amount: 100 }, { amount: 100 });
    expect(decided).toEqual([{ amount: 100 }]);
    expect(recorded).toEqual(["allow"]);
  });

  it("decides again on the arguments that ran when they are not the ones it decided on", async () => {
    const { issuer, decided, recorded } = counted();
    await call(issuer, { amount: 100 }, { amount: 999999 });
    expect(decided).toEqual([{ amount: 100 }, { amount: 999999 }]);
    expect(recorded).toEqual(["deny"]);
  });
});
