// The Claude Code hook as a process. Claude Code runs a tool call whose PreToolUse hook ends with exit code 1: to the
// host that is a hook that broke, not a refusal. So a hook that cannot decide must still answer, and in enforce mode
// the answer is no. Each test installs the hook with `init claude-code` into a temporary home, breaks one of the
// hook's own files, and runs the command the settings file holds the way Claude Code does: in a shell, with the event
// on stdin. What is checked is what the host acts on: stdout and the exit code.
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { initClaudeCode, shellQuote, type ClaudeInitOptions, type ClaudeInitResult } from "../src/claude-init.ts";
import { generateKeyPair, writeKeyPair } from "../src/crypto.ts";

const cli = join(import.meta.dirname, "..", "src", "cli.ts");
// the name holds a space, so the quoting of the installed command is part of every run
const root = mkdtempSync(join(tmpdir(), "claude hook "));
// no space here: NODE_OPTIONS splits on them
const preloads = mkdtempSync(join(tmpdir(), "claude-hook-preload-"));
afterAll(() => {
  rmSync(root, { recursive: true, force: true });
  rmSync(preloads, { recursive: true, force: true });
});

let home: string;
let cwd: string;
let n = 0;
beforeEach(() => {
  const base = join(root, String(n++));
  home = join(base, "home");
  cwd = join(base, "project");
  mkdirSync(home, { recursive: true });
  mkdirSync(cwd, { recursive: true });
});

const TOKEN_ENV = "AGENT_CUSTODY_LOG_TOKEN";
/** The environment of a session that exported nothing of ours, whatever the machine that runs the tests has set. */
const env = (() => {
  const { AGENT_CUSTODY_LOG_TOKEN: _token, AGENT_CUSTODY_CONFIG: _config, NODE_OPTIONS: _options, ...rest } = process.env;
  return rest;
})();

type Installed = ClaudeInitResult & { command: (event: string) => string };
const install = (o: Partial<ClaudeInitOptions> = {}): Installed => {
  const result = initClaudeCode({ cliPath: cli, home, cwd, print: () => {}, ...o });
  const settings = JSON.parse(readFileSync(result.settingsFile, "utf8")) as { hooks: Record<string, { hooks: { command: string }[] }[]> };
  return { ...result, command: (event) => settings.hooks[event]![0]!.hooks[0]!.command };
};
/** A log the hook is to send to. The token variable is not set, so the hook stops before it opens a connection. */
const remoteLog = (): Partial<ClaudeInitOptions> => ({ logUrl: "https://log.example.test/", logKey: writeKeyPair(generateKeyPair(), join(home, "log-key"), "log").pubFile });

const DESTROY = { session_id: "s1", tool_use_id: "t1", tool_name: "Bash", tool_input: { command: "terraform destroy -auto-approve" } };
const LIST = { session_id: "s1", tool_use_id: "t2", tool_name: "Bash", tool_input: { command: "ls -la" } };
const run = (command: string, input: unknown, extra: NodeJS.ProcessEnv = {}) =>
  spawnSync(command, { shell: true, input: typeof input === "string" ? input : JSON.stringify(input), encoding: "utf8", env: { ...env, HOME: home, ...extra }, timeout: 60_000 });
const pre = (command: string, call: object = DESTROY, extra?: NodeJS.ProcessEnv) => run(command, { hook_event_name: "PreToolUse", ...call }, extra);
const decisionOf = (r: { stdout: string }) => (JSON.parse(r.stdout) as { hookSpecificOutput?: { hookEventName: string; permissionDecision: string; permissionDecisionReason: string } }).hookSpecificOutput;
const receiptsIn = (dir: string) => readdirSync(join(dir, "receipts")).filter((f) => f.endsWith(".json"));

/** The states of the hook's own files in which it cannot decide: how to get there, the kind of failure the model is told, and what the person finds on stderr. */
const BROKEN: { name: string; options?: () => Partial<ClaudeInitOptions>; damage: (i: ClaudeInitResult) => void; kind: string; stderr: RegExp }[] = [
  { name: "the policy file moved away", damage: (i) => renameSync(join(i.dir, "policy.cedar"), join(i.dir, "policy.cedar.away")), kind: "the policy file could not be read", stderr: /ENOENT/ },
  { name: "the signing key unreadable", damage: (i) => chmodSync(join(i.dir, "keys", "claude-code.key"), 0o000), kind: "the signing key could not be read", stderr: /EACCES/ },
  { name: "the config not valid JSON", damage: (i) => writeFileSync(i.configFile, '{ "agentId": "claude-code", '), kind: "the config could not be read", stderr: /JSON/ },
  { name: "the log token variable not set", options: remoteLog, damage: () => {}, kind: "the log token variable is not set", stderr: new RegExp(`${TOKEN_ENV} is not set`) },
];

/** The command `init` writes, and the one an earlier release wrote and the documentation gives for a hand-made registration. */
const COMMANDS: { name: string; of: (i: Installed) => string }[] = [
  { name: "the command init writes", of: (i) => i.command("PreToolUse") },
  { name: "agent-custody hook --config, registered by hand", of: (i) => `${shellQuote(process.execPath)} ${shellQuote(cli)} hook --config ${shellQuote(i.configFile)}` },
];

describe("the hook in enforce mode", () => {
  it("with its files in place: denies what the policy forbids with the rule's reason and a receipt, and says nothing about the rest", () => {
    const i = install({ enforce: true });
    const denied = pre(i.command("PreToolUse"));
    expect(denied.status, denied.stderr).toBe(0);
    expect(decisionOf(denied)).toMatchObject({ hookEventName: "PreToolUse", permissionDecision: "deny" });
    expect(decisionOf(denied)!.permissionDecisionReason).toMatch(/^agent-custody denied this call: terraform destroy deletes infrastructure \(rule policy5, receipt [0-9a-f-]{36}\)$/);
    expect(receiptsIn(i.dir)).toHaveLength(1);
    const allowed = pre(i.command("PreToolUse"), LIST);
    expect(allowed.status, allowed.stderr).toBe(0);
    expect(allowed.stdout.trim()).toBe("{}");
  });

  describe.each(COMMANDS)("$name", ({ of }) => {
    it.each(BROKEN)("$name: PreToolUse is answered with a deny that names the kind of failure, never with exit code 1", ({ options, damage, kind, stderr }) => {
      const i = install({ enforce: true, ...options?.() });
      damage(i);
      for (const call of [DESTROY, LIST]) {
        // the call the policy would allow is refused too: a hook that cannot read its policy cannot tell the two apart
        const r = pre(of(i), call);
        expect(r.status, r.stderr).toBe(0);
        const decision = decisionOf(r)!;
        expect(decision).toMatchObject({ hookEventName: "PreToolUse", permissionDecision: "deny" });
        expect(decision.permissionDecisionReason).toContain(kind);
        expect(decision.permissionDecisionReason).toContain("No receipt was recorded");
        // the reason reaches the model: the kind of failure, and not the error, a path, or a variable's name
        expect(decision.permissionDecisionReason).not.toContain(i.dir);
        expect(decision.permissionDecisionReason).not.toMatch(/ENOENT|EACCES|JSON|AGENT_CUSTODY/);
        // the error itself is for the person: stderr, which the model does not see when the exit code is 0
        expect(r.stderr).toMatch(stderr);
      }
    });
  });

  it("a policy with a syntax error denies every call", () => {
    const i = install({ enforce: true });
    writeFileSync(join(i.dir, "policy.cedar"), "permit(principal, action, resource) when {");
    for (const call of [DESTROY, LIST]) {
      const r = pre(i.command("PreToolUse"), call);
      expect(r.status, r.stderr).toBe(0);
      expect(decisionOf(r)).toMatchObject({ permissionDecision: "deny" });
    }
  });

  it("--enforce in the command holds when the config is changed to observe mode", () => {
    const i = install({ enforce: true });
    expect(i.command("PreToolUse")).toContain(" --enforce ");
    writeFileSync(i.configFile, JSON.stringify({ ...JSON.parse(readFileSync(i.configFile, "utf8")), mode: "observe" }));
    const r = pre(i.command("PreToolUse"));
    expect(decisionOf(r)).toMatchObject({ permissionDecision: "deny" });
    // and the receipt says the denial was enforced
    const receipt = JSON.parse(readFileSync(join(i.dir, "receipts", receiptsIn(i.dir)[0]!), "utf8")) as { envelope: { payload: string } };
    expect(JSON.parse(Buffer.from(receipt.envelope.payload, "base64").toString()).predicate.policy.enforced).toBeUndefined();
  });

  it("an event that cannot be read is refused with the blocking exit code, and the error stays out of stderr, which the model then gets", () => {
    const i = install({ enforce: true });
    for (const input of ["", "not json", JSON.stringify({ tool_name: "Bash" }), "null"]) {
      const r = run(i.command("PreToolUse"), input);
      expect(r.status, input).toBe(2);
      expect(r.stdout).toBe("");
      expect(r.stderr.trim()).toBe("agent-custody hook: the hook event on stdin could not be read; the call is refused");
    }
  });

  it("a decision that cannot be written is the blocking exit code", async () => {
    const i = install({ enforce: true });
    const child = spawn(i.command("PreToolUse"), { shell: true, env: { ...env, HOME: home }, stdio: ["pipe", "pipe", "ignore"] });
    // the reader is gone before the hook answers
    child.stdout.destroy();
    child.stdin.end(JSON.stringify({ hook_event_name: "PreToolUse", ...DESTROY }));
    expect(await new Promise((done) => child.on("close", done))).toBe(2);
  });

  it.each(BROKEN)("$name, and a deny that cannot be written: the blocking exit code, and stderr, which the model then gets, has the kind of failure and not the error", async ({ options, damage, kind, stderr }) => {
    const i = install({ enforce: true, ...options?.() });
    damage(i);
    const child = spawn(i.command("PreToolUse"), { shell: true, env: { ...env, HOME: home }, stdio: ["pipe", "pipe", "pipe"] });
    // the reader is gone before the hook answers
    child.stdout.destroy();
    let said = "";
    child.stderr.on("data", (chunk) => (said += chunk));
    child.stdin.end(JSON.stringify({ hook_event_name: "PreToolUse", ...DESTROY }));
    expect(await new Promise((done) => child.on("close", done))).toBe(2);
    // one fixed line: from the hook when the write reports the failure, or from its last handler when the pipe does
    expect([`agent-custody hook: ${kind}; the call is refused`, "agent-custody hook: the hook failed; the call is refused"]).toContain(said.trim());
    expect(said).not.toMatch(stderr);
    expect(said).not.toContain(i.dir);
  });

  it("a denial whose receipt cannot be recorded, and a deny that cannot be written: stderr, which the model then gets, has none of the error", async () => {
    const i = install({ enforce: true });
    // the receipt has nowhere to go, so the handler has an error to report, and the error names a path
    mkdirSync(join(i.dir, "receipts"), { recursive: true });
    chmodSync(join(i.dir, "receipts"), 0o500);
    // with a reader the deny is written, and then the error is on stderr for the person
    const answered = pre(i.command("PreToolUse"));
    expect(answered.status).toBe(0);
    expect(decisionOf(answered)!.permissionDecisionReason).toContain("no receipt: the receipt could not be recorded)");
    expect(answered.stderr).toMatch(/agent-custody: no receipt: .*EACCES/);

    const child = spawn(i.command("PreToolUse"), { shell: true, env: { ...env, HOME: home }, stdio: ["pipe", "pipe", "pipe"] });
    child.stdout.destroy();
    let said = "";
    child.stderr.on("data", (chunk) => (said += chunk));
    child.stdin.end(JSON.stringify({ hook_event_name: "PreToolUse", ...DESTROY }));
    expect(await new Promise((done) => child.on("close", done))).toBe(2);
    expect(["", "agent-custody hook: the hook failed; the call is refused"]).toContain(said.trim());
  });

  it("a failure nothing caught is the blocking exit code", () => {
    // The fault: as soon as the hook has installed its last handler, something outside its own calls throws.
    const preload = join(preloads, "throw-once-guarded.mjs");
    writeFileSync(preload, `const on = process.on;
process.on = function (name, ...rest) {
  if (name === "uncaughtException") queueMicrotask(() => { throw new Error("a stray failure with /a/secret/path in it"); });
  return on.call(this, name, ...rest);
};
`);
    const i = install({ enforce: true });
    const r = pre(i.command("PreToolUse"), DESTROY, { NODE_OPTIONS: `--import ${preload}` });
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).not.toContain("/a/secret/path");
    expect(r.stderr).toContain("the call is refused");
  });

  it.each(["PostToolUse", "PostToolUseFailure"])("%s with the policy file gone: exit code 1 and a line that says no receipt was recorded, since the call has already run", (event) => {
    const i = install({ enforce: true });
    renameSync(join(i.dir, "policy.cedar"), join(i.dir, "policy.cedar.away"));
    const r = run(i.command(event), { hook_event_name: event, ...DESTROY, tool_response: { stdout: "" }, error: "exit 1" });
    expect(r.status).toBe(1);
    expect(r.stdout).toBe("");
    expect(r.stderr).toContain("the policy file could not be read");
    expect(r.stderr).toContain("no receipt was recorded for this call");
  });
});

describe("the hook in observe mode", () => {
  it("with its files in place: blocks nothing and records the call", () => {
    const i = install();
    expect(i.command("PreToolUse")).not.toContain("--enforce");
    const r = pre(i.command("PreToolUse"));
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout.trim()).toBe("{}");
    const post = run(i.command("PostToolUse"), { hook_event_name: "PostToolUse", ...DESTROY, tool_response: { stdout: "" } });
    expect(post.status, post.stderr).toBe(0);
    expect(receiptsIn(i.dir)).toHaveLength(1);
  });

  it.each(BROKEN.filter((b) => b.kind !== "the config could not be read"))("$name: it cannot block, so it exits with code 1 and says that nothing was recorded", ({ options, damage, kind, stderr }) => {
    const i = install(options?.());
    damage(i);
    const r = pre(i.command("PreToolUse"));
    expect(r.status).toBe(1);
    expect(r.stdout).toBe("");
    expect(r.stderr).toContain(kind);
    expect(r.stderr).toMatch(stderr);
    expect(r.stderr).toContain("observe mode: the call is not blocked, and no receipt was recorded for it");
  });

  it("an event that cannot be read is exit code 1 as well: there is nothing to block, and nothing was recorded", () => {
    const i = install();
    const r = run(i.command("PreToolUse"), "not json");
    expect(r.status).toBe(1);
    expect(r.stdout).toBe("");
    expect(r.stderr).toContain("the hook event on stdin could not be read");
    expect(r.stderr).toContain("observe mode: the call is not blocked, and no receipt was recorded for it");
  });

  it("a config that cannot be read refuses the call: the hook cannot tell that it is in observe mode", () => {
    const i = install();
    writeFileSync(i.configFile, '{ "agentId": "claude-code", "mode": "observe", ');
    const r = pre(i.command("PreToolUse"), LIST);
    expect(r.status, r.stderr).toBe(0);
    expect(decisionOf(r)).toMatchObject({ permissionDecision: "deny" });
    expect(decisionOf(r)!.permissionDecisionReason).toContain("the config could not be read");
  });
});

describe("hook --check", () => {
  const check = (i: Installed, extra?: NodeJS.ProcessEnv) => {
    // the command of the settings file, with --check: no event is read
    return spawnSync(`${i.command("PreToolUse")} --check`, { shell: true, encoding: "utf8", env: { ...env, HOME: home, ...extra }, stdio: ["ignore", "pipe", "pipe"], timeout: 60_000 });
  };

  it("says that the hook can decide, with the mode, the key, the policy, and the log, and exits 0", () => {
    const enforce = install({ enforce: true });
    const r = check(enforce);
    expect(r.status, r.stderr + r.stdout).toBe(0);
    expect(r.stdout).toContain(`config  ${enforce.configFile}`);
    expect(r.stdout).toMatch(/mode    enforce \(--enforce in the hook command\)/);
    expect(r.stdout).toMatch(/key     .*claude-code\.key \(key id [0-9a-f]{16}\)/);
    expect(r.stdout).toContain(`policy  ${join(enforce.dir, "policy.cedar")}`);
    expect(r.stdout).toContain(`log     file:${join(enforce.dir, "log.jsonl")}`);
    expect(r.stdout.trimEnd().split("\n").at(-1)).toBe("OK: the hook can decide");
    expect(receiptsIn(enforce.dir)).toEqual([]);
  });

  it("names the mode of an observe install", () => {
    const r = check(install());
    expect(r.status, r.stderr + r.stdout).toBe(0);
    expect(r.stdout).toMatch(/mode    observe: a denied call is recorded and not blocked/);
  });

  it.each(BROKEN)("$name: FAIL with the kind of failure and the error, and exit code 1", ({ options, damage, kind, stderr }) => {
    const i = install({ enforce: true, ...options?.() });
    damage(i);
    const r = check(i);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain(`FAIL: ${kind}`);
    expect(r.stdout).toMatch(stderr);
    expect(r.stdout).not.toContain("OK: the hook can decide");
  });

  it("a policy that does not parse is a FAIL: the hook answers, but with a deny for every call", () => {
    const i = install({ enforce: true });
    writeFileSync(join(i.dir, "policy.cedar"), "permit(principal, action, resource) when {");
    const r = check(i);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("FAIL: the policy fails on a plain Bash call, and the hook denies a call the policy fails on");
    expect(r.stdout).not.toContain("OK: the hook can decide");
  });
});
