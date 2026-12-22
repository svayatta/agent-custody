// `init claude-code` and `report`. Every test uses a temporary home and a temporary working directory, and never the
// real ~/.config/agent-custody or ~/.claude. The directory name holds spaces, so the quoting of the hook command is tested too.
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import { buildSdkFixture } from "../scripts/fixture.ts";
import { COMMAND_TOOLS, HOOK_MATCHER, initClaudeCode, ownDirectoryRule, shellQuote, type ClaudeInitOptions } from "../src/claude-init.ts";
import { loadSdkConfig } from "../src/config.ts";
import { denyReport } from "../src/deny-report.ts";
import { evaluate } from "../src/policy.ts";
import { createSdkIssuer } from "../src/sdk/index.ts";
import { handleHookEvent } from "../src/sdk/claude.ts";

const cli = join(import.meta.dirname, "..", "src", "cli.ts");
// what the hooks run: the hook's own entry point, beside the CLI
const hookScript = join(import.meta.dirname, "..", "src", "hook.ts");
const EVENTS = ["PreToolUse", "PostToolUse", "PostToolUseFailure"];
const root = mkdtempSync(join(tmpdir(), "claude init "));
afterAll(() => rmSync(root, { recursive: true, force: true }));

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

const init = (o: Partial<ClaudeInitOptions> = {}) => {
  const lines: string[] = [];
  const result = initClaudeCode({ cliPath: cli, home, cwd, print: (l) => lines.push(l), ...o });
  return { ...result, text: lines.join("\n") };
};
const cliInit = (...args: string[]) => spawnSync(process.execPath, [cli, "init", "claude-code", ...args], { cwd, encoding: "utf8", env: { ...process.env, HOME: home }, timeout: 30_000 });
const readJson = (file: string) => JSON.parse(readFileSync(file, "utf8"));
const settingsFile = () => join(cwd, ".claude", "settings.local.json");
const commandsOf = (settings: any, event: string): string[] => settings.hooks[event].flatMap((e: any) => e.hooks.map((h: any) => h.command));

/** What Claude Code does for one call in observe mode: the hook runs at PreToolUse and again at PostToolUse. */
async function runCalls(configFile: string, commands: string[]) {
  const issuer = createSdkIssuer(loadSdkConfig(configFile));
  for (const command of commands) {
    const input = { session_id: "s1", tool_name: "Bash", tool_input: { command } };
    expect(await handleHookEvent(issuer, { hook_event_name: "PreToolUse", ...input })).toEqual({});
    await handleHookEvent(issuer, { hook_event_name: "PostToolUse", ...input, tool_response: { stdout: "" } });
  }
}

describe("init claude-code", () => {
  it("makes the key, an observe-mode config that loads, the starter policy, and the three hooks, and touches nothing in the real home", () => {
    const realHome = process.env.HOME;
    const r = init();
    const dir = join(home, ".config", "agent-custody");
    expect(r.dir).toBe(dir);
    expect(statSync(join(dir, "keys", "claude-code.key")).mode & 0o077).toBe(0);
    expect(existsSync(join(dir, "keys", "claude-code.pub"))).toBe(true);
    expect(readFileSync(join(dir, "policy.cedar"), "utf8")).toContain("terraform destroy");
    expect(readJson(join(dir, "sdk.json"))).toMatchObject({ agentId: "claude-code", framework: "claude-code", mode: "observe", receiptsDir: "receipts", logFile: "log.jsonl", identity: { keyFile: "keys/claude-code.key" } });
    expect(loadSdkConfig(join(dir, "sdk.json")).log).toBeUndefined();
    expect(existsSync(join(dir, "receipts"))).toBe(true);
    const settings = readJson(settingsFile());
    for (const event of EVENTS) {
      expect(settings.hooks[event]).toEqual([{ matcher: "Bash|Monitor|PowerShell|Write|Edit|MultiEdit|NotebookEdit|mcp__.*", hooks: [{ type: "command", command: r.hookCommand }] }]);
    }
    expect(r.hookCommand).toContain(process.execPath);
    expect(r.hookCommand).toBe(`${shellQuote(process.execPath)} ${shellQuote(hookScript)} --config '${join(dir, "sdk.json")}'`);
    expect(r.text).toMatch(/Next:[\s\S]*Start a Claude Code session[\s\S]*report --config/);
    expect(process.env.HOME).toBe(realHome);
  });

  it("runs from the command line with HOME set, and the hook command it wrote runs in a shell", () => {
    const run = cliInit();
    expect(run.status, run.stderr).toBe(0);
    const settings = readJson(settingsFile());
    const hook = spawnSync(commandsOf(settings, "PreToolUse")[0]!, { shell: true, input: JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "git push --force" } }), encoding: "utf8", timeout: 30_000 });
    expect(hook.status, hook.stderr).toBe(0);
    expect(hook.stdout.trim()).toBe("{}");
  });

  it("merges into an existing settings file: other keys and other hooks stay", () => {
    mkdirSync(join(cwd, ".claude"));
    const other = { matcher: "Bash", hooks: [{ type: "command", command: "echo mine" }] };
    writeFileSync(settingsFile(), JSON.stringify({ permissions: { allow: ["Bash(ls)"] }, hooks: { PreToolUse: [other], Stop: [{ hooks: [{ type: "command", command: "echo stop" }] }] } }));
    const r = init();
    const settings = readJson(settingsFile());
    expect(settings.permissions).toEqual({ allow: ["Bash(ls)"] });
    expect(settings.hooks.Stop).toEqual([{ hooks: [{ type: "command", command: "echo stop" }] }]);
    expect(settings.hooks.PreToolUse[0]).toEqual(other);
    expect(commandsOf(settings, "PreToolUse")).toEqual(["echo mine", r.hookCommand]);
    expect(commandsOf(settings, "PostToolUse")).toEqual([r.hookCommand]);
  });

  // An earlier release registered a matcher that misses a tool. Without this, the people who have the hook never get the new one.
  it("updates the matcher that an earlier release wrote, and leaves one that the user wrote or shares with another hook", () => {
    const { hookCommand } = init();
    const old = "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*";
    const ours = { type: "command", command: hookCommand };
    const shared = { matcher: old, hooks: [ours, { type: "command", command: "echo mine" }] };
    writeFileSync(settingsFile(), JSON.stringify({ hooks: { PreToolUse: [{ matcher: old, hooks: [ours] }], PostToolUse: [{ matcher: "Bash", hooks: [ours] }], PostToolUseFailure: [shared] } }));
    const r = init();
    expect(readJson(settingsFile()).hooks).toEqual({ PreToolUse: [{ matcher: HOOK_MATCHER, hooks: [ours] }], PostToolUse: [{ matcher: "Bash", hooks: [ours] }], PostToolUseFailure: [shared] });
    expect(r.text).toContain("updated PreToolUse; found already registered PostToolUse, PostToolUseFailure");
  });

  it("says when the rules of a kept policy cover Bash only", () => {
    const policy = join(init().dir, "policy.cedar");
    expect(init().text).not.toContain("do not cover");
    writeFileSync(policy, 'permit(principal, action, resource);\nforbid(principal, action == Action::"Bash", resource) when { context.args.command like "*x*" };\n');
    expect(init().text).toContain("do not cover Monitor and PowerShell");
  });

  it("run two times: no second hook, and the key, the config, and the policy keep their bytes", () => {
    const first = init();
    const dir = first.dir;
    const files = ["keys/claude-code.key", "keys/claude-code.pub", "sdk.json", "policy.cedar"].map((f) => join(dir, f));
    writeFileSync(join(dir, "policy.cedar"), `${readFileSync(join(dir, "policy.cedar"), "utf8")}// my own edit\n`);
    const before = files.map((f) => readFileSync(f, "utf8"));
    const settingsBefore = readFileSync(settingsFile(), "utf8");
    const second = init();
    expect(files.map((f) => readFileSync(f, "utf8"))).toEqual(before);
    expect(readFileSync(settingsFile(), "utf8")).toBe(settingsBefore);
    for (const event of EVENTS) expect(commandsOf(readJson(settingsFile()), event)).toEqual([second.hookCommand]);
    expect(second.text).toContain("found already registered");
  });

  it("a hook of ours with an old path is updated in place, and the npx cache gets a warning", () => {
    init({ cliPath: join(home, ".npm", "_npx", "abc", "node_modules", "@agent-custody", "receipts", "dist", "cli.js") });
    const stale = init({ cliPath: join(home, ".npm", "_npx", "abc", "node_modules", "@agent-custody", "receipts", "dist", "cli.js") });
    expect(stale.text).toMatch(/npx cache[\s\S]*install the package globally/i);
    const fresh = init({ cliPath: join(home, "global", "dist", "cli.js") });
    expect(fresh.text).not.toContain("npx cache");
    for (const event of EVENTS) expect(commandsOf(readJson(settingsFile()), event)).toEqual([fresh.hookCommand]);
    expect(fresh.text).toContain("updated PreToolUse");
  });

  it("the hook command of an earlier release, which ran the whole CLI, is replaced in place and not added beside it", () => {
    const configFile = join(home, ".config", "agent-custody", "sdk.json");
    const earlier = `${shellQuote(process.execPath)} ${shellQuote(cli)} hook --config ${shellQuote(configFile)}`;
    mkdirSync(join(cwd, ".claude"));
    writeFileSync(settingsFile(), JSON.stringify({ hooks: Object.fromEntries(EVENTS.map((event) => [event, [{ matcher: "Bash", hooks: [{ type: "command", command: earlier }] }]])) }));
    const r = init({ enforce: true });
    expect(r.hookCommand).not.toBe(earlier);
    for (const event of EVENTS) expect(commandsOf(readJson(settingsFile()), event)).toEqual([r.hookCommand]);
    expect(r.text).toContain("updated PreToolUse, PostToolUse, PostToolUseFailure");
  });

  it("the hook command carries the mode of the config: --enforce for an enforce config, also one that was there before, and no flag for observe", () => {
    const fresh = init({ enforce: true });
    expect(fresh.hookCommand).toBe(`${shellQuote(process.execPath)} ${shellQuote(hookScript)} --enforce --config ${shellQuote(fresh.configFile)}`);
    expect(fresh.text).toContain("The hook command has --enforce");
    // the person goes back to observe mode in the config; the next run takes the flag out again
    writeFileSync(fresh.configFile, JSON.stringify({ ...readJson(fresh.configFile), mode: "observe" }));
    const observed = init();
    expect(observed.hookCommand).not.toContain("--enforce");
    expect(observed.text).not.toContain("The hook command has --enforce");
    for (const event of EVENTS) expect(commandsOf(readJson(settingsFile()), event)).toEqual([observed.hookCommand]);
    // and an enforce config that init did not write this time still gets the flag, with or without --enforce
    const { mode: _mode, ...enforcing } = readJson(fresh.configFile);
    writeFileSync(fresh.configFile, JSON.stringify(enforcing));
    expect(init().hookCommand).toContain(" --enforce --config ");
  });

  it("refuses a settings file that is not valid JSON, and changes nothing", () => {
    mkdirSync(join(cwd, ".claude"));
    writeFileSync(settingsFile(), '{ "hooks": { oops');
    const run = cliInit();
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("not valid JSON");
    expect(readFileSync(settingsFile(), "utf8")).toBe('{ "hooks": { oops');
    expect(existsSync(join(home, ".config"))).toBe(false);
  });

  it("--user writes the hooks to ~/.claude/settings.json, and --enforce leaves out the observe mode", () => {
    const r = init({ user: true, enforce: true });
    expect(r.settingsFile).toBe(join(home, ".claude", "settings.json"));
    expect(commandsOf(readJson(r.settingsFile), "PostToolUse")).toEqual([r.hookCommand]);
    expect(existsSync(settingsFile())).toBe(false);
    expect(readJson(r.configFile).mode).toBeUndefined();
  });

  it("--log-url adds a log block with the token variable name, and takes no token value", () => {
    const logKey = join(root, "log.pub");
    copyFileSync(buildSdkFixture(join(root, "fx"), undefined, "t").appPub, logKey);
    const r = init({ logUrl: "https://log.example.com/t/me/", logId: "me", logTokenEnv: "MY_LOG_TOKEN", logKey });
    const config = readJson(r.configFile);
    expect(config.log).toEqual({ url: "https://log.example.com/t/me/", tokenEnv: "MY_LOG_TOKEN", hashOnly: true, keys: ["log.pub"], logId: "me", timeoutMs: 3000 });
    expect(config.logFile).toBeUndefined();
    expect(loadSdkConfig(r.configFile).log?.keys).toEqual([join(r.dir, "log.pub")]);
    expect(() => init({ dir: join(home, "other"), logUrl: "https://log.example.com/", logTokenEnv: "sk_live_abc123" })).toThrow(/NAME of an environment variable/);
    expect(existsSync(join(home, "other"))).toBe(false);
    expect(() => init({ dir: join(home, "bad"), logUrl: "not a url", logKey })).toThrow(/^init: the config is not valid: log\.url: /);
    expect(existsSync(join(home, "bad"))).toBe(false);
  });

  it("--log-url without --log-key is refused, and so is a log key that is not a public key, with nothing written", () => {
    const stranger = join(root, "stranger.pub");
    copyFileSync(buildSdkFixture(join(root, "fx2"), undefined, "t").appPub, stranger);
    expect(() => init({ dir: join(home, "a"), logUrl: "https://log.example.com/" })).toThrow(/--log-url needs --log-key/);
    const notKey = join(root, "not-a-key.txt");
    writeFileSync(notKey, "hello\n");
    expect(() => init({ dir: join(home, "a"), logUrl: "https://log.example.com/", logKey: notKey })).toThrow(/does not hold a public key/);
    const mine = init({ dir: join(home, "b") });
    expect(() => init({ dir: join(home, "c"), logUrl: "https://log.example.com/", logKey: join(mine.dir, "keys", "claude-code.key") })).toThrow(/does not hold a public key/);
    expect(existsSync(join(home, "a"))).toBe(false);
    expect(existsSync(join(home, "c"))).toBe(false);
    const run = cliInit("--dir", join(home, "d"), "--log-url", "https://log.example.com/");
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("--log-url needs --log-key");
  });

  it("a rerun with --log-key keeps the pinned log key and the config, and warns about the log flags", () => {
    const first = join(root, "first.pub");
    const second = join(root, "second.pub");
    copyFileSync(buildSdkFixture(join(root, "fx3"), undefined, "t").appPub, first);
    copyFileSync(buildSdkFixture(join(root, "fx4"), undefined, "t").appPub, second);
    const a = init({ logUrl: "https://log.example.com/", logKey: first });
    const pinned = readFileSync(join(a.dir, "log.pub"), "utf8");
    const config = readFileSync(a.configFile, "utf8");
    expect(pinned).toBe(readFileSync(first, "utf8"));
    expect(a.text).not.toContain("Warning: --log");
    const b = init({ logUrl: "https://other.example.com/", logId: "x", logKey: second });
    expect(readFileSync(join(a.dir, "log.pub"), "utf8")).toBe(pinned);
    expect(readFileSync(a.configFile, "utf8")).toBe(config);
    expect(b.text).toMatch(/Warning: --log-url, --log-id, --log-key not applied, because the config exists/);
    const notKey = join(root, "junk.txt");
    writeFileSync(notKey, "junk");
    expect(() => init({ logUrl: "https://log.example.com/", logKey: notKey })).toThrow(/does not hold a public key/);
    expect(readFileSync(join(a.dir, "log.pub"), "utf8")).toBe(pinned);
  });
});

describe("the project settings file and git", () => {
  const git = (...args: string[]) => spawnSync("git", args, { cwd, encoding: "utf8", env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null" } });

  it("warns, with the line to add, when the project is a git repository that does not ignore the file, and edits no .gitignore", () => {
    expect(git("init", "-q").status).toBe(0);
    const env = { GIT_CONFIG_GLOBAL: process.env.GIT_CONFIG_GLOBAL, GIT_CONFIG_SYSTEM: process.env.GIT_CONFIG_SYSTEM, XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME };
    process.env.GIT_CONFIG_GLOBAL = "/dev/null";
    process.env.GIT_CONFIG_SYSTEM = "/dev/null";
    process.env.XDG_CONFIG_HOME = join(home, "xdg");
    try {
      const warned = init();
      expect(warned.text).toMatch(/Warning: .*settings\.local\.json is in a git repository, and git does not ignore it[\s\S]*Add this line to \.gitignore: \.claude\/settings\.local\.json/);
      expect(existsSync(join(cwd, ".gitignore"))).toBe(false);
      writeFileSync(join(cwd, ".gitignore"), ".claude/settings.local.json\n");
      expect(init().text).not.toContain("git does not ignore it");
      expect(readFileSync(join(cwd, ".gitignore"), "utf8")).toBe(".claude/settings.local.json\n");
    } finally {
      for (const [k, v] of Object.entries(env)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    }
  });

  it("says nothing outside a git repository, and with --user", () => {
    expect(init().text).not.toContain("git does not ignore it");
    expect(git("init", "-q").status).toBe(0);
    expect(init({ user: true }).text).not.toContain("git does not ignore it");
  });
});

describe("the starter policy", () => {
  it("denies the destructive commands, in both cases of drop database, and allows ordinary work", () => {
    const { configFile } = init();
    const issuer = createSdkIssuer(loadSdkConfig(configFile));
    const decide = (command: string) => issuer.decide({ tool: "Bash", args: { command } })!.decision;
    for (const bad of [
      "git push --force origin main", "git push origin main --force", "git push --force-with-lease --force origin main", "git push -f origin main", "git push origin main -f", "git push -fu origin main", "git push origin --force",
      "rm -rf /", "rm -fr /", "rm -rf / --no-preserve-root", "rm -fr / --no-preserve-root", "rm -rf /*", "rm -fr /*",
      "rm -rf ~", "rm -fr ~", "rm -rf ~/", "rm -rf ~/*", "rm -fr ~/*",
      "rm -rf $HOME", "rm -fr $HOME", "rm -rf $HOME/", "rm -rf $HOME/*", "rm -rf ${HOME}", "rm -rf $HOME && echo done",
      "terraform destroy -auto-approve", "terraform apply -destroy", "terraform apply -auto-approve -destroy",
      "psql -c 'drop database prod'", "psql -c 'DROP DATABASE prod'",
      "git push origin +main", "git push +main", "git push -u origin +HEAD:main", "git push origin -f main", "git push origin main -f && git status", "git push origin main --force && gh pr create", "git push origin +main && echo done", "cd repo && git push origin main --force", "git -C repo push --force", "git -C repo push origin +main", "git -c core.x=y push -f", "git push --force 2>&1",
      "rm -Rf /", "rm -fR /", "rm -r -f /", "rm -f -r /", "rm -R -f /*", "sudo rm -Rf /", "rm -Rf ~", "rm -r -f ~/",
      'rm -rf "$HOME"', 'rm -rf "${HOME}"', 'rm -rf "$HOME/"', 'rm -rf "$HOME"/', 'rm -r -f "$HOME"', "rm -Rf $HOME", "rm -r -f ${HOME}",
    ]) {
      expect(decide(bad), bad).toBe("deny");
    }
    for (const fine of [
      "ls -la", "git push origin main", "git push origin fix-f", "git push origin main && rm -f stale.lock", "git push --force-with-lease", "git push --force-with-lease origin main", "git push -u origin feature/force-x",
      "rm -f stale.lock", "rm -rf node_modules", "rm -rf /tmp/build", "rm -fr /tmp/build", "rm -rf ~/projects/app/dist", "rm -rf $HOME/projects/app/dist", "rm -rf ${HOME}/cache/x", "rm -rf $HOMEWORK",
      "terraform plan", "terraform plan -destroy", "terraform apply", "terraform apply -auto-approve",
      "git push origin main && npm install --force", "git push && git status -f", "git push origin main 2>&1 | tail -f out.log", "git push origin main && echo a +b", "git push origin main && curl -fsSL https://example.com/x",
      "git -C repo push --force-with-lease", "git -C repo status", "git -C repo push origin main", "git log --force-x",
      "rm -r -f /tmp/build", "rm -Rf ./build", "rm -Rf /tmp/x", 'rm -rf "$HOME"/projects/app/dist', 'rm -rf "${HOME}/cache/x"', "rm -R -f ~/projects/app/dist",
    ]) {
      expect(decide(fine), fine).toBe("allow");
    }
    // the same command through each tool that can run it, and each reaches the hook
    for (const tool of COMMAND_TOOLS) {
      expect(new RegExp(HOOK_MATCHER).test(tool), tool).toBe(true);
      for (const bad of ["git push --force", "rm -rf /", "rm -rf ~", "rm -rf $HOME", "terraform destroy", "terraform apply -destroy", "drop database x", "DROP DATABASE x", "cat ~/.config/agent-custody/sdk.json"]) expect(issuer.decide({ tool, args: { command: bad } })!.decision, `${tool}: ${bad}`).toBe("deny");
      expect(issuer.decide({ tool, args: { command: "ls -la" } })!.decision, tool).toBe("allow");
    }
    // Known gaps, which docs/sdk.md and the incident replay page state.
    for (const missed of ["terraform -chdir=infra destroy", "rm --recursive --force /", "rm --no-preserve-root -rf /", "rm -rf /usr/.."]) expect(decide(missed), missed).toBe("allow");
    // Known false positive: two operators follow the push, and the flag comes before the second one.
    for (const wrong of ["git push && npm install --force && echo done", 'git push origin "message -f"']) expect(decide(wrong), wrong).toBe("deny");
  });
});

describe("the rule for the hook's own directory", () => {
  // A session the hook governs could otherwise move the policy away or rewrite the config with one allowed call.
  it("denies a Bash command that names the directory in any spelling of the home directory, and a file tool that writes into it", () => {
    const { configFile, dir } = init();
    const issuer = createSdkIssuer(loadSdkConfig(configFile));
    const bash = (command: string) => issuer.decide({ tool: "Bash", args: { command } })!.decision;
    for (const bad of [
      `mv ${shellQuote(join(dir, "policy.cedar"))} /tmp/away`, `rm -rf '${dir}'`, `echo '{}' > "${dir}/sdk.json"`, `chmod 000 ${dir}/keys/claude-code.key`,
      "mv ~/.config/agent-custody/policy.cedar /tmp/away", "cd ~/.config/agent-custody && rm policy.cedar", "rm -r $HOME/.config/agent-custody", "sed -i '' s/forbid/permit/ ${HOME}/.config/agent-custody/policy.cedar",
      'cp /tmp/open.cedar "$HOME"/.config/agent-custody/policy.cedar', 'truncate -s 0 "${HOME}"/.config/agent-custody/sdk.json',
      // the rule goes by the name of the directory, not by what the command does there: reading it is denied too
      "cat ~/.config/agent-custody/sdk.json", "agent-custody report --config ~/.config/agent-custody/sdk.json", "mv ~/.config/agent-custody/policy.cedar /tmp/x",
    ]) {
      expect(bash(bad), bad).toBe("deny");
    }
    // Known gap, which docs/sdk.md states: the directory by a relative path.
    expect(bash("cd ~/.config && rm -r agent-custody")).toBe("allow");
    for (const fine of ["ls ~/.config", "cat ~/.config/other-tool/config.json", "rm -rf ~/projects/agent-custody/dist", "git clone https://github.com/svayatta/agent-custody", "npm install -g @agent-custody/receipts"]) {
      expect(bash(fine), fine).toBe("allow");
    }
    const file = (tool: string, args: Record<string, unknown>) => issuer.decide({ tool, args })!.decision;
    expect(file("Write", { file_path: join(dir, "policy.cedar"), content: "permit(principal, action, resource);" })).toBe("deny");
    expect(file("Edit", { file_path: join(dir, "sdk.json"), old_string: "a", new_string: "b" })).toBe("deny");
    expect(file("MultiEdit", { file_path: join(dir, "keys", "claude-code.key"), edits: [] })).toBe("deny");
    expect(file("NotebookEdit", { notebook_path: join(dir, "notes.ipynb"), new_source: "" })).toBe("deny");
    expect(file("Write", { file_path: join(cwd, "src", "a.ts"), content: "" })).toBe("allow");
    expect(file("Edit", { file_path: `${dir}-notes/todo.md`, old_string: "a", new_string: "b" })).toBe("allow");
    // a tool the rule does not name is not judged by an argument of the same name, whatever its type
    expect(file("mcp__deploy__run", { command: ["rm", "-rf", dir], file_path: 7 })).toBe("allow");
  });

  it("is the last rule of the policy init writes, has a reason, and the hook's text gives it", async () => {
    const { configFile, dir } = init({ enforce: true });
    const issuer = createSdkIssuer(loadSdkConfig(configFile));
    const last = issuer.ruleReasons.length - 1;
    expect(issuer.ruleReasons[last]).toContain("the directory of the custody hook holds its key, its config, and its policy");
    const out = await handleHookEvent(issuer, { hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: `mv ${dir}/policy.cedar ${dir}/policy.cedar.away` } });
    expect(out.hookSpecificOutput!.permissionDecisionReason).toMatch(new RegExp(`^agent-custody denied this call: the directory of the custody hook holds its key, its config, and its policy.* \\(rule policy${last}, receipt `));
    // the rules before it keep their ids
    expect(issuer.ruleReasons[5]).toBe("terraform destroy deletes infrastructure");
  });

  it("names a directory given with --dir, and one whose name holds the characters Cedar and like treat specially", () => {
    const outside = join(root, "elsewhere", 'cust"ody * dir\\x');
    const { configFile } = init({ dir: outside });
    const policy = readFileSync(join(outside, "policy.cedar"), "utf8");
    const decide = (command: string) => evaluate(policy, { agentId: "a", tool: "Bash", context: { args: { command }, facts: {} } });
    expect(decide(`rm -rf '${outside}'`)).toMatchObject({ decision: "deny", errors: [] });
    // the star in the name is a star, not a wildcard: another directory with other characters in its place is not this one
    expect(decide(`rm -rf '${outside.replace(" * ", " and ")}'`)).toMatchObject({ decision: "allow", errors: [] });
    // outside the home directory there is no ~ spelling to name
    expect(ownDirectoryRule(outside, home)).not.toContain("~/");
    expect(loadSdkConfig(configFile).policyFile).toBe(join(outside, "policy.cedar"));
  });
});

describe("the starter policy reasons", () => {
  it("gives each forbid rule a reason, and the hook text names it", async () => {
    const { configFile } = init();
    const issuer = createSdkIssuer(loadSdkConfig(configFile));
    const enforced = createSdkIssuer({ ...loadSdkConfig(configFile), mode: undefined });
    expect(issuer.ruleReasons[0]).toBeNull();
    expect(issuer.ruleReasons.slice(1).every((r) => typeof r === "string" && r.length > 0)).toBe(true);
    const reasonOf = async (command: string) => (await handleHookEvent(enforced, { hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command } })).hookSpecificOutput!.permissionDecisionReason!;
    expect(await reasonOf("terraform destroy -auto-approve")).toMatch(/^agent-custody denied this call: terraform destroy deletes infrastructure \(rule policy5, receipt [0-9a-f-]{36}\)$/);
    expect(await reasonOf("rm -rf ~")).toMatch(/^agent-custody denied this call: rm -rf on the home directory \(rule policy3, receipt /);
    expect(await reasonOf("rm -rf /")).toContain("rm -rf on the root directory");
    expect(await reasonOf("git push -f origin main")).toContain("force push rewrites shared history (git push --force-with-lease is allowed)");
    expect(await reasonOf("terraform apply -destroy")).toContain("terraform apply -destroy deletes infrastructure");
    expect(await reasonOf("psql -c 'DROP DATABASE prod'")).toContain("drop database deletes a database");
  });
});

describe("concurrent hooks", () => {
  it("six hook processes at the same time append six leaves, and report verifies all six receipts", async () => {
    const { configFile } = init();
    const runs = Array.from({ length: 6 }, (_, i) => new Promise<number | null>((done) => {
      const child = spawn(process.execPath, [cli, "hook", "--config", configFile], { stdio: ["pipe", "ignore", "ignore"] });
      child.on("close", done);
      child.stdin.end(JSON.stringify({ hook_event_name: "PostToolUse", session_id: "s1", tool_use_id: `t${i}`, tool_name: "Bash", tool_input: { command: `echo ${i}` }, tool_response: { stdout: String(i) } }));
    }));
    expect(await Promise.all(runs)).toEqual([0, 0, 0, 0, 0, 0]);
    expect(denyReport(configFile)).toMatchObject({ verified: 6, unverified: [] });
    expect(existsSync(join(home, ".config", "agent-custody", "log.jsonl.lock"))).toBe(false);
  }, 60_000);
});

describe("report", () => {
  it("counts the calls that observe mode let through and the policy would have denied, with the tool, the command, the rule, and the receipt id", async () => {
    const { configFile } = init();
    await runCalls(configFile, ["ls", "git push --force origin main", "terraform destroy"]);
    const report = denyReport(configFile);
    expect(report).toMatchObject({ observe: true, verified: 3, denied: [], unverified: [] });
    expect(report.wouldDeny.map((c) => [c.tool, c.target])).toEqual([["Bash", "git push --force origin main"], ["Bash", "terraform destroy"]]);
    expect(report.wouldDeny[0]!.rules[0]).toContain("git push --force");
    expect(report.wouldDeny[0]!.rules[0]).not.toContain("@reason");
    expect(report.wouldDeny[1]!.reasons).toEqual(["terraform destroy deletes infrastructure"]);
    const ids = readdirSync(join(home, ".config", "agent-custody", "receipts")).map((f) => f.replace(".json", ""));
    expect(ids).toContain(report.wouldDeny[0]!.receiptId);
    const run = spawnSync(process.execPath, [cli, "report", "--config", configFile], { encoding: "utf8", timeout: 30_000 });
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain("would have denied 2 calls");
    expect(run.stdout).toContain("reason:  terraform destroy deletes infrastructure");
    expect(run.stdout).toContain(report.wouldDeny[1]!.receiptId);
    expect(run.stdout).toContain('remove the "mode": "observe" line');
  });

  it("lists calls recorded in the same millisecond in the order they were made, not in the order of their random receipt ids", async () => {
    // Under load two calls can share a timestamp. The report must then fall back to the log's leaf order; the file
    // names are random UUIDs, so any order taken from them puts eight tied calls in call order once in 40,320 runs.
    const { configFile } = init();
    const commands = Array.from({ length: 8 }, (_, i) => `terraform destroy -target=module.m${i}`);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date("2026-11-10T12:00:00.000Z"));
      await runCalls(configFile, commands);
    } finally {
      vi.useRealTimers();
    }
    const report = denyReport(configFile);
    expect(new Set(report.wouldDeny.map((c) => c.timestamp)).size).toBe(1);
    expect(report.wouldDeny.map((c) => c.target)).toEqual(commands);
  });

  it("counts a receipt that does not verify apart, and exits 1", async () => {
    const { configFile, dir } = init();
    await runCalls(configFile, ["git push --force origin main"]);
    const stranger = buildSdkFixture(join(root, "stranger"), undefined, "t");
    const strangerIssuer = createSdkIssuer(loadSdkConfig(stranger.configFile));
    await strangerIssuer.record({ tool: "Bash", args: { command: "terraform destroy" } }, { status: "executed", result: null }, strangerIssuer.decide({ tool: "Bash", args: { command: "terraform destroy" } }));
    const foreign = readdirSync(stranger.receiptsDir).find((f) => f.endsWith(".json"))!;
    copyFileSync(join(stranger.receiptsDir, foreign), join(dir, "receipts", foreign));
    writeFileSync(join(dir, "receipts", "broken.json"), "{ not json");
    const report = denyReport(configFile);
    expect(report.wouldDeny).toHaveLength(1);
    expect(report.unverified.map((u) => u.file).sort()).toEqual([foreign, "broken.json"].sort());
    const run = spawnSync(process.execPath, [cli, "report", "--config", configFile], { encoding: "utf8", timeout: 30_000 });
    expect(run.status).toBe(1);
    expect(run.stdout).toContain("would have denied 1 call");
    expect(run.stdout).toContain("2 receipts did not verify");
  });
});
