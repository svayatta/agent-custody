# Claude Code and the Claude Agent SDK

One hook command records every tool call of a session as a receipt, and can deny a call before it runs. Claude Code invokes it as a command hook with the event on stdin; the Claude Agent SDK calls the same handler in process.

## One command

```bash
npx @agent-custody/receipts init claude-code [--dir <dir>] [--user] [--enforce] [--log-url <url> --log-key <pub> [--log-id <id>] [--log-token-env NAME]]
```

The command makes an agent key, writes `sdk.json` with `"mode": "observe"`, writes a starter deny set to `policy.cedar`, and registers the three hooks with absolute paths. The hooks run `hook.js`, which is beside the CLI in the package and holds the hook alone, so a tool call does not load the whole CLI. It prints each step and ends with the next step.

| option | effect |
| --- | --- |
| `--dir <dir>` | where the key, `sdk.json`, `policy.cedar`, and `receipts/` go. Default: `~/.config/agent-custody` |
| `--user` | write the hooks to `~/.claude/settings.json`. Default: `.claude/settings.local.json` in the current directory. `init` never edits `.gitignore`. When the project is a git repository and git does not ignore the file, `init` prints a warning with the line to add: `.claude/settings.local.json` |
| `--enforce` | leave out `"mode": "observe"`, and write `--enforce` into the hook command: a denied call is blocked, and a later change of the config to observe mode does not switch the blocking off |
| `--log-url <url>` | log the receipts to this URL as hashes (`hashOnly`, `timeoutMs` 3000). Without it, the config has `"logFile": "log.jsonl"` and the receipts stay on the machine |
| `--log-id <id>` | the log id that the tree heads must name |
| `--log-token-env NAME` | the NAME of the environment variable that holds the log token. Default: `AGENT_CUSTODY_LOG_TOKEN`. The token never goes into a flag or a file |
| `--log-key <pub>` | the log's public key file, in PEM form. `--log-url` needs it, because `report` cannot check the tree head of a receipt without it. The command refuses a private key and any other file. It copies the file to `log.pub` and pins it in `log.keys` when it writes a new `sdk.json`. A second run does not replace `log.pub` |

The starter deny set permits every call and forbids these shell commands, in the `Bash`, `Monitor`, and `PowerShell` tools: `git push` with `--force`, `-f`, or a `+refspec` (also `git -C <dir> push`), `rm -rf` and its flag variants (`-fr`, `-Rf`, `-r -f`) on `/`, `~`, or `$HOME` (also in double quotes), `terraform destroy`, `terraform apply -destroy`, and `drop database` or `DROP DATABASE` (the Cedar `like` operator is case-sensitive). Each rule has a `@reason`, which the denial text shows. The file ships in the package as `templates/claude-code.cedar`.

`init` adds one more rule at the end of the `policy.cedar` it writes, for the directory it writes to (`--dir`), which holds the hook's key, config, and policy. The rule forbids a Bash command that names the directory, as its absolute path or, under the home directory, with `~`, `$HOME`, `${HOME}`, `"$HOME"`, or `"${HOME}"`, and a `Write`, `Edit`, `MultiEdit`, or `NotebookEdit` whose path is inside it. A session that the hook governs could otherwise move the policy away or rewrite the config with one allowed call. The rule matches a command that only reads as well, such as `report --config` on that directory: run those in a terminal of your own. It is a speed bump, not a sandbox: a relative path after `cd` to the parent, another spelling of the path, an MCP tool, and the settings file that registers the hook all go around it. `init` does not add the rule to a `policy.cedar` that exists; `ownDirectoryRule(dir, home)` returns its text.

The policy allows `git push --force-with-lease`. It is a force push that fails when the remote has new commits, so it is the safer form, and the `@reason` of the force push rule says so. A flag counts when it is the first argument after `push`, when no `&`, `|`, `;`, or newline follows `push`, or when one of them follows the flag. So `git push origin main && npm install --force`, `git push && git status -f`, and `git push origin fix-f` pass. A chain with two operators after `push` can be denied by mistake. Cedar `like` has only `*`, so it cannot read shell words: `rm --recursive --force /` and `terraform -chdir=infra destroy` pass. The rule ids are the places of the rules in the file, so change a rule in place and add a new rule at the end. The [starter deny set](https://github.com/svayatta/agent-custody/blob/main/packages/receipts/docs/sdk.md#the-starter-deny-set) lists every limit.

The settings file is merged, not replaced. Every other key and hook stays, a hook that is already there is not added again, and a settings file that is not valid JSON stops the command before it changes anything. Hooks can run at the same time. The local log takes the lock file `log.jsonl.lock` for each append, so concurrent hooks keep one log that `report` verifies. A writer waits up to 20 seconds for the lock. A `PreToolUse` hook that gives up still blocks a denied call, and the denial text ends with `no receipt: <reason>`. A `PostToolUse` or `PostToolUseFailure` hook that gives up loses its receipt: the tool call has already run, and the hook exits with code 1 and does not retry. A lock is stale when its process in the same PID space (this host and, on Linux, the same PID namespace and boot) is gone. The lock of a live process in the same PID space that recorded its start time is never broken. Any other lock, and a lock file with no readable owner, is stale when nobody touched it for 60 seconds. If a process is killed in the middle of a write, the next append moves the partial last line to `log.jsonl.torn`. The command never overwrites an existing key, `sdk.json`, `policy.cedar`, or `log.pub`, so it is safe to run two times. When `sdk.json` exists, the command ignores `--enforce` and the log options, and it warns for each one. A second run updates a hook of ours in place: its paths, the `--enforce` in its command, and the command of an earlier release, which ran the whole CLI (`cli.js hook --config`). The hook command carries `--enforce` when the config, as it is when `init` runs, is in enforce mode; to go back to observe mode, add `"mode": "observe"` to `sdk.json` and run `init` again. The hook pins the path of the Node binary that runs `init`. With nvm, a removed Node version breaks the hook: every tool call then prints an error and is not blocked, because the hook never starts (see [When the hook cannot decide](#when-the-hook-cannot-decide)); run `init` again to update the path. When the path is in the npx cache (`/_npx/`), the command warns that npm can clear the cache; install the package globally and run the command again.

## Auditing past sessions

```bash
agent-custody audit-sessions [--since 7d|24h|30m|<date>|all] [--dir <projects dir>] [--policy <file.cedar>] [--counts] [--json]
```

A read-only preview, before anything is installed: it reads Claude Code's own transcripts (`--dir`, default `$CLAUDE_CONFIG_DIR/projects` or `~/.claude/projects`, nested subagent transcripts included), takes each tool call in the window once by its id, evaluates it against `--policy` or the template that `init` installs, and prints the calls the policy would have denied with the rule and its `@reason`. `--since` defaults to `7d`. `--counts` prints the numbers per rule and nothing from the transcripts. A call a forbid matched counts as that rule's denial even when another rule errored on it; a call no forbid matched, but on which a rule errored, is listed apart, and the hook denies it. A `--policy` that does not parse is refused with exit 1; a call no permit matched shows `no permit matched (default deny)`; `--counts` names the policy by its file name. A Rego policy is refused. It writes nothing and opens no connection, and it always ends with a `PREVIEW` line: a transcript is the host's own account, not a receipt. Exit 0, or 1 when the directory is missing or the policy does not parse.

From code: `auditSessions({ dir, policyText, policyName, since? }): SessionAudit` (`{ dir, since, policy, policyDigest, transcripts, sessions, calls, denied: [{ session, project, timestamp, tool, target, policyIds, reasons, rules }], unevaluated, unreadable }`), `formatSessionAudit(audit, { counts? })`, `parseSince(text, now?)`, and `defaultTranscriptDir(env?)`.

## The report

```bash
agent-custody report --config <sdk.json>
```

The command reads `receiptsDir` of the config and verifies each receipt with the agent's key (and the log keys of the config, when it has a log). It prints `would have denied N calls` and, for each call, the tool, the command or the file path, the `@reason` of the rule when it has one, the rule (cut to 160 characters), and the receipt id. A denial recorded with `enforced: false` is a call that ran. A receipt that does not verify is listed apart with its reason and is not counted. Exit code 1 when any receipt does not verify, otherwise 0. The last line says how to enforce: remove the `"mode": "observe"` line from `sdk.json`.

An [incident replay](/guide/incident-replay) runs the hook in enforce mode and shows the denial text that Claude Code gets.

## Registering the hook

`.claude/settings.json` in the project, or the user's settings:

```json
{ "hooks": {
  "PreToolUse":         [{ "matcher": "Bash|Monitor|PowerShell|Write|Edit|MultiEdit|NotebookEdit|mcp__.*", "hooks": [{ "type": "command", "command": "agent-custody hook --config /abs/path/sdk.json" }] }],
  "PostToolUse":        [{ "matcher": "Bash|Monitor|PowerShell|Write|Edit|MultiEdit|NotebookEdit|mcp__.*", "hooks": [{ "type": "command", "command": "agent-custody hook --config /abs/path/sdk.json" }] }],
  "PostToolUseFailure": [{ "matcher": "Bash|Monitor|PowerShell|Write|Edit|MultiEdit|NotebookEdit|mcp__.*", "hooks": [{ "type": "command", "command": "agent-custody hook --config /abs/path/sdk.json" }] }]
} }
```

`AGENT_CUSTODY_CONFIG` works instead of `--config`. `agent-custody hook` takes the same options as the `hook.js` that `init` registers:

| option | effect |
| --- | --- |
| `--config <sdk.json>` | the config. Default: `AGENT_CUSTODY_CONFIG` |
| `--enforce` | enforce mode, whatever `mode` the config has: a call the policy denies is blocked, and the receipt records the denial as enforced |
| `--check` | read no event and record nothing: print the config, the mode, the key, the policy, and the log the hook would use, then `OK: the hook can decide` (exit 0) or `FAIL:` with the kind of failure and the error (exit 1). A policy that fails on a plain Bash call is a `FAIL`, because the hook denies a call the policy fails on |

The config is the [SDK config](./sdk-typescript#the-config-file). A wrapper script that exports the log token from a file and then runs the command keeps the token off the command line; the [custody page](https://agent-custody.dev/custody) shows the one this repository uses.

## Input

Claude Code writes the hook event as JSON on stdin. The fields the handler reads:

```json
{ "hook_event_name": "PreToolUse", "session_id": "a1b2…", "tool_use_id": "toolu_01…", "tool_name": "Bash", "tool_input": { "command": "git status --short" } }
```

`PostToolUse` adds `"tool_response": {…}`; `PostToolUseFailure` adds `"error": "…"`. `tool_input` becomes the receipt's `request.args` (a non-object input is recorded as `{ "input": … }`); `session_id` and `tool_use_id` become `session.id` and `session.toolUseId`, `claimed`.

## Output

| event | what the handler does | stdout |
| --- | --- | --- |
| `PreToolUse`, policy denies | issues a **denied** receipt, blocks the call | `{ "continue": true, "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "agent-custody denied this call: terraform destroy deletes infrastructure (rule policy5, receipt 47eb52af-…)" } }` |
| `PreToolUse`, policy denies, the receipt cannot be recorded | blocks the call; prints the error on stderr | the same, with `(no receipt: the receipt could not be recorded)` in the reason. The reason names the kind of failure only: the error can carry a log URL with credentials or the log's answer, and the reason reaches the model |
| `PreToolUse`, the hook cannot decide (see below) | blocks the call; prints the error on stderr | `{ "continue": true, "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "agent-custody refused this call: its hook cannot decide, because the policy file could not be read. No receipt was recorded. \"agent-custody hook --check\" shows the cause." } }` |
| `PreToolUse`, policy allows or none | nothing | `{}`: Claude Code's own permission prompts still apply; the hook never auto-approves |
| `PostToolUse` | issues an **executed** receipt with `tool_response` as the result | `{}` |
| `PostToolUseFailure` | issues a **failed** receipt with the error as the result | `{}` |

In process (`claudeAgentHooks`), a call gets one policy decision: its receipt records the decision that `PreToolUse` made for the same `tool_use_id`. When the tool or the `tool_input` that ran is not the one decided on, the handler decides again on the call that ran. The command hook runs in a new process for each event, so it decides again for each event.

The reason text comes from the `@reason("...")` annotation of the rule that denied the call. With several denying rules, the reasons join with `; ` in file order and the line says `rules policy1, policy2`. A rule with no annotation gives its id in place of the reason. A deny that names no rule keeps the plain text, such as `agent-custody: no permit policy matched (receipt …)`. The receipt does not change: it keeps the policy ids and the digest. The issuer parses the annotations once, when it loads the policy, and exposes them as `issuer.ruleReasons`.

If the user declines a call at the permission prompt, no `PostToolUse` fires and no receipt is issued for it.

## When the hook cannot decide

Claude Code blocks a tool call when its `PreToolUse` hook answers with a deny or exits with code 2. Any other exit code but 0 is, to Claude Code, a hook that broke: it shows a notice and runs the call. So the hook never answers a `PreToolUse` with exit code 1 while it is meant to block. It is meant to block in enforce mode, and also when it cannot read its config, because it then cannot tell that the config says observe.

| what happened | event | mode | stdout | exit code |
| --- | --- | --- | --- | --- |
| the hook decided or recorded | any | any | the decision, or `{}` | 0 |
| the policy file has a syntax error | `PreToolUse` | enforce | a deny for every call, with the parse error as the reason, and a receipt | 0 |
| the hook cannot decide: its arguments, its config, its key, its policy file, its log token variable, or its own code | `PreToolUse` | enforce, or not known | a deny that names the kind of failure | 0 |
| the same | `PreToolUse` | observe | nothing | 1. stderr has the error and `observe mode: the call is not blocked, and no receipt was recorded for it` |
| the same, or the receipt cannot be written (the log lock stays held for 20 seconds, the log refuses) | `PostToolUse`, `PostToolUseFailure` | any | nothing | 1. stderr has the error and `no receipt was recorded for this call`. The call has already run, and the hook does not retry |
| the event on stdin cannot be read | not known | enforce, or not known | nothing | 2. stderr names the kind of failure and nothing else, as in `agent-custody hook: the hook event on stdin could not be read; the call is refused`, because Claude Code gives the stderr of exit code 2 to the model |
| the event on stdin cannot be read | not known | observe | nothing | 1 |
| the decision cannot be written to stdout, or an error that nothing caught | `PreToolUse`, or not known | enforce, or not known | nothing | 2. stderr has one fixed line at most, and none of the error: `<the kind of failure>; the call is refused` when the deny of a hook that cannot decide could not be written, and `the hook failed; the call is refused` for an error that nothing caught |
| the same | any other case | any | nothing | 1 |

The kinds of failure a deny can name: `the hook's arguments are not valid`, `the hook has no config`, `the hook's code could not be loaded`, `the config could not be read`, `the signing key could not be read`, `the policy file could not be read`, `the log token variable is not set`, `the hook could not start`, and `the event could not be handled`. The reason reaches the model, so it names the kind and nothing more: no path, no variable name, and none of the error's text. The error itself is on stderr, which Claude Code does not give to the model when the exit code is 0. For a `PreToolUse` the hook holds each line for stderr until the decision is on stdout: when the decision cannot be written the exit code is 2, and the held lines, such as the error of a receipt that could not be recorded, are dropped. In enforce mode a hook that cannot decide refuses every call it is asked about, also one the policy would allow, until a person repairs it; `agent-custody hook --check --config <sdk.json>` shows what is wrong.

What the hook cannot answer is a hook that never runs. When the Node binary or the package is gone, the shell or Node ends with an exit code of its own (127 or 1), and when the hook runs longer than Claude Code's timeout (600 seconds by default), Claude Code cancels it; in both cases Claude Code runs the call. Claude Code 2.1.295 and later take `"onFailure": "block"` on a hook entry for this ([its hooks reference](https://code.claude.com/docs/en/hooks)). `init` does not write that field: what an earlier Claude Code does with it is not documented.

## In process

```ts
import { createSdkIssuer, loadSdkConfig } from "@agent-custody/receipts";
import { handleHookEvent, claudeAgentHooks } from "@agent-custody/receipts/sdk/claude";
const issuer = createSdkIssuer(loadSdkConfig("sdk.json"));
const out = await handleHookEvent(issuer, input);      // HookInput → HookOutput, as above
const hooks = claudeAgentHooks(issuer, "Bash|Write|Edit"); // the hooks object the Claude Agent SDK takes
```

Python: `agent_custody.claude_agent_sdk.claude_hook(client)` and `handle_hook_event(client, input_data)`, the same input and the same decisions, through the sidecar. A Python deny reason reads `agent-custody: <reason> (receipt <id>)`. When the sidecar cannot be reached, answers without an allow or deny decision, or cannot record the denial, or the event has no `tool_name`, `PreToolUse` still denies, and the reason says `no receipt: <why>`. `<why>` names the kind of failure only (`the sidecar could not be reached`, `the sidecar answered HTTP <status>`, `the sidecar's answer was malformed`, `the hook event has no tool_name`, …); the error itself goes to the `agent_custody` logger at `WARNING`, because it can carry the sidecar URL with credentials or an upstream answer.

## The policy's view

The tool name is the Cedar action, `context.args` is `tool_input`, and there are no facts. A policy that refuses force pushes:

```cedar
permit(principal, action, resource);
forbid(principal, action == Action::"Bash", resource)
when { context.args has command && context.args.command like "*git push*--force*" };
```
