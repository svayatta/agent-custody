// The Claude Code hook as a process: one event on stdin, one answer on stdout, and an exit code.
// Claude Code runs a tool call whose PreToolUse hook ends with any exit code but 0 and 2: to the host that is a hook
// that broke, not a refusal. So while the hook is meant to block, no failure here may end in exit code 1. A failure
// before the decision is answered with a deny, or with exit code 2 when no deny can be written. A hook that cannot
// read its config does not know its mode, and refuses as well. Exit code 2 hands stderr to the model and a deny hands
// it the reason, so both carry the kind of failure only; the error itself goes to stderr where the model does not
// read it. Only node: modules are imported statically: a module that does not load is one more failure to answer.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import type { SdkConfig } from "./config.ts";
import type { HookInput, HookOutput } from "./sdk/claude.ts";
import type { SdkIssuer } from "./sdk/index.ts";

const PRE = "PreToolUse";
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
const readable = (file: string) => {
  try {
    readFileSync(file);
    return true;
  } catch {
    return false;
  }
};
/** Writes the answer and waits for it, since the process exits next. False when it could not be written. */
const say = (line: string) => new Promise<boolean>((done) => process.stdout.write(`${line}\n`, (err) => done(!err)));

/** How far the hook got. `kind` names the step that is running, in words that are safe in the model's context. */
interface Progress {
  kind: string;
  /** Unknown until the command or the config says. */
  mode?: "enforce" | "observe";
}

interface Opened {
  configFile: string;
  cfg: SdkConfig;
  issuer: SdkIssuer;
  handleHookEvent: (issuer: SdkIssuer, input: HookInput) => Promise<HookOutput>;
}

const progress = (args: string[]): Progress => ({ kind: "the hook's arguments are not valid", ...(args.includes("--enforce") ? { mode: "enforce" as const } : {}) });

async function open(args: string[], at: Progress): Promise<Opened> {
  const { values } = parseArgs({ args, options: { config: { type: "string" }, enforce: { type: "boolean" }, check: { type: "boolean" } } });
  at.kind = "the hook has no config";
  const configFile = values.config ?? process.env.AGENT_CUSTODY_CONFIG;
  if (!configFile) throw new Error("hook needs --config or AGENT_CUSTODY_CONFIG");
  at.kind = "the hook's code could not be loaded";
  const [{ loadSdkConfig }, { createSdkIssuer }, { handleHookEvent }] = await Promise.all([import("./config.ts"), import("./sdk/index.ts"), import("./sdk/claude.ts")]);
  at.kind = "the config could not be read";
  const loaded = loadSdkConfig(configFile);
  // --enforce in the command is the mode, whatever the config says
  const cfg: SdkConfig = values.enforce ? { ...loaded, mode: "enforce" } : loaded;
  at.mode = cfg.mode ?? "enforce";
  try {
    return { configFile, cfg, issuer: createSdkIssuer(cfg), handleHookEvent };
  } catch (e) {
    at.kind = !readable(cfg.identity.keyFile)
      ? "the signing key could not be read"
      : cfg.policyFile && !readable(cfg.policyFile)
        ? "the policy file could not be read"
        : cfg.log?.tokenEnv && !process.env[cfg.log.tokenEnv]
          ? "the log token variable is not set"
          : "the hook could not start";
    throw e;
  }
}

/** `hook --check`: what the hook would find at the next tool call, for the person who runs it. Reads no event and records nothing. */
async function checkHook(args: string[]): Promise<number> {
  const at = progress(args);
  try {
    const { configFile, cfg, issuer } = await open(args, at);
    console.log(`config  ${resolve(configFile)}`);
    console.log(`mode    ${args.includes("--enforce") ? "enforce (--enforce in the hook command)" : at.mode === "observe" ? "observe: a denied call is recorded and not blocked" : "enforce"}`);
    console.log(`key     ${cfg.identity.keyFile} (key id ${issuer.keyid.slice(0, 16)})`);
    console.log(`policy  ${cfg.policyFile ?? "none: every call is recorded, and none is denied"}`);
    const url = issuer.log.kind === "http" ? new URL(issuer.log.where) : undefined;
    console.log(`log     ${issuer.log.kind}:${url ? `${url.origin}${url.pathname}` : issuer.log.where}`);
    const probe = issuer.decide({ tool: "Bash", args: { command: "true" } });
    if (probe?.errors.length) {
      console.log("FAIL: the policy fails on a plain Bash call, and the hook denies a call the policy fails on");
      for (const error of probe.errors) console.log(`  ${error}`);
      return 1;
    }
    console.log("OK: the hook can decide");
    return 0;
  } catch (e) {
    console.log(`FAIL: ${at.kind}`);
    console.log(`  ${message(e)}`);
    console.log(at.mode === "observe" ? "Until this is repaired, the hook blocks nothing and records nothing." : "Until this is repaired, the hook refuses every call.");
    return 1;
  }
}

/** Runs the hook for one event and returns the exit code. */
export async function runHook(args: string[]): Promise<number> {
  if (args.includes("--check")) return checkHook(args);
  const at = progress(args);
  let input: HookInput | undefined;
  let unreadable: unknown;
  try {
    const event: unknown = JSON.parse(readFileSync(0, "utf8"));
    if (!event || typeof event !== "object" || typeof (event as HookInput).hook_event_name !== "string") throw new Error("the event has no hook_event_name");
    input = event as HookInput;
  } catch (e) {
    unreadable = e;
  }
  // An event that cannot be read may be a call that waits for a decision. A mode that is not known is not observe.
  const pre = input === undefined || input.hook_event_name === PRE;
  const blocks = () => pre && at.mode !== "observe";

  // Until the decision is on stdout the exit code can still be 2, and then the model gets stderr. So a line for stderr
  // waits until the exit code is known: with any other code it is written, and with 2 it is dropped for one fixed line.
  const stderr = console.error;
  const held: unknown[][] = [];
  if (pre) console.error = (...line: unknown[]) => void held.push(line);
  const end = (code: number, refusal?: string): number => {
    console.error = stderr;
    for (const line of held.splice(0)) if (code !== 2) stderr(...line);
    if (code === 2 && refusal) stderr(refusal);
    return code;
  };

  const lastResort = (e: unknown) => {
    if (!blocks()) console.error(`agent-custody hook: the hook failed: ${message(e)}`);
    process.exit(end(blocks() ? 2 : 1, "agent-custody hook: the hook failed; the call is refused"));
  };
  process.on("uncaughtException", lastResort);
  process.on("unhandledRejection", lastResort);

  try {
    const { issuer, handleHookEvent } = await open(args, at);
    if (!input) {
      at.kind = "the hook event on stdin could not be read";
      throw unreadable;
    }
    at.kind = "the event could not be handled";
    return end((await say(JSON.stringify(await handleHookEvent(issuer, input)))) ? 0 : blocks() ? 2 : 1);
  } catch (e) {
    if (!blocks()) {
      console.error(`agent-custody hook: ${at.kind}: ${message(e)}`);
      console.error(pre ? "agent-custody hook: observe mode: the call is not blocked, and no receipt was recorded for it" : "agent-custody hook: no receipt was recorded for this call");
      return end(1);
    }
    const refusal = `agent-custody hook: ${at.kind}; the call is refused`;
    if (!input) return end(2, refusal);
    console.error(`agent-custody hook: ${at.kind}: ${message(e)}`);
    const reason = `agent-custody refused this call: its hook cannot decide, because ${at.kind}. No receipt was recorded. "agent-custody hook --check" shows the cause.`;
    return end((await say(JSON.stringify({ continue: true, hookSpecificOutput: { hookEventName: PRE, permissionDecision: "deny", permissionDecisionReason: reason } }))) ? 0 : 2, refusal);
  }
}
