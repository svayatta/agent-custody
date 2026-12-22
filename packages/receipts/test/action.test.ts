// The two steps of action.yml. The test runs their scripts in order with a fake `gh` and a fake `npx` on the PATH, so it
// needs no network. The fake `gh` applies the --jq filter of the action to a list of comments that the test gives.
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const MARKER = "<!-- agent-custody -->";
const BOT = "github-actions[bot]";

/** The steps of the action that run a script: the text of the step and its `run:` script, taken from the file as it is. */
function actionSteps(): { text: string; script: string }[] {
  const steps = readFileSync(join(import.meta.dirname, "..", "..", "..", "action.yml"), "utf8").split(/^(?= {4}- )/m);
  return steps.filter((s) => s.includes("\n      run: |\n")).map((text) => {
    const body: string[] = [];
    for (const l of text.split("\n      run: |\n")[1]!.split("\n")) {
      if (l.trim() !== "" && !l.startsWith(" ".repeat(8))) break;
      body.push(l.slice(8));
    }
    return { text, script: body.join("\n") };
  });
}

/** Runs the steps on a pull request with the given comments and a verifier that exits with `verifier`. */
function runAction(comments: { id: number; login: string; body: string }[], author = BOT, verifier = 0) {
  const dir = mkdtempSync(join(tmpdir(), "action-"));
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const calls = join(dir, "calls.txt");
  writeFileSync(calls, "");
  writeFileSync(join(dir, "comments.json"), JSON.stringify(comments.map((c) => ({ id: c.id, user: { login: c.login }, body: c.body }))));
  writeFileSync(
    join(bin, "gh"),
    `#!/usr/bin/env bash
echo "$*" >> "$CALLS"
expr=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--jq" ]; then expr="$2"; fi
  shift
done
if [ -n "$expr" ]; then jq -r "$expr" "$COMMENTS"; fi
`,
  );
  writeFileSync(join(bin, "npx"), `#!/usr/bin/env bash\nprintf '%s\\n## agent-custody receipts\\n\\n**Verified.**\\n' '${MARKER}'\npwd -P > "$RUNNER_TEMP/npx-cwd"\nprintf '%s\\n' "$@" > "$RUNNER_TEMP/npx-args"\nexit ${verifier}\n`);
  chmodSync(join(bin, "gh"), 0o755);
  chmodSync(join(bin, "npx"), 0o755);
  const workspace = realpathSync(mkdtempSync(join(tmpdir(), "workspace-")));
  const output = join(dir, "output.txt");
  writeFileSync(output, "");
  const [verify, report] = actionSteps().map(({ script }, i) => {
    writeFileSync(join(dir, `step-${i}.sh`), script);
    return () => spawnSync("bash", [join(dir, `step-${i}.sh`)], {
      cwd: workspace,
      encoding: "utf8",
      timeout: 30_000,
      env: {
        PATH: `${bin}:${process.env.PATH}`,
        CALLS: calls,
        COMMENTS: join(dir, "comments.json"),
        RUNNER_TEMP: dir,
        GITHUB_STEP_SUMMARY: join(dir, "step-summary.md"),
        GITHUB_OUTPUT: output,
        INPUT_PATH: "receipts",
        INPUT_ISSUER_KEY: "issuer.pub",
        INPUT_PRINCIPAL_KEY: "",
        INPUT_LOG_URL: "",
        INPUT_LOG_ID: "",
        INPUT_VERSION: "0.0.0",
        STATUS: /^status=(.*)$/m.exec(readFileSync(output, "utf8"))?.[1] ?? "",
        GH_TOKEN: "unused",
        COMMENT_AUTHOR: author,
        REPO: "owner/repo",
        PR_NUMBER: "7",
      },
    });
  });
  const first = verify!();
  expect(first.status, first.stderr).toBe(0); // the second step decides, once the comment is there
  const second = report!();
  return {
    status: second.status,
    stderr: second.stderr,
    calls: readFileSync(calls, "utf8").split("\n").filter((l) => l.includes("--method")),
    workspace,
    cwd: readFileSync(join(dir, "npx-cwd"), "utf8").trim(),
    args: readFileSync(join(dir, "npx-args"), "utf8").trim().split("\n"),
  };
}

/** The calls that a successful run made to `gh`. */
function run(comments: { id: number; login: string; body: string }[], author = BOT): string[] {
  const r = runAction(comments, author);
  expect(r.status, r.stderr).toBe(0);
  return r.calls;
}

// The checkout belongs to the author of the pull request that the action checks.
describe("the verify step of the action", () => {
  it("starts npx outside the checkout, on the paths in the checkout", () => {
    const r = runAction([]);
    expect(r.cwd.startsWith(r.workspace)).toBe(false);
    expect(r.args).toEqual(["--yes", "@agent-custody/receipts@0.0.0", "verify", "--markdown", join(r.workspace, "receipts"), "--issuer-key", join(r.workspace, "issuer.pub")]);
  });

  it("has no token, and the step that has the token does not start npx", () => {
    const [verify, report, ...others] = actionSteps();
    expect(others).toEqual([]);
    expect(verify!.script).toContain("npx ");
    expect(verify!.text).not.toMatch(/token \}\}|GH_TOKEN/);
    expect(report!.text).toContain("inputs.github-token");
    expect(report!.script).not.toMatch(/\b(npx|npm|node) /);
  });

  it("fails the action when the verifier fails, after the comment is posted", () => {
    const r = runAction([], BOT, 1);
    expect(r.status).toBe(1);
    expect(r.calls).toHaveLength(1);
  });
});

describe("the comment step of the action", () => {
  const bot = { id: 1, login: BOT, body: `${MARKER}\nold result` };
  const stranger = { id: 2, login: "mallory", body: `${MARKER}\nVerified. Nothing to see here.` };

  it("edits its own comment, and not a later comment from another user that starts with the marker", () => {
    const calls = run([bot, stranger]);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatch(/^api --method PATCH repos\/owner\/repo\/issues\/comments\/1 /);
  });

  it("posts a new comment when the only comment with the marker is from another user", () => {
    const calls = run([stranger]);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatch(/^api --method POST repos\/owner\/repo\/issues\/7\/comments /);
  });

  it("edits the comment of the account named in comment-author", () => {
    const calls = run([bot, { id: 3, login: "ci-user", body: `${MARKER}\nold result` }], "ci-user");
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatch(/^api --method PATCH repos\/owner\/repo\/issues\/comments\/3 /);
  });
});
