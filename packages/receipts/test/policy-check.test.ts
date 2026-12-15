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
import { couldAllow, evaluate } from "../src/policy.ts";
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

  it("flags a permit with no condition on each tool the gateway treats as consequential: under strict, precommit *, operations, and in an action list", () => {
    // the shipped read permit has no condition; it is flagged once every call is precommitted
    expect(flagged(shipped, { ...cfg, strict: true })).toEqual([{ level: "warn", check: "precommit", message: expect.stringContaining("permits orders.get (strict) with no condition") }]);
    expect(flagged(shipped, { ...cfg, precommit: ["*"] })).toEqual([{ level: "warn", check: "precommit", message: expect.stringContaining("permits orders.get (precommit *) with no condition") }]);
    // a financial operation is consequential without precommit
    const dir = mkdtempSync(join(tmpdir(), "policy-check-ops-"));
    const json = JSON.parse(readFileSync(join(example, "gateway.json"), "utf8"));
    json.precommit = [];
    json.operations = { database: "operations.sqlite", budgets: [{ id: "refunds", currency: "GBP", limit: 100000 }], tools: [{ tool: "orders.refund", budget: "refunds", reconcile: { tool: "orders.get", args: { order_id: "$operation.idempotencyKey" }, statusPath: "status", confirmed: ["refunded"], failed: ["failed"] } }] };
    writeFileSync(join(dir, "gateway.json"), JSON.stringify(json));
    const ops = loadConfig(join(dir, "gateway.json"));
    expect(flagged(shipped, ops)).toEqual([]);
    expect(flagged(anyAmount, ops)).toEqual([{ level: "warn", check: "precommit", message: expect.stringContaining("permits orders.refund (operations) with no condition") }]);
    // a list of actions is flagged for the precommitted tool in it, and only that one
    const listed = flagged(shipped.replace('action == Action::"orders.get"', 'action in [Action::"orders.get", Action::"orders.refund"]'));
    expect(listed).toEqual([{ level: "warn", check: "precommit", message: expect.stringContaining("permits orders.refund (precommit) with no condition") }]);
    expect(listed[0]!.message).not.toContain("orders.get");
  });

  it("under strict or precommit *, flags a permit with no action and no condition for every tool an MCP server offers, even when the check knows none of them", () => {
    const fx = buildFixture(join(mkdtempSync(join(tmpdir(), "policy-check-unknown-")), "fx"));
    const named = loadConfig(fx.configFile);
    // an MCP upstream, and no tool named anywhere in the config: the check knows no tool
    const bare = { ...named, facts: [], precommit: [] };
    const everything = "permit(principal, action, resource);\n";
    const precommitOf = (text: string, c: typeof named) => checkPolicy(text, c).filter((f) => f.check === "precommit");
    expect(precommitOf(everything, bare)).toEqual([{ level: "ok", check: "precommit", message: "no tool is known to be precommitted" }]);
    const cases: [typeof named, string][] = [[{ ...bare, strict: true }, "strict"], [{ ...bare, precommit: ["*"] }, "precommit *"], [{ ...named, strict: true }, "strict"]];
    for (const [c, why] of cases) {
      expect(precommitOf(everything, c)).toEqual([{ level: "warn", check: "precommit", message: `policy0 (line 1) permits every tool with no condition, for every agent: under ${why} every call is precommitted, and every tool that the upstream offers is allowed with any arguments, whether or not the check knows its name` }]);
    }
    expect(precommitOf("permit(principal, action, resource) when { context.args has amount };\n", { ...bare, strict: true })).toEqual([{ level: "ok", check: "precommit", message: "every permit on a precommitted tool has a condition" }]);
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
    expect(findings).toContainEqual({ level: "warn", check: "reach", message: "no permit rule reaches orders.refund, so every call that an agent makes to it is denied" });
    // orders.get is also the tool of the refund's fact lookup, which the gateway makes itself and the policy does not decide
    const noRead = shipped.replace('permit(principal, action == Action::"orders.get", resource);', "");
    expect(flagged(noRead)).toEqual([{ level: "warn", check: "reach", message: "no permit rule reaches orders.get, so every call that an agent makes to it is denied; the gateway's own fact lookup through orders.get is not affected" }]);
  });

  it("reports as unreached a tool that the gateway's tool list leaves out of every session, and in observe mode, which lists it and forwards its calls, says so", () => {
    const misnamed = shipped.replace('Action::"orders.refund"', 'Action::"orders.refnd"');
    const grant = { principal: "alice", scopes: ["orders.get", "orders.refund"], chain: ["support-agent"] };
    // the gateway lists a tool for a session when some call of it could be allowed, with the arguments and facts unknown
    const listed = (text: string, agentId: string, tool: string) => couldAllow(text, { agentId, tool, context: { grant } }, ["args", "facts"]);
    expect(flagged(misnamed).filter((f) => f.check === "reach").map((f) => f.message)).toEqual(["no permit rule reaches orders.refund, so every call that an agent makes to it is denied"]);
    for (const agent of ["support-agent", "other-agent"]) expect(listed(misnamed, agent, "orders.refund")).toBe(false);
    expect(listed(misnamed, "support-agent", "orders.get")).toBe(true);
    // the list is decided for each session, and the check knows none: the refund permit names one agent, so another
    // agent's list leaves the refund out, and the check, which reports what no session can call, reports nothing
    expect(listed(shipped, "support-agent", "orders.refund")).toBe(true);
    expect(listed(shipped, "other-agent", "orders.refund")).toBe(false);
    expect(flagged(shipped)).toEqual([]);
    // observe mode lists every tool and forwards what the policy denies
    expect(flagged(misnamed, { ...cfg, mode: "observe" }).filter((f) => f.check === "reach").map((f) => f.message)).toEqual(["no permit rule reaches orders.refund, so the policy denies every call that an agent makes to it, which observe mode records and forwards"]);
  });

  it("for an MCP server, which lists its own tools, checks the tools the config and the policy name, and says so", () => {
    const fx = buildFixture(join(mkdtempSync(join(tmpdir(), "policy-check-mcp-")), "fx"));
    const mcp = loadConfig(fx.configFile);
    const all = checkPolicy(POLICY, mcp);
    expect(all.find((f) => f.check === "schema" && f.message.includes("lists its own tools"))?.level).toBe("ok");
    expect(all.find((f) => f.check === "schema")?.message).toContain("2 tools (customer.lookup, stripe.refund)");
    // the server's tools come with no inputSchema, so the report does not claim their arguments were checked, and names them
    expect(all.find((f) => f.check === "schema" && f.message.includes("lists its own tools"))?.message).toContain("cannot catch a misspelt argument");
    const validated = all.find((f) => f.check === "validation")!;
    expect([validated.level, validated.message]).toEqual(["ok", expect.stringContaining("the spelling of the arguments of customer.lookup and stripe.refund, and of the fields of facts.customer is not checked")]);
    expect(validated.message).not.toContain("their arguments");
    expect(flagged(POLICY.replace("context.facts has customer", "context.facts has custmer"), mcp)).toEqual([{ level: "warn", check: "validation", message: expect.stringContaining("policy is impossible") }]);
  });

  it("types what a tool leaves open from the rules on that tool only, so two MCP tools may read one argument name as different types", () => {
    const fx = buildFixture(join(mkdtempSync(join(tmpdir(), "policy-check-types-")), "fx"));
    const text = 'permit(principal, action == Action::"customer.lookup", resource) when { context.args.ref like "cus_*" };\npermit(principal, action == Action::"stripe.refund", resource) when { context.args.ref > 0 && context.facts has customer && context.facts.customer.verified == true };\n';
    expect(flagged(text, loadConfig(fx.configFile))).toEqual([]);
  });

  it("checks context.rate only under rateLimits: with them a rule reads the counts, and without them reading the counts is an error", () => {
    const capped = shipped.replace("context.args.amount > 0", "context.args.amount > 0 && context.rate.agent.minute <= 5");
    expect(capped).not.toBe(shipped);
    const rated = { ...cfg, rateLimits: { agent: { minute: 30 } } };
    const counted = (minute: number) => ({ ...refund(100), context: { ...refund(100).context, rate: { agent: { burst: 1, minute, day: minute }, tool: { burst: 1, minute, day: minute } } } });
    // under rateLimits the gateway puts the counts in the context, and the rule decides by them
    expect(evaluate(capped, counted(3)).decision).toBe("allow");
    expect(evaluate(capped, counted(6)).decision).toBe("deny");
    // without rateLimits there are no counts, so every refund fails to evaluate and is denied
    expect(evaluate(capped, refund(100)).errors.join(" ")).toContain("`rate`");
    expect(flagged(capped, rated)).toEqual([]);
    expect(checkPolicy(capped, rated).find((f) => f.check === "validation")?.message).toContain("the grant, the rate counts");
    expect(flagged(capped)).toEqual([{ level: "error", check: "validation", message: expect.stringContaining(`policy1 (line ${lineOf(capped, "context.rate")}): attribute \`rate\` in context for Action::"orders.refund" not found`) }]);
    expect(flagged(capped.replace("agent.minute", "agent.minutes"), rated)).toEqual([{ level: "error", check: "validation", message: expect.stringContaining("did you mean `minute`?") }]);
    // rateLimits.tools names tools, which for an MCP server is how the check knows them
    const fx = buildFixture(join(mkdtempSync(join(tmpdir(), "policy-check-rate-")), "fx"));
    const mcp = loadConfig(fx.configFile);
    expect(checkPolicy(POLICY, { ...mcp, rateLimits: { tools: { "crm.export": { day: 1 } } } }).find((f) => f.check === "schema")?.message).toContain("3 tools (crm.export, customer.lookup, stripe.refund)");
  });

  it("checks context.result only for a tool that resultPolicy names, and only after a test that it is there, because the same policy decides the call without it", () => {
    const fx = buildFixture(join(mkdtempSync(join(tmpdir(), "policy-check-result-")), "fx"));
    const mcp = loadConfig(fx.configFile);
    const decided = { ...mcp, resultPolicy: { "customer.lookup": {} } };
    const onResult = (when: string) => `${POLICY}\nforbid(principal, action == Action::"customer.lookup", resource)\nwhen { ${when} };\n`;
    const guarded = onResult("context has result && context.result.value has email");
    const unguarded = onResult("context.result.value has email");
    const lookup = (result?: { isError: boolean; value: unknown }) => ({ agentId: "support-agent", tool: "customer.lookup", context: { args: { customer: "cus_1" }, facts: {}, ...(result ? { result } : {}) } });
    // the gateway decides the call, then decides again with the result: the guarded rule withholds an email, and the unguarded one fails on every call
    expect(evaluate(guarded, lookup()).decision).toBe("allow");
    expect(evaluate(guarded, lookup({ isError: false, value: { email: "a@example.com" } })).decision).toBe("deny");
    expect(evaluate(unguarded, lookup()).decision).toBe("deny");
    expect(flagged(guarded, decided)).toEqual([]);
    expect(flagged(unguarded, decided)).toEqual([{ level: "error", check: "validation", message: expect.stringContaining(`policy2 (line ${lineOf(unguarded, "context.result")}): unable to guarantee safety of access to optional attribute \`result\``) }]);
    expect(flagged(onResult("context has result && context.result.iserror"), decided)).toEqual([{ level: "error", check: "validation", message: expect.stringContaining("did you mean `isError`?") }]);
    // without resultPolicy the gateway never decides on the result, so the forbid never applies and the email reaches the agent
    expect(flagged(guarded, mcp)).toEqual([{ level: "warn", check: "validation", message: expect.stringContaining("policy is impossible") }]);
    expect(flagged(unguarded, mcp)).toEqual([{ level: "error", check: "validation", message: expect.stringContaining('attribute `result` in context for Action::"customer.lookup" not found') }]);
    expect(checkPolicy(guarded, decided).find((f) => f.check === "validation")?.message).toContain("and of the result value of customer.lookup is not checked");
    expect(checkPolicy(POLICY, { ...mcp, resultPolicy: { "crm.export": {} } }).find((f) => f.check === "schema")?.message).toContain("3 tools (crm.export, customer.lookup, stripe.refund)");
  });

  it("under oauth, a session holds a grant or an access token, so a rule tests for the one it reads; and it flags an oauth: id that no call can have", () => {
    const dir = mkdtempSync(join(tmpdir(), "policy-check-oauth-"));
    const json = JSON.parse(readFileSync(join(example, "gateway.json"), "utf8"));
    json.oauth = { issuer: "https://as.example.com", audience: "https://gateway.example.com/mcp" };
    writeFileSync(join(dir, "gateway.json"), JSON.stringify(json));
    const oauth = loadConfig(join(dir, "gateway.json"));
    const forbidGet = (when: string) => `${shipped}\nforbid(principal, action == Action::"orders.get", resource) when { ${when} };\n`;
    const byToken = (subject: string) => ({ agentId: "oauth:client-1", tool: "orders.get", context: { args: { order_id: "ord_1" }, facts: {}, token: { issuer: "https://as.example.com", subject, clientId: "client-1", scopes: ["orders.get"] } } });
    // a session opened with an access token has no grant: a rule that reads the grant without testing for it fails, and the gateway denies every read
    const unguarded = forbidGet('context.grant.principal == "mallory"');
    expect(evaluate(unguarded, byToken("alice")).decision).toBe("deny");
    expect(evaluate(forbidGet('context has grant && context.grant.principal == "mallory"'), byToken("alice")).decision).toBe("allow");
    expect(flagged(unguarded)).toEqual([]);
    expect(flagged(unguarded, oauth)).toEqual([{ level: "error", check: "validation", message: expect.stringContaining("optional attribute `grant`") }]);
    expect(flagged(forbidGet('context has token && context.token.subject == "mallory"'), oauth)).toEqual([]);
    expect(flagged(forbidGet('context.token.subject == "mallory"'))).toEqual([{ level: "error", check: "validation", message: expect.stringContaining("attribute `token` in context") }]);
    // the receipt's principal is oauth:mallory, but the token's subject is mallory: this forbid never applies, and mallory reads
    const prefixed = forbidGet('context has token && context.token.subject == "oauth:mallory"');
    expect(evaluate(prefixed, byToken("mallory")).decision).toBe("allow");
    expect(flagged(prefixed, oauth)).toEqual([{ level: "warn", check: "ids", message: `policy2 (line ${lineOf(prefixed, "oauth:mallory")}) compares context.token.subject with "oauth:mallory", which can never match: the token's fields are the token's own, without oauth:` }]);
    // the agent oauth:<client_id> exists only under oauth, and a grant never names an oauth: id
    const client = `${shipped}\npermit(principal == Agent::"oauth:client-1", action == Action::"orders.get", resource);\n`;
    expect(flagged(client, oauth)).toEqual([]);
    expect(flagged(client)).toEqual([{ level: "warn", check: "ids", message: expect.stringContaining('names Agent::"oauth:client-1"') }]);
    expect(flagged(forbidGet('context.grant.chain.contains("oauth:client-1")'))).toEqual([{ level: "warn", check: "ids", message: expect.stringContaining("a grant never names an id that starts with oauth:") }]);
  });

  it("is a command: exit 1 when the draft does not validate, 0 otherwise, and Rego, an OPA config with no draft, or an AuthZEN config, is refused", () => {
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
    // a config that asks an OPA server has no Cedar file to read, so the command needs a draft
    const opa = JSON.parse(readFileSync(join(example, "gateway.json"), "utf8"));
    delete opa.policyFile;
    opa.opa = { url: "http://127.0.0.1:8181" };
    writeFileSync(join(dir, "opa.json"), JSON.stringify(opa));
    const opaRun = (...args: string[]) => spawnSync(process.execPath, [cli, "policy", "check", "--config", join(dir, "opa.json"), ...args], { encoding: "utf8", timeout: 30_000 });
    const asksOpa = opaRun();
    expect(asksOpa.status).toBe(1);
    expect(asksOpa.stderr).toContain("asks an OPA server: give a Cedar draft with --policy");
    expect(opaRun("--policy", join(example, "policy.cedar")).status).toBe(0);
    // a config that asks an AuthZEN service runs no local policy, so there is nothing to check a draft against either
    const authzen = { ...opa, authzen: { url: "http://127.0.0.1:9" } };
    delete authzen.opa;
    writeFileSync(join(dir, "authzen.json"), JSON.stringify(authzen));
    for (const draft of [[], ["--policy", join(example, "policy.cedar")]]) {
      const asksAuthzen = spawnSync(process.execPath, [cli, "policy", "check", "--config", join(dir, "authzen.json"), ...draft], { encoding: "utf8", timeout: 30_000 });
      expect(asksAuthzen.status).toBe(1);
      expect(asksAuthzen.stdout).toBe("");
      expect(asksAuthzen.stderr).toContain("asks the AuthZEN service at http://127.0.0.1:9 for its decisions, so there is no local policy to check; edit the policy in that service");
    }
    const none = spawnSync(process.execPath, [cli, "policy", "check"], { encoding: "utf8", timeout: 30_000 });
    expect(none.status).toBe(1);
    expect(none.stderr).toContain("--config");
  });
});
