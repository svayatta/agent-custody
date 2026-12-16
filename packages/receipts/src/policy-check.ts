// `agent-custody policy check`: a Cedar policy against the tools that a gateway config describes, before it is saved.
// Cedar's own validator checks every rule against a schema built from the config, in the shape the gateway builds each
// request: a tool is an action, its inputSchema is `context.args`, the fact lookups configured for it are
// `context.facts`, and the grant is `context.grant`. A replay shows how a draft changes the calls already made; this
// shows what it gets wrong for calls not made yet. No model and no upstream is involved.
import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import { a2aToolNames } from "./a2a.ts";
import type { CheckFinding } from "./check.ts";
import type { GatewayConfig } from "./config.ts";
import { contentChecksOf } from "./content-checks.ts";
import { policyRules } from "./policy.ts";
import { ARGS_FINDINGS, RESULT_FINDINGS } from "./receipt.ts";

type CedarType =
  | { type: "String" | "Long" | "Boolean" }
  | { type: "Set"; element: CedarType }
  | { type: "Record"; attributes: Record<string, CedarType & { required: boolean }> };

/** What the rules do with one path under `context`: the attributes they read below it, whether they test it with `has`, and the type their use needs. */
interface Use {
  attrs: Map<string, Use>;
  tested: boolean;
  type?: CedarType;
}

// Cedar's JSON form of an expression: its operator is the only key
type Expr = Record<string, any>;
type Scope = { op: string; entity?: { id: string }; entities?: { id: string }[] };

const STRING: CedarType = { type: "String" };
const LONG: CedarType = { type: "Long" };
const BOOLEAN: CedarType = { type: "Boolean" };
const STRINGS: CedarType = { type: "Set", element: STRING };
const GRANT_FIELDS: Record<string, CedarType> = { principal: STRING, scopes: STRINGS, chain: STRINGS };
const TOKEN_FIELDS: Record<string, CedarType> = { issuer: STRING, subject: STRING, clientId: STRING, scopes: STRINGS };
const COUNTS: CedarType = { type: "Record", attributes: { burst: { ...LONG, required: true }, minute: { ...LONG, required: true }, day: { ...LONG, required: true } } };
const FINDINGS: CedarType = { type: "Record", attributes: {
  detector: { ...STRING, required: true }, version: { ...STRING, required: true }, side: { ...STRING, required: true },
  complete: { ...BOOLEAN, required: true }, categories: { ...STRINGS, required: true }, kinds: { ...STRINGS, required: true },
  findings: { type: "Set", element: { type: "Record", attributes: { kind: { ...STRING, required: true }, at: { ...STRING, required: true } } }, required: true },
} };
const BOOLEAN_OPS = new Set(["!", "&&", "||", "==", "!=", "<", "<=", ">", ">=", "in", "contains", "containsAll", "containsAny", "isEmpty", "like", "is", "has", "hasTag"]);
const LONG_OPS = new Set(["neg", "+", "-", "*"]);
const CONSTRUCTORS = new Set(["ip", "decimal", "datetime", "duration"]);

const obj = (v: unknown): Record<string, any> | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, any>) : null);
const newUse = (): Use => ({ attrs: new Map(), tested: false });
const plural = (n: number, one: string, many = `${one}s`) => (n === 1 ? one : many);
const and = (xs: string[]) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")}${xs.length > 2 ? "," : ""} and ${xs.at(-1)}`);

/** `context.a.b` as ["a", "b"]; null for any other expression. */
function contextPath(e: unknown): string[] | null {
  const x = obj(e);
  if (x?.Var === "context") return [];
  const left = x?.["."] ? contextPath(x["."].left) : null;
  return left && [...left, String(x!["."].attr)];
}

/** The type of a JSON Schema leaf that is plainly a string, a number, or a boolean; nothing for anything else. */
function definite(schema: unknown, path: string[]): CedarType | undefined {
  let s = obj(schema);
  for (const k of path) s = obj(obj(s?.properties)?.[k]);
  return s?.type === "string" ? STRING : s?.type === "integer" || s?.type === "number" ? LONG : s?.type === "boolean" ? BOOLEAN : undefined;
}

/** A type for what the config does not describe, taken from how the rules use it; a String when they only compare it with something as unknown, or test it with `has`. */
function fromUse(use: Use | undefined, set = false): CedarType {
  if (use?.attrs.size && !set) return { type: "Record", attributes: Object.fromEntries([...use.attrs].map(([k, u]) => [k, { ...fromUse(u), required: !u.tested }])) };
  if (use?.type && (!set || use.type.type === "Set")) return use.type;
  return set ? STRINGS : STRING;
}

/** A tool's JSON Schema as a Cedar type. Where the schema is open (no type, a union, an object without properties), the rules' use decides. */
function fromSchema(schema: unknown, use: Use | undefined): CedarType {
  const s = obj(schema);
  switch (s?.type) {
    case "string":
      return STRING;
    // Cedar has no floats: a fractional number fails the call when it is decided, so a number is checked as a Long
    case "integer":
    case "number":
      return LONG;
    case "boolean":
      return BOOLEAN;
    case "array":
      return obj(s.items) ? { type: "Set", element: fromSchema(s.items, undefined) } : fromUse(use, true);
    case "object": {
      const properties = obj(s.properties);
      if (!properties) break;
      const required: unknown[] = Array.isArray(s.required) ? s.required : [];
      return { type: "Record", attributes: Object.fromEntries(Object.entries(properties).map(([k, p]) => [k, { ...fromSchema(p, use?.attrs.get(k)), required: required.includes(k) }])) };
    }
  }
  return fromUse(use);
}

/** What the rules do with each path under `context`, gone over again until no path gets a new type from the other side of a comparison. */
function collectUses(conditions: Expr[], described: (path: string[]) => CedarType | undefined): Use {
  const root = newUse();
  const at = (path: string[]) => path.reduce((u, a) => u.attrs.get(a) ?? u.attrs.set(a, newUse()).get(a)!, root);
  let changed = true;
  const need = (path: string[], type: CedarType | undefined) => {
    const u = at(path);
    if (!type || u.type) return;
    u.type = type;
    changed = true;
  };
  const element = (t: CedarType | undefined) => (t?.type === "Set" ? t.element : undefined);
  const typeOf = (e: Expr): CedarType | undefined => {
    const p = contextPath(e);
    if (p) return described(p) ?? at(p).type;
    if ("Value" in e) return typeof e.Value === "string" ? STRING : typeof e.Value === "number" ? LONG : typeof e.Value === "boolean" ? BOOLEAN : undefined;
    if ("Set" in e) return { type: "Set", element: (e.Set[0] && typeOf(e.Set[0])) ?? STRING };
    const op = Object.keys(e)[0] ?? "";
    return BOOLEAN_OPS.has(op) ? BOOLEAN : LONG_OPS.has(op) ? LONG : undefined;
  };
  const walk = (e: Expr, wanted?: CedarType): void => {
    const p = contextPath(e);
    if (p) {
      if (p.length) need(p, wanted);
      return;
    }
    const [op, v] = Object.entries(e)[0] ?? [];
    switch (op) {
      case undefined:
      case "Value":
      case "Var":
      case "Slot":
        return;
      case "!":
        return walk(v.arg, BOOLEAN);
      case "neg":
        return walk(v.arg, LONG);
      case "&&":
      case "||":
        walk(v.left, BOOLEAN);
        return walk(v.right, BOOLEAN);
      case "==":
      case "!=":
        walk(v.left, typeOf(v.right));
        return walk(v.right, typeOf(v.left));
      case "<":
      case "<=":
      case ">":
      case ">=":
      case "+":
      case "-":
      case "*":
        walk(v.left, LONG);
        return walk(v.right, LONG);
      case "contains":
        walk(v.left, { type: "Set", element: typeOf(v.right) ?? STRING });
        return walk(v.right, element(typeOf(v.left)));
      case "containsAll":
      case "containsAny":
        walk(v.left, typeOf(v.right) ?? STRINGS);
        return walk(v.right, typeOf(v.left) ?? STRINGS);
      case "isEmpty":
        return walk(v.arg, STRINGS);
      case "like":
        return walk(v.left, STRING);
      case "has": {
        const left = contextPath(v.left);
        if (!left) return walk(v.left);
        const attrs = [v.attr].flat().map(String);
        for (let i = 1; i <= attrs.length; i++) at([...left, ...attrs.slice(0, i)]).tested = true;
        return;
      }
      case "if-then-else":
        walk(v.if, BOOLEAN);
        walk(v.then, wanted);
        return walk(v.else, wanted);
      case "Set":
        for (const x of v) walk(x, element(wanted));
        return;
      default:
        // an entity test, a record, or an extension function: its constructors read a string
        for (const x of Array.isArray(v) ? v : Object.values(obj(v) ?? {})) if (obj(x)) walk(x, CONSTRUCTORS.has(op) ? STRING : undefined);
    }
  };
  while (changed) {
    changed = false;
    for (const c of conditions) walk(c, BOOLEAN);
  }
  return root;
}

/** Every Agent id that a rule names, in its scope or its conditions. */
function agentIds(x: unknown, out: string[] = []): string[] {
  const o = obj(x);
  if (o?.type === "Agent" && typeof o.id === "string") out.push(o.id);
  for (const v of Array.isArray(x) ? x : Object.values(o ?? {})) if (v && typeof v === "object") agentIds(v, out);
  return out;
}

/** Each comparison of one of `fields` with a string that starts with oauth:, as [field, string]. */
function oauthComparisons(e: unknown, fields: string[], out: [string, string][] = []): [string, string][] {
  const x = obj(e);
  for (const op of ["==", "!=", "contains"]) {
    const sides = [obj(x?.[op])?.left, obj(x?.[op])?.right];
    const field = sides.map((s) => contextPath(s)?.join(".")).find((f) => f && fields.includes(f));
    const literal = sides.flatMap((s) => [obj(s), ...(obj(s)?.Set ?? []).map(obj)]).map((v) => v?.Value).find((v) => typeof v === "string" && v.startsWith("oauth:"));
    if (field && literal) out.push([field, literal]);
  }
  for (const v of Array.isArray(e) ? e : Object.values(x ?? {})) if (v && typeof v === "object") oauthComparisons(v, fields, out);
  return out;
}

/** The tools an action scope names; null for a rule on every action. */
function scopeTools(action: Scope): string[] | null {
  if (action.op === "All") return null;
  return [action.entity, ...(action.entities ?? [])].filter((e): e is { id: string } => !!e).map((e) => e.id);
}

/** The line of a UTF-8 byte offset, which is how Cedar locates a problem. */
const lineAt = (text: string, byte: number) => Buffer.from(text, "utf8").subarray(0, byte).toString("utf8").split("\n").length;

/**
 * Checks a Cedar policy against the tools that a gateway config describes, with Cedar's validator in strict mode. A
 * rule that reads an argument the tool's inputSchema does not have, or a fact that no lookup gives that tool, is an
 * error. A rule that Cedar finds can never apply, an oauth: id that no call can have, a permit with no condition on a
 * precommitted tool, and a tool that no permit reaches are warnings. A REST tool's inputSchema types its arguments;
 * what the config does not describe (a fact's value, an MCP server's tools, an A2A tool's arguments, a result's
 * value) is typed from how the rules read it.
 */
export function checkPolicy(policyText: string, cfg: GatewayConfig): CheckFinding[] {
  const out: CheckFinding[] = [];
  const add = (level: CheckFinding["level"], check: string, message: string) => out.push({ level, check, message });
  const parsed = cedar.checkParsePolicySet({ staticPolicies: policyText });
  if (parsed.type !== "success") {
    for (const e of parsed.errors) add("error", "parse", e.message);
    return out;
  }
  const texts = policyRules(policyText);
  const rules = texts.map((t) => {
    const j = cedar.policyToJson(t);
    if (j.type !== "success") throw new Error(`Cedar parsed the policy set but not its rule: ${t}`);
    return { effect: j.json.effect, principal: j.json.principal as { op: string; entity?: { type: string; id: string } }, scope: scopeTools(j.json.action as Scope), conditions: (j.json.conditions ?? []).map((c) => c.body as Expr), agents: agentIds([j.json.principal, j.json.conditions]) };
  });
  let from = 0;
  const lines = texts.map((t) => {
    const at = policyText.indexOf(t, from);
    if (at < 0) return undefined;
    from = at + t.length;
    return policyText.slice(0, at).split("\n").length;
  });
  const label = (i: number, line = lines[i]) => `policy${i}${line ? ` (line ${line})` : ""}`;

  // a REST tool with its inputSchema, an A2A tool by name, and for an MCP server, which lists its own tools, the names
  // that the config and the rules use
  const schemas = new Map<string, unknown>();
  const servers: string[] = [];
  for (const u of cfg.upstreams ?? (cfg.upstream ? [cfg.upstream] : [])) {
    if ("rest" in u) for (const t of u.rest.tools) schemas.set(t.name, t.inputSchema);
    else if ("a2a" in u) for (const t of a2aToolNames(u.a2a.prefix)) schemas.set(t, undefined);
    else if ("url" in u && u.tools) for (const t of u.tools) schemas.set(t.name, t.inputSchema);
    else servers.push("name" in u ? `upstream ${u.name}` : "the upstream");
  }
  if (servers.length) {
    const names = [
      ...cfg.precommit,
      ...cfg.facts.flatMap((f) => [f.tool, ...f.forTools]),
      ...(cfg.approvals?.tools ?? []).map((t) => t.tool),
      ...(cfg.operations?.tools ?? []).flatMap((t) => [t.tool, t.reconcile.tool]),
      ...Object.keys(cfg.rateLimits?.tools ?? {}),
      ...Object.keys(cfg.resultPolicy ?? {}),
      ...rules.flatMap((r) => r.scope ?? []),
    ];
    for (const t of names) if (t !== "*" && !schemas.has(t)) schemas.set(t, undefined);
  }
  const tools = [...schemas.keys()].sort();
  const factNames = [...new Set(cfg.facts.map((f) => f.name))];
  const session = [cfg.oauth ? "the grant or the access token" : "the grant", ...(cfg.rateLimits ? ["the rate counts"] : [])];
  // the same policy decides again on the result of these tools, with the result in the context
  const resultTools = tools.filter((t) => cfg.resultPolicy && Object.hasOwn(cfg.resultPolicy, t));
  const resultValues = resultTools.length ? [`the result ${plural(resultTools.length, "value")} of ${and(resultTools)}`] : [];

  add("ok", "schema", tools.length ? `the policy is checked against ${tools.length} ${plural(tools.length, "tool")} (${tools.join(", ")}), ${and([factNames.length ? `the ${plural(factNames.length, "fact")} ${factNames.join(", ")}` : "no facts", ...session, ...(resultTools.length ? [`the result of ${and(resultTools)}`] : [])])}` : "the config describes no tool, so no rule is validated");
  const open = tools.filter((t) => !obj(obj(schemas.get(t))?.properties));
  const undescribed = [...factNames.map((n) => `facts.${n}`), ...(open.length ? [`the arguments of ${and(open)}`] : []), ...resultValues];
  const them = undescribed.length === 1 && !open.length && resultTools.length < 2 ? "it" : "them";
  if (tools.length && undescribed.length) add("ok", "schema", `the config does not describe ${and(undescribed)}, so the check types ${them} from how the rules read ${them}`);
  for (const s of servers) add("ok", "schema", `${s} lists its own tools, so the check knows only the tool names that the config and the policy use, not every tool the server offers, and without their inputSchema it cannot catch a misspelt argument`);

  if (tools.length) {
    const record = (t: CedarType): CedarType => (t.type === "Record" ? t : { type: "Record", attributes: {} });
    const fields = (f: Record<string, CedarType>) => Object.fromEntries(Object.entries(f).map(([k, t]) => [k, { ...t, required: true }]));
    // with oauth, a session holds a grant or an access token, so a rule tests for the one it reads
    const grant = { type: "Record", attributes: fields(GRANT_FIELDS), required: !cfg.oauth };
    const actions = Object.fromEntries(tools.map((tool) => {
      const schema = schemas.get(tool);
      // only the rules that can apply to this tool type what it leaves open, so two tools may read one name differently
      const uses = collectUses(rules.filter((r) => !r.scope || r.scope.includes(tool)).flatMap((r) => r.conditions), (path) =>
        path[0] === "grant" ? (path.length === 2 ? GRANT_FIELDS[path[1]!] : undefined) : path[0] === "token" ? (path.length === 2 ? TOKEN_FIELDS[path[1]!] : undefined) : path[0] === "rate" ? (path.length === 3 ? LONG : undefined) : path[0] === "result" ? (path[1] === "isError" && path.length === 2 ? BOOLEAN : undefined) : path[0] === "args" ? definite(schema, path.slice(1)) : undefined);
      const argsUse = uses.attrs.get("args");
      const valueUse = uses.attrs.get("result")?.attrs.get("value");
      const facts = Object.fromEntries(cfg.facts.filter((f) => f.forTools.includes(tool)).map((f) => [f.name, { ...fromUse(uses.attrs.get("facts")?.attrs.get(f.name)), required: !f.optional }]));
      const found = contentChecksOf(cfg).enabled;
      const context = {
        args: { ...record(schema === undefined ? fromUse(argsUse) : fromSchema(schema, argsUse)), required: true },
        facts: { type: "Record", attributes: { ...facts, ...(found ? { [ARGS_FINDINGS]: { ...FINDINGS, required: false } } : {}), ...(found && resultTools.includes(tool) ? { [RESULT_FINDINGS]: { ...FINDINGS, required: false } } : {}) }, required: true },
        grant,
        ...(cfg.oauth ? { token: { type: "Record", attributes: fields(TOKEN_FIELDS), required: false } } : {}),
        ...(cfg.rateLimits ? { rate: { type: "Record", attributes: { agent: { ...COUNTS, required: true }, tool: { ...COUNTS, required: true } }, required: true } } : {}),
        // absent when the call is decided, so a rule tests `context has result` first
        ...(resultTools.includes(tool) ? { result: { type: "Record", attributes: { isError: { ...BOOLEAN, required: true }, value: { ...fromUse(valueUse), required: !valueUse?.tested } }, required: false } } : {}),
      };
      return [tool, { appliesTo: { principalTypes: ["Agent"], resourceTypes: ["Tool"], context: { type: "Record", attributes: context } } }];
    }));
    const schema = { "": { entityTypes: { Agent: {}, Tool: {} }, actions } } as cedar.SchemaJson<string>;
    const answer = cedar.validate({ schema, policies: { staticPolicies: policyText }, validationSettings: { mode: "strict" } });
    if (answer.type === "failure") {
      for (const e of answer.errors) add("error", "validation", `Cedar refused the check: ${e.message}`);
    } else {
      const where = (r: { policyId: string; error: cedar.DetailedError }) => {
        const i = Number(r.policyId.replace(/^policy/, ""));
        const start = r.error.sourceLocations?.[0]?.start;
        return label(i, start === undefined ? lines[i] : lineAt(policyText, start));
      };
      const text = (e: cedar.DetailedError) => [e.message, e.help].filter((s): s is string => !!s).map((s) => s.replace(/^for policy `[^`]*`, /, "")).join("; ");
      for (const r of answer.validationErrors) add("error", "validation", `${where(r)}: ${text(r.error)}`);
      for (const r of answer.validationWarnings) add("warn", "validation", `${where(r)}: ${text(r.error)}`);
      for (const e of answer.otherWarnings) add("warn", "validation", text(e));
      const clean = !answer.validationErrors.length && !answer.validationWarnings.length;
      const unchecked = [...(open.length ? [`the arguments of ${and(open)}`] : []), ...(factNames.length ? [`the fields of ${and(factNames.map((n) => `facts.${n}`))}`] : []), ...resultValues];
      const checked = ["the tool names", "the fact names", ...session, ...(resultTools.length ? ["the result"] : []), ...(open.length < tools.length ? ["the arguments that the config describes"] : [])];
      if (clean && !unchecked.length) add("ok", "validation", `every rule validates against ${and(["the tools", "their arguments", "the facts", ...session])}`);
      else if (clean) add("ok", "validation", `every rule validates against ${and(checked)}; the spelling of ${unchecked.join(", and of ")} is not checked, because the config does not describe them`);
    }
  }

  // an access token's session has the agent oauth:<client_id>, and the token's fields as the token has them; a grant
  // never names an id that starts with oauth:
  rules.forEach((r, i) => {
    if (!cfg.oauth) for (const id of new Set(r.agents.filter((a) => a.startsWith("oauth:")))) add("warn", "ids", `${label(i)} names Agent::${JSON.stringify(id)}: an agent whose id starts with oauth: is the client of an access token, and the config has no oauth, so no call has that agent`);
    for (const [field, literal] of oauthComparisons(r.conditions, ["grant.principal", "grant.chain", ...(cfg.oauth ? ["token.subject", "token.clientId"] : [])])) {
      add("warn", "ids", `${label(i)} compares context.${field} with ${JSON.stringify(literal)}, which can never match: ${field.startsWith("grant") ? "a grant never names an id that starts with oauth:" : "the token's fields are the token's own, without oauth:"}`);
    }
  });

  // a permit with no condition allows any arguments, which matters most on a call the gateway precommits
  const everyCall = cfg.strict ? "strict" : cfg.precommit.includes("*") ? "precommit *" : null;
  const precommitted = (tool: string) => everyCall ?? (cfg.precommit.includes(tool) ? "precommit" : cfg.operations?.tools.some((t) => t.tool === tool) ? "operations" : null);
  let broad = 0;
  rules.forEach((r, i) => {
    if (r.effect !== "permit" || r.conditions.length) return;
    const who = r.principal.op === "All" ? "every agent" : r.principal.entity ? `${r.principal.entity.type}::"${r.principal.entity.id}"` : "the agents its scope names";
    // the check does not know every tool of an MCP server, and here each one is precommitted
    if (!r.scope && everyCall && servers.length) {
      broad++;
      add("warn", "precommit", `${label(i)} permits every tool with no condition, for ${who}: under ${everyCall} every call is precommitted, and every tool that ${servers.join(" and ")} ${servers.length === 1 ? "offers" : "offer"} is allowed with any arguments, whether or not the check knows its name`);
      return;
    }
    const byWhy = new Map<string, string[]>();
    for (const t of r.scope ?? tools) {
      const why = precommitted(t);
      if (why) byWhy.set(why, [...(byWhy.get(why) ?? []), t]);
    }
    if (!byWhy.size) return;
    broad++;
    const count = [...byWhy.values()].flat().length;
    add("warn", "precommit", `${label(i)} permits ${[...byWhy].map(([why, ts]) => `${ts.join(", ")} (${why})`).join("; ")} with no condition, for ${who}: ${count === 1 ? "a precommitted call is" : "precommitted calls are"} allowed with any arguments`);
  });
  if (!(everyCall && servers.length) && !tools.some((t) => precommitted(t))) add("ok", "precommit", "no tool is known to be precommitted");
  else if (!broad) add("ok", "precommit", "every permit on a precommitted tool has a condition");

  // the gateway's own fact lookups are not decided by the policy
  const lookups = new Set(cfg.facts.map((f) => f.tool));
  const reached = new Set(rules.filter((r) => r.effect === "permit").flatMap((r) => r.scope ?? tools));
  const unreached = tools.filter((t) => !reached.has(t));
  const looked = unreached.filter((t) => lookups.has(t));
  const lookupNote = looked.length ? `; the gateway's own fact ${plural(looked.length, "lookup")} through ${looked.join(", ")} ${looked.length === 1 ? "is" : "are"} not affected` : "";
  // observe mode forwards a call that the policy denies
  const denied = (them: string) => (cfg.mode === "observe" ? `the policy denies every call that an agent makes to ${them}, which observe mode records and forwards` : `every call that an agent makes to ${them} is denied`);
  if (unreached.length === 1) add("warn", "reach", `no permit rule reaches ${unreached[0]}, so ${denied("it")}${lookupNote}`);
  else if (unreached.length) add("warn", "reach", `no permit rule reaches ${unreached.length} tools, so ${denied("them")}: ${unreached.join(", ")}${lookupNote}`);
  else if (tools.length) add("ok", "reach", "a permit rule reaches every tool");
  return out;
}

export function formatPolicyCheck(findings: CheckFinding[]): string {
  const mark = { ok: "ok   ", warn: "warn ", error: "ERROR" } as const;
  const errors = findings.filter((f) => f.level === "error").length;
  const warns = findings.filter((f) => f.level === "warn").length;
  const summary = `${errors} ${plural(errors, "error")}, ${warns} ${plural(warns, "warning")}${errors ? ": the policy does not validate against the tools" : ""}`;
  return [...findings.map((f) => `${mark[f.level]} ${f.check}: ${f.message}`), "", summary].join("\n");
}
