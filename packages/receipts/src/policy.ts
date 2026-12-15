// Cedar policy evaluation. Fails closed: any evaluation error is a deny.
import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import type { AuthzenEvidence } from "./authzen.ts";
import { canonicalize, sha256Hex } from "./crypto.ts";

export interface PolicyDecision {
  decision: "allow" | "deny";
  /** ids of policies that determined the decision */
  reasons: string[];
  /** evaluation errors; non-empty always yields deny */
  errors: string[];
  policyDigest: string;
  /** false when the issuer ran in observe mode: the decision was recorded but a deny was not enforced. Absent means enforced. */
  enforced?: boolean;
  /** the exchange with the AuthZEN service that decided: its endpoint, the request's digest, its answer, and its signature when it signed */
  authzen?: AuthzenEvidence;
}

export interface PolicyRequest {
  agentId: string;
  tool: string;
  /** Cedar context. Numbers must be integers; Cedar has no floats. */
  context: Record<string, unknown>;
}

/**
 * The decision for a delegation chain. The principal signs only the first grant of a chain, so it attests only the first
 * agent. Each agent below gets its id from the agent above it. The policy therefore decides for every agent of the
 * chain, and the chain is allowed only when every agent is allowed: an agent gets no more than each agent above it,
 * whatever id its grant names. `agents` and `decisions` are in the same order, root first. The first agent that is not
 * allowed decides, and an error names it when it is not the last agent.
 */
export function chainDecision(agents: readonly string[], decisions: readonly PolicyDecision[]): PolicyDecision {
  const last = agents.length - 1;
  if (agents.length === 0 || decisions.length !== agents.length) return { decision: "deny", reasons: [], errors: ["the delegation chain has no decision for every agent"], policyDigest: decisions[0]?.policyDigest ?? "" };
  const refused = decisions.findIndex((d) => d.decision !== "allow" || d.errors.length > 0);
  if (refused < 0) return { ...decisions[last]!, reasons: [...new Set(decisions.flatMap((d) => d.reasons))] };
  const d = decisions[refused]!;
  return { ...d, decision: "deny", errors: refused === last ? d.errors : [...d.errors, `the policy does not allow agent "${agents[refused]}", which is above "${agents[last]}" in the delegation chain`] };
}

/** True when the policy set contains a permit rule. Cedar answers, so a `permit(` in a comment does not count. */
export function hasPermitRule(policyText: string): boolean {
  const parts = cedar.policySetTextToParts(policyText);
  if (parts.type !== "success") return false;
  return parts.policies.some((p) => {
    const j = cedar.policyToJson(p);
    return j.type === "success" && j.json.effect === "permit";
  });
}

/**
 * Whether a rule that names `body` in a condition can apply to an action: an attribute, a `has` test, a record key, or a
 * string counts. Cedar parses the text, so a comment does not count; Cedar's JSON names each condition's expression
 * `body`, so only the expressions are searched. A rule that does not name its actions one by one (`action`, or
 * `action in` a group) applies to every action, and so does a policy set that does not parse: either refuses more,
 * never less.
 */
export function policyReadsBody(policyText: string): (action: string) => boolean {
  const parts = cedar.policySetTextToParts(policyText);
  if (parts.type !== "success") return () => true;
  const actions = new Set<string>();
  for (const p of parts.policies) {
    const j = cedar.policyToJson(p);
    if (j.type !== "success") return () => true;
    if (!(j.json.conditions ?? []).some((c) => JSON.stringify(c.body).includes('"body"'))) continue;
    const scope = j.json.action as { op: string; entity?: { id: string }; entities?: { id: string }[] };
    if (scope.op === "==" && scope.entity) actions.add(scope.entity.id);
    else if (scope.op === "in" && scope.entities) for (const e of scope.entities) actions.add(e.id);
    else return () => true;
  }
  return (action) => actions.has(action);
}

/** Why Cedar cannot parse the policy set, or an empty list when it can. */
export function policyParseErrors(policyText: string): string[] {
  const parsed = cedar.checkParsePolicySet({ staticPolicies: policyText });
  return parsed.type === "success" ? [] : parsed.errors.map((e) => e.message);
}

/** The text of each static policy, in file order. Cedar names them `policy0`, `policy1`, and so on in this order. */
export function policyRules(policyText: string): string[] {
  const parts = cedar.policySetTextToParts(policyText);
  return parts.type === "success" ? parts.policies : [];
}

/** The `@reason("...")` annotation of each static policy, in file order, or null for a policy without one. */
export function policyReasons(policyText: string): (string | null)[] {
  return policyRules(policyText).map((rule) => {
    const j = cedar.policyToJson(rule);
    const reason = j.type === "success" ? j.json.annotations?.reason : undefined;
    return typeof reason === "string" && reason.trim() ? reason.trim() : null;
  });
}

/** The reason of the policy that a Cedar id such as `policy3` names: its `@reason` text, or the id when it has none. */
export function reasonOfRule(id: string, reasons: readonly (string | null)[]): string {
  return reasons[Number(id.replace(/^policy/, ""))] ?? id;
}

export function policyDigest(policyText: string): string {
  return sha256Hex(policyText);
}

/**
 * Cedar's JSON context reads `{ "__entity": … }` and `{ "__extn": … }` as typed values. Arguments come from the agent,
 * so an argument shaped that way could satisfy a policy comparing it to an entity, an address, or a decimal by its
 * shape rather than by anything the gateway observed. Arguments are data: the first such form found is the path
 * returned, and the evaluation is a deny with that error.
 */
export function reservedCedarForm(value: unknown, path = "args"): string | null {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = reservedCedarForm(value[i], `${path}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === "__entity" || k === "__extn") return `${path}.${k}`;
      const hit = reservedCedarForm(v, `${path}.${k}`);
      if (hit) return hit;
    }
  }
  return null;
}

/**
 * A fact as Cedar can read it. JSON null has no Cedar form and refuses the whole context, and real APIs return nulls for
 * unset fields, so a null field is left out and reads as absent (`has` is false). A null inside a list cannot be left
 * out without moving the elements after it, which would change what `list[0]` or `contains` means, so it is an error:
 * the returned path, and the call is denied. Only Cedar needs this; Rego and OPA read null as it is.
 */
export function cedarFactValue(value: unknown, path = "facts"): { value: unknown } | { nullAt: string } {
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (let i = 0; i < value.length; i++) {
      if (value[i] === null) return { nullAt: `${path}[${i}]` };
      const r = cedarFactValue(value[i], `${path}[${i}]`);
      if ("nullAt" in r) return r;
      out.push(r.value);
    }
    return { value: out };
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v === null) continue;
      const r = cedarFactValue(v, `${path}.${k}`);
      if ("nullAt" in r) return r;
      out[k] = r.value;
    }
    return { value: out };
  }
  return { value };
}

/**
 * Why a JSON text reads differently to the policy than to the agent, which gets the text: a key twice in one object,
 * where JSON.parse keeps the last, or a number that JSON.parse cannot hold: one that is not finite once read, such as
 * 1e400, one above 2^53 - 1 in magnitude, whose integer part may have been rounded, or one with a non-zero digit before
 * its exponent that reads as 0, such as 1e-400. A number written another way with the same value, such as 12.50 or 1e2,
 * reads the same. Undefined when there is no such difference. The text must parse.
 */
function ambiguousJson(text: string): string | undefined {
  const frames: { keys?: Set<string>; atKey: boolean }[] = [];
  const number = /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
  for (let i = 0; i < text.length; ) {
    const c = text[i]!;
    const top = frames[frames.length - 1];
    if (c === '"') {
      let end = i + 1;
      while (text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      if (top?.keys && top.atKey) {
        const key = JSON.parse(text.slice(i, end + 1)) as string;
        if (top.keys.has(key)) return `the result's JSON has the key ${JSON.stringify(key)} twice in one object`;
        top.keys.add(key);
        top.atKey = false;
      }
      i = end + 1;
    } else if (c === "-" || (c >= "0" && c <= "9")) {
      number.lastIndex = i;
      const token = number.exec(text)![0];
      const n = Number(token);
      const why = !Number.isFinite(n) ? "is not finite once read" : Math.abs(n) > Number.MAX_SAFE_INTEGER ? "is above 2^53 - 1 in magnitude" : n === 0 && /[1-9]/.test(token.split(/[eE]/)[0]!) ? "reads as 0" : undefined;
      if (why) return `the result's JSON has the number ${token.length > 40 ? `${token.slice(0, 40)}…` : token}, which ${why}`;
      i += token.length;
    } else {
      if (c === "{") frames.push({ keys: new Set(), atKey: true });
      else if (c === "[") frames.push({ atKey: false });
      else if (c === "}" || c === "]") frames.pop();
      else if (c === "," && top?.keys) top.atKey = true;
      i++;
    }
  }
  return undefined;
}

/**
 * What the policy reads of a tool result, as `context.result`: the error flag, and the value of its one text item,
 * JSON when it parses, or of its structured content. A result the policy could read only in part, or otherwise than
 * the agent, is an error: more than one content item, an item that is not text, structured content that differs from
 * the text, or JSON with a key twice in one object or a number that is not finite once read, above 2^53 - 1 in
 * magnitude, or non-zero as written and 0 once read.
 */
export function resultInput(result: { content?: unknown; structuredContent?: unknown; isError?: unknown }): { isError: boolean; value: unknown } | { error: string } {
  const content = Array.isArray(result.content) ? result.content : [];
  if (content.length > 1) return { error: `the result has ${content.length} content items, and the policy reads one text item` };
  const item = content[0] as { type?: unknown; text?: unknown } | undefined;
  if (item && (item.type !== "text" || typeof item.text !== "string")) return { error: `the result's content is ${JSON.stringify(item.type)}, and the policy reads text` };
  let value: unknown = null;
  if (item) {
    let parsed = true;
    try {
      value = JSON.parse(item.text as string);
    } catch {
      parsed = false;
      value = item.text;
    }
    const ambiguous = parsed ? ambiguousJson(item.text as string) : undefined;
    if (ambiguous) return { error: ambiguous };
  }
  if (result.structuredContent !== undefined) {
    if (item && canonicalize(value) !== canonicalize(result.structuredContent)) return { error: "the result's structured content differs from its text, and the policy reads one value" };
    value = result.structuredContent;
  }
  return { isError: result.isError === true, value };
}

/** The value without the fields at the dot paths, through own properties of objects, never arrays; and each removed value by its path. */
export function redactFields(value: unknown, paths: readonly string[]): { value: unknown; removed: Record<string, unknown> } {
  // a field named __proto__ is a field
  const set = (o: Record<string, unknown>, k: string, v: unknown) => Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
  const removed: Record<string, unknown> = {};
  const without = (v: unknown, parts: string[], path: string): unknown => {
    if (!v || typeof v !== "object" || Array.isArray(v) || !Object.hasOwn(v, parts[0]!)) return v;
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (k !== parts[0]) set(out, k, x);
      else if (parts.length > 1) set(out, k, without(x, parts.slice(1), path));
      else set(removed, path, x);
    }
    return out;
  };
  let out = value;
  for (const path of paths) out = without(out, path.split("."), path);
  return { value: out, removed };
}

interface ParsedPolicy {
  /** the id the policy set is preparsed under in cedar-wasm; unused when parseErrors is non-empty */
  slot: string;
  digest: string;
  parseErrors: string[];
}

/** Policy sets kept parsed, most recently used last. A reload or a second gateway in the process takes another slot. */
const PARSED_SLOTS = 8;
const parsed = new Map<string, ParsedPolicy>();
/** Slot ids that no live entry holds. At most PARSED_SLOTS + 1 ids are ever made. */
const freeSlots: string[] = [];
let slotsMade = 0;

/**
 * The policy set parsed once per text, so a decision no longer parses the whole file. Keyed by the text itself: an
 * edited file is a new key, a new parse, and a new digest. A new text takes a slot that no live entry holds, and the
 * least recently used entry is evicted, and its slot freed, only once the new entry is in place: a preparse that throws
 * or fails never changes the set a live entry decides with. Reusing a freed id replaces the set held in cedar-wasm, so
 * neither side grows past PARSED_SLOTS + 1. A failed preparse leaves the slot's previous set in place, so an entry with
 * parse errors must never be evaluated.
 */
function parsedPolicy(policyText: string): ParsedPolicy {
  const hit = parsed.get(policyText);
  if (hit) {
    parsed.delete(policyText);
    parsed.set(policyText, hit);
    return hit;
  }
  const digest = policyDigest(policyText);
  const slot = freeSlots.pop() ?? `agent-custody-policy-${slotsMade++}`;
  let answer: ReturnType<typeof cedar.preparsePolicySet>;
  try {
    answer = cedar.preparsePolicySet(slot, { staticPolicies: policyText });
  } catch (e) {
    freeSlots.push(slot);
    throw e;
  }
  const entry = { slot, digest, parseErrors: answer.type === "success" ? [] : answer.errors.map((e) => e.message) };
  parsed.set(policyText, entry);
  if (parsed.size > PARSED_SLOTS) {
    const [oldest, evicted] = parsed.entries().next().value!;
    parsed.delete(oldest);
    freeSlots.push(evicted.slot);
  }
  return entry;
}

export function evaluate(policyText: string, req: PolicyRequest): PolicyDecision {
  const policy = parsedPolicy(policyText);
  const digest = policy.digest;
  const reserved = reservedCedarForm(req.context.args);
  if (reserved) return { decision: "deny", reasons: [], errors: [`argument ${reserved} uses a reserved Cedar form; arguments are data, never entities or extension values`], policyDigest: digest };
  // a result can repeat what the agent wrote, through a tool that stores or echoes it
  const reservedInResult = reservedCedarForm(req.context.result, "result");
  if (reservedInResult) return { decision: "deny", reasons: [], errors: [`${reservedInResult} uses a reserved Cedar form; a result is data, never entities or extension values`], policyDigest: digest };
  if (policy.parseErrors.length > 0) return { decision: "deny", reasons: [], errors: [...policy.parseErrors], policyDigest: digest };
  let context = req.context as Record<string, unknown>;
  if (context.facts !== undefined) {
    const facts = cedarFactValue(context.facts);
    if ("nullAt" in facts) return { decision: "deny", reasons: [], errors: [`${facts.nullAt} is null inside a list, which Cedar cannot read; the call is denied rather than the list compacted`], policyDigest: digest };
    context = { ...context, facts: facts.value };
  }
  if (context.result !== undefined) {
    const result = cedarFactValue(context.result, "result");
    if ("nullAt" in result) return { decision: "deny", reasons: [], errors: [`${result.nullAt} is null inside a list, which Cedar cannot read; the result is denied rather than the list compacted`], policyDigest: digest };
    context = { ...context, result: result.value };
  }
  const answer = cedar.statefulIsAuthorized({
    principal: { type: "Agent", id: req.agentId },
    action: { type: "Action", id: req.tool },
    resource: { type: "Tool", id: req.tool },
    context: context as cedar.Context,
    preparsedPolicySetId: policy.slot,
    entities: [],
  });
  if (answer.type === "failure") {
    return { decision: "deny", reasons: [], errors: answer.errors.map((e) => e.message), policyDigest: digest };
  }
  const { decision, diagnostics } = answer.response;
  const errors = diagnostics.errors.map((e) => `${e.policyId}: ${e.error.message}`);
  return {
    decision: errors.length > 0 ? "deny" : decision,
    reasons: diagnostics.reason,
    errors,
    policyDigest: digest,
  };
}

/**
 * Whether some call of `req.tool` by `req.agentId` could be allowed. Cedar evaluates the policy partially, with the
 * context keys in `unknownKeys` unknown and the rest of `req.context` as given. The answer is false only when the
 * policy is known to deny every call, as `evaluate` would: it does not parse, Cedar answers deny because no permit can
 * apply or a forbid always applies, or a rule always fails to evaluate. Cedar marks partial evaluation as experimental,
 * so any other answer, and an error, is true. A true allows no call: each call is still decided in full.
 */
export function couldAllow(policyText: string, req: PolicyRequest, unknownKeys: string[] = ["args", "facts"]): boolean {
  try {
    if (parsedPolicy(policyText).parseErrors.length > 0) return false;
    const unknown = (name: string) => ({ __extn: { fn: "unknown", arg: name } });
    const answer = cedar.isAuthorizedPartial({
      principal: { type: "Agent", id: req.agentId },
      action: { type: "Action", id: req.tool },
      resource: { type: "Tool", id: req.tool },
      context: { ...req.context, ...Object.fromEntries(unknownKeys.map((key) => [key, unknown(key)])) } as cedar.Context,
      policies: { staticPolicies: policyText },
      entities: [],
    });
    if (answer.type !== "residuals") return true;
    const { decision, errored } = answer.response;
    return !(decision === "deny" || (Array.isArray(errored) && errored.length > 0));
  } catch {
    return true;
  }
}
