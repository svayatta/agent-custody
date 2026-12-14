// Cedar policy evaluation. Fails closed: any evaluation error is a deny.
import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import { sha256Hex } from "./crypto.ts";

export interface PolicyDecision {
  decision: "allow" | "deny";
  /** ids of policies that determined the decision */
  reasons: string[];
  /** evaluation errors; non-empty always yields deny */
  errors: string[];
  policyDigest: string;
  /** false when the issuer ran in observe mode: the decision was recorded but a deny was not enforced. Absent means enforced. */
  enforced?: boolean;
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
  if (policy.parseErrors.length > 0) return { decision: "deny", reasons: [], errors: [...policy.parseErrors], policyDigest: digest };
  let context = req.context as Record<string, unknown>;
  if (context.facts !== undefined) {
    const facts = cedarFactValue(context.facts);
    if ("nullAt" in facts) return { decision: "deny", reasons: [], errors: [`${facts.nullAt} is null inside a list, which Cedar cannot read; the call is denied rather than the list compacted`], policyDigest: digest };
    context = { ...context, facts: facts.value };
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
 * Whether some call of `req.tool` by `req.agentId` could be allowed. Cedar evaluates the policy partially, with
 * `context.args` and `context.facts` unknown and the rest of `req.context` as given. The answer is false only when the
 * policy is known to deny every call, as `evaluate` would: it does not parse, Cedar answers deny because no permit can
 * apply or a forbid always applies, or a rule always fails to evaluate. Cedar marks partial evaluation as experimental,
 * so any other answer, and an error, is true. A true allows no call: each call is still decided in full.
 */
export function couldAllow(policyText: string, req: PolicyRequest): boolean {
  try {
    if (parsedPolicy(policyText).parseErrors.length > 0) return false;
    const unknown = (name: string) => ({ __extn: { fn: "unknown", arg: name } });
    const answer = cedar.isAuthorizedPartial({
      principal: { type: "Agent", id: req.agentId },
      action: { type: "Action", id: req.tool },
      resource: { type: "Tool", id: req.tool },
      context: { ...req.context, args: unknown("args"), facts: unknown("facts") } as cedar.Context,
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
