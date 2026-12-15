// Every ```cedar block in docs/policies.md must parse, and the behaviour the prose promises must hold.
// Blocks are addressed by position, so editing the doc without updating this test fails loudly.
import { readFileSync } from "node:fs";
import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import { describe, expect, it } from "vitest";
import { chainDecision, evaluate, policyReasons } from "../src/policy.ts";
import { compileRego, evaluateRego } from "../src/policy-rego.ts";

const doc = readFileSync(new URL("../docs/policies.md", import.meta.url), "utf8");
const blocks = [...doc.matchAll(/```cedar\n([\s\S]*?)```/g)].map((m) => m[1]!);

const grant = { principal: "user_456", scopes: ["customer.lookup", "stripe.refund", "github.merge"] };
const req = (tool: string, args: Record<string, unknown>, facts: Record<string, unknown> = {}, agentId = "support-agent") => ({
  agentId,
  tool,
  context: { args, facts, grant },
});
const decide = (i: number, r: ReturnType<typeof req>) => evaluate(blocks[i]!, r).decision;

describe("docs/policies.md examples", () => {
  it("contains the expected number of examples", () => {
    expect(blocks.length).toBe(20);
  });

  it("every block parses as a Cedar policy set", () => {
    for (const [i, b] of blocks.entries()) {
      const r = cedar.checkParsePolicySet({ staticPolicies: b });
      expect(r.type, `block ${i}:\n${b}`).toBe("success");
    }
  });

  it("0: read permitted, anything else denied by default", () => {
    expect(decide(0, req("customer.lookup", {}))).toBe("allow");
    expect(decide(0, req("stripe.refund", { amount: 1 }))).toBe("deny");
  });

  it("1: amount cap, and a missing amount is an error hence deny", () => {
    expect(decide(1, req("stripe.refund", { amount: 100000 }))).toBe("allow");
    expect(decide(1, req("stripe.refund", { amount: 100001 }))).toBe("deny");
    const d = evaluate(blocks[1]!, req("stripe.refund", {}));
    expect(d.decision).toBe("deny");
    expect(d.errors[0]).toMatch(/amount/);
  });

  it("2: requires the gateway-observed fact; agent-asserted args do nothing", () => {
    expect(decide(2, req("stripe.refund", { amount: 1 }, { customer: { verified: true } }))).toBe("allow");
    expect(decide(2, req("stripe.refund", { amount: 1, verified: true }))).toBe("deny");
    expect(decide(2, req("stripe.refund", { amount: 1 }, { customer: { verified: false } }))).toBe("deny");
  });

  it("3: named agent only", () => {
    expect(decide(3, req("stripe.refund", {}))).toBe("allow");
    expect(decide(3, req("stripe.refund", {}, {}, "other-agent"))).toBe("deny");
  });

  it("4: action set", () => {
    expect(decide(4, req("customer.lookup", {}))).toBe("allow");
    expect(decide(4, req("stripe.refund", {}))).toBe("deny");
  });

  it("5: forbid overrides permit", () => {
    expect(decide(5, req("stripe.refund", { amount: 1 }, { customer: { flagged: false } }))).toBe("allow");
    expect(decide(5, req("stripe.refund", { amount: 1 }, { customer: { flagged: true } }))).toBe("deny");
  });

  it("6: like pattern on a string argument", () => {
    expect(decide(6, req("github.merge", { repo: "acme/api", base: "main" }))).toBe("allow");
    expect(decide(6, req("github.merge", { repo: "evil/api", base: "main" }))).toBe("deny");
    expect(decide(6, req("github.merge", { repo: "acme/api", base: "dev" }))).toBe("deny");
  });

  it("7: unless clause", () => {
    expect(decide(7, req("stripe.refund", { currency: "GBP" }))).toBe("allow");
    expect(decide(7, req("stripe.refund", { currency: "USD" }))).toBe("deny");
  });

  it("9: memory confined to a space", () => {
    expect(decide(9, req("memory.read", { subject: "acct:1" }))).toBe("allow");
    expect(decide(9, req("memory.write", { subject: "acct:1", predicate: "p", value: 1, space: "team:support" }))).toBe("allow");
    expect(decide(9, req("memory.write", { subject: "acct:1", predicate: "p", value: 1, space: "org" }))).toBe("deny");
  });
  it("10: quarantine stays closed except to the reviewer", () => {
    expect(decide(10, req("memory.read", { subject: "acct:1" }))).toBe("allow");
    expect(decide(10, req("memory.read", { subject: "acct:1", includeClaimed: true }))).toBe("deny");
    expect(decide(10, req("memory.read", { subject: "acct:1", includeClaimed: true }, {}, "reviewer"))).toBe("allow");
    expect(decide(10, req("memory.confirm", { factId: "f" }))).toBe("deny");
    expect(decide(10, req("memory.confirm", { factId: "f" }, {}, "reviewer"))).toBe("allow");
  });
  it("11: org writes need evidence", () => {
    expect(decide(11, req("memory.write", { space: "team:support", subject: "s", predicate: "p", value: 1 }))).toBe("allow");
    expect(decide(11, req("memory.write", { space: "org", subject: "s", predicate: "p", value: 1 }))).toBe("deny");
    expect(decide(11, req("memory.write", { space: "org", subject: "s", predicate: "p", value: 1, evidence: { fact: "customer" } }))).toBe("allow");
  });
  it("12: attested org facts cannot be displaced or retracted; claimed ones can", () => {
    expect(decide(12, req("memory.write", { space: "org", supersedes: "f" }, { target: { space: "org", provenance: "attested", actor: "finance" } }))).toBe("deny");
    expect(decide(12, req("memory.write", { space: "org", supersedes: "f" }, { target: { space: "org", provenance: "claimed", actor: "bot" } }))).toBe("allow");
    expect(decide(12, req("memory.retract", { factId: "f", reason: "x" }, { target: { space: "org", provenance: "attested", actor: "finance" } }))).toBe("deny");
    expect(decide(12, req("memory.write", { space: "org", subject: "s", predicate: "p", value: 1 }))).toBe("allow");
  });
  it("13: erasure and holds only for named roles", () => {
    expect(decide(13, req("memory.forget", { factId: "f", reason: "r" }))).toBe("deny");
    expect(decide(13, req("memory.forget", { factId: "f", reason: "r" }, {}, "privacy-officer"))).toBe("allow");
    expect(decide(13, req("memory.sweep", { before: "2026-01-01T00:00:00Z", reason: "r" }, {}, "privacy-officer"))).toBe("allow");
    expect(decide(13, req("memory.hold", { factId: "f", reason: "r" }, {}, "legal"))).toBe("allow");
    expect(decide(13, req("memory.hold", { factId: "f", reason: "r" }, {}, "privacy-officer"))).toBe("deny");
  });
  it("14: the complete support-agent policy", () => {
    expect(decide(14, req("memory.read", { subject: "s" }))).toBe("allow");
    expect(decide(14, req("memory.read", { subject: "s", includeClaimed: true }))).toBe("deny");
    expect(decide(14, req("memory.write", { space: "team:support", subject: "s", predicate: "p", value: 1 }))).toBe("allow");
    expect(decide(14, req("memory.write", { space: "org", subject: "s", predicate: "p", value: 1 }))).toBe("deny");
    expect(decide(14, req("memory.write", { space: "org", subject: "s", predicate: "p", value: 1, evidence: { fact: "customer", path: "email" } }))).toBe("allow");
    expect(decide(14, req("memory.retract", { factId: "f", reason: "r" }, { target: { space: "team:support", provenance: "claimed", actor: "bot" } }))).toBe("allow");
    expect(decide(14, req("memory.retract", { factId: "f", reason: "r" }, { target: { space: "team:support", provenance: "attested", actor: "me" } }))).toBe("deny");
    expect(decide(14, req("memory.forget", { factId: "f", reason: "r" }))).toBe("deny");
    expect(decide(14, req("memory.hold", { factId: "f", reason: "r" }))).toBe("deny");
  });
  it("15: a rule carries its @reason, and the annotation does not change the decision or the rule id", () => {
    expect(policyReasons(blocks[15]!)).toEqual(["force push rewrites shared history"]);
    const forced = evaluate(blocks[15]!, req("Bash", { command: "git push --force origin main" }));
    expect(forced).toMatchObject({ decision: "deny", reasons: ["policy0"], errors: [] });
    expect(evaluate(blocks[15]!, req("Bash", { command: "ls" })).reasons).toEqual([]);
  });
  it("8: grant is reachable from context", () => {
    expect(decide(8, req("stripe.refund", {}))).toBe("allow");
    expect(evaluate(blocks[8]!, { ...req("stripe.refund", {}), context: { args: {}, facts: {}, grant: { ...grant, principal: "someone-else" } } }).decision).toBe("deny");
  });

  it("16: the door: the catalogue is open to anyone, a refund needs a verified arrival and a small amount", () => {
    const arrival = (cls: string) => ({ arrival: { class: cls, subject: cls === "verified" ? "shopping-agent" : "unknown", grant: cls === "verified" ? "verified" : "absent", signature: "absent", remote: "127.0.0.1", method: "POST", path: "/refunds", route: "refund" } });
    const door = (route: string, args: Record<string, unknown>, cls: string) => ({ agentId: cls === "verified" ? "shopping-agent" : "unknown", tool: route, context: { args, facts: arrival(cls), ...(cls === "verified" ? { grant: { principal: "shop-owner", scopes: ["refund"] } } : {}) } });
    expect(evaluate(blocks[16]!, door("catalogue", { method: "GET", path: "/catalogue/shoes" }, "unknown")).decision).toBe("allow");
    expect(evaluate(blocks[16]!, door("refund", { method: "POST", path: "/refunds", body: { amount: 1000 } }, "unknown")).decision).toBe("deny");
    expect(evaluate(blocks[16]!, door("refund", { method: "POST", path: "/refunds", body: { amount: 4500 } }, "verified")).decision).toBe("allow");
    expect(evaluate(blocks[16]!, door("refund", { method: "POST", path: "/refunds", body: { amount: 9000 } }, "verified")).decision).toBe("deny");
    expect(evaluate(blocks[16]!, door("refund", { method: "POST", path: "/refunds", body: { amount: -1 } }, "verified")).decision).toBe("deny");
    expect(evaluate(blocks[16]!, door("refund", { method: "POST", path: "/refunds", body: { amount: 0 } }, "verified")).decision).toBe("deny");
    // no JSON body at all: the amount comparison errors, and an error is a deny
    expect(evaluate(blocks[16]!, door("refund", { method: "POST", path: "/refunds" }, "verified")).decision).toBe("deny");
  });

  it("17: a delegated grant: every agent in the chain must be allowed, and the chain is in context.grant.chain", () => {
    const under = (chain: string[], amount: number) => chainDecision(chain, chain.map((agentId) => evaluate(blocks[17]!, { agentId, tool: "stripe.refund", context: { args: { amount }, facts: {}, grant: { ...grant, chain } } })));
    expect(under(["support-agent"], 100000).decision).toBe("allow");
    expect(under(["intern-agent"], 1001).decision).toBe("deny");
    expect(under(["intern-agent", "finance-agent"], 1000).decision).toBe("allow");
    expect(under(["intern-agent", "finance-agent"], 1001)).toMatchObject({ decision: "deny", reasons: ["policy2"], errors: ['the policy does not allow agent "intern-agent", which is above "finance-agent" in the delegation chain'] });
    expect(under(["support-agent", "intern-agent"], 1001)).toMatchObject({ decision: "deny", reasons: ["policy2"], errors: [] });
    expect(under(["contractor-agent", "support-agent"], 1).decision).toBe("deny");
    expect(under(["support-agent", "contractor-agent", "helper"], 1).decision).toBe("deny");
  });

  it("18: a rule on the result: the call is allowed, a result with an email is denied, one without it is allowed, and a text result is an error hence deny", () => {
    const lookup = req("customer.lookup", { customer_id: "cust_123" });
    const onResult = (value: unknown) => evaluate(blocks[18]!, { ...lookup, context: { ...lookup.context, result: { isError: false, value } } });
    // the call is decided without a result: the forbid must not read one that is not there
    expect(decide(18, lookup)).toBe("allow");
    expect(onResult({ id: "cust_123", email: "alex@example.com", verified: true })).toMatchObject({ decision: "deny", reasons: ["policy1"] });
    expect(onResult({ id: "cust_123", verified: true }).decision).toBe("allow");
    expect(onResult({ id: "cust_123", email: null }).decision).toBe("allow");
    expect(onResult("cust_123: alex@example.com")).toMatchObject({ decision: "deny", errors: [expect.any(String)] });
  });

  it("19: findings from the content checks: a secret in the arguments refuses the call, an instruction or a card number in a record refuses the result, and a call without the fact is not refused by it", () => {
    const refund = (facts: Record<string, unknown>) => evaluate(blocks[19]!, req("stripe.refund", { amount: 5000 }, facts));
    const found = (categories: string[], kinds: string[]) => ({ detector: "agent-custody", version: "1", side: "args", complete: true, categories, kinds, findings: kinds.map((kind) => ({ kind, at: "/memo" })) });
    expect(refund({ argsFindings: found(["secret"], ["secret.jwt"]) })).toMatchObject({ decision: "deny", reasons: ["policy0"] });
    expect(refund({ argsFindings: found([], []) }).decision).toBe("allow");
    expect(refund({ argsFindings: found(["personal"], ["personal.email-address"]) }).decision).toBe("allow");
    expect(refund({}).decision).toBe("allow");
    const lookup = (facts: Record<string, unknown>) => evaluate(blocks[19]!, req("customer.lookup", { customer_id: "cust_777" }, facts));
    const both = lookup({ resultFindings: found(["instruction", "personal"], ["instruction.override", "personal.card-number"]) });
    expect(both.decision).toBe("deny");
    expect([...both.reasons].sort()).toEqual(["policy1", "policy2"]);
    expect(lookup({ resultFindings: found(["personal"], ["personal.email-address"]) }).decision).toBe("allow");
    expect(lookup({}).decision).toBe("allow");
  });

  it("the Rego example compiles and keeps the promises its prose makes", () => {
    const rego = [...doc.matchAll(/```rego\n([\s\S]*?)```/g)].map((m) => m[1]!);
    expect(rego.length).toBe(1);
    const { policy, errors } = compileRego(rego[0]!);
    expect(errors).toEqual([]);
    const d = (r: ReturnType<typeof req>) => evaluateRego(policy!, "d", r);
    expect(d(req("customer.lookup", {})).decision).toBe("allow");
    expect(d(req("stripe.refund", { amount: 100000 }, { customer: { verified: true } })).decision).toBe("allow");
    expect(d(req("stripe.refund", { amount: 100001 }, { customer: { verified: true } })).decision).toBe("deny");
    // a whole number of pence above 0: Rego has floats and negatives, and <= alone admits both
    for (const amount of [0, -1, 0.5, 99999.5, "500"]) expect(d(req("stripe.refund", { amount }, { customer: { verified: true } })).decision, String(amount)).toBe("deny");
    expect(d(req("stripe.refund", { amount: 1 }, { customer: { verified: true } })).decision).toBe("allow");
    // a missing attribute is undefined, so the rule does not hold: a deny without an error
    expect(d(req("stripe.refund", {}, { customer: { verified: true } }))).toMatchObject({ decision: "deny", errors: [] });
    // the agent's own claim of verification is not the gateway's fact
    expect(d(req("stripe.refund", { amount: 1, customer: { verified: true } })).decision).toBe("deny");
    // deny wins over allow: the reason names the rule, and its string is in errors, which a private capture rule withholds
    expect(d(req("stripe.refund", { amount: 1 }, { customer: { verified: true, flagged: true } }))).toMatchObject({ decision: "deny", reasons: ["data.agentcustody.deny"], errors: ["this customer is flagged for review"] });
  });
});
