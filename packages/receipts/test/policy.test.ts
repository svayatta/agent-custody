import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { cedarFactValue, chainDecision, couldAllow, evaluate, policyDigest, type PolicyDecision, type PolicyRequest } from "../src/policy.ts";
import { POLICY } from "../scripts/fixture.ts";

const req = (tool: string, args: Record<string, unknown>, facts: Record<string, unknown> = {}) => ({
  agentId: "support-agent",
  tool,
  context: { args, facts, grant: { principal: "user_456", scopes: ["customer.lookup", "stripe.refund"] } },
});

describe("Cedar policy", () => {
  it("permits a refund under the limit for a verified customer", () => {
    const d = evaluate(POLICY, req("stripe.refund", { customer_id: "cust_123", amount: 50000 }, { customer: { verified: true } }));
    expect(d.decision).toBe("allow");
    expect(d.reasons.length).toBe(1);
    expect(d.errors).toEqual([]);
  });

  it("denies a refund over the limit", () => {
    expect(evaluate(POLICY, req("stripe.refund", { customer_id: "cust_123", amount: 100001 }, { customer: { verified: true } })).decision).toBe("deny");
  });

  it("denies when the verified fact is absent, so the agent cannot assert it via args", () => {
    const d = evaluate(POLICY, req("stripe.refund", { customer_id: "cust_123", amount: 1, customer: { verified: true } }));
    expect(d.decision).toBe("deny");
  });

  it("fails closed on evaluation errors such as a float amount, and reports them", () => {
    const d = evaluate(POLICY, req("stripe.refund", { customer_id: "cust_123", amount: 12.5 }, { customer: { verified: true } }));
    expect(d.decision).toBe("deny");
    expect(d.errors.length).toBeGreaterThan(0);
  });

  it("digest changes when the policy text changes, so receipts pin the exact policy", () => {
    expect(policyDigest(POLICY)).not.toBe(policyDigest(POLICY + "\n"));
    expect(evaluate(POLICY, req("customer.lookup", {})).policyDigest).toBe(policyDigest(POLICY));
  });
});

// evaluate() keeps each policy text parsed. A decision must still come from the exact text it was given: a cached
// parse of an older file, or of an evicted policy, would allow under a policy that denies and sign the new digest beside it.
describe("Cedar policy kept parsed", () => {
  const refund = (amount: number) => req("stripe.refund", { customer_id: "cust_123", amount }, { customer: { verified: true } });
  const capped = (limit: number) => `permit(principal, action == Action::"stripe.refund", resource) when { context.args.amount <= ${limit} };`;

  it("a policy file that is edited is parsed again: the next decision and digest are the new file's", () => {
    const file = join(mkdtempSync(join(tmpdir(), "policy-")), "policy.cedar");
    writeFileSync(file, POLICY);
    expect(evaluate(readFileSync(file, "utf8"), refund(50000)).decision).toBe("allow");
    const tightened = POLICY.replaceAll("100000", "10000");
    writeFileSync(file, tightened);
    const d = evaluate(readFileSync(file, "utf8"), refund(50000));
    expect(d.decision).toBe("deny");
    expect(d.policyDigest).toBe(policyDigest(tightened));
    writeFileSync(file, POLICY);
    const back = evaluate(readFileSync(file, "utf8"), refund(50000));
    expect([back.decision, back.policyDigest]).toEqual(["allow", policyDigest(POLICY)]);
  });

  it("many policies in turn: each decision is its own policy's, including policies the cache let go and parsed again", () => {
    const limits = Array.from({ length: 20 }, (_, i) => (i + 1) * 1000);
    for (const round of [limits, [...limits].reverse(), limits.filter((_, i) => i % 3 === 0)]) {
      for (const limit of round) {
        expect(evaluate(capped(limit), refund(limit)).decision).toBe("allow");
        const over = evaluate(capped(limit), refund(limit + 1));
        expect([over.decision, over.policyDigest]).toEqual(["deny", policyDigest(capped(limit))]);
      }
    }
  });

  it("a policy that does not parse is a deny with Cedar's errors, even when it takes the place of one that allows", () => {
    for (let i = 0; i < 20; i++) expect(evaluate(capped(1_000_000 + i), refund(1)).decision).toBe("allow");
    const broken = `${capped(1_000_000)}\npermit(principal, action, resource) when { context.args.amount <= };`;
    for (let i = 0; i < 2; i++) {
      const d = evaluate(broken, refund(1));
      expect(d.decision).toBe("deny");
      expect(d.errors.join("\n")).toMatch(/failed to parse policies/);
      expect(d.policyDigest).toBe(policyDigest(broken));
    }
  });

  it("decides exactly as Cedar does when it parses the text on every call", () => {
    const direct = (text: string, r: PolicyRequest) => cedar.isAuthorized({ principal: { type: "Agent", id: r.agentId }, action: { type: "Action", id: r.tool }, resource: { type: "Tool", id: r.tool }, context: r.context as cedar.Context, policies: { staticPolicies: text }, entities: [] });
    const requests = [refund(1), refund(100000), refund(100001), refund(12.5), req("stripe.refund", { amount: "1" }, { customer: { verified: true } }), req("customer.lookup", {}), req("stripe.refund", { amount: 1 })];
    for (const r of requests) {
      const d = evaluate(POLICY, r);
      const answer = direct(POLICY, r);
      if (answer.type === "failure") expect(d).toEqual({ decision: "deny", reasons: [], errors: answer.errors.map((e) => e.message), policyDigest: policyDigest(POLICY) });
      else expect([d.decision, d.reasons, d.errors.length > 0]).toEqual([answer.response.diagnostics.errors.length > 0 ? "deny" : answer.response.decision, answer.response.diagnostics.reason, answer.response.diagnostics.errors.length > 0]);
    }
  });
});

describe("facts with nulls", () => {
  // A real API record (a Stripe payment intent, a GitHub pull request) has null fields. Passed as observed, Cedar refuses
  // the whole context and every call is denied whatever the policy says; a null field must read as absent instead.
  it("leaves null fields out, so a policy reads the rest and `has` is false for the null one", () => {
    const payment = { id: "pi_1", status: "succeeded", amount_received: 10000, description: null, metadata: { order: null, ref: "A1" } };
    expect(cedarFactValue(payment)).toEqual({ value: { id: "pi_1", status: "succeeded", amount_received: 10000, metadata: { ref: "A1" } } });
    const policy = `permit(principal, action == Action::"stripe.refund", resource) when { context.facts.payment.status == "succeeded" && !(context.facts.payment has description) };`;
    expect(evaluate(policy, { agentId: "a", tool: "stripe.refund", context: { args: {}, facts: { payment } } } as PolicyRequest).decision).toBe("allow");
  });

  // Dropping a null from a list would move the elements after it: [null, "locked"] would read as ["locked"], and a rule
  // on tags[0] or on the list's contents would decide on a list the API never returned. So it denies instead.
  it("denies, rather than compacting, when a null sits inside a list", () => {
    expect(cedarFactValue({ tags: [null, "locked"] })).toEqual({ nullAt: "facts.tags[0]" });
    const policy = `permit(principal, action == Action::"t", resource) when { context.facts.f.tags.contains("locked") };`;
    const d = evaluate(policy, { agentId: "a", tool: "t", context: { args: {}, facts: { f: { tags: [null, "locked"] } } } } as PolicyRequest);
    expect(d.decision).toBe("deny");
    expect(d.errors[0]).toMatch(/facts\.f\.tags\[0\] is null inside a list/);
  });
});

describe("the decision for a delegation chain", () => {
  const allow = (...reasons: string[]): PolicyDecision => ({ decision: "allow", reasons, errors: [], policyDigest: "d" });
  const deny = (reasons: string[] = [], errors: string[] = []): PolicyDecision => ({ decision: "deny", reasons, errors, policyDigest: "d" });

  it("allows only when every agent is allowed, and keeps each determining rule one time", () => {
    expect(chainDecision(["a"], [allow("policy0")])).toEqual(allow("policy0"));
    expect(chainDecision(["a", "b", "c"], [allow("policy0"), allow("policy1"), allow("policy0")])).toEqual(allow("policy0", "policy1"));
  });

  it("denies with the first agent that is not allowed, and names it when it is not the last", () => {
    expect(chainDecision(["a", "b"], [allow("policy0"), deny(["policy2"])])).toEqual(deny(["policy2"]));
    expect(chainDecision(["a", "b", "c"], [allow("policy0"), deny(["policy2"]), deny(["policy3"])])).toEqual(deny(["policy2"], ['the policy does not allow agent "b", which is above "c" in the delegation chain']));
    expect(chainDecision(["a", "b"], [deny([], ["an error"]), allow("policy0")])).toEqual(deny([], ["an error", 'the policy does not allow agent "a", which is above "b" in the delegation chain']));
  });

  it("denies an allow that carries an error, and a chain without a decision for every agent", () => {
    expect(chainDecision(["a"], [{ ...allow("policy0"), errors: ["an error"] }]).decision).toBe("deny");
    expect(chainDecision(["a", "b"], [allow("policy0")]).decision).toBe("deny");
    expect(chainDecision([], []).decision).toBe("deny");
  });
});

// The tool listing hides a tool when the answer is false, so a false must mean that every call is denied, never that some
// call would have been allowed.
describe("whether some call could be allowed, with the arguments and facts unknown", () => {
  const grant = { principal: "user_456", scopes: ["customer.lookup", "stripe.refund"], chain: ["support-agent"] };
  const could = (policy: string, tool: string, agentId = "support-agent") => couldAllow(policy, { agentId, tool, context: { grant } });
  const call = (policy: string, tool: string, args: Record<string, unknown>, facts: Record<string, unknown> = {}) => evaluate(policy, { agentId: "support-agent", tool, context: { args, facts, grant } });

  it("a tool whose only permit names another agent could not be; a permit that some arguments and facts meet could", () => {
    const policy = `permit(principal == Agent::"billing-agent", action == Action::"customer.lookup", resource);
permit(principal, action == Action::"stripe.refund", resource) when { context.args.amount <= 100000 && context.facts has customer && context.facts.customer.verified == true };`;
    expect(could(policy, "customer.lookup")).toBe(false);
    expect(call(policy, "customer.lookup", { customer_id: "cust_123" }).decision).toBe("deny");
    expect(could(policy, "customer.lookup", "billing-agent")).toBe(true);
    expect(could(policy, "stripe.refund")).toBe(true);
    expect(call(policy, "stripe.refund", { amount: 5000 }, { customer: { verified: true } }).decision).toBe("allow");
  });

  it("reads the grant as a call does: only the arguments and the facts are unknown", () => {
    const policy = `permit(principal, action == Action::"stripe.refund", resource) when { context.grant.principal == "user_456" && context.args.amount <= 100000 };
permit(principal, action == Action::"customer.lookup", resource) when { context.grant.chain.contains("billing-agent") };`;
    expect(could(policy, "stripe.refund")).toBe(true);
    expect(could(policy, "customer.lookup")).toBe(false);
  });

  it("could not be when every call is denied: a forbid that always applies, or a rule that always fails to evaluate, since an error denies the call", () => {
    const permit = `permit(principal, action == Action::"stripe.refund", resource);\n`;
    expect(could(`${permit}forbid(principal, action == Action::"stripe.refund", resource);`, "stripe.refund")).toBe(false);
    const failing = `${permit}forbid(principal, action == Action::"stripe.refund", resource) when { context.grant.limit > 0 };`;
    expect(could(failing, "stripe.refund")).toBe(false);
    expect(call(failing, "stripe.refund", { amount: 5000 })).toMatchObject({ decision: "deny", errors: [expect.stringMatching(/limit/)] });
    // a forbid that some arguments meet leaves the calls it does not cover
    expect(could(`${permit}forbid(principal, action == Action::"stripe.refund", resource) when { context.args.amount > 100000 };`, "stripe.refund")).toBe(true);
  });

  it("allows nothing under a policy that does not parse, or has no permit, as every call is then denied", () => {
    expect(could(`permit(principal, action == Action::"stripe.refund" resource);`, "stripe.refund")).toBe(false);
    expect(could("", "stripe.refund")).toBe(false);
  });

  it("could be when Cedar fails for a reason other than the policy's parse: the tool is listed, and the call decides", () => {
    const policy = `permit(principal, action == Action::"stripe.refund", resource);`;
    // Cedar has no floats, so it cannot read this context, though the policy parses
    const unreadable = { ...grant, limit: 1.5 };
    expect(couldAllow(policy, { agentId: "support-agent", tool: "stripe.refund", context: { grant: unreadable } })).toBe(true);
    expect(evaluate(policy, { agentId: "support-agent", tool: "stripe.refund", context: { args: {}, facts: {}, grant: unreadable } }).decision).toBe("deny");
  });
});
