import type { PolicyDecision } from "./policy.ts";

/** True when a decision is a deny that must be enforced: a deny made in observe mode (`enforced: false`) is recorded, not acted on. */
export function denies(policy: PolicyDecision | null | undefined): policy is PolicyDecision & { decision: "deny" } {
  return !!policy && policy.decision === "deny" && policy.enforced !== false;
}
