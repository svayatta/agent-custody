// `agent-custody check`: what a gateway config would fail on at startup, found before it starts. Static checks read the
// config, the keys, the policy, the grant, the environment, and the paths; --connect also starts the upstreams, which
// is where tool-name collisions and unreachable servers show up, and compares every tool name the config mentions with
// the tools the upstreams actually offer.
import { compileAdmissionLists } from "./admission.ts";
import { registryKeysOf } from "./door-core.ts";
import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import { accessSync, constants, existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { configIssues, DoorConfigSchema, EgressConfigSchema, GatewayConfigSchema, loadConfig, loadDoorConfig, loadEgressConfig, ONE_LOG, registryKeyEntry, strictRefusals, type GatewayConfig } from "./config.ts";
import { generateKeyPair, loadPrivateKey, loadPublicKey, writeKeyPair, type Envelope, type PublicKeyRef } from "./crypto.ts";
import { delegationValidAt, verifyDelegation } from "./delegation.ts";
import { DID_KEY_PREFIX } from "./did-key.ts";
import { CONTENT_RULESET_VERSION, contentChecksOf } from "./content-checks.ts";
import { hasPermitRule } from "./policy.ts";
import { compileRego, isRegoFile } from "./policy-rego.ts";
import { authzenUrlProblem } from "./authzen.ts";
import { createOpaServerPolicy } from "./opa-server.ts";
import { createGatewayHost, type GatewayHost } from "./gateway.ts";
import { toolLine, type ToolReport } from "./tool-checks.ts";
import { readStops, stopsFile } from "./stops.ts";

export interface CheckFinding {
  level: "ok" | "warn" | "error";
  check: string;
  message: string;
}

export interface CheckOptions {
  /** start the upstreams and compare tool names with what they offer */
  connect?: boolean;
  /**
   * "check" (the default) requires every credential variable the config names to be set in this process. "skip" is for a
   * process that is not the gateway and deliberately does not hold its credentials, such as the console: they are not
   * checked, and an upstream that needs one is not started.
   */
  environment?: "check" | "skip";
  /** cancels --connect while it is starting the upstreams; whatever was started is closed */
  signal?: AbortSignal;
}

/** Starts the gateway's upstreams, hands the host to `fn`, and closes it. A gateway key that does not exist yet (the container creates it on first start) does not stop the upstreams being tried. */
export async function withStartedHost<T>(cfg: GatewayConfig, fn: (host: GatewayHost) => T | Promise<T>, signal?: AbortSignal): Promise<T> {
  let scratch: string | undefined;
  if (!existsSync(cfg.identity.keyFile)) {
    scratch = mkdtempSync(join(tmpdir(), "agent-custody-check-"));
    cfg = { ...cfg, identity: { keyFile: writeKeyPair(generateKeyPair(), scratch, "check").keyFile } };
  }
  try {
    const host = await createGatewayHost(cfg, signal ? { signal } : {});
    try {
      return await fn(host);
    } finally {
      await host.close();
    }
  } finally {
    if (scratch) rmSync(scratch, { recursive: true, force: true });
  }
}

/** the nearest existing directory above a path, to ask whether something can be created there */
function writableAncestor(path: string): string | null {
  let dir = resolve(path);
  while (!existsSync(dir)) {
    const up = dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
  try {
    // the path itself may be a file; anything above it must be a directory
    if (dir !== resolve(path) && !statSync(dir).isDirectory()) return null;
    accessSync(dir, constants.W_OK);
    return dir;
  } catch {
    return null;
  }
}

function onPath(command: string): boolean {
  if (isAbsolute(command) || command.includes("/")) return existsSync(command);
  return (process.env.PATH ?? "").split(delimiter).some((d) => d && existsSync(join(d, command)));
}

/** True when the file is a door config rather than a gateway config: it names an origin, door routes, or answers authz checks, which no gateway config does. An in-process door's config has routes and no origin. */
export function isDoorConfig(configPath: string): boolean {
  try {
    const raw = JSON.parse(readFileSync(configPath, "utf8")) as unknown;
    return !!raw && typeof raw === "object" && !Array.isArray(raw) && ("origin" in raw || "routes" in raw || "authz" in raw) && !("upstream" in raw) && !("upstreams" in raw) && !("agents" in raw);
  } catch {
    return false;
  }
}

/**
 * The agents named by permits that do not also require a verified arrival. At the door the principal is the agent of a
 * verified grant, or `unknown`, so such a permit admits only a verified agent; the warning is for the reader who
 * expects it to admit a declared name, as the same text would at the gateway.
 */
export function permitsNamingAgentWithoutVerifiedArrival(policyText: string): string[] {
  const parts = cedar.policySetTextToParts(policyText);
  if (parts.type !== "success") return [];
  const out: string[] = [];
  for (const policy of parts.policies) {
    const j = cedar.policyToJson(policy);
    if (j.type !== "success" || j.json.effect !== "permit") continue;
    const principal = j.json.principal as { op: string; entity?: { type: string; id: string } };
    if (principal.op === "All" || !principal.entity) continue;
    const conditions = JSON.stringify(j.json.conditions ?? []);
    if (conditions.includes('"class"') && conditions.includes('"verified"')) continue;
    out.push(`${principal.entity.type}::"${principal.entity.id}"`);
  }
  return out;
}

/** `agent-custody check` on a door config: what the door would fail on at startup, and what it would silently do less than the config seems to promise. */
export function checkDoorConfig(configPath: string): CheckFinding[] {
  const out: CheckFinding[] = [];
  const add = (level: CheckFinding["level"], check: string, message: string) => out.push({ level, check, message });
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(configPath, "utf8"));
  } catch (e) {
    add("error", "config", `${configPath} is not readable JSON: ${e instanceof Error ? e.message : String(e)}`);
    return out;
  }
  const parsed = DoorConfigSchema.safeParse(raw);
  if (!parsed.success) {
    for (const line of configIssues(parsed.error.issues)) add("error", "config", line);
    return out;
  }
  add("ok", "config", "the config parses");
  const cfg = loadDoorConfig(configPath);
  if (!existsSync(cfg.identity.keyFile)) add("warn", "key", `${cfg.identity.keyFile} does not exist yet; \`agent-custody keygen\` creates it`);
  else {
    try {
      loadPrivateKey(cfg.identity.keyFile);
      add("ok", "key", `the door key at ${cfg.identity.keyFile} loads`);
      if (process.platform !== "win32" && (statSync(cfg.identity.keyFile).mode & 0o077) !== 0) add("warn", "key", `${cfg.identity.keyFile} is readable by other users; make it mode 0600`);
    } catch (e) {
      add("error", "key", `${cfg.identity.keyFile}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  let principals = 0;
  for (const f of cfg.trustedPrincipalKeys) {
    try {
      loadPublicKey(f);
      principals++;
    } catch (e) {
      add("error", "principal keys", `${f}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  let registries = 0;
  for (const { key: f } of cfg.trustedRegistryKeys.map(registryKeyEntry)) {
    try {
      loadPublicKey(f);
      registries++;
    } catch (e) {
      add("error", "registry keys", `${f}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  const signatures = !!cfg.webBotAuth && cfg.webBotAuth.agents.length > 0;
  if (cfg.trustedPrincipalKeys.length === 0 && cfg.trustedRegistryKeys.length === 0 && !signatures) add("warn", "principal keys", "no trusted principal keys, registry keys, or signature agents: no arrival can be verified, every one is claimed or unknown");
  else if (cfg.trustedPrincipalKeys.length > 0 && principals === cfg.trustedPrincipalKeys.length) add("ok", "principal keys", `${principals} trusted principal key${principals === 1 ? "" : "s"} load`);
  if (cfg.trustedRegistryKeys.length > 0) {
    if (!cfg.webBotAuth) add("error", "registry keys", "trustedRegistryKeys needs webBotAuth: a passport admits an agent only on a request its did:key signed, and webBotAuth checks that signature");
    else if (registries === cfg.trustedRegistryKeys.length) add("ok", "registry keys", `${registries} trusted registry key${registries === 1 ? "" : "s"} load`);
    try {
      registryKeysOf(cfg.trustedRegistryKeys.map(registryKeyEntry).flatMap((e) => {
        try {
          return [{ ref: loadPublicKey(e.key), ...(e.registry !== undefined ? { registry: e.registry } : {}) }];
        } catch {
          return [];
        }
      }));
    } catch (e) {
      add("error", "registry keys", e instanceof Error ? e.message : String(e));
    }
    const unbound = cfg.trustedRegistryKeys.map(registryKeyEntry).filter((e) => e.registry === undefined).length;
    if (cfg.trustedRegistryKeys.length > 1 && unbound > 0) add("warn", "registry keys", `${unbound} of ${cfg.trustedRegistryKeys.length} registry keys are bound to no registry URL, and such a key can sign passports that name any registry, so one registry can put its agents on another's list entries: give each { "key", "registry" }`);
  }
  if (!existsSync(cfg.policyFile)) add("error", "policy", `${cfg.policyFile} does not exist`);
  else {
    const text = readFileSync(cfg.policyFile, "utf8");
    const r = cedar.checkParsePolicySet({ staticPolicies: text });
    if (r.type !== "success") for (const e of r.errors) add("error", "policy", `${cfg.policyFile}: ${e.message}`);
    else if (!hasPermitRule(text)) add("warn", "policy", `${cfg.policyFile} has no permit rule, so every arrival is refused`);
    else {
      add("ok", "policy", "the policy parses");
      for (const name of permitsNamingAgentWithoutVerifiedArrival(text)) add("warn", "policy", `a permit names ${name} without requiring context.facts.arrival.class == "verified": the principal is that agent only for a verified grant, so this permit admits nothing else; if it was copied from a gateway policy, add the arrival condition`);
    }
  }
  if (cfg.mode === "observe") add("warn", "mode", "observe mode relays every arrival and records what the policy would have decided; nothing is refused by policy");
  add("ok", "precommit", cfg.precommit.includes("*") ? "every arrival is committed to the log before it is relayed" : `every POST, PUT, PATCH, and DELETE${cfg.precommit.length ? `, and every arrival at ${cfg.precommit.join(", ")},` : ""} is committed to the log before it is relayed`);
  if (cfg.routes.length === 0) add("warn", "routes", `no routes: every arrival is the action "${cfg.unmatchedRoute}"`);
  else add("ok", "routes", `${cfg.routes.length} route(s); unmatched arrivals are "${cfg.unmatchedRoute}"`);
  if (cfg.authz) add("ok", "authz", "answers nginx auth_request and Envoy ext_authz checks: the proxy relays, and the receipts record the decision, never the body or the origin's answer");
  else if (!cfg.origin) add("ok", "origin", "no origin: a config for the door in-process (Express or Next.js); `agent-custody door` needs origin.url, or authz: true behind nginx or Envoy");
  else {
    const origin = new URL(cfg.origin.url);
    if (origin.protocol !== "https:" && !["localhost", "127.0.0.1", "[::1]"].includes(origin.hostname)) add("warn", "origin", `${cfg.origin.url} is plain HTTP to a remote host; the relayed traffic is not encrypted on that leg`);
    else add("ok", "origin", `relays to ${cfg.origin.url}`);
    for (const [, variable] of Object.entries(cfg.origin.headerEnv ?? {})) if (!process.env[variable]) add("error", "credentials", `origin header variable ${variable} is not set in this environment`);
  }
  if (cfg.log?.tokenEnv && !process.env[cfg.log.tokenEnv]) add("error", "credentials", `log token variable ${cfg.log.tokenEnv} is not set in this environment`);
  if (cfg.splunk?.tokenEnv && !process.env[cfg.splunk.tokenEnv]) add("error", "credentials", `splunk token variable ${cfg.splunk.tokenEnv} is not set in this environment`);
  for (const v of Object.values(cfg.otel?.headersEnv ?? {})) if (!process.env[v]) add("error", "credentials", `otel header variable ${v} is not set in this environment`);
  for (const f of cfg.log?.keys ?? []) if (!existsSync(f)) add("error", "log keys", `${f} does not exist`);
  if (cfg.captureKeyEnv && !process.env[cfg.captureKeyEnv]) add("error", "credentials", `capture key variable ${cfg.captureKeyEnv} is not set in this environment`);
  if (cfg.challenge) {
    if (!process.env[cfg.challenge.secretEnv]) add("error", "credentials", `challenge secret variable ${cfg.challenge.secretEnv} is not set in this environment`);
    add("ok", "challenge", `${cfg.challenge.provider} tokens in the ${cfg.challenge.header} header are verified with the provider; the outcome is context.facts.arrival.challenge.outcome, and class is unchanged by it`);
  } else add("ok", "challenge", "no challenge: an unknown arrival has no way to become anything else on this door");
  if (cfg.webBotAuth) {
    const w = cfg.webBotAuth;
    add("ok", "web bot auth", `Ed25519 signatures tagged web-bot-auth from ${w.agents.join(", ")} are checked against their directories, for ${w.authorities.join(", ")}, at most ${w.maxAgeSeconds} s after created; a verified signature without a grant makes the arrival verified as its origin`);
    if (!w.requireNonce) add("warn", "web bot auth", `requireNonce is false: a signature without a nonce can be replayed for up to ${w.maxAgeSeconds + w.clockSkewSeconds} s, and a minimal one covers only the authority, so the replay may use any method and path`);
  } else add("ok", "web bot auth", "no webBotAuth: a Signature-Input header is recorded as signature \"unchecked\", a claim");
  if (cfg.partner) {
    const p = cfg.partner;
    try {
      loadPublicKey(p.keyFile);
      add("ok", "partner", `${p.engine} at ${p.url} is asked about ${p.routes.join(", ")} within ${p.timeoutMs} ms; only a verdict signed under ${p.keyFile} for the arrival reaches context.facts.partner. Without one: ${p.onFailure === "deny" ? "the arrival is refused with 503" : "the policy decides without the fact"}`);
    } catch (e) {
      add("error", "partner", `${p.keyFile}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  if (cfg.behaviour) {
    const b = cfg.behaviour;
    add("ok", "behaviour", `the door's own signals are context.facts.arrival.fingerprint and context.facts.arrival.behaviour; they are signals, the door refuses nothing because of them, and the history behind them is this process's memory`);
    if (b.tlsHeader) add("warn", "behaviour", `the TLS fingerprint is read from the ${b.tlsHeader} header: make sure that the proxy in front of the door overwrites it on every request, or a client can send its own`);
    else add("ok", "behaviour", "no behaviour.tlsHeader: the arrival fact has no TLS fingerprint");
    if (!cfg.challenge) add("ok", "behaviour", "no challenge: the door serves no form protector script, so no arrival carries a form report");
    if (cfg.authz) add("ok", "behaviour", "authz mode: the proxy selects the headers of a check, so the header fingerprint has no order and no mismatch flag; forward referer, accept, sec-fetch-*, and the form report header for the other signals");
  }
  const dir = writableAncestor(cfg.receiptsDir);
  if (!dir) add("error", "paths", `${cfg.receiptsDir} cannot be created: no writable directory above it`);
  else add("ok", "paths", `receipts go to ${cfg.receiptsDir}`);
  if (cfg.logFile) {
    const ldir = writableAncestor(cfg.logFile);
    if (!ldir) add("error", "paths", `${cfg.logFile} cannot be written`);
  }
  if (cfg.revokedGrants) {
    if (!existsSync(cfg.revokedGrants)) add("ok", "revokedGrants", `no grant is revoked yet; \`agent-custody revoke --config\` creates ${cfg.revokedGrants}`);
    else {
      try {
        const list = JSON.parse(readFileSync(cfg.revokedGrants, "utf8")) as unknown;
        if (!Array.isArray(list)) throw new Error("expected a JSON array of grant digests");
        add("ok", "revokedGrants", `${list.length} revoked grant(s) in ${cfg.revokedGrants}`);
      } catch (e) {
        add("error", "revokedGrants", `${cfg.revokedGrants}: ${e instanceof Error ? e.message : String(e)}; the door refuses to start, and a file that becomes unreadable while it runs makes every grant revoked`);
      }
    }
  } else if (cfg.trustedPrincipalKeys.length > 0) add("warn", "revokedGrants", "no revokedGrants file: a grant cannot be revoked at this door before it expires");
  if (cfg.admissionLists) {
    try {
      const lists = compileAdmissionLists(readFileSync(cfg.admissionLists, "utf8"));
      add("ok", "admissionLists", `${lists.names.length} admission list(s) in ${cfg.admissionLists}: ${lists.names.join(", ") || "none"}`);
    } catch (e) {
      add("error", "admissionLists", `${cfg.admissionLists}: ${e instanceof Error ? e.message : String(e)}; the door refuses to start, and a file that stops reading while it runs leaves the lists in force`);
    }
  }
  return out;
}

/** True when the file is an egress witness config: it names agents, and no upstream or origin. */
export function isEgressConfig(configPath: string): boolean {
  try {
    const raw = JSON.parse(readFileSync(configPath, "utf8")) as unknown;
    return !!raw && typeof raw === "object" && !Array.isArray(raw) && "agents" in raw && !("upstream" in raw) && !("upstreams" in raw) && !("origin" in raw);
  } catch {
    return false;
  }
}

/** `agent-custody check` on an egress witness config: what the witness would fail on at startup. */
export function checkEgressConfig(configPath: string): CheckFinding[] {
  const out: CheckFinding[] = [];
  const add = (level: CheckFinding["level"], check: string, message: string) => out.push({ level, check, message });
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(configPath, "utf8"));
  } catch (e) {
    add("error", "config", `${configPath} is not readable JSON: ${e instanceof Error ? e.message : String(e)}`);
    return out;
  }
  const parsed = EgressConfigSchema.safeParse(raw);
  if (!parsed.success) {
    for (const line of configIssues(parsed.error.issues)) add("error", line === ONE_LOG ? "log" : "config", line);
    return out;
  }
  add("ok", "config", "the config parses");
  const cfg = loadEgressConfig(configPath);
  add("ok", "log", cfg.logFile ? `receipts are logged to ${cfg.logFile}` : `receipts are logged to ${cfg.log!.url}`);
  if (!existsSync(cfg.identity.keyFile)) add("error", "key", `${cfg.identity.keyFile} does not exist, and the witness does not start without it; \`agent-custody keygen\` creates it, and the container creates it at EGRESS_KEY before it starts the witness`);
  else {
    try {
      loadPrivateKey(cfg.identity.keyFile);
      add("ok", "key", `the witness key at ${cfg.identity.keyFile} loads`);
      if (process.platform !== "win32" && (statSync(cfg.identity.keyFile).mode & 0o077) !== 0) add("warn", "key", `${cfg.identity.keyFile} is readable by other users; make it mode 0600`);
    } catch (e) {
      add("error", "key", `${cfg.identity.keyFile}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  const unset = cfg.agents.filter((a) => !process.env[a.secretEnv]);
  for (const a of unset) add("error", "credentials", `agent ${a.id}: the secret variable ${a.secretEnv} is not set in this environment`);
  if (!unset.length) add("ok", "credentials", cfg.agents.length === 1 ? "the agent's secret variable is set" : `the secret variables of all ${cfg.agents.length} agents are set`);
  if (!existsSync(cfg.policyFile)) add("error", "policy", `${cfg.policyFile} does not exist`);
  else if (isRegoFile(cfg.policyFile)) {
    const errors = compileRego(readFileSync(cfg.policyFile, "utf8")).errors;
    for (const e of errors) add("error", "policy", `${cfg.policyFile}: ${e}`);
    if (!errors.length) add("ok", "policy", "the Rego policy compiles");
  } else {
    const text = readFileSync(cfg.policyFile, "utf8");
    const r = cedar.checkParsePolicySet({ staticPolicies: text });
    if (r.type !== "success") for (const e of r.errors) add("error", "policy", `${cfg.policyFile}: ${e.message}`);
    else if (!hasPermitRule(text)) add("warn", "policy", `${cfg.policyFile} has no permit rule, so every connection is refused`);
    else add("ok", "policy", "the policy parses");
  }
  if (cfg.mode === "observe") add("warn", "mode", "observe mode relays every connection from a known agent and records what the policy would have decided; nothing is refused by policy. An internal address is still dialled only when internalAddresses names it");
  if (cfg.log?.tokenEnv && !process.env[cfg.log.tokenEnv]) add("error", "credentials", `log token variable ${cfg.log.tokenEnv} is not set in this environment`);
  if (cfg.splunk?.tokenEnv && !process.env[cfg.splunk.tokenEnv]) add("error", "credentials", `splunk token variable ${cfg.splunk.tokenEnv} is not set in this environment`);
  for (const v of Object.values(cfg.otel?.headersEnv ?? {})) if (!process.env[v]) add("error", "credentials", `otel header variable ${v} is not set in this environment`);
  for (const f of cfg.log?.keys ?? []) if (!existsSync(f)) add("error", "log keys", `${f} does not exist`);
  return out;
}

export async function checkConfig(configPath: string, options: CheckOptions = {}): Promise<CheckFinding[]> {
  const out: CheckFinding[] = [];
  const add = (level: CheckFinding["level"], check: string, message: string) => out.push({ level, check, message });

  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(configPath, "utf8"));
  } catch (e) {
    add("error", "config", `${configPath} is not readable JSON: ${e instanceof Error ? e.message : String(e)}`);
    return out;
  }

  const parsed = GatewayConfigSchema.safeParse(raw);
  if (!parsed.success) {
    for (const line of configIssues(parsed.error.issues)) add("error", "config", line);
    return out;
  }
  add("ok", "config", "the config parses");
  const cfg: GatewayConfig = loadConfig(configPath);

  // the gateway's key
  if (!existsSync(cfg.identity.keyFile)) {
    add("warn", "key", `${cfg.identity.keyFile} does not exist yet; \`agent-custody keygen\` creates it, and the container creates it on first start`);
  } else {
    try {
      loadPrivateKey(cfg.identity.keyFile);
      add("ok", "key", `the gateway key at ${cfg.identity.keyFile} loads`);
      if (process.platform !== "win32" && (statSync(cfg.identity.keyFile).mode & 0o077) !== 0) add("warn", "key", `${cfg.identity.keyFile} is readable by other users; make it mode 0600`);
    } catch (e) {
      add("error", "key", `${cfg.identity.keyFile}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  // the principals whose grants are trusted
  const principals: PublicKeyRef[] = [];
  for (const f of cfg.trustedPrincipalKeys) {
    try {
      principals.push(loadPublicKey(f));
    } catch (e) {
      add("error", "principal keys", `${f}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  if (principals.length === cfg.trustedPrincipalKeys.length) add("ok", "principal keys", `${principals.length} trusted principal key${principals.length === 1 ? "" : "s"} load`);

  if (cfg.toolPins && !existsSync(cfg.toolPins)) add("error", "tool pins", `${cfg.toolPins} does not exist, and the gateway does not start without it; \`agent-custody tools pin\` writes it`);
  if (cfg.testedBuilds) {
    let loaded = 0;
    for (const f of cfg.testedBuilds.evaluatorKeys) {
      try {
        loadPublicKey(f);
        loaded++;
      } catch (e) {
        add("error", "tested builds", `${f}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    if (!existsSync(cfg.testedBuilds.dir)) add("warn", "tested builds", `${cfg.testedBuilds.dir} does not exist, so no build has a test result and every call to ${cfg.testedBuilds.tools.join(", ")} is denied; \`agent-custody build attest\` creates it`);
    else if (loaded === cfg.testedBuilds.evaluatorKeys.length) add("ok", "tested builds", `${cfg.testedBuilds.tools.join(", ")}: only a build with a passing result in ${cfg.testedBuilds.dir}, under ${loaded} evaluator key(s)`);
  }

  // the policy: an OPA server answers for its package, a Rego file compiles, a Cedar file parses
  if (cfg.opa) {
    let bundles: Record<string, string> = {};
    try {
      await createOpaServerPolicy(cfg.opa, (p) => { if (p.bundles) bundles = p.bundles; }).probe();
      add("ok", "policy", `the OPA server at ${cfg.opa.url} answers for data.${(cfg.opa.decision ?? "agentcustody").replaceAll("/", ".")}`);
      if (!Object.keys(bundles).length) add("warn", "policy", "the OPA server reports no bundle revision, so receipts cannot name the policy that decided; serve the policy from a bundle with a revision");
    } catch (e) {
      add("error", "policy", e instanceof Error ? e.message : String(e));
    }
  } else if (cfg.authzen) {
    // not asked: a question to the service is a decision about a call
    const problem = authzenUrlProblem(cfg.authzen.url);
    add(problem ? "error" : "ok", "policy", problem ? `authzen: ${problem}` : `the AuthZEN service at ${cfg.authzen.url} decides each call; check does not ask it`);
    if (cfg.authzen.keyFile) {
      try {
        loadPublicKey(cfg.authzen.keyFile);
        add("ok", "policy", `the AuthZEN service's key at ${cfg.authzen.keyFile} loads; only an answer it signed counts`);
      } catch (e) {
        add("error", "policy", `${cfg.authzen.keyFile}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  } else if (!cfg.policyFile || !existsSync(cfg.policyFile)) {
    add("error", "policy", `${cfg.policyFile} does not exist`);
  } else if (isRegoFile(cfg.policyFile)) {
    const errors = compileRego(readFileSync(cfg.policyFile, "utf8")).errors;
    for (const e of errors) add("error", "policy", `${cfg.policyFile}: ${e}`);
    if (!errors.length) add("ok", "policy", "the Rego policy compiles");
  } else {
    const text = readFileSync(cfg.policyFile, "utf8");
    const r = cedar.checkParsePolicySet({ staticPolicies: text });
    if (r.type !== "success") for (const e of r.errors) add("error", "policy", `${cfg.policyFile}: ${e.message}`);
    else if (!hasPermitRule(text)) add("warn", "policy", `${cfg.policyFile} has no permit rule, so every call is denied`);
    else add("ok", "policy", "the policy parses");
  }
  if (cfg.mode === "observe") add("warn", "mode", "observe mode forwards every call the grant allows and records what the policy would have decided; nothing is denied by policy");
  const content = contentChecksOf(cfg);
  if (!content.enabled) add("ok", "content checks", "off: no detector runs, and receipts carry no findings (contentChecks.enabled is false)");
  else if (content.engine) {
    const e = content.engine;
    try {
      loadPublicKey(e.keyFile);
      add("ok", "content checks", `on: the engine ${e.name} at ${e.url} is asked about each call's arguments, and the result of each tool in resultPolicy, within ${e.timeoutMs} ms; only a verdict signed under ${e.keyFile} for the call counts, as context.facts.argsFindings and context.facts.resultFindings. Without one: ${e.onFailure === "deny" ? "the call or the result is withheld" : "the policy decides without the findings"}`);
    } catch (err) {
      add("error", "content checks", `${e.keyFile}: ${err instanceof Error ? err.message : String(err)}`);
    }
  } else add("ok", "content checks", `on: each call's arguments, and the result of each tool in resultPolicy, are read by the agent-custody rule set ${CONTENT_RULESET_VERSION}, up to ${content.maxChars} characters each; the findings are context.facts.argsFindings and context.facts.resultFindings, and refuse nothing by themselves`);

  // credentials: a variable the config names must be set where the gateway runs
  const envNames: [string, string][] = [];
  for (const u of cfg.upstreams ?? (cfg.upstream ? [{ name: "upstream", ...cfg.upstream }] : [])) {
    const name = "name" in u ? u.name : "upstream";
    if ("tokenEnv" in u && u.tokenEnv) envNames.push([`upstream ${name}`, u.tokenEnv]);
    if ("rest" in u) for (const v of Object.values(u.rest.headerEnv ?? {})) envNames.push([`upstream ${name}`, v]);
    if ("a2a" in u) for (const v of Object.values(u.a2a.headerEnv ?? {})) envNames.push([`upstream ${name}`, v]);
    const credential = "rest" in u ? u.rest.credential : "a2a" in u ? u.a2a.credential : "url" in u ? u.credential : undefined;
    if (credential?.exchange) envNames.push([`upstream ${name}`, credential.exchange.clientSecretEnv]);
    if (credential?.vault?.oauth) envNames.push([`upstream ${name}`, credential.vault.oauth.clientSecretEnv]);
  }
  if (cfg.log?.tokenEnv) envNames.push(["log", cfg.log.tokenEnv]);
  if (cfg.splunk?.tokenEnv) envNames.push(["splunk", cfg.splunk.tokenEnv]);
  for (const v of Object.values(cfg.otel?.headersEnv ?? {})) envNames.push(["otel", v]);
  if (cfg.captureKeyEnv) envNames.push(["capture", cfg.captureKeyEnv]);
  if (cfg.vault) for (const v of [cfg.vault.keyEnv, ...(cfg.vault.previousKeyEnvs ?? [])]) envNames.push(["vault", v]);
  if (cfg.opa?.tokenEnv) envNames.push(["opa", cfg.opa.tokenEnv]);
  if (cfg.approvals?.idp) envNames.push(["approvals.idp", cfg.approvals.idp.clientSecretEnv]);
  const channels = cfg.approvals?.channels;
  if (channels?.slack) envNames.push(["approvals.channels.slack", channels.slack.tokenEnv], ...(channels.slack.signingSecretEnv ? [["approvals.channels.slack", channels.slack.signingSecretEnv] as [string, string]] : []));
  if (channels?.jira) envNames.push(["approvals.channels.jira", channels.jira.tokenEnv]);
  if (channels?.servicenow) envNames.push(["approvals.channels.servicenow", channels.servicenow.passwordEnv]);
  if (cfg.authzen?.tokenEnv) envNames.push(["authzen", cfg.authzen.tokenEnv]);
  const skipEnvironment = options.environment === "skip";
  const missing = skipEnvironment ? [] : envNames.filter(([, v]) => !process.env[v]);
  for (const [who, v] of missing) add("error", "environment", `${who}: the variable ${v} is not set here, and a gateway does not start without it`);
  if (envNames.length && skipEnvironment) add("ok", "environment", `not checked here: this process does not hold the gateway's credentials (${[...new Set(envNames.map(([, v]) => v))].join(", ")}); run agent-custody check where the gateway runs`);
  else if (envNames.length && !missing.length) add("ok", "environment", `${envNames.length} credential variable${envNames.length === 1 ? " is" : "s are"} set`);

  // stdio upstreams: the command must exist where the gateway runs
  for (const u of cfg.upstreams ?? (cfg.upstream ? [{ name: "upstream", ...cfg.upstream }] : [])) {
    if ("command" in u && !onPath(u.command)) add("error", "upstream", `${"name" in u ? u.name : "upstream"}: the command "${u.command}" is not on the PATH or at that path; in a container it must be inside the image`);
  }

  // a script or file a stdio upstream is started with has to be where the gateway runs, which in a container is inside the image
  for (const u of cfg.upstreams ?? (cfg.upstream ? [{ name: "upstream", ...cfg.upstream }] : [])) {
    if (!("command" in u)) continue;
    for (const a of u.args) if ((a.startsWith("/") || a.startsWith("./")) && !existsSync(a)) add("warn", "upstream", `${"name" in u ? u.name : "upstream"}: the argument ${a} does not exist here; if it is a file the upstream needs, it must be inside the image`);
  }

  // a REST tool with an idempotency header is a financial operation: every call to it fails unless `operations` configures it
  const operationTools = new Set((cfg.operations?.tools ?? []).map((t) => t.tool));
  for (const u of cfg.upstreams ?? (cfg.upstream ? [{ name: "upstream", ...cfg.upstream }] : [])) {
    if (!("rest" in u)) continue;
    for (const t of u.rest.tools) {
      if (t.idempotencyHeader && !operationTools.has(t.name)) add("error", "upstream", `${"name" in u ? u.name : "upstream"}: the tool ${t.name} sets idempotencyHeader, which makes it a financial operation, and every call to it fails unless it is also listed under "operations"; remove idempotencyHeader, or configure it under operations (financial-operations.md)`);
    }
  }

  // where the gateway writes
  const writes: [string, string][] = [["receiptsDir", cfg.receiptsDir]];
  if (cfg.operations) writes.push(["operations.database", cfg.operations.database]);
  if (cfg.approvals) writes.push(["approvals.usedDir", cfg.approvals.usedDir]);
  if (cfg.approvals?.requests) writes.push(["approvals.requests.dir", cfg.approvals.requests.dir]);
  if (cfg.logFile) writes.push(["logFile", cfg.logFile]);
  if (cfg.vault) writes.push(["vault.dir", cfg.vault.dir]);
  if (cfg.revokedGrants) writes.push(["revokedGrants", cfg.revokedGrants]);
  let writable = true;
  for (const [key, path] of writes) {
    if (!writableAncestor(path)) {
      writable = false;
      add("error", "paths", `${key} ${path} cannot be created or written; in a container, use an absolute path under /data (/config is read-only)`);
    }
  }
  if (writable) add("ok", "paths", "every path the gateway writes can be written");
  if (cfg.vault) {
    const away = relative(cfg.receiptsDir, cfg.vault.dir);
    const back = relative(cfg.vault.dir, cfg.receiptsDir);
    if (away === "" || !away.startsWith("..")) add("error", "paths", `vault: the directory ${cfg.vault.dir} is inside receiptsDir, which is shared with reviewers and exports; keep the vault apart`);
    else if (!back.startsWith("..")) add("error", "paths", `vault: receiptsDir ${cfg.receiptsDir} is inside the vault directory ${cfg.vault.dir}; keep the vault apart`);
  }
  if (cfg.revokedGrants && existsSync(cfg.revokedGrants)) {
    try {
      if (!Array.isArray(JSON.parse(readFileSync(cfg.revokedGrants, "utf8")))) throw new Error("expected a JSON array of grant digests");
    } catch (e) {
      add("error", "revokedGrants", `${cfg.revokedGrants}: ${e instanceof Error ? e.message : String(e)}; a revocation file that cannot be read denies every call`);
    }
  }

  try {
    for (const s of readStops(stopsFile(cfg.receiptsDir))) add("warn", "stops", `${s.agent === null ? "every agent" : `agent ${JSON.stringify(s.agent)}`} was stopped at ${s.at} by ${s.by}: ${s.reason}. Its calls are refused until agent-custody resume`);
  } catch (e) {
    add("error", "stops", `${e instanceof Error ? e.message : String(e)}; a stop file that cannot be read denies every call`);
  }

  // the grant a single-grant gateway serves
  let scopes: string[] = [];
  if (cfg.grantFile) {
    try {
      const env = JSON.parse(readFileSync(cfg.grantFile, "utf8")) as Envelope;
      const v = verifyDelegation(env, principals);
      if (!v.ok) add("error", "grant", `${cfg.grantFile}: ${v.error}`);
      else {
        scopes = v.delegation.scopes;
        const now = new Date().toISOString();
        if (v.chain.length > 1 && v.delegation.agent.startsWith(DID_KEY_PREFIX)) add("error", "grant", `${cfg.grantFile}: the grant is delegated and names its agent by a did:key, and the gateway cannot check that the caller holds that key`);
        else if (!delegationValidAt(v.delegation, now)) add("error", "grant", `${cfg.grantFile} for ${v.delegation.agent} is outside its validity window (${v.delegation.issuedAt} to ${v.delegation.expiresAt})`);
        else if (Date.parse(v.delegation.expiresAt) - Date.now() < 24 * 3600_000) add("warn", "grant", `${cfg.grantFile} for ${v.delegation.agent} expires at ${v.delegation.expiresAt}`);
        else add("ok", "grant", `the grant for ${v.delegation.agent} verifies; scopes: ${scopes.join(", ")}`);
      }
    } catch (e) {
      add("error", "grant", `${cfg.grantFile}: ${e instanceof Error ? e.message : String(e)}`);
    }
  } else {
    add("ok", "grant", "no grantFile: each connection over HTTP presents its own grant");
  }

  // the HTTP front, against DNS rebinding
  add("ok", "allowedOrigins", cfg.allowedOrigins?.length ? `over HTTP, a request with an Origin header is served only from ${cfg.allowedOrigins.join(", ")}` : "over HTTP, every request with an Origin header gets 403: allowedOrigins lists no origin. Browsers send Origin; an MCP client that is not a browser sends none and is served");
  add("ok", "allowedHosts", cfg.allowedHosts ? `over HTTP, the Host must be ${cfg.allowedHosts.join(", ")} on any bind; on a loopback bind, 127.0.0.1, localhost, and [::1] at the gateway's port are served too` : "allowedHosts is not set: over HTTP on a loopback bind (--host 127.0.0.1, the default), the Host must be 127.0.0.1, localhost, or [::1] at the gateway's port; on any other bind, such as the image's 0.0.0.0, the Host check is off");

  // what a log outage costs
  if (cfg.strict) add("ok", "strict", "strict mode: every call is precommitted to a remote, hash-only log with pinned keys, and no receipt goes to the outbox");
  else {
    const refused = strictRefusals(cfg);
    add("ok", "strict", refused.length ? `strict mode is off; turned on, it would refuse: ${refused.join("; ")}` : "strict mode is off; this config would also run strict");
  }
  if (cfg.log && !cfg.precommit.length && !cfg.strict) add("warn", "precommit", "a remote log is set and precommit is empty: every call is forwarded before its receipt is logged, so a log outage after a call puts its receipt in the outbox and the side effect is in the log only later. Name the consequential tools in precommit, or [\"*\"]; requirePrecommit makes this an error");

  // tool names the config mentions, against the tools the upstreams offer
  const mentioned = (): [string, string][] => [
    ...cfg.precommit.filter((t) => t !== "*").map((t): [string, string] => ["precommit", t]),
    ...cfg.facts.flatMap((f): [string, string][] => [["facts", f.tool], ...f.forTools.map((t): [string, string] => ["facts.forTools", t])]),
    ...(cfg.approvals?.tools ?? []).map((t): [string, string] => ["approvals", t.tool]),
    ...(cfg.testedBuilds?.tools ?? []).map((t): [string, string] => ["testedBuilds", t]),
    ...(cfg.operations?.tools ?? []).flatMap((t): [string, string][] => [["operations", t.tool], ["operations.reconcile", t.reconcile.tool]]),
    ...Object.keys(cfg.resultPolicy ?? {}).map((t): [string, string] => ["resultPolicy", t]),
    ...scopes.map((t): [string, string] => ["grant scope", t]),
  ];

  if (!options.connect) {
    add("warn", "upstreams", "not started: run with --connect to start the upstreams, catch tool-name collisions and unreachable servers, and compare the tool names above with the tools offered");
    return out;
  }

  if (skipEnvironment && envNames.length) {
    add("warn", "upstreams", "not started: the upstreams need credentials that this process does not hold, by design. Run `agent-custody check --connect` where the gateway runs, for example `docker compose exec gateway agent-custody check --config /config/gateway.json --connect`");
    return out;
  }
  let tools: string[] | undefined;
  let reports: ToolReport[] = [];
  try {
    await withStartedHost(cfg, (host) => {
      tools = host.tools();
      reports = host.toolReports();
    }, options.signal);
    add("ok", "upstreams", `the upstreams start and offer ${tools!.length} tool${tools!.length === 1 ? "" : "s"}: ${tools!.join(", ")}`);
  } catch (e) {
    add("error", "upstreams", `the gateway would not start: ${e instanceof Error ? e.message : String(e)}`);
  }
  const said = reports.map(toolLine).filter((line) => line !== null);
  for (const line of said) add("warn", "tool definitions", line);
  if (reports.length && !said.length) add("ok", "tool definitions", `nothing found in the ${reports.length} the upstreams wrote themselves; ${cfg.toolPins ? "each is as it was pinned" : "toolPins is not set, so a later change to one is not noticed"}`);
  if (tools) {
    const unknown = mentioned().filter(([, t]) => !tools!.includes(t));
    // a scope that names nothing is harmless; a precommit name that matches nothing leaves that tool forwarded with no authorization committed first
    for (const [where, t] of unknown) add(where === "grant scope" ? "warn" : "error", "tool names", `${where} names "${t}", which no upstream offers${where === "precommit" ? "; the tool you meant is forwarded before it is logged" : ""}`);
    if (!unknown.length) add("ok", "tool names", "every tool the config and the grant name is offered by an upstream");
  }
  return out;
}

export function formatFindings(findings: CheckFinding[]): string {
  const mark = { ok: "ok   ", warn: "warn ", error: "ERROR" } as const;
  const lines = findings.map((f) => `${mark[f.level]} ${f.check}: ${f.message}`);
  const errors = findings.filter((f) => f.level === "error").length;
  const warns = findings.filter((f) => f.level === "warn").length;
  lines.push("", errors ? `${errors} error${errors === 1 ? "" : "s"}, ${warns} warning${warns === 1 ? "" : "s"}: the gateway would not start cleanly` : `no errors, ${warns} warning${warns === 1 ? "" : "s"}`);
  return lines.join("\n");
}
