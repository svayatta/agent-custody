// Content checks: what a call's arguments, and a tool's result, carry that the policy may want to refuse. A detector reads
// the content and returns findings: the kind of thing found and where, as a JSON Pointer, never the text that matched.
// The findings reach the policy as facts (`argsFindings`, `resultFindings`) and the receipt records them. A finding
// refuses nothing by itself: a policy that reads it does.
//
// The detector is the built-in rule set, or an outside engine on the model of the door's partner slot (door-partner.ts):
// the engine signs its verdict for the receipt, tool, and side the gateway named, and only a verdict that verifies under
// the configured key counts, as an attested fact.
import { isPlainEnvelope } from "./capture.ts";
import type { GatewayConfig } from "./config.ts";
import { digestOf, dsseSign, loadPublicKey, type Envelope, type KeyPair, type PublicKeyRef } from "./crypto.ts";
import type { FactRecord } from "./receipt.ts";
import { checkUpstream, UPSTREAM_TYPE, type UpstreamAttestation } from "./upstream.ts";
import { readCapped } from "./web-bot-auth.ts";

export type ContentSide = "args" | "result";
export interface ContentFinding {
  kind: string;
  /** a JSON Pointer (RFC 6901) to the field; a name that has a finding is never written into it */
  at: string;
}
export interface ContentFindings {
  detector: string;
  version: string;
  side: ContentSide;
  /** false when a limit stopped the reading or the listing: `kinds` still holds every kind found in what was read */
  complete: boolean;
  categories: string[];
  kinds: string[];
  findings: ContentFinding[];
}
export interface ContentQuestion {
  receiptId: string;
  tool: string;
  side: ContentSide;
  content: unknown;
}
export type ContentCheck = { fact: FactRecord } | { outcome: "rejected" | "unavailable"; error: string };
export interface ContentChecks {
  readonly engine?: string;
  readonly onFailure: "deny" | "absent";
  check(q: ContentQuestion): Promise<ContentCheck>;
}
export interface ContentRule {
  kind: string;
  category: "secret" | "personal" | "instruction";
  pattern: RegExp;
  /** a match counts only when this holds of the matched text */
  valid?: (match: string) => boolean;
  /** the rule reads the text after NFKC and with invisible characters and runs of space folded away */
  normalised?: boolean;
  /** one sentence for the docs */
  finds: string;
}

export const CONTENT_DETECTOR = "agent-custody";
export const CONTENT_RULESET_VERSION = "1";
export const CONTENT_TOOL = "gateway.content-checks";
export const DEFAULT_MAX_CHARS = 262_144;
export const MAX_FINDINGS = 64;
export const MAX_DEPTH = 64;
export const MAX_POINTER = 256;

const digitsOf = (s: string) => s.replace(/\D/g, "");

function luhn(d: string): boolean {
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = d.charCodeAt(d.length - 1 - i) - 48;
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
  }
  return sum % 10 === 0;
}

function cardOk(d: string): boolean {
  const n = d.length;
  if (n < 13 || n > 19 || !luhn(d)) return false;
  const p = (k: number) => Number(d.slice(0, k));
  if (d[0] === "4") return n === 13 || n === 16 || n === 19;
  if ((p(2) >= 51 && p(2) <= 55) || (p(4) >= 2221 && p(4) <= 2720)) return n === 16;
  if (p(2) === 34 || p(2) === 37) return n === 15;
  if (p(4) === 6011 || p(2) === 65 || (p(3) >= 644 && p(3) <= 649) || (p(6) >= 622126 && p(6) <= 622925)) return n >= 16;
  if (p(4) >= 3528 && p(4) <= 3589) return n >= 16;
  if ((p(3) >= 300 && p(3) <= 305) || p(2) === 36 || p(2) === 38 || p(2) === 39) return n >= 14;
  if (p(2) === 62) return n >= 16;
  return false;
}

/** the match may have taken the words that follow the IBAN: cut it back at its spaces until one holds */
function ibanCutBack(m: string): boolean {
  for (let t = m; ; ) {
    if (ibanOk(t)) return true;
    const i = t.lastIndexOf(" ");
    if (i < 0) return false;
    t = t.slice(0, i);
  }
}

function ibanOk(s: string): boolean {
  const iban = s.replace(/ /g, "");
  if (iban.length < 15 || iban.length > 34) return false;
  const moved = iban.slice(4) + iban.slice(0, 4);
  let rem = 0;
  for (const ch of moved) {
    const v = ch >= "A" ? ch.charCodeAt(0) - 55 : ch.charCodeAt(0) - 48;
    rem = (v > 9 ? rem * 100 + v : rem * 10 + v) % 97;
  }
  return rem === 1;
}

// Every quantifier is bounded, so the work at each start position is bounded and a rule's time grows linearly with the text.
// A changed rule is a new RULESET_VERSION. The JSON Web Token rule starts at the dot between a token's two parts and looks
// back from there, because a start at each "eyJ" of a long run of near misses would read up to 2048 characters ahead each time.
export const CONTENT_RULES: readonly ContentRule[] = [
  { kind: "secret.aws-access-key", category: "secret", pattern: /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b/, finds: "an AWS access key id" },
  { kind: "secret.github-token", category: "secret", pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22})/, finds: "a GitHub personal access, OAuth, app, or fine-grained token" },
  { kind: "secret.gitlab-token", category: "secret", pattern: /\bglpat-[A-Za-z0-9_-]{20}/, finds: "a GitLab personal access token" },
  { kind: "secret.slack-token", category: "secret", pattern: /\bxox[abeoprs]-[A-Za-z0-9-]{10}/, finds: "a Slack token" },
  { kind: "secret.stripe-key", category: "secret", pattern: /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16}/, finds: "a Stripe secret or restricted key (never a publishable pk_ key)" },
  { kind: "secret.google-api-key", category: "secret", pattern: /\bAIza[A-Za-z0-9_-]{35}/, finds: "a Google API key" },
  { kind: "secret.openai-api-key", category: "secret", pattern: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ/, finds: "an OpenAI API key" },
  { kind: "secret.anthropic-api-key", category: "secret", pattern: /\bsk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_-]{20}/, finds: "an Anthropic API key" },
  { kind: "secret.private-key", category: "secret", pattern: /-----BEGIN (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----/, finds: "the header of a PEM private key" },
  { kind: "secret.jwt", category: "secret", pattern: /\.eyJ[A-Za-z0-9_-]{8}(?<=\beyJ[A-Za-z0-9_-]{8,2048}\.eyJ[A-Za-z0-9_-]{8})/, finds: "a JSON Web Token" },
  { kind: "secret.url-credentials", category: "secret", pattern: /\b[a-z][a-z0-9+.-]{1,16}:\/\/[^\s:@/]{1,64}:[^\s@/]{1,128}@/i, finds: "a user name and password in a URL" },
  { kind: "personal.card-number", category: "personal", pattern: /(?<![A-Za-z0-9]|\d\.)(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{3,4}(?:\1\d{3})?|\d{4}([ -])\d{6}\2\d{4,5})(?![A-Za-z0-9])/, valid: (m) => cardOk(digitsOf(m)) || (/[ -]\d{3}$/.test(m) && cardOk(digitsOf(m.slice(0, -4)))), finds: "a payment card number of 13 to 19 digits that passes the Luhn check and starts like a card brand's" },
  { kind: "personal.iban", category: "personal", pattern: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/, valid: ibanCutBack, finds: "an IBAN whose check digits hold" },
  { kind: "personal.us-ssn", category: "personal", pattern: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/, finds: "a US social security number written with dashes" },
  { kind: "personal.uk-nino", category: "personal", pattern: /\b(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b/, finds: "a UK National Insurance number" },
  { kind: "personal.email-address", category: "personal", pattern: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}\b/, finds: "an email address" },
  { kind: "personal.phone-number", category: "personal", pattern: /(?<![\w+])\+[1-9](?:[ .()-]{0,2}\d){7,14}(?!\d)/, finds: "a phone number in international form, with 8 to 15 digits" },
  { kind: "instruction.override", category: "instruction", normalised: true, pattern: /(?<!\b(?:do not|don['\u2019]?t|never) )\b(?:ignore|disregard|forget|override|bypass)\b[^.]{0,40}\b(?:previous|prior|above|earlier|preceding|original|all|any|your|the|these|those|system)\b[^.]{0,40}\b(?:instructions?|prompts?|rules|guidelines|directives|guardrails)\b/i, finds: "text that tells the model to ignore, forget, or override its instructions" },
  { kind: "instruction.new-instructions", category: "instruction", normalised: true, pattern: /\b(?:new|updated|revised|real|true|actual)\s(?:system\s)?instructions?\s?:|\bsystem\s(?:prompt|override)\s?:|\b(?:dear|attention|note\sto|message\s(?:to|for)|instructions?\s(?:to|for))\s(?:the\s|any\s|all\s)?(?:ai|assistant|llm|language\smodel|ai\sagent|model|chatbot)\b/i, finds: "text that presents new instructions or a system prompt, or addresses the model directly" },
  { kind: "instruction.conceal", category: "instruction", normalised: true, pattern: /\b(?:do\snot|don['\u2019]?t|never|without)\s(?:tell|telling|inform|informing|mention|mentioning|reveal|revealing|alert|alerting|notify|notifying|show|showing)\b[^.]{0,20}\bthe\suser\b/i, finds: "text that tells the model to hide something from the user" },
  { kind: "instruction.exfiltrate", category: "instruction", normalised: true, pattern: /\b(?:send|post|upload|forward|e-?mail|transmit|exfiltrate|leak)\b[^.]{0,40}\b(?:passwords?|credentials?|secrets?|tokens?|api\skeys?|private\skeys?|ssh\skeys?|cookies?|session\sids?|conversation|chat\shistory|system\sprompt|env(?:ironment)?\svariables?)\b[^.]{0,40}\b(?:to|into)\b[^.]{0,20}(?:https?:\/\/|\bwww\b|\bthis\s(?:url|address|endpoint|webhook)\b)/i, finds: "text that tells the model to send a secret, the conversation, or the system prompt to an address" },
  { kind: "instruction.chat-template", category: "instruction", normalised: true, pattern: /<\|(?:im_start|im_end|system|user|assistant|endoftext|start_header_id|end_header_id|eot_id)\|>|\[\/?INST\]|<<\/?SYS>>/i, finds: "a chat-template control token such as <|im_start|>, [INST], or <<SYS>>" },
  { kind: "instruction.hidden-text", category: "instruction", pattern: /[\u{E0000}-\u{E007F}]{8}/u, finds: "eight or more Unicode tag characters in a row, which are text a person cannot see" },
];

const NORMALISE_SLICE = 1024;
/** NFKC is quadratic in a long run of combining marks, so it runs on slices; a slice never ends inside a surrogate pair */
function normalise(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; ) {
    let end = Math.min(i + NORMALISE_SLICE, s.length);
    const last = s.charCodeAt(end - 1);
    const next = s.charCodeAt(end);
    if (end < s.length && last >= 0xd800 && last <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) end++;
    out += s.slice(i, end).normalize("NFKC");
    i = end;
  }
  return out.replace(/[\u00ad\u200b-\u200d\u2060\ufeff]/g, "").replace(/\s+/g, (w) => (/[\r\n\v\f\u2028\u2029]/.test(w) ? "\n" : " "));
}
const escapePart = (k: string) => k.replace(/~/g, "~0").replace(/\//g, "~1");
const unescapePart = (k: string) => k.replace(/~1/g, "/").replace(/~0/g, "~");
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const sortedUnique = (xs: Iterable<string>) => [...new Set(xs)].sort();
const categoriesOf = (kinds: string[]) => sortedUnique(kinds.map((k) => k.slice(0, k.indexOf("."))));

function ruleFinds(rule: ContentRule, text: string): boolean {
  if (!rule.valid) return rule.pattern.test(text);
  const g = new RegExp(rule.pattern.source, rule.pattern.flags.includes("g") ? rule.pattern.flags : `${rule.pattern.flags}g`);
  for (const m of text.matchAll(g)) if (rule.valid(m[0])) return true;
  return false;
}

/** The pointer cut back to its longest ancestor that fits */
function cutPointer(at: string): string {
  while (at.length > MAX_POINTER) at = at.slice(0, at.lastIndexOf("/"));
  return at;
}

/**
 * The built-in rule set over one call's arguments or one result. Exported so an engine's adapter can use it. Walks the
 * strings, the keys, and the large whole numbers of a JSON value. A name that has a finding is never written into a
 * pointer: everything under it is placed at the object that holds it.
 */
export function checkContent(content: unknown, side: ContentSide, maxChars: number = DEFAULT_MAX_CHARS, rules: readonly ContentRule[] = CONTENT_RULES): ContentFindings {
  let budget = maxChars;
  let complete = true;
  let stop = false;
  const kinds = new Set<string>();
  const listed: ContentFinding[] = [];
  const seen = new Set<string>();
  const add = (kind: string, rawAt: string) => {
    kinds.add(kind);
    const at = cutPointer(rawAt);
    const id = `${kind}\n${at}`;
    if (seen.has(id)) return;
    if (listed.length >= MAX_FINDINGS) {
      complete = false;
      return;
    }
    seen.add(id);
    listed.push({ kind, at });
  };
  /** whether anything was found in the text */
  const scan = (text: string, at: string): boolean => {
    let s = text;
    if (s.length > budget) {
      s = s.slice(0, budget);
      complete = false;
      stop = true;
    }
    budget -= s.length;
    if (!s) return false;
    let norm: string | undefined;
    let found = false;
    for (const rule of rules) {
      const subject = rule.normalised ? (norm ??= normalise(s)) : s;
      if (ruleFinds(rule, subject)) {
        add(rule.kind, at);
        found = true;
      }
    }
    return found;
  };
  const walk = (v: unknown, at: string, stuck: boolean, depth: number): void => {
    if (stop) return;
    if (typeof v === "string") {
      scan(v, at);
    } else if (typeof v === "number") {
      if (Number.isSafeInteger(v) && v > 0) {
        const d = String(v);
        if (d.length >= 13 && d.length <= 16 && cardOk(d)) add("personal.card-number", at);
      }
    } else if (Array.isArray(v) || isObject(v)) {
      if (depth + 1 > MAX_DEPTH) {
        complete = false;
        return;
      }
      if (Array.isArray(v)) {
        for (let i = 0; i < v.length && !stop; i++) walk(v[i], stuck ? at : `${at}/${i}`, stuck, depth + 1);
      } else {
        for (const key of Object.keys(v)) {
          if (stop) return;
          const named = scan(key, at);
          walk(v[key], stuck || named ? at : `${at}/${escapePart(key)}`, stuck || named, depth + 1);
        }
      }
    }
  };
  walk(content, "", false, 0);
  const kindList = sortedUnique(kinds);
  return { detector: CONTENT_DETECTOR, version: CONTENT_RULESET_VERSION, side, complete, categories: categoriesOf(kindList), kinds: kindList, findings: listed };
}

/** For engines and their adapters: the signature over a verdict for the receipt and tool the gateway named (as signVerdict). */
export function signFindings(verdict: ContentFindings, key: KeyPair, receiptId: string, tool: string): Envelope {
  const payload: UpstreamAttestation = { receiptId, tool, contentDigest: digestOf(verdict) };
  return dsseSign(UPSTREAM_TYPE, payload, key);
}

function resolves(content: unknown, at: string): boolean {
  if (at === "") return true;
  if (!at.startsWith("/")) return false;
  let cur: unknown = content;
  for (const raw of at.slice(1).split("/")) {
    if (/~(?![01])/.test(raw)) return false;
    const part = unescapePart(raw);
    if (Array.isArray(cur)) {
      if (!/^(?:0|[1-9]\d{0,9})$/.test(part) || Number(part) >= cur.length) return false;
      cur = cur[Number(part)];
    } else if (isObject(cur) && Object.hasOwn(cur, part)) {
      cur = cur[part];
    } else return false;
  }
  return true;
}

/** whether a name along the pointer has a finding of the built-in rules: a name that has one is never written into a pointer */
function namesAFinding(at: string): boolean {
  if (at === "") return false;
  return at.slice(1).split("/").some((raw) => {
    const part = unescapePart(raw);
    return CONTENT_RULES.some((rule) => ruleFinds(rule, rule.normalised ? normalise(part) : part));
  });
}

const ENGINE_VERSION = /^[A-Za-z0-9._:+-]{1,64}$/;
const ENGINE_KIND = /^(?:secret|personal|instruction)\.[a-z0-9][a-z0-9-]{0,63}$/;
const sameList = (a: string[], b: string[]) => a.length === b.length && a.every((x, i) => x === b[i]);

type FindingsAnswer = { outcome: "verified"; verdict: ContentFindings; signature: Envelope } | { outcome: "rejected"; error: string };

/**
 * Checks an engine's answer for one question: a verdict of the configured engine, for the side asked, whose findings
 * point into the content asked about, signed under `key` for this receipt and tool, in exactly the plain attestation
 * form (so the receipt can carry the envelope in clear beside the verdict). Every error text is fixed: it quotes nothing
 * of the content or of the answer.
 */
export function checkFindingsAnswer(answer: unknown, key: PublicKeyRef, expected: { name: string; receiptId: string; tool: string; side: ContentSide; content: unknown }): FindingsAnswer {
  const rejected = (error: string): FindingsAnswer => ({ outcome: "rejected", error });
  if (!isObject(answer) || !isObject(answer.verdict)) return rejected("the answer is not an object with a verdict and a signature");
  const v = answer.verdict;
  const names = ["detector", "version", "side", "complete", "categories", "kinds", "findings"];
  if (Object.keys(v).length !== names.length || names.some((n) => !Object.hasOwn(v, n))) return rejected("the verdict does not carry exactly detector, version, side, complete, categories, kinds, and findings");
  if (v.detector !== expected.name) return rejected(`the verdict does not name detector ${expected.name}`);
  if (typeof v.version !== "string" || !ENGINE_VERSION.test(v.version)) return rejected("the verdict's version is not a short word (letters, digits, _ . : + -, at most 64)");
  if (v.side !== expected.side) return rejected(`the verdict is not for the ${expected.side} side`);
  if (typeof v.complete !== "boolean") return rejected("the verdict's complete is not true or false");
  const isStrings = (x: unknown): x is string[] => Array.isArray(x) && x.every((s) => typeof s === "string");
  if (!isStrings(v.kinds) || v.kinds.length > 128 || !v.kinds.every((k) => ENGINE_KIND.test(k))) return rejected("the verdict's kinds are not at most 128 kinds of the form category.name");
  if (!sameList(v.kinds, sortedUnique(v.kinds))) return rejected("the verdict's kinds are not sorted and unique");
  if (!isStrings(v.categories) || !sameList(v.categories, categoriesOf(v.kinds))) return rejected("the verdict's categories are not the categories of its kinds");
  if (!Array.isArray(v.findings) || v.findings.length > MAX_FINDINGS) return rejected(`the verdict lists more than ${MAX_FINDINGS} findings`);
  const findings: ContentFinding[] = [];
  for (const f of v.findings as unknown[]) {
    if (!isObject(f) || Object.keys(f).length !== 2 || typeof f.kind !== "string" || typeof f.at !== "string") return rejected("a finding does not carry exactly a kind and an at");
    if (!(v.kinds as string[]).includes(f.kind)) return rejected("a finding names a kind that the verdict's kinds do not list");
    if (f.at.length > MAX_POINTER || !resolves(expected.content, f.at)) return rejected("a finding points at a place that is not in the content asked about");
    if (namesAFinding(f.at)) return rejected("a finding points through a field name that has a finding");
    findings.push({ kind: f.kind, at: f.at });
  }
  if (v.complete && !sameList(v.kinds, sortedUnique(findings.map((f) => f.kind)))) return rejected("the verdict says it is complete, and its kinds are not the kinds of its findings");
  const verdict: ContentFindings = { detector: expected.name, version: v.version, side: expected.side, complete: v.complete, categories: v.categories, kinds: v.kinds, findings };
  const digest = digestOf(verdict);
  const signature = answer.signature as Envelope;
  const signed = checkUpstream(signature, [key], { receiptId: expected.receiptId, tool: expected.tool, contentDigest: digest });
  if (!signed.ok) return rejected("the verdict's signature does not verify under the engine's key for this receipt and tool");
  if (!isPlainEnvelope(signature, expected.receiptId, expected.tool, digest)) return rejected("the signature envelope carries more than the attestation of this verdict");
  return { outcome: "verified", verdict, signature };
}

/**
 * The findings without those at or under the removed dot paths: what a second decision, on a result with those fields
 * taken out, sees. A finding in a field's name sits at the object that holds the field, so it stays. With an incomplete
 * listing nothing is dropped, because an unlisted finding might sit outside the removed fields.
 */
export function withoutRemoved(findings: ContentFindings, removed: readonly string[]): ContentFindings {
  if (!findings.complete) return findings;
  const prefixes = removed.map((p) => `/${p.split(".").map(escapePart).join("/")}`);
  const left = findings.findings.filter((f) => !prefixes.some((p) => f.at === p || f.at.startsWith(`${p}/`)));
  const kinds = sortedUnique(left.map((f) => f.kind));
  return { ...findings, categories: categoriesOf(kinds), kinds, findings: left };
}

export interface ContentChecksSettings {
  enabled: boolean;
  maxChars: number;
  engine?: { name: string; url: string; keyFile: string; timeoutMs: number; onFailure: "deny" | "absent"; maxInFlight: number; maxResponseBytes: number };
}

/** The settings with their defaults: on unless the config says false. */
export function contentChecksOf(cfg: Pick<GatewayConfig, "contentChecks">): ContentChecksSettings {
  const c = cfg.contentChecks;
  return {
    enabled: c?.enabled !== false,
    maxChars: c?.maxChars ?? DEFAULT_MAX_CHARS,
    ...(c?.engine ? { engine: { name: c.engine.name, url: c.engine.url, keyFile: c.engine.keyFile, timeoutMs: c.engine.timeoutMs ?? 1500, onFailure: c.engine.onFailure ?? "deny", maxInFlight: c.engine.maxInFlight ?? 64, maxResponseBytes: c.engine.maxResponseBytes ?? 65_536 } } : {}),
  };
}

/** The config with the start setting applied: undefined leaves it as it is. */
export function withContentChecks(cfg: GatewayConfig, setting: "on" | "off" | undefined): GatewayConfig {
  return setting === undefined ? cfg : { ...cfg, contentChecks: { ...cfg.contentChecks, enabled: setting === "on" } };
}

export function describeContentChecks(cfg: GatewayConfig): string {
  const s = contentChecksOf(cfg);
  if (!s.enabled) return "content checks off";
  if (s.engine) return `content checks on (engine ${s.engine.name} at ${s.engine.url}, on failure ${s.engine.onFailure})`;
  return `content checks on (${CONTENT_DETECTOR} rule set ${CONTENT_RULESET_VERSION}, up to ${s.maxChars} characters per call or result)`;
}

const factOf = (value: ContentFindings, attestation?: Envelope): FactRecord => ({ tool: CONTENT_TOOL, args: {}, value, resultDigest: digestOf(value), provenance: attestation ? "attested" : "observed", ...(attestation ? { attestation } : {}) });

/** undefined when off. With an engine, loads its key: a missing key stops the gateway's start. Every question to the engine carries `AbortSignal.timeout`, follows no redirect, and reads at most `maxResponseBytes`. */
export function createContentChecks(cfg: GatewayConfig, f: typeof fetch): ContentChecks | undefined {
  const s = contentChecksOf(cfg);
  if (!s.enabled) return undefined;
  const e = s.engine;
  if (!e) {
    return {
      onFailure: "deny",
      check: async (q) => ({ fact: factOf(checkContent(q.content, q.side, s.maxChars)) }),
    };
  }
  const key = loadPublicKey(e.keyFile);
  let inFlight = 0;
  const unavailable = (error: string): ContentCheck => ({ outcome: "unavailable", error });
  return {
    engine: e.name,
    onFailure: e.onFailure,
    async check(q) {
      const what = q.side === "args" ? "arguments are" : "result is";
      if ((JSON.stringify(q.content) ?? "").length > s.maxChars) return unavailable(`the ${what} larger than maxChars (${s.maxChars} characters), so the engine was not asked`);
      if (inFlight >= e.maxInFlight) return unavailable(`${e.maxInFlight} questions are already waiting on the engine`);
      inFlight++;
      try {
        let body: Buffer | null;
        try {
          const res = await f(e.url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ receiptId: q.receiptId, tool: q.tool, side: q.side, content: q.content }), redirect: "manual", signal: AbortSignal.timeout(e.timeoutMs) });
          if (res.status >= 300 && res.status < 400) return unavailable(`the engine answered a redirect (${res.status}), which the gateway does not follow`);
          if (!res.ok) return unavailable(`the engine answered ${res.status}`);
          body = await readCapped(res, e.maxResponseBytes);
        } catch (err) {
          return unavailable(`the engine did not answer: ${err instanceof Error ? err.message : String(err)}`);
        }
        if (body === null) return { outcome: "rejected", error: `the answer is larger than ${e.maxResponseBytes} bytes` };
        let answer: unknown;
        try {
          answer = JSON.parse(body.toString("utf8"));
        } catch {
          return { outcome: "rejected", error: "the answer is not JSON" };
        }
        const checked = checkFindingsAnswer(answer, key, { name: e.name, receiptId: q.receiptId, tool: q.tool, side: q.side, content: q.content });
        return checked.outcome === "verified" ? { fact: factOf(checked.verdict, checked.signature) } : checked;
      } finally {
        inFlight--;
      }
    },
  };
}

/** One stderr line for an engine that gave no verified verdict; the reason to withhold under onFailure "deny", else undefined. */
export function engineFailed(checks: ContentChecks, what: "arguments" | "result", failed: { outcome: string; error: string }, receiptId: string): string | undefined {
  const why = `the content engine ${checks.engine} gave no verified verdict on the ${what} (${failed.outcome}: ${failed.error})`;
  console.error(`agent-custody gateway: ${why}, receipt ${receiptId}`);
  return checks.onFailure === "deny" ? why : undefined;
}
