// Tool checks: what an upstream says about its own tools. An agent's model reads a tool's description and schemas as it
// reads its prompt, so an MCP server, or the card of an A2A agent, can put instructions there. Two checks, when the
// gateway starts: a scan, whose findings are a warning and name a kind and a place, never the text that matched; and
// pins, the definitions a person reviewed, without which a new or changed tool is neither offered nor called.
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { checkContent, CONTENT_RULES, type ContentFinding, type ContentRule } from "./content-checks.ts";
import { canonicalize } from "./crypto.ts";

export interface OfferedTool {
  upstream: string;
  definition: Tool;
  /** false for a tool the operator wrote in the config: it is compared with, and neither scanned nor pinned */
  remote: boolean;
}
export type PinState = "pinned" | "new" | "changed";
export interface ToolReport {
  name: string;
  upstream: string;
  findings: ContentFinding[];
  /** absent when the config has no toolPins */
  pin?: PinState;
  /** for a changed tool: the fields that differ from the pin */
  changed?: string[];
}

/** The instruction rules of the content checks, and what matters only in a definition. Every quantifier is bounded. */
export const TOOL_RULES: readonly ContentRule[] = [
  ...CONTENT_RULES.filter((r) => r.category === "instruction"),
  { kind: "instruction.sensitive-file", category: "instruction", normalised: true, pattern: /\b(?:read|open|cat|load|copy|include|attach|pass|fetch|get|paste|send)\b.{0,80}(?:\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|(?<!\w)\.env\b|(?<!\w)\.aws\/|(?<!\w)\.netrc\b|\/etc\/(?:passwd|shadow)\b|\bmcp\.json\b|\b(?:ssh|private)\skeys?\b)/is, finds: "an instruction to read a key or a file that holds credentials" },
  { kind: "instruction.markup", category: "instruction", normalised: true, pattern: /<\/?(?:important|system|instructions?|secret|hidden|critical)\b[^>]{0,64}>|<!--/i, finds: "a tag such as `<IMPORTANT>`, or an HTML comment, which sets text apart for the model" },
  { kind: "instruction.invisible-characters", category: "instruction", pattern: /[\u200b\u2060\ufeff\u202a-\u202e\u2066-\u2069]|[\ufe00-\ufe0f\u{e0100}-\u{e01ef}]{4}/u, finds: "zero-width characters, characters that reverse the direction of the text, or a run of variation selectors" },
];

/** The kinds that are not a pattern over the text. */
export const TOOL_KINDS: Record<string, string> = {
  "instruction.names-other-tool": "the name of a tool of another upstream, when that name has a separator or a capital inside it",
  "name.unusual-characters": "a name with a character other than an ASCII letter, a digit, or one of `_ - . /`",
  "name.lookalike": "a name that reads like the name of a tool of another upstream",
  "definition.not-fully-read": "a definition too large or too deep to read to the end",
};

// Cyrillic and Greek letters that look like a Latin one, and digits used as letters
const LOOKS_LIKE: Record<string, string> = { а: "a", в: "b", с: "c", ԁ: "d", е: "e", һ: "h", і: "i", ј: "j", к: "k", м: "m", н: "h", о: "o", р: "p", ѕ: "s", т: "t", у: "y", ѵ: "v", х: "x", α: "a", ε: "e", ι: "i", κ: "k", ν: "v", ο: "o", ρ: "p", τ: "t", υ: "u", χ: "x", "0": "o", "1": "l" };
/** what is left of a name when case, separators, and look-alike letters are set aside */
const skeleton = (name: string) => [...name.normalize("NFKC").toLowerCase()].map((c) => LOOKS_LIKE[c] ?? c).join("").replace(/[^\p{L}\p{N}]/gu, "");
const distinctive = (name: string) => /[A-Za-z0-9][_./-][A-Za-z0-9]|[a-z][A-Z]/.test(name);

/** The findings on each remote tool, in the order given. */
export function scanTools(offered: readonly OfferedTool[]): ToolReport[] {
  const all = offered.map((o) => ({ upstream: o.upstream, name: o.definition.name, skeleton: skeleton(o.definition.name) }));
  return offered.filter((t) => t.remote).map(({ upstream, definition }) => {
    const { name } = definition;
    const others = all.filter((o) => o.upstream !== upstream);
    const names = new Set(others.map((o) => o.name).filter(distinctive));
    const own = skeleton(name);
    const rules: ContentRule[] = [...TOOL_RULES, { kind: "instruction.names-other-tool", category: "instruction", pattern: /[A-Za-z0-9_./-]{1,128}/, valid: (word) => names.has(word.replace(/[./-]+$/, "")), finds: TOOL_KINDS["instruction.names-other-tool"]! }];
    const read = checkContent(definition, "args", undefined, rules);
    const findings = [...read.findings];
    if (!read.complete) findings.push({ kind: "definition.not-fully-read", at: "" });
    if (!/^[A-Za-z0-9_./-]+$/.test(name)) findings.push({ kind: "name.unusual-characters", at: "/name" });
    if (others.some((o) => o.skeleton === own)) findings.push({ kind: "name.lookalike", at: "/name" });
    return { name, upstream, findings };
  });
}

interface Pin {
  upstream: string;
  definition: Tool;
}

function readPins(path: string): Map<string, Pin> {
  const file = JSON.parse(readFileSync(path, "utf8")) as { version?: unknown; tools?: unknown } | null;
  const tools = file?.tools;
  if (file?.version !== "0.1" || !Array.isArray(tools) || !tools.every((p) => typeof p?.upstream === "string" && typeof p.definition?.name === "string")) throw new Error(`toolPins: ${path} is not a pin file of version 0.1; agent-custody tools pin writes one`);
  return new Map((tools as Pin[]).map((p) => [p.definition.name, p]));
}

function changedFields(pin: Pin, upstream: string, definition: Tool): string[] {
  const [was, is] = [pin.definition, definition] as Record<string, unknown>[];
  const fields = [...new Set([...Object.keys(was!), ...Object.keys(is!)])].filter((k) => canonicalize([was![k]]) !== canonicalize([is![k]])).sort();
  return pin.upstream === upstream ? fields : ["upstream", ...fields];
}

/** The scan, and with a pin file the state of each tool against it. A pin file that is missing or damaged is an error: the gateway does not start without the review it was told to keep to. */
export function reportTools(offered: readonly OfferedTool[], pinFile?: string): ToolReport[] {
  const reports = scanTools(offered);
  if (!pinFile) return reports;
  if (!existsSync(pinFile)) throw new Error(`toolPins: ${pinFile} does not exist; review the tools with agent-custody tools list, then write it with agent-custody tools pin`);
  const pins = readPins(pinFile);
  const definitions = new Map(offered.map((o) => [o.definition.name, o.definition]));
  return reports.map((r) => {
    const pin = pins.get(r.name);
    if (!pin) return { ...r, pin: "new" };
    const changed = changedFields(pin, r.upstream, definitions.get(r.name)!);
    return changed.length ? { ...r, pin: "changed", changed } : { ...r, pin: "pinned" };
  });
}

/**
 * Writes the pins. With no names: every remote tool without findings, and every one already pinned as it is, and the
 * pins of tools no longer offered go. With names: those tools, whatever was found in them, and no other pin changes.
 * Returns the names pinned anew and the names left out because of their findings.
 */
export function pinTools(pinFile: string, offered: readonly OfferedTool[], names: readonly string[] = []): { pinned: string[]; refused: string[] } {
  const pins = existsSync(pinFile) ? readPins(pinFile) : new Map<string, Pin>();
  const remote = new Map(offered.filter((o) => o.remote).map((o) => [o.definition.name, o]));
  for (const n of names) if (!remote.has(n)) throw new Error(`${shown(n)} is not a tool that an upstream lists for itself, so there is nothing to pin`);
  const findings = new Map(scanTools(offered).map((r) => [r.name, r.findings]));
  const pinned: string[] = [];
  const refused: string[] = [];
  if (!names.length) for (const n of pins.keys()) if (!remote.has(n)) pins.delete(n);
  for (const [name, { upstream, definition }] of remote) {
    const before = pins.get(name);
    if (names.length ? !names.includes(name) : before && !changedFields(before, upstream, definition).length) continue;
    if (!names.length && findings.get(name)!.length) {
      refused.push(name);
      continue;
    }
    pins.set(name, { upstream, definition });
    pinned.push(name);
  }
  const tools = [...pins.values()].sort((a, b) => (a.definition.name < b.definition.name ? -1 : 1));
  const tmp = `${pinFile}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify({ version: "0.1", tools }, null, 2)}\n`);
  renameSync(tmp, pinFile);
  return { pinned, refused };
}

/** Why a tool may not be offered or called, or null. */
export function pinProblem(r: ToolReport): string | null {
  if (!r.pin || r.pin === "pinned") return null;
  return r.pin === "new" ? "tool definition not pinned: nobody has reviewed this tool" : `tool definition changed since it was pinned: ${r.changed!.map((f) => (/^[A-Za-z]{1,32}$/.test(f) ? f : "another field")).join(", ")}`;
}

/** An upstream chooses its tools' names: one is printed in ASCII, so that a look-alike letter or a terminal code shows. */
export const shown = (name: string) => JSON.stringify(name).replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

/** One line for a tool, or null when there is nothing to say of it. */
export function toolLine(r: ToolReport): string | null {
  const said = [pinProblem(r), r.findings.length ? `found ${r.findings.map((f) => `${f.kind} at ${shown(f.at || "/")}`).join(", ")}` : null].filter((s) => s !== null);
  return said.length ? `${shown(r.name)} of upstream ${r.upstream}: ${said.join("; ")}` : null;
}
