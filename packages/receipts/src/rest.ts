// The REST connector: an upstream that is not an MCP server but a plain HTTP API, described in the gateway config as
// a list of tools. The agent calls the tool through the gateway; the gateway builds the request, sends it with the
// credentials the agent never sees, and returns the response as a tool result. Everything the gateway does for an
// MCP upstream applies unchanged: scope, policy on facts it fetched itself, pre-commit for consequential tools, and a
// receipt per call. This is how an agent's direct HTTP calls come under custody: they become tool calls.
import type { CallToolResult, Tool } from "@modelcontextprotocol/sdk/types.js";
import type { RestToolConfig, RestUpstreamConfig } from "./config.ts";
import { OPERATION_META_KEY } from "./operations.ts";

/** The part of an MCP client the gateway uses, so a REST connector can stand where an MCP upstream stands. */
export interface UpstreamClient {
  listTools(): Promise<{ tools: Tool[] }>;
  callTool(params: { name: string; arguments?: Record<string, unknown>; _meta?: Record<string, unknown> }): Promise<unknown>;
  close(): Promise<void>;
}

/**
 * A REST API as an upstream. With `credential` in its config, a call is sent only with the bearer token that the
 * `credential` argument gives it, the caller's own; without that argument, or when it throws, nothing is sent.
 */
export interface RestUpstreamClient extends UpstreamClient {
  callTool(params: { name: string; arguments?: Record<string, unknown>; _meta?: Record<string, unknown> }, credential?: () => Promise<string>): Promise<CallToolResult>;
}

/** what an answer that repeats the caller's exchanged token holds in its place */
export const CREDENTIAL_WITHHELD = "[credential withheld]";

/** `+`, `/` and `=` as an answer may write them back: as they are, escaped in JSON, percent-encoded, or as HTML entities. */
const SPELLINGS: Record<string, string> = {
  "+": String.raw`\+|\\u002[bB]|%2[bB]|&#0*43;|&#[xX]0*2[bB];|&plus;`,
  "/": String.raw`/|\\/|\\u002[fF]|%2[fF]|&#0*47;|&#[xX]0*2[fF];|&sol;`,
  "=": String.raw`=|\\u003[dD]|%3[dD]|&#0*61;|&#[xX]0*3[dD];|&equals;`,
};
/** Every copy of a bearer token in an answer: each `+`, `/` and `=` in any of its spellings, every other character as it is. */
export const copiesOf = (token: string) => new RegExp([...token].map((c) => (SPELLINGS[c] ? `(?:${SPELLINGS[c]})` : c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).join(""), "g");

/** `value` with every copy of `token` in any string, key or value, at any depth, replaced with CREDENTIAL_WITHHELD */
export function withheldCopies<T>(value: T, token: string): T {
  const copies = copiesOf(token);
  const walk = (v: unknown): unknown => {
    if (typeof v === "string") return v.replace(copies, CREDENTIAL_WITHHELD);
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, item]) => [k.replace(copies, CREDENTIAL_WITHHELD), walk(item)]));
    return v;
  };
  return walk(value) as T;
}

export interface RestOptions {
  fetch?: typeof fetch;
  /** the environment the header secrets are read from; default process.env */
  env?: Record<string, string | undefined>;
}

const PARAM = /\{([A-Za-z0-9_]+)\}/g;

/** A request that `buildRequest` refuses. Nothing is sent, so a caller can close the call as not sent. */
export class RestRequestRefused extends Error {}

const DECODE_PASSES = 4;
const utf8 = new TextDecoder("utf-8", { fatal: true });
/**
 * True when a value may fill a path parameter. The value is read as an upstream may read it: as NFKC text,
 * percent-decoded until it does not change (a `%` that is no escape is plain text). Before and after each decode,
 * that text holds no `/`, no `\`, no `;`, and no character of Unicode category C (control, format, surrogate, private
 * use, unassigned), because a server may drop such a character from an escape. Without its white space the text is
 * not empty, `.`, or `..`. A value with an escape that is not UTF-8, or a value that still changes after
 * `DECODE_PASSES` passes, is refused.
 */
function fillsOneSegment(value: string): boolean {
  let text = value.normalize("NFKC");
  try {
    for (let pass = 0; ; pass++) {
      if (/[\p{C};/\\]/u.test(text)) return false;
      const next = text.replace(/(?:%[0-9a-f]{2})+/gi, (run) => utf8.decode(Buffer.from(run.replaceAll("%", ""), "hex"))).normalize("NFKC");
      if (next === text) break;
      if (pass === DECODE_PASSES) return false;
      text = next;
    }
  } catch {
    return false;
  }
  return !["", ".", ".."].includes(text.replace(/\p{Z}/gu, ""));
}

/**
 * Form-encodes an object, nesting as `a[b]=` and `a[0]=`; null and undefined are left out. A name that holds a bracket
 * throws `RestRequestRefused`: it would be read as a nested value that the policy saw under another name, or not at all.
 */
export function formEncode(value: Record<string, unknown>): string {
  const pairs: [string, string][] = [];
  const walk = (key: string, v: unknown): void => {
    if (v === null || v === undefined) return;
    if (Array.isArray(v)) return v.forEach((item, i) => walk(`${key}[${i}]`, item));
    if (typeof v === "object") return Object.entries(v as Record<string, unknown>).forEach(([k, item]) => walk(`${key}[${plain(k)}]`, item));
    pairs.push([key, String(v)]);
  };
  const plain = (name: string) => {
    if (/[[\]]/.test(name)) throw new RestRequestRefused(`the argument name ${JSON.stringify(name.slice(0, 80))} holds a bracket, which a form body reads as nesting`);
    return name;
  };
  for (const [k, v] of Object.entries(value)) walk(plain(k), v);
  return new URLSearchParams(pairs).toString();
}

/**
 * Builds the request for one tool call: path parameters substituted, the rest of the arguments as query or body.
 * An argument fills its parameter and nothing else: the request has the origin of the base URL, the segment count of
 * the template, the template's literal segments, and no empty parameter segment, or the call throws
 * `RestRequestRefused` and nothing is sent. A query value that the template sets stays, unless `query` lists its name.
 */
export function buildRequest(base: string, tool: RestToolConfig, args: Record<string, unknown>): { url: URL; method: string; body: string | null } {
  const rest = { ...args };
  const query = tool.path.indexOf("?");
  const leaves = () => new RestRequestRefused(`tool ${tool.name}: the request leaves the route ${tool.method} ${tool.path}`);
  const fill = (value: (name: string, inPath: boolean) => string) => {
    const path = tool.path.replace(PARAM, (_, name: string, at: number) => value(name, query < 0 || at < query)).replace(/^\//, "");
    try {
      return new URL(path, base.endsWith("/") ? base : `${base}/`);
    } catch {
      throw leaves();
    }
  };
  const url = fill((name, inPath) => {
    if (!(name in rest) || rest[name] === undefined) throw new RestRequestRefused(`tool ${tool.name}: path needs argument "${name}", which is missing`);
    const v = typeof rest[name] === "string" ? (rest[name] as string) : JSON.stringify(rest[name]);
    delete rest[name];
    if (inPath && !fillsOneSegment(v)) throw new RestRequestRefused(`tool ${tool.name}: argument "${name}" cannot fill a path parameter: it is empty, a dot segment, or it holds a path separator, a control character, or an escape that is not UTF-8`);
    try {
      return encodeURIComponent(v);
    } catch {
      throw new RestRequestRefused(`tool ${tool.name}: argument "${name}" is not well-formed text`);
    }
  });
  // The template's route, filled two times with different plain tokens: a segment that is the same in both is literal,
  // and any other segment holds a parameter.
  const [got, want, other] = [url, fill(() => "0"), fill(() => "1")].map((u) => u.pathname.split("/")) as [string[], string[], string[]];
  if (url.origin !== new URL(base).origin || got.length !== want.length || want.some((segment, i) => (segment === other[i] ? segment !== got[i] : got[i] === ""))) throw leaves();
  const method = tool.method;
  const queryNames = tool.query ?? (method === "GET" || method === "DELETE" ? Object.keys(rest) : []);
  for (const name of queryNames) {
    if (rest[name] === undefined) continue;
    if (!tool.query && url.searchParams.has(name)) throw new RestRequestRefused(`tool ${tool.name}: argument "${name.slice(0, 80)}" would replace a query value that the tool's path sets`);
    url.searchParams.set(name, typeof rest[name] === "string" ? (rest[name] as string) : JSON.stringify(rest[name]));
    delete rest[name];
  }
  const body = method === "GET" || method === "DELETE" || tool.body === "none" ? null : tool.body === "form" ? formEncode(rest) : JSON.stringify(rest);
  return { url, method, body };
}

/** A REST API as an upstream. Tools are what the config declares; credentials come from the environment at startup, or for each caller by exchange or from the vault, never from the agent. */
export function restUpstream(name: string, cfg: RestUpstreamConfig, opts: RestOptions = {}): RestUpstreamClient {
  const f = opts.fetch ?? fetch;
  const env = opts.env ?? process.env;
  const headers: Record<string, string> = { ...(cfg.headers ?? {}) };
  for (const [header, variable] of Object.entries(cfg.headerEnv ?? {})) {
    const v = env[variable];
    if (!v) throw new Error(`upstream ${name}: environment variable ${variable} is not set`);
    headers[header] = v;
  }
  const tools = new Map(cfg.tools.map((t) => [t.name, t]));
  return {
    async listTools() {
      return { tools: cfg.tools.map((t) => ({ name: t.name, description: t.description ?? `${t.method} ${t.path}`, inputSchema: t.inputSchema as Tool["inputSchema"] })) };
    },
    async callTool(params, credential): Promise<CallToolResult> {
      const tool = tools.get(params.name);
      if (!tool) throw new Error(`upstream ${name} has no tool "${params.name}"`);
      const { url, method, body } = buildRequest(cfg.baseUrl, tool, params.arguments ?? {});
      const requestHeaders = new Headers({ accept: "application/json", ...(body !== null ? { "content-type": tool.body === "form" ? "application/x-www-form-urlencoded" : "application/json" } : {}), ...headers });
      if (tool.idempotencyHeader) {
        const operation = params._meta?.[OPERATION_META_KEY];
        if (!operation || typeof operation !== "object" || !Object.hasOwn(operation, "id") || !Object.hasOwn(operation, "idempotencyKey")) throw new Error(`tool ${tool.name}: durable operation metadata is required`);
        const { id, idempotencyKey } = operation as { id?: unknown; idempotencyKey?: unknown };
        if (typeof id !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id) || typeof idempotencyKey !== "string" || !/^[0-9a-f]{64}$/.test(idempotencyKey)) throw new Error(`tool ${tool.name}: malformed durable operation metadata`);
        // Set after static/environment headers, case-insensitively, so a configured header cannot replace
        // the durable key. The metadata itself never enters the provider's body or query arguments.
        requestHeaders.set(tool.idempotencyHeader, idempotencyKey);
      }
      // The caller's own credential, or nothing sent: never the gateway's credentials in its place.
      let bearer: string | undefined;
      if (cfg.credential) {
        if (!credential) throw new RestRequestRefused(cfg.credential.vault ? `upstream ${name} takes the caller's own credential from the vault, and this call has none` : `upstream ${name} takes a credential exchanged for the caller's access token, and this call has no access token to exchange`);
        try {
          bearer = await credential();
        } catch (e) {
          throw new RestRequestRefused(e instanceof Error ? e.message : String(e));
        }
        requestHeaders.set("authorization", `Bearer ${bearer}`);
      }
      // a caller's token goes to the configured URL and to no Location
      const res = await f(url, { method, headers: requestHeaders, ...(body !== null ? { body } : {}), ...(bearer ? { redirect: "manual" as const } : {}), signal: AbortSignal.timeout(cfg.timeoutMs) });
      const answer = await res.text();
      const text = bearer ? answer.replace(copiesOf(bearer), CREDENTIAL_WITHHELD) : answer;
      // The result is what the API returned, as text. JSON stays JSON so policy facts and consumers can read it.
      return { content: [{ type: "text", text: text.length ? text : JSON.stringify({ status: res.status }) }], ...(res.ok ? {} : { isError: true }) };
    },
    async close() {},
  };
}
