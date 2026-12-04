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

export interface RestOptions {
  fetch?: typeof fetch;
  /** the environment the header secrets are read from; default process.env */
  env?: Record<string, string | undefined>;
}

const PARAM = /\{([A-Za-z0-9_]+)\}/g;
/** A value that is a dot segment in any spelling, or empty: it would name another route, not a place in this one. */
const NO_SEGMENT = /^(\.|%2e){0,2}$/i;

/** Form-encodes an object, nesting as `a[b]=` and `a[0]=`; null and undefined are left out. */
export function formEncode(value: Record<string, unknown>): string {
  const pairs: [string, string][] = [];
  const walk = (key: string, v: unknown): void => {
    if (v === null || v === undefined) return;
    if (Array.isArray(v)) return v.forEach((item, i) => walk(`${key}[${i}]`, item));
    if (typeof v === "object") return Object.entries(v as Record<string, unknown>).forEach(([k, item]) => walk(`${key}[${k}]`, item));
    pairs.push([key, String(v)]);
  };
  for (const [k, v] of Object.entries(value)) walk(k, v);
  return new URLSearchParams(pairs).toString();
}

/**
 * Builds the request for one tool call: path parameters substituted, the rest of the arguments as query or body.
 * An argument fills its parameter and nothing else: the request has the origin of the base URL, the segment count of
 * the template, and the template's literal segments, or the call throws and nothing is sent.
 */
export function buildRequest(base: string, tool: RestToolConfig, args: Record<string, unknown>): { url: URL; method: string; body: string | null } {
  const rest = { ...args };
  const fill = (value: (name: string) => string) => new URL(tool.path.replace(PARAM, (_, name: string) => value(name)).replace(/^\//, ""), base.endsWith("/") ? base : `${base}/`);
  const url = fill((name) => {
    if (!(name in rest) || rest[name] === undefined) throw new Error(`tool ${tool.name}: path needs argument "${name}", which is missing`);
    const v = typeof rest[name] === "string" ? (rest[name] as string) : JSON.stringify(rest[name]);
    delete rest[name];
    if (NO_SEGMENT.test(v)) throw new Error(`tool ${tool.name}: argument "${name}" cannot fill a path parameter: it is empty or a dot segment`);
    return encodeURIComponent(v);
  });
  // The template's route, filled two times with different plain tokens: a segment that is the same in both is literal.
  const route = fill(() => "0");
  const [got, want, other] = [url, route, fill(() => "1")].map((u) => u.pathname.split("/")) as [string[], string[], string[]];
  if (url.origin !== route.origin || got.length !== want.length || want.some((segment, i) => segment === other[i] && segment !== got[i])) throw new Error(`tool ${tool.name}: the request leaves the route ${tool.method} ${tool.path}`);
  const method = tool.method;
  const queryNames = tool.query ?? (method === "GET" || method === "DELETE" ? Object.keys(rest) : []);
  for (const name of queryNames) {
    if (rest[name] === undefined) continue;
    url.searchParams.set(name, typeof rest[name] === "string" ? (rest[name] as string) : JSON.stringify(rest[name]));
    delete rest[name];
  }
  const body = method === "GET" || method === "DELETE" || tool.body === "none" ? null : tool.body === "form" ? formEncode(rest) : JSON.stringify(rest);
  return { url, method, body };
}

/** A REST API as an upstream. Tools are what the config declares; credentials come from the environment at startup, never from the agent. */
export function restUpstream(name: string, cfg: RestUpstreamConfig, opts: RestOptions = {}): UpstreamClient {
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
    async callTool(params): Promise<CallToolResult> {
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
      const res = await f(url, { method, headers: requestHeaders, ...(body !== null ? { body } : {}), signal: AbortSignal.timeout(cfg.timeoutMs) });
      const text = await res.text();
      // The result is what the API returned, as text. JSON stays JSON so policy facts and consumers can read it.
      return { content: [{ type: "text", text: text.length ? text : JSON.stringify({ status: res.status }) }], ...(res.ok ? {} : { isError: true }) };
    },
    async close() {},
  };
}
