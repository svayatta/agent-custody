// Agents that delegate to agents. The A2A protocol is how one agent hands a task to another over HTTP: the remote
// agent publishes an agent card, the caller sends a message, and gets back a task with its status and artifacts.
// Here that delegation goes through the gateway, two ways.
//
// As an upstream, the remote agent is a set of tools: `<prefix>.send` delegates a task, `<prefix>.card` reads its card
// so a policy can decide on the agent it is actually talking to, and every other A2A method is a tool of its own
// (`<prefix>.get`, `<prefix>.cancel`, `<prefix>.push.set` and the rest of A2A_TOOLS below). Everything the gateway
// does for any upstream applies to each: scope, policy on facts it fetched itself, pre-commit for consequential
// calls, a receipt either way. A grant therefore lists what its holder may do to the remote agent.
//
// As a front door (`serveA2a`), the gateway speaks A2A itself. An A2A client such as Google ADK's RemoteA2aAgent is
// pointed at the gateway instead of at the remote agent; the gateway serves the agent card with its own address,
// turns every method into a call of that method's tool, and answers in A2A: a task that was allowed carries the
// receipt id in its metadata, a task the policy refused comes back rejected with the reason and the receipt id, and
// nothing reached the remote agent. A method that has no tool is not sent: the gateway's own credential for the
// remote agent travels with every request, so the list of what it sends is in this file. Both the 1.0 wire format
// (SendMessage, ROLE_USER) and the 0.3 one (message/send, kind) are understood; the remote agent's card says which
// it speaks.
//
// A streamed delegation is relayed once the remote agent has finished: the receipt records the task's final state,
// and the events the remote agent produced are then replayed to the caller in order.
import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { CallToolResult, Tool } from "@modelcontextprotocol/sdk/types.js";
import type { A2aUpstreamConfig } from "./config.ts";
import type { Envelope } from "./crypto.ts";
import { RECEIPT_META_KEY, type Gateway, type GatewayHost } from "./gateway.ts";
import { GRANT_HEADER, parseGrantHeader } from "./gateway-http.ts";
import { BodyRefused, MAX_BODY_DEPTH, MAX_CALL_VALUES, scanProblem } from "./request-body.ts";
import { originChecks, type OriginOptions } from "./request-origin.ts";
import { CREDENTIAL_WITHHELD, copiesOf, RestRequestRefused, withheldCopies, type RestUpstreamClient } from "./rest.ts";

export const A2A_CARD_PATH = "/.well-known/agent-card.json";
/** where cards lived before 0.3 */
export const A2A_LEGACY_CARD_PATH = "/.well-known/agent.json";
/** the key under which a task or message answered through the gateway names its receipt, in `metadata` */
export const A2A_RECEIPT_METADATA_KEY = "agent-custody/receipt";
/** on a `.send` result for a streamed delegation: the events the remote agent produced, in order */
export const A2A_STREAM_META_KEY = "agent-custody/a2a-stream";

/**
 * Every A2A method the gateway sends to a remote agent, by the tool that carries it: `v1` the 1.0 names, `v03` the
 * 0.3 names, the first of each the one a call sends when it names none. Nothing else is ever sent.
 */
export const A2A_TOOLS: Record<string, { v1: string[]; v03: string[]; does: string }> = {
  send: { v1: ["SendMessage", "SendStreamingMessage"], v03: ["message/send", "message/stream"], does: "delegate a task" },
  get: { v1: ["GetTask"], v03: ["tasks/get"], does: "read a task by `id`: its status, artifacts and history" },
  list: { v1: ["ListTasks"], v03: [], does: "list tasks" },
  cancel: { v1: ["CancelTask"], v03: ["tasks/cancel"], does: "cancel the task `id`" },
  subscribe: { v1: ["SubscribeToTask"], v03: ["tasks/resubscribe"], does: "follow the task `id` until its stream ends, and return its final state" },
  "push.set": { v1: ["CreateTaskPushNotificationConfig"], v03: ["tasks/pushNotificationConfig/set"], does: "tell the agent to send a task's updates to a URL" },
  "push.get": { v1: ["GetTaskPushNotificationConfig"], v03: ["tasks/pushNotificationConfig/get"], does: "read one of a task's push notification configs" },
  "push.list": { v1: ["ListTaskPushNotificationConfigs"], v03: ["tasks/pushNotificationConfig/list"], does: "list a task's push notification configs" },
  "push.delete": { v1: ["DeleteTaskPushNotificationConfig"], v03: ["tasks/pushNotificationConfig/delete"], does: "delete one of a task's push notification configs" },
  "card.extended": { v1: ["GetExtendedAgentCard"], v03: ["agent/getAuthenticatedExtendedCard"], does: "read the extended card the agent gives an authenticated caller" },
};
/** Every tool name an A2A upstream with this prefix can offer: the card, and one per entry above. */
export const a2aToolNames = (prefix: string): string[] => [`${prefix}.send`, `${prefix}.card`, ...Object.keys(A2A_TOOLS).filter((t) => t !== "send").map((t) => `${prefix}.${t}`)];
/** method name to the tool that carries it */
const TOOL_OF = new Map(Object.entries(A2A_TOOLS).flatMap(([tool, m]) => [...m.v1, ...m.v03].map((method) => [method, tool] as const)));
const LEGACY_METHODS = new Set(Object.values(A2A_TOOLS).flatMap((m) => m.v03));
/** answered as server-sent events */
const STREAM_METHODS = new Set(["SendStreamingMessage", "message/stream", "SubscribeToTask", "tasks/resubscribe"]);

export interface AgentInterface {
  url: string;
  protocolBinding?: string;
  protocolVersion?: string;
}
export interface AgentCard {
  name: string;
  description?: string;
  /** 0.3: the JSON-RPC endpoint */
  url?: string;
  protocolVersion?: string;
  /** 1.0: the endpoints, the first preferred */
  supportedInterfaces?: AgentInterface[];
  skills?: { id: string; name?: string; description?: string; tags?: string[] }[];
  capabilities?: Record<string, unknown>;
  signatures?: unknown[];
  [k: string]: unknown;
}

export interface ResolvedCard {
  card: AgentCard;
  cardUrl: string;
  /** the JSON-RPC endpoint the card names */
  endpoint: string;
  /** true for a 0.3 card and wire format */
  legacy: boolean;
}

export interface A2aOptions {
  fetch?: typeof fetch;
  env?: Record<string, string | undefined>;
}

function resolveHeaders(name: string, cfg: A2aUpstreamConfig, env: Record<string, string | undefined>): Record<string, string> {
  const headers: Record<string, string> = { ...(cfg.headers ?? {}) };
  for (const [header, variable] of Object.entries(cfg.headerEnv ?? {})) {
    const v = env[variable];
    if (!v) throw new Error(`upstream ${name}: environment variable ${variable} is not set`);
    headers[header] = v;
  }
  return headers;
}

/**
 * Fetches an agent card from a base URL or a card URL and works out the endpoint and wire format. The endpoint must
 * be on the origin of `url` or on one of `endpointOrigins`: the caller's headers, a credential among them, are sent
 * to it, and a card must not be able to name where they go.
 */
export async function fetchAgentCard(url: string, headers: Record<string, string>, f: typeof fetch, timeoutMs: number, endpointOrigins: string[] = []): Promise<ResolvedCard> {
  const u = new URL(url);
  const candidates = u.pathname.endsWith(".json") ? [u.toString()] : [new URL(A2A_CARD_PATH, u).toString(), new URL(A2A_LEGACY_CARD_PATH, u).toString()];
  let last = "";
  for (const cardUrl of candidates) {
    // the configured headers, a credential among them, go to the configured URL and to no Location
    const res = await f(cardUrl, { headers: { accept: "application/json", ...headers }, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
      await res.body?.cancel().catch(() => undefined);
      throw new Error(`agent card ${cardUrl}: the gateway follows no redirect; name the card's own URL`);
    }
    if (res.status === 404) {
      last = `${cardUrl}: 404`;
      continue;
    }
    if (!res.ok) throw new Error(`agent card ${cardUrl}: HTTP ${res.status}`);
    const card = (await res.json()) as AgentCard;
    if (!card || typeof card !== "object" || typeof card.name !== "string") throw new Error(`agent card ${cardUrl}: not an agent card`);
    const iface = card.supportedInterfaces?.find((i) => !i.protocolBinding || i.protocolBinding === "JSONRPC") ?? null;
    const endpoint = iface?.url ?? card.url;
    if (!endpoint) throw new Error(`agent card ${cardUrl}: no JSON-RPC endpoint (neither supportedInterfaces nor url)`);
    let origin: string;
    try {
      origin = new URL(endpoint).origin;
    } catch {
      throw new Error(`agent card ${cardUrl}: its endpoint ${JSON.stringify(endpoint)} is not a URL`);
    }
    if (origin !== u.origin && !endpointOrigins.some((o) => new URL(o).origin === origin)) throw new Error(`agent card ${cardUrl}: its endpoint ${endpoint} is on another origin than ${u.origin}; to accept it, name ${origin} in the upstream's endpointOrigins`);
    return { card, cardUrl, endpoint, legacy: !card.supportedInterfaces };
  }
  throw new Error(`no agent card at ${candidates.join(" or ")} (${last})`);
}

type Part = { text?: string; kind?: string; [k: string]: unknown };
type Message = { messageId?: string; role?: string; parts?: Part[]; taskId?: string; contextId?: string; metadata?: Record<string, unknown>; kind?: string; [k: string]: unknown };

/** The text parts of a message, joined; what a policy reads as `context.args.text`. */
export function textOf(message: Message | undefined): string {
  return (message?.parts ?? []).filter((p) => typeof p.text === "string").map((p) => p.text as string).join("\n");
}

/**
 * The arguments of a `<prefix>.send` call as the policy and the receipt get them. A full message is what the remote
 * agent receives, so `text`, `taskId` and `contextId` are read from it, and `otherParts` counts the parts with content
 * other than text. A call that gives one of them another value, or a message without parts, is a problem: the policy
 * would decide on what is not sent.
 */
export function sendArguments(args: Record<string, unknown>): { args: Record<string, unknown> } | { problem: string } {
  if (args.message === undefined) return { args };
  const message = args.message as Message | null;
  if (typeof message !== "object" || message === null || !Array.isArray(message.parts) || message.parts.some((p) => typeof p !== "object" || p === null)) return { problem: "message is not an A2A message with parts" };
  const other = message.parts.filter((p) => typeof p.text !== "string" || ["raw", "url", "data", "file"].some((k) => p[k] !== undefined)).length;
  const read: Record<string, unknown> = { text: textOf(message), taskId: message.taskId || undefined, contextId: message.contextId || undefined, otherParts: other || undefined };
  const out = { ...args };
  for (const [name, value] of Object.entries(read)) {
    if (args[name] !== undefined && args[name] !== value) return { problem: `${name} is not the ${name} of message, which is what the agent would receive` };
    if (value !== undefined) out[name] = value;
  }
  return { args: out };
}

function buildMessage(text: string, legacy: boolean, taskId?: string, contextId?: string): Message {
  const ids = { ...(taskId ? { taskId } : {}), ...(contextId ? { contextId } : {}) };
  return legacy
    ? { kind: "message", role: "user", messageId: randomUUID(), parts: [{ kind: "text", text }], ...ids }
    : { role: "ROLE_USER", messageId: randomUUID(), parts: [{ text }], ...ids };
}

/** Parses an SSE body into the JSON objects of its `data:` lines. */
export function parseSse(body: string): unknown[] {
  const out: unknown[] = [];
  for (const block of body.split(/\r?\n\r?\n/)) {
    const data = block
      .split(/\r?\n/)
      .filter((l) => l.startsWith("data:"))
      .map((l) => l.slice(5).trim())
      .join("\n");
    if (!data) continue;
    try {
      out.push(JSON.parse(data));
    } catch {
      // a line that is not JSON is not an event
    }
  }
  return out;
}

/** The final state of a streamed task: the first task snapshot, updated by every status and artifact event. */
export function finalOfStream(events: unknown[]): unknown {
  let task: Record<string, unknown> | null = null;
  let message: unknown = null;
  for (const raw of events) {
    const ev = (raw ?? {}) as Record<string, unknown>;
    // 1.0 wraps each event in a StreamResponse; 0.3 tags the object with `kind`
    const snapshot = (ev.task ?? (ev.kind === "task" ? ev : null)) as Record<string, unknown> | null;
    const status = (ev.statusUpdate ?? (ev.kind === "status-update" ? ev : null)) as Record<string, unknown> | null;
    const artifact = (ev.artifactUpdate ?? (ev.kind === "artifact-update" ? ev : null)) as Record<string, unknown> | null;
    const msg = ev.message ?? (ev.kind === "message" ? ev : null);
    if (snapshot) task = { ...snapshot };
    if (status && task) task = { ...task, status: status.status };
    if (artifact && task) {
      const artifacts: unknown[] = Array.isArray(task.artifacts) ? [...(task.artifacts as unknown[])] : [];
      artifacts.push(artifact.artifact);
      task = { ...task, artifacts };
    }
    if (msg) message = msg;
  }
  return task ?? message ?? events.at(-1) ?? null;
}

/** A remote agent as an upstream: `<prefix>.send` delegates a task to it, `<prefix>.card` reads its card, and each other A2A method is the tool A2A_TOOLS names. */
export function a2aUpstream(name: string, cfg: A2aUpstreamConfig, opts: A2aOptions = {}): RestUpstreamClient & { resolved(): Promise<ResolvedCard> } {
  const f = opts.fetch ?? fetch;
  const headers = resolveHeaders(name, cfg, opts.env ?? process.env);
  const sendTool = `${cfg.prefix}.send`;
  const cardTool = `${cfg.prefix}.card`;
  let resolved: Promise<ResolvedCard> | null = null;
  const card = () => (resolved ??= fetchAgentCard(cfg.url, headers, f, cfg.timeoutMs, cfg.endpointOrigins));
  const text = (v: unknown, isError = false): CallToolResult => ({ content: [{ type: "text", text: JSON.stringify(v) }], ...(isError ? { isError: true } : {}) });

  const call = async (params: { name: string; arguments?: Record<string, unknown> }, sentHeaders: Record<string, string>): Promise<CallToolResult> => {
    const r = await card();
    if (params.name === cardTool) {
      const fresh = await fetchAgentCard(r.cardUrl, sentHeaders, f, cfg.timeoutMs, cfg.endpointOrigins);
      return text(fresh.card);
    }
    const tool = params.name.startsWith(`${cfg.prefix}.`) ? params.name.slice(cfg.prefix.length + 1) : "";
    const methods = Object.hasOwn(A2A_TOOLS, tool) ? A2A_TOOLS[tool]! : null;
    if (!methods) throw new Error(`upstream ${name} has no tool "${params.name}"`);
    const { method: named, ...rest } = params.arguments ?? {};
    // A tool sends its own methods and no other: a call cannot turn a send into a cancel by naming one.
    const method = named === undefined ? (r.legacy ? methods.v03 : methods.v1)[0] : named;
    if (typeof method !== "string" || TOOL_OF.get(method) !== tool) return text({ code: -32601, message: method === undefined ? `the agent speaks A2A 0.3, which has no method for ${params.name}` : `${params.name} does not send the A2A method ${JSON.stringify(method)}` }, true);
    const stream = STREAM_METHODS.has(method);
    const sent = tool !== "send"
      ? rest
      : { message: (rest.message as Message | undefined) ?? buildMessage(typeof rest.text === "string" ? rest.text : "", r.legacy, rest.taskId as string | undefined, rest.contextId as string | undefined), ...(rest.configuration ? { configuration: rest.configuration } : {}), ...(rest.metadata ? { metadata: rest.metadata } : {}) };
    const rpc = { jsonrpc: "2.0", id: randomUUID(), method, params: sent };
    const res = await f(r.endpoint, {
      method: "POST",
      headers: { "content-type": "application/json", accept: stream ? "text/event-stream" : "application/json", ...(r.legacy ? {} : { "a2a-version": "1.0" }), ...sentHeaders },
      body: JSON.stringify(rpc),
      redirect: "manual",
      signal: AbortSignal.timeout(cfg.timeoutMs),
    });
    const body = await res.text();
    // a token is cut out before the body is cut short, or the part of it before the cut would stay
    const sentToken = /^Bearer (.+)$/.exec(sentHeaders.authorization ?? "")?.[1];
    const shortened = () => (sentToken ? body.replace(copiesOf(sentToken), CREDENTIAL_WITHHELD) : body).slice(0, 2000);
    if (!res.ok) return text({ code: -32000, message: `HTTP ${res.status} from ${r.endpoint}`, data: shortened() }, true);
    if (stream) {
      const envelopes = parseSse(body) as { result?: unknown; error?: unknown }[];
      const failed = envelopes.find((e) => e.error);
      if (failed) return text(failed.error, true);
      const events = envelopes.map((e) => e.result).filter((e) => e !== undefined);
      return { ...text(finalOfStream(events)), _meta: { [A2A_STREAM_META_KEY]: events } };
    }
    let parsed: { result?: unknown; error?: unknown };
    try {
      parsed = JSON.parse(body) as { result?: unknown; error?: unknown };
    } catch {
      return text({ code: -32700, message: "the agent did not answer with JSON", data: shortened() }, true);
    }
    if (parsed.error) return text(parsed.error, true);
    return text(parsed.result ?? null);
  };

  return {
    resolved: card,
    async listTools() {
      const { card: c, legacy } = await card();
      const skills = (c.skills ?? []).map((s) => `${s.id}${s.description ? `: ${s.description}` : ""}`).join("; ");
      const tools: Tool[] = [
        {
          name: sendTool,
          description: `Delegate a task to the agent "${c.name}"${c.description ? `: ${c.description}` : ""}${skills ? `. Skills: ${skills}` : ""}. Send text for a plain task, or message for a full A2A message; one of the two is needed. Returns the agent's task or message as JSON text. A JSON-RPC error from the agent comes back as an error result.`,
          inputSchema: {
            type: "object",
            properties: {
              text: { type: "string", description: "the task, as text" },
              message: { type: "object", description: "a full A2A message, forwarded as is; text, taskId and contextId are read from it, and a call that gives another value is refused" },
              taskId: { type: "string", description: "the id of an earlier task to continue; used with text only, because a full message carries its own" },
              contextId: { type: "string", description: "the id of the conversation context to continue; used with text only" },
              configuration: { type: "object", description: "the A2A send configuration, forwarded as is" },
              metadata: { type: "object", description: "A2A metadata for the request, forwarded as is" },
            },
          },
        },
        { name: cardTool, description: `The agent card of "${c.name}", fetched afresh from the agent by the gateway: its name, description, skills, and the interfaces it serves. Call it to see what the agent can do before you delegate with ${sendTool}. A gateway config can also name it as a fact, so that a policy can read the card.`, inputSchema: { type: "object", properties: {} } },
      ];
      // the other methods of the version the agent speaks, one tool each
      for (const [tool, m] of Object.entries(A2A_TOOLS)) {
        const method = (legacy ? m.v03 : m.v1)[0];
        if (tool === "send" || !method) continue;
        tools.push({ name: `${cfg.prefix}.${tool}`, description: `With the agent "${c.name}": ${m.does}. The A2A method ${method}; the arguments are its params, forwarded as they are. Returns the agent's answer as JSON text.`, inputSchema: { type: "object" } });
      }
      return { tools };
    },
    async callTool(params, credential): Promise<CallToolResult> {
      // The caller's own credential, or nothing sent: never the gateway's credentials in its place.
      if (!cfg.credential) return call(params, headers);
      if (!credential) throw new RestRequestRefused(`upstream ${name} takes the caller's own credential, and this call has none`);
      let bearer: string;
      try {
        bearer = await credential();
      } catch (e) {
        throw new RestRequestRefused(e instanceof Error ? e.message : String(e));
      }
      try {
        return withheldCopies(await call(params, { ...headers, authorization: `Bearer ${bearer}` }), bearer);
      } catch (e) {
        throw e instanceof Error ? new Error(e.message.replace(copiesOf(bearer), CREDENTIAL_WITHHELD)) : e;
      }
    },
    async close() {},
  };
}

export interface A2aServerOptions extends OriginOptions {
  port: number;
  host?: string;
  /** the grant every request without a grant header runs under; without it, a grant header is required */
  grant?: Envelope;
  log?: (message: string) => void;
}

export interface RunningA2aServer {
  /** the base URL: the card is at /.well-known/agent-card.json, JSON-RPC at / */
  url: string;
  close(): Promise<void>;
}

/** the most bytes of a request body that are read: a message can carry a file */
const MAX_A2A_BODY_BYTES = 16_777_216;

/** Reads the body of an A2A request as JSON, bounded in bytes while it is read, and in values and depth before it is parsed. */
async function readA2aBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const tooLong = () => new BodyRefused(413, "body larger than 16 MB");
  if (Number(req.headers["content-length"]) > MAX_A2A_BODY_BYTES) throw tooLong();
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    if ((size += chunk.length) > MAX_A2A_BODY_BYTES) throw tooLong();
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  const problem = scanProblem(text);
  if (problem) throw new BodyRefused(413, problem === "values" ? `body holds more than ${MAX_CALL_VALUES} values` : `body nests deeper than ${MAX_BODY_DEPTH} levels`);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new BodyRefused(400, "parse error");
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) throw new BodyRefused(400, "the body is not a JSON object");
  return body as Record<string, unknown>;
}

const sendBody = (res: ServerResponse, status: number, type: string, body: string) => {
  res.writeHead(status, { "content-type": type, "cache-control": "no-store" });
  res.end(body);
};

/** Receipt id and reason out of a result the gateway refused: "Denied by policy: ... (receipt <id>)". */
function refusalOf(result: CallToolResult): { kind: "rejected" | "failed"; reason: string } | null {
  if (!result.isError) return null;
  const first = result.content.find((c) => c.type === "text");
  const t = first && first.type === "text" ? first.text : "";
  const m = /^(Denied by policy|Not executed|Upstream error): (.*) \(receipt [0-9a-f-]+\)$/s.exec(t);
  if (!m) return null;
  return { kind: m[1] === "Upstream error" ? "failed" : "rejected", reason: m[2]! };
}

function refusedTask(legacy: boolean, message: Message, kind: "rejected" | "failed", reason: string, receiptId: string): Record<string, unknown> {
  const id = message.taskId ?? randomUUID();
  const contextId = message.contextId ?? randomUUID();
  const timestamp = new Date().toISOString();
  const metadata = { [A2A_RECEIPT_METADATA_KEY]: receiptId };
  const text = `agent-custody: ${reason} (receipt ${receiptId})`;
  return legacy
    ? { kind: "task", id, contextId, status: { state: kind, message: { kind: "message", role: "agent", messageId: randomUUID(), parts: [{ kind: "text", text }] }, timestamp }, metadata }
    : { id, contextId, status: { state: kind === "rejected" ? "TASK_STATE_REJECTED" : "TASK_STATE_FAILED", message: { role: "ROLE_AGENT", messageId: randomUUID(), parts: [{ text }] }, timestamp }, metadata };
}

/** Names the receipt on whatever object the remote agent answered with, if it is a task, message or event. */
function withReceipt(value: unknown, receiptId: string): unknown {
  if (!value || typeof value !== "object" || Array.isArray(value)) return value;
  const v = { ...(value as Record<string, unknown>) };
  const mark = (o: unknown) => (o && typeof o === "object" ? { ...(o as Record<string, unknown>), metadata: { ...((o as Record<string, unknown>).metadata as Record<string, unknown> | undefined), [A2A_RECEIPT_METADATA_KEY]: receiptId } } : o);
  // 1.0 stream events wrap the object; a plain task, message or 0.3 event is the object itself
  for (const k of ["task", "message", "statusUpdate", "artifactUpdate"]) if (k in v) v[k] = mark(v[k]);
  if ("status" in v || "parts" in v || "kind" in v) return mark(v);
  return v;
}

/**
 * Serves the gateway as an A2A agent in front of the A2A upstream `cfg` describes. Point an A2A client at the
 * returned URL: the card is served there with the gateway's own address, and every method becomes a call of its
 * tool (`<prefix>.send`, `<prefix>.cancel`, ...) under the grant, the default one or the one in the request's grant
 * header. A method without a tool is refused and not sent.
 */
export async function serveA2a(host: GatewayHost, cfg: A2aUpstreamConfig, opts: A2aServerOptions): Promise<RunningA2aServer> {
  if (cfg.credential) throw new Error("gateway --a2a opens sessions under grants only, and this upstream takes the caller's own credential; serve it with gateway --http");
  const bind = opts.host ?? "127.0.0.1";
  const log = opts.log ?? ((m) => console.error(m));
  const f = fetch;
  const headers = resolveHeaders("a2a", cfg, process.env);
  const upstream = await fetchAgentCard(cfg.url, headers, f, cfg.timeoutMs, cfg.endpointOrigins);
  const sessions = new Map<string, Gateway>();
  const { originRefusal, hostRefusal, listening } = originChecks(opts);
  let self = "";

  const session = (req: IncomingMessage): Gateway => {
    const raw = (typeof req.headers[GRANT_HEADER] === "string" && req.headers[GRANT_HEADER]) || (req.headers.authorization?.startsWith("Bearer ") ? req.headers.authorization : "");
    const key = raw || "default";
    const existing = sessions.get(key);
    if (existing) return existing;
    const envelope = raw ? parseGrantHeader(req) : opts.grant;
    if (!envelope) throw new Error(raw ? "the grant header is not a delegation envelope" : `a grant is required: send the delegation envelope as base64url in Authorization: Bearer or ${GRANT_HEADER}`);
    const gw = host.open(envelope);
    sessions.set(key, gw);
    log(`agent-custody gateway (a2a): session for agent=${gw.agentId} principal=${gw.delegation.principal}`);
    return gw;
  };

  /** A card of the remote agent as this server hands it out: the endpoint is the gateway. */
  const ownCard = (card: AgentCard): AgentCard => {
    const out: AgentCard = { ...card };
    if (card.supportedInterfaces) {
      const first = card.supportedInterfaces.find((i) => !i.protocolBinding || i.protocolBinding === "JSONRPC") ?? card.supportedInterfaces[0]!;
      out.supportedInterfaces = [{ ...first, url: self, protocolBinding: "JSONRPC" }];
    }
    if (card.url) out.url = self;
    // the card has been changed, so its signatures no longer apply
    delete out.signatures;
    return out;
  };
  const servedCard = async (): Promise<AgentCard> => ownCard((await fetchAgentCard(upstream.cardUrl, headers, f, cfg.timeoutMs, cfg.endpointOrigins)).card);

  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const url = new URL(req.url ?? "/", self);
    if (req.method === "GET" && url.pathname === "/health") return sendBody(res, 200, "application/json", JSON.stringify({ ok: true, agent: upstream.card.name, keyid: host.keyid }));
    // the card is public, so its Origin is not checked; its Host is, against DNS rebinding
    const refused = (req.method === "POST" ? originRefusal(req.headers.origin) : null) ?? hostRefusal(req.headers.host);
    if (refused) return sendBody(res, 403, "application/json", JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32000, message: refused } }));
    if (req.method === "GET" && (url.pathname === A2A_CARD_PATH || url.pathname === A2A_LEGACY_CARD_PATH)) return sendBody(res, 200, "application/json", JSON.stringify(await servedCard()));
    if (req.method !== "POST") return sendBody(res, 405, "application/json", JSON.stringify({ error: "POST JSON-RPC here; the agent card is at /.well-known/agent-card.json" }));
    // the HTTP+JSON binding of 1.0 puts the request directly in the body
    const restSend = url.pathname === "/message:send" ? "SendMessage" : url.pathname === "/message:stream" ? "SendStreamingMessage" : null;
    const early = (status: number, code: number, message: string) => sendBody(res, status, "application/json", JSON.stringify(restSend ? { error: message } : { jsonrpc: "2.0", id: null, error: { code, message } }));
    // a page can send any other type, or none, to another site without asking first; the A2A types are JSON
    if (!/^application\/([\w.-]+\+)?json\s*(;|$)/i.test(req.headers["content-type"] ?? "")) return early(415, -32600, "send the request as application/json");
    // the grant first: a caller that has none, or whose is refused, is not read
    let gw: Gateway;
    try {
      gw = session(req);
    } catch (e) {
      return early(403, -32000, e instanceof Error ? e.message : String(e));
    }
    let parsed: Record<string, unknown>;
    try {
      parsed = await readA2aBody(req);
    } catch (e) {
      if (!(e instanceof BodyRefused)) throw e;
      return early(e.status, e.status === 400 ? -32700 : -32600, e.message);
    }
    const method = restSend ?? (typeof parsed.method === "string" ? parsed.method : "");
    const id = restSend ? null : (parsed.id as string | number | null | undefined) ?? null;
    const rpcError = (status: number, code: number, message: string, receipt?: string) => sendBody(res, status, "application/json", JSON.stringify(restSend ? { error: message } : { jsonrpc: "2.0", id, error: { code, message, ...(receipt ? { data: { receipt } } : {}) } }));
    // Only a method with a tool goes on: what is sent to the remote agent carries the gateway's own credential.
    const tool = TOOL_OF.get(method);
    if (!tool) {
      log(`agent-custody gateway (a2a): refused the method ${JSON.stringify(method.slice(0, 80))} from agent=${gw.agentId}: the gateway does not send it`);
      return rpcError(200, -32601, `the gateway does not send the A2A method ${JSON.stringify(method.slice(0, 80))}`);
    }
    const given = restSend ? parsed : parsed.params ?? {};
    if (typeof given !== "object" || given === null || Array.isArray(given)) return rpcError(200, -32602, "params must be an object");
    const params = given as Record<string, unknown>;

    const legacy = LEGACY_METHODS.has(method);
    const stream = STREAM_METHODS.has(method);
    const message = (params.message ?? {}) as Message;
    // A send keeps the argument shape a policy reads (`context.args.text`); any other method's arguments are its params.
    const args: Record<string, unknown> = tool === "send"
      ? { text: textOf(message), message, method, ...(message.taskId ? { taskId: message.taskId } : {}), ...(message.contextId ? { contextId: message.contextId } : {}), ...(params.configuration ? { configuration: params.configuration } : {}), ...(params.metadata ? { metadata: params.metadata } : {}) }
      : { ...params, method };
    const result = await gw.handleCall({ name: `${cfg.prefix}.${tool}`, arguments: args });
    const receiptId = String(result._meta?.[RECEIPT_META_KEY] ?? "");
    const refusal = refusalOf(result);
    // A refused send is answered as a rejected task, which an A2A client shows; any other refused method as an error.
    if (refusal && tool !== "send") return rpcError(refusal.kind === "rejected" ? 403 : 502, -32000, `agent-custody: ${refusal.reason} (receipt ${receiptId})`, receiptId);
    const first = result.content.find((c) => c.type === "text");
    let answered: unknown = refusal ? null : first && first.type === "text" ? JSON.parse(first.text) : null;
    // the extended card names the remote agent's address, as the public one does
    if (tool === "card.extended" && !result.isError && answered && typeof answered === "object") answered = ownCard(answered as AgentCard);

    const wrap = (v: unknown) => (restSend ? v : { jsonrpc: "2.0", id, result: v });
    if (stream) {
      const events: unknown[] = refusal
        ? [legacy ? refusedTask(true, message, refusal.kind, refusal.reason, receiptId) : { task: refusedTask(false, message, refusal.kind, refusal.reason, receiptId) }]
        : result.isError
          ? []
          : ((result._meta?.[A2A_STREAM_META_KEY] as unknown[] | undefined) ?? [legacy ? answered : { task: answered }]);
      if (!refusal && result.isError) return sendBody(res, 200, "application/json", JSON.stringify(restSend ? { error: { ...(answered as object), data: { receipt: receiptId } } } : { jsonrpc: "2.0", id, error: { ...(answered as object), data: { receipt: receiptId } } }));
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", connection: "keep-alive" });
      for (const ev of events) res.write(`data: ${JSON.stringify(wrap(withReceipt(ev, receiptId)))}\n\n`);
      return void res.end();
    }
    if (refusal) return sendBody(res, 200, "application/json", JSON.stringify(wrap(refusedTask(legacy, message, refusal.kind, refusal.reason, receiptId))));
    if (result.isError) return sendBody(res, 200, "application/json", JSON.stringify(restSend ? { error: { ...(answered as object), data: { receipt: receiptId } } } : { jsonrpc: "2.0", id, error: { ...(answered as object), data: { receipt: receiptId } } }));
    return sendBody(res, 200, "application/json", JSON.stringify(wrap(withReceipt(answered, receiptId))));
  };

  const server: HttpServer = createServer((req, res) => {
    handler(req, res).catch((e) => {
      log(`agent-custody gateway (a2a): ${e instanceof Error ? e.message : String(e)}`);
      if (!res.headersSent) sendBody(res, 500, "application/json", JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32603, message: "internal error" } }));
      else res.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(opts.port, bind, resolve));
  const { address, port } = server.address() as AddressInfo;
  listening(address, port);
  self = `http://${bind}:${port}`;
  return {
    url: self,
    async close() {
      for (const gw of sessions.values()) await gw.close();
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
