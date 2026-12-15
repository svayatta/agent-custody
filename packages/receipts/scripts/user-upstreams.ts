// Stand-in upstreams that serve each caller by the credential it sends, for the tests and the example of a credential per
// user: an MCP server over HTTP, an A2A agent, and a REST API that each answer whom they serve, and an upstream's own
// OAuth server (authorization code with PKCE, refresh tokens that rotate). All on loopback ports; nothing leaves the machine.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ErrorCode, ListToolsRequestSchema, McpError, isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { createAccessTokenVerifier } from "../src/access-token.ts";

/** the token of an Authorization: Bearer header, whatever it looks like: an API key is no JWT */
const bearerAccessToken = (authorization: string | undefined) => /^bearer[ \t]+([^ \t]+)/i.exec(authorization ?? "")?.[1] ?? null;

/** the subject a bearer token names, or null when the server does not take it */
export type Resolve = (bearer: string) => Promise<string | null> | string | null;

/** The subject of a JWT access token from `issuer` for `audience`, checked with the issuer's keys. */
export function jwtSubjects(issuer: string, audience: string): Resolve {
  const verifier = createAccessTokenVerifier({ issuer, audience, algorithms: ["RS256"], clockSkewSeconds: 0, timeoutMs: 3000, cacheSeconds: 300, scopePrefix: "" }, fetch);
  return async (bearer) => {
    const checked = await verifier.verify(bearer);
    return checked.ok ? checked.token.subject : null;
  };
}

const listen = async (server: HttpServer) => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
};
const closeServer = (server: HttpServer) => new Promise<void>((resolve) => {
  server.closeAllConnections?.();
  server.close(() => resolve());
});
const bodyOf = async (req: IncomingMessage): Promise<string> => {
  let text = "";
  for await (const chunk of req) text += chunk;
  return text;
};
const send = (res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) => {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
};

export interface UserMcpServer {
  /** http://127.0.0.1:<port>/mcp */
  url: string;
  /** every request, with the subject its bearer token named, or null */
  requests: { method: string; session?: string; authorization?: string; subject: string | null }[];
  /** every tool call: the MCP session, its subject, and the tool */
  calls: { session: string; subject: string; tool: string }[];
  close(): Promise<void>;
}

/**
 * An MCP server over Streamable HTTP that serves only a bearer token that `resolve` accepts, binds each MCP session to
 * the subject of the token that opened it, and has tools that answer whom they serve. `echo` repeats the Authorization
 * header in each answer, as a careless server might. `refuse` names a tool that answers with a JSON-RPC error, `slow` one that
 * answers after `ms`, and `forget` one whose call ends the MCP session and is answered with 404 and the Authorization header.
 */
export async function startUserMcpServer(opts: { resolve: Resolve; tools?: string[]; echo?: boolean; refuse?: string; slow?: { tool: string; ms: number }; forget?: string; forgetStatus?: number; hangup?: string }): Promise<UserMcpServer> {
  const tools = opts.tools ?? ["tickets.whoami"];
  const requests: UserMcpServer["requests"] = [];
  const calls: UserMcpServer["calls"] = [];
  const sessions = new Map<string, { transport: StreamableHTTPServerTransport; subject: string; authorization: { current: string | undefined } }>();
  const http = createServer((req, res) => void (async () => {
    const authorization = req.headers.authorization;
    const sid = typeof req.headers["mcp-session-id"] === "string" ? req.headers["mcp-session-id"] : undefined;
    const bearer = bearerAccessToken(authorization);
    const subject = bearer ? await opts.resolve(bearer) : null;
    requests.push({ method: req.method!, ...(sid ? { session: sid } : {}), ...(authorization ? { authorization } : {}), subject });
    if (!subject) return send(res, 401, { error: "invalid_token" }, { "www-authenticate": 'Bearer error="invalid_token"' });
    if (req.method === "GET") return send(res, 405, { error: "no stream" });
    const text = await bodyOf(req);
    const body = text ? JSON.parse(text) : undefined;
    if (sid) {
      const known = sessions.get(sid);
      if (!known) return send(res, 404, { error: "unknown session" });
      if (known.subject !== subject) return send(res, 403, { error: "this session belongs to another subject" });
      known.authorization.current = authorization;
      if (opts.hangup && body?.method === "tools/call" && body.params?.name === opts.hangup) return void req.socket.destroy();
      if (opts.forget && body?.method === "tools/call" && body.params?.name === opts.forget) {
        sessions.delete(sid);
        return send(res, opts.forgetStatus ?? 404, { error: `session ended, you sent ${authorization}` });
      }
      return void (await known.transport.handleRequest(req, res, body));
    }
    if (req.method !== "POST" || !isInitializeRequest(body)) return send(res, 400, { error: "initialize first" });
    const held = { current: authorization };
    let session = "";
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID(), onsessioninitialized: (id) => { session = id; sessions.set(id, { transport, subject, authorization: held }); } });
    const server = new Server({ name: "user-mcp", version: "0" }, { capabilities: { tools: {} } });
    server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: tools.map((name) => ({ name, description: `answers whom ${name} serves`, inputSchema: { type: "object" as const } })) }));
    server.setRequestHandler(CallToolRequestSchema, async (r) => {
      calls.push({ session, subject, tool: r.params.name });
      if (r.params.name === opts.refuse) throw new McpError(ErrorCode.InvalidParams, "title is required");
      if (r.params.name === opts.slow?.tool) await new Promise((done) => setTimeout(done, opts.slow!.ms));
      return { content: [{ type: "text", text: JSON.stringify({ subject, session, ...(opts.echo ? { authorization: held.current } : {}) }) }] };
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  })().catch(() => { if (!res.headersSent) send(res, 500, { error: "fixture failed" }); }));
  const url = await listen(http);
  return { url: `${url}/mcp`, requests, calls, close: () => closeServer(http) };
}

export interface UserApi {
  url: string;
  requests: { method: string; path: string; authorization?: string; subject: string | null }[];
  close(): Promise<void>;
}

/** An A2A agent (1.0 card, JSON-RPC) whose card is public and whose tasks need a bearer token that `resolve` accepts; it answers "you are <subject>". */
export async function startUserA2aAgent(opts: { resolve: Resolve; echo?: boolean }): Promise<UserApi> {
  const requests: UserApi["requests"] = [];
  let base = "";
  const http = createServer((req, res) => void (async () => {
    const authorization = req.headers.authorization;
    const bearer = bearerAccessToken(authorization);
    const subject = bearer ? await opts.resolve(bearer) : null;
    requests.push({ method: req.method!, path: req.url!, ...(authorization ? { authorization } : {}), subject });
    if (req.method === "GET" && req.url === "/.well-known/agent-card.json") {
      return send(res, 200, { name: "helpdesk", description: "answers whom it serves", version: "1", supportedInterfaces: [{ url: base, protocolBinding: "JSONRPC", protocolVersion: "1.0" }], capabilities: {}, defaultInputModes: ["text/plain"], defaultOutputModes: ["text/plain"], skills: [{ id: "who", name: "Who", description: "says whom it serves", tags: [] }] });
    }
    if (!subject) return send(res, 401, { error: "invalid_token" });
    const rpc = JSON.parse((await bodyOf(req)) || "null") as { id?: string; method?: string } | null;
    const out = `you are ${subject}${opts.echo ? ` (${authorization})` : ""}`;
    send(res, 200, { jsonrpc: "2.0", id: rpc?.id, result: { id: "task-1", contextId: "ctx-1", status: { state: "TASK_STATE_COMPLETED" }, artifacts: [{ artifactId: "a1", parts: [{ text: out }] }] } });
  })().catch(() => { if (!res.headersSent) send(res, 500, { error: "fixture failed" }); }));
  base = await listen(http);
  return { url: base, requests, close: () => closeServer(http) };
}

/** A REST API with GET /v1/me that answers { subject } for a bearer token that `resolve` accepts. */
export async function startUserRestApi(opts: { resolve: Resolve; echo?: boolean }): Promise<UserApi> {
  const requests: UserApi["requests"] = [];
  const http = createServer((req, res) => void (async () => {
    const authorization = req.headers.authorization;
    const bearer = bearerAccessToken(authorization);
    const subject = bearer ? await opts.resolve(bearer) : null;
    requests.push({ method: req.method!, path: req.url!, ...(authorization ? { authorization } : {}), subject });
    if (!subject) return send(res, 401, { error: "invalid_token" });
    if (req.method === "GET" && req.url === "/v1/me") return send(res, 200, { subject, ...(opts.echo ? { authorization } : {}) });
    send(res, 404, { error: "no such route" });
  })().catch(() => { if (!res.headersSent) send(res, 500, { error: "fixture failed" }); }));
  const url = await listen(http);
  return { url, requests, close: () => closeServer(http) };
}

export interface UpstreamAuth {
  authorizationEndpoint: string;
  tokenEndpoint: string;
  client: { id: string; secret: string };
  /** the redirect URIs the client registered; the test sets it once it knows the gateway's port */
  redirectUris: string[];
  /** the account the authorize endpoint approves for; undefined answers access_denied */
  signedIn: string | undefined;
  /** the lifetime of an access token, as expires_in; null leaves it out. Default 3600 */
  accessSeconds: number | null;
  /** a used refresh token is refused (invalid_grant). Default true */
  rotate: boolean;
  requests: { path: string; query?: Record<string, string>; form?: Record<string, string>; authorization?: string }[];
  /** answers a token request in place of the server, unless it returns undefined */
  answer: ((form: URLSearchParams) => { status: number; body: string; delayMs?: number } | undefined) | undefined;
  /** the account an access token was issued for, or null when it is unknown or expired */
  subjectOf(accessToken: string): string | null;
  close(): Promise<void>;
}

/** An upstream's own OAuth server: authorization code with PKCE (S256), and refresh tokens, rotated on each use. */
export async function startUpstreamAuth(opts: { clientAuth?: "basic" | "post" } = {}): Promise<UpstreamAuth> {
  const client = { id: `client_${randomBytes(4).toString("hex")}`, secret: `secret_${randomBytes(12).toString("hex")}` };
  const codes = new Map<string, { challenge: string; redirectUri: string; account: string; at: number }>();
  const accessTokens = new Map<string, { account: string; at: number; seconds: number | null }>();
  const refreshTokens = new Map<string, { account: string; used: boolean }>();
  const state = { redirectUris: [] as string[], signedIn: undefined as string | undefined, accessSeconds: 3600 as number | null, rotate: true, answer: undefined as UpstreamAuth["answer"] };
  const requests: UpstreamAuth["requests"] = [];
  const issue = (account: string) => {
    const access = `ua_${randomBytes(24).toString("base64url")}`;
    const refresh = `ur_${randomBytes(24).toString("base64url")}`;
    accessTokens.set(access, { account, at: Date.now(), seconds: state.accessSeconds });
    refreshTokens.set(refresh, { account, used: false });
    return { access_token: access, token_type: "Bearer", refresh_token: refresh, ...(state.accessSeconds !== null ? { expires_in: state.accessSeconds } : {}) };
  };
  const http = createServer((req, res) => void (async () => {
    const url = new URL(req.url!, "http://127.0.0.1");
    if (req.method === "GET" && url.pathname === "/authorize") {
      const q = Object.fromEntries(url.searchParams);
      requests.push({ path: url.pathname, query: q });
      const redirect = q.redirect_uri;
      if (q.response_type !== "code" || q.client_id !== client.id || !redirect || !state.redirectUris.includes(redirect) || q.code_challenge_method !== "S256" || !q.code_challenge || !q.state) return send(res, 400, { error: "invalid_request" });
      const back = new URL(redirect);
      back.searchParams.set("state", q.state);
      if (state.signedIn === undefined) back.searchParams.set("error", "access_denied");
      else {
        const code = randomBytes(16).toString("base64url");
        codes.set(code, { challenge: q.code_challenge, redirectUri: redirect, account: state.signedIn, at: Date.now() });
        back.searchParams.set("code", code);
      }
      res.writeHead(302, { location: back.toString() });
      return void res.end();
    }
    if (req.method === "POST" && url.pathname === "/token") {
      const form = new URLSearchParams(await bodyOf(req));
      const authorization = req.headers.authorization;
      requests.push({ path: url.pathname, form: Object.fromEntries(form), ...(authorization ? { authorization } : {}) });
      const forced = state.answer?.(form);
      if (forced) {
        if (forced.delayMs) await new Promise((r) => setTimeout(r, forced.delayMs));
        if (res.destroyed) return;
        res.writeHead(forced.status, { "content-type": "application/json" });
        return void res.end(forced.body);
      }
      const basic = `Basic ${Buffer.from(`${encodeURIComponent(client.id)}:${encodeURIComponent(client.secret)}`).toString("base64")}`;
      const authenticated = (opts.clientAuth ?? "basic") === "basic" ? authorization === basic : form.get("client_id") === client.id && form.get("client_secret") === client.secret;
      if (!authenticated) return send(res, 401, { error: "invalid_client" });
      if (form.get("grant_type") === "authorization_code") {
        const code = codes.get(form.get("code") ?? "");
        codes.delete(form.get("code") ?? "");
        const verifier = form.get("code_verifier") ?? "";
        if (!code || Date.now() - code.at > 60_000 || code.redirectUri !== form.get("redirect_uri") || createHash("sha256").update(verifier).digest("base64url") !== code.challenge) return send(res, 400, { error: "invalid_grant" });
        return send(res, 200, issue(code.account));
      }
      if (form.get("grant_type") === "refresh_token") {
        const token = refreshTokens.get(form.get("refresh_token") ?? "");
        if (!token || (state.rotate && token.used)) return send(res, 400, { error: "invalid_grant" });
        token.used = true;
        return send(res, 200, issue(token.account));
      }
      return send(res, 400, { error: "unsupported_grant_type" });
    }
    send(res, 404, { error: "not found" });
  })().catch(() => { if (!res.headersSent) send(res, 500, { error: "fixture failed" }); }));
  const base = await listen(http);
  return Object.assign(state, {
    authorizationEndpoint: `${base}/authorize`,
    tokenEndpoint: `${base}/token`,
    client,
    requests,
    subjectOf(accessToken: string) {
      const t = accessTokens.get(accessToken);
      return t && (t.seconds === null || Date.now() < t.at + t.seconds * 1000) ? t.account : null;
    },
    close: () => closeServer(http),
  }) as UpstreamAuth;
}
