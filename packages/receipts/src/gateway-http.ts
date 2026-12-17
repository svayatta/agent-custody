// The gateway over HTTP: one process, many agents, each connection under its own grant. A platform team runs one
// gateway in front of the tools; every agent connects with MCP over Streamable HTTP and presents the grant its
// principal signed, and the gateway opens a session for exactly that grant. Sessions share the upstreams, the policy,
// the key, and the log; each has its own consumed facts and its own receipts, and none can see another's tools.
// The grant is the credential: it is signed by a principal key the gateway trusts, so nothing else is needed to
// authenticate a connection, and a grant that is expired, revoked by time, or signed by a stranger gets 403 with the
// reason in the body. (Not 401: the MCP client transport treats 401 as an OAuth challenge and hides the body.)
// With `oauth` in the config, a connection may present a JWT access token from that authorisation server instead,
// and the session is the token's: its client is the agent, its subject the principal, its scopes the tools. The
// gateway then publishes RFC 9728 metadata for its resource, and a first request with no credential, or with a token
// that fails its check, gets 401 with a challenge that points there, so that an MCP client can fetch a token itself.
// Bind to loopback or put TLS in front; the transport itself is plain HTTP.
// Against DNS rebinding, a request to the MCP endpoint is refused before its session or its grant is looked at when it
// carries an Origin that is not allowed or, where the Host is checked, a Host that is not one of the gateway's names.
// /health is not checked, because health probes reach the gateway by an address that no list names.
import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, isInitializeRequest, isJSONRPCRequest, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { inRange } from "./addresses.ts";
import { AccessTokenRejected, GATEWAY_VERSION, type CallParams, type Gateway, type GatewayHost, type TokenGateway } from "./gateway.ts";
import { GRANT_HEADER, parseGrantHeader } from "./grant-header.ts";
import { BodyRefused, readJsonBody } from "./request-body.ts";
import { normalizeAuthority } from "./web-bot-auth.ts";
import type { ConsentAnswer } from "./vault-oauth.ts";
import { accessTokenIssuer, bearerAccessToken, bearerChallenge, OAUTH_ID_PREFIX, resourceMetadata } from "./access-token.ts";

export { GRANT_HEADER, grantHeader, parseGrantHeader } from "./grant-header.ts";

export interface HttpGatewayOptions {
  port: number;
  host?: string;
  /** the MCP endpoint path; default /mcp */
  path?: string;
  /** a session with no request for this long is closed; default thirty minutes */
  idleMs?: number;
  /** where session events are reported; default stderr */
  log?: (message: string) => void;
  /**
   * The origins of the browser pages the gateway serves, each `scheme://host[:port]`. A request with any other Origin
   * header gets 403, and with none listed so does every request that has one. A request without Origin is served.
   */
  allowedOrigins?: string[];
  /**
   * The Host values the gateway serves, each `host` or `host:port`, checked on any bind once set. Unset, the Host is
   * checked only on a loopback bind, where 127.0.0.1, localhost, and [::1] at the bound port are served.
   */
  allowedHosts?: string[];
}

export interface RunningHttpGateway {
  url: string;
  /** live sessions by MCP session id */
  sessions(): { id: string; agent: string; principal: string; since: string }[];
  close(): Promise<void>;
}

interface Session {
  gateway: Gateway | TokenGateway;
  transport: StreamableHTTPServerTransport;
  server: Server;
  since: string;
  lastSeen: number;
}

/** whom a session acts for, and the tools it may call: from its grant, or from its access token */
const authority = (g: Gateway | TokenGateway) => (g.kind === "token" ? { principal: `${OAUTH_ID_PREFIX}${g.token.subject}`, scopes: g.token.scopes } : { principal: g.delegation.principal, scopes: g.delegation.scopes });

/** Serves a gateway host as an MCP server over Streamable HTTP, a session per grant or access token. */
export async function serveHttp(host: GatewayHost, opts: HttpGatewayOptions): Promise<RunningHttpGateway> {
  const bind = opts.host ?? "127.0.0.1";
  const path = opts.path ?? "/mcp";
  const idleMs = opts.idleMs ?? 30 * 60_000;
  const log = opts.log ?? ((m) => console.error(m));
  const sessions = new Map<string, Session>();
  const origins = new Set((opts.allowedOrigins ?? []).map((o) => new URL(o).origin));
  // undefined while the Host is not checked; set once the bound address is known
  let hosts: Set<string> | undefined;

  const originAllowed = (origin: string) => {
    const o = origin.toLowerCase();
    // only a serialised origin, as browsers send it: no path, query, fragment, or default port
    return URL.canParse(o) && new URL(o).origin === o && origins.has(o);
  };
  /** why a request's Host is refused, or null when the Host is a name of this gateway or is not checked */
  const hostRefusal = (name: string | undefined) =>
    hosts && (name === undefined || !hosts.has(normalizeAuthority(name))) ? `the Host ${name ?? "(none)"} is not a name of this gateway: a name that clients use must be in allowedHosts in the gateway config` : null;
  const oauth = host.oauth;
  const discovery = oauth ? resourceMetadata(oauth, []) : undefined;
  const consent = host.vaultConsent;
  if (consent) for (const p of consent.paths) if (p === path || p === "/health" || p === discovery?.path) throw new Error(`vault: the redirect path ${p} is the path of the gateway's own route; give the upstream another redirectUri path`);

  const json = (res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) => {
    res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...headers });
    res.end(JSON.stringify(body));
  };
  const rpcError = (res: ServerResponse, status: number, message: string, headers?: Record<string, string>) => json(res, status, { jsonrpc: "2.0", error: { code: -32000, message }, id: null }, headers);
  /** 401 with the challenge an MCP client follows to the metadata, and from there to the authorisation server */
  const challenge = (res: ServerResponse, url: string, message: string, error?: "invalid_token") => rpcError(res, 401, message, { "www-authenticate": bearerChallenge(url, error) });

  /** the body of the request, or null once it has been refused and answered: 413 for one too long or with too many values, 400 for one that is not JSON */
  const takeBody = async (req: IncomingMessage, res: ServerResponse): Promise<{ body: unknown } | null> => {
    try {
      return { body: await readJsonBody(req) };
    } catch (e) {
      if (!(e instanceof BodyRefused)) throw e;
      rpcError(res, e.status, e.message);
      return null;
    }
  };

  const closeSession = async (id: string, why: string) => {
    const s = sessions.get(id);
    if (!s) return;
    sessions.delete(id);
    log(`agent-custody gateway: session ${id.slice(0, 8)} for ${s.gateway.agentId} closed (${why})`);
    await s.gateway.close();
    await s.transport.close().catch(() => {});
  };

  /** the session of the credential in the request, or null once the request has been answered: it is checked before the body is read */
  const authenticate = async (req: IncomingMessage, res: ServerResponse): Promise<Gateway | TokenGateway | null> => {
    const envelope = parseGrantHeader(req);
    const token = envelope || !host.oauth ? null : bearerAccessToken(req.headers.authorization);
    if (!envelope && !token) {
      const required = `a grant is required: send the delegation envelope as base64url in Authorization: Bearer or ${GRANT_HEADER}${host.oauth ? `, or an access token from ${host.oauth.issuer} in Authorization: Bearer` : ""}`;
      // only a request that sent no credential is challenged; one that sent something unusable is told so
      const nothing = req.headers.authorization === undefined && req.headers[GRANT_HEADER] === undefined;
      if (discovery && nothing) challenge(res, discovery.url, required);
      else rpcError(res, 403, required);
      return null;
    }
    let gateway: Gateway | TokenGateway;
    try {
      gateway = envelope ? host.open(envelope) : await host.openToken(token!);
    } catch (e) {
      // the answer says what was refused; why an authorisation server could not be used goes to the operator's log only
      if (e instanceof Error && typeof e.cause === "string") log(`agent-custody gateway: ${e.message}: ${e.cause}`);
      // a token from the configured issuer that failed its check is challenged, so that the client fetches another; a token
      // from anywhere else, or one refused because the authorisation server could not be read, is not
      if (discovery && e instanceof AccessTokenRejected && e.outcome === "invalid" && token !== null && accessTokenIssuer(token) === host.oauth?.issuer) challenge(res, discovery.url, e.message, "invalid_token");
      else rpcError(res, 403, e instanceof Error ? e.message : String(e));
      return null;
    }
    return gateway;
  };

  const openSession = async (req: IncomingMessage, res: ServerResponse, body: unknown, gateway: Gateway | TokenGateway): Promise<void> => {
    let registered = false;
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (id) => {
        registered = true;
        sessions.set(id, { gateway, transport, server, since: new Date().toISOString(), lastSeen: Date.now() });
        const { principal, scopes } = authority(gateway);
        log(`agent-custody gateway: session ${id.slice(0, 8)} opened for agent=${gateway.agentId} principal=${principal} scopes=[${scopes.join(", ")}]${gateway.kind === "token" ? ` by an access token from ${gateway.token.issuer}` : ""}`);
      },
      onsessionclosed: (id) => void closeSession(id, "closed by the client"),
    });
    const server = new Server({ name: "agent-custody-gateway", version: GATEWAY_VERSION }, { capabilities: { tools: {} } });
    try {
      server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: await gateway.listTools() }));
      server.setRequestHandler(CallToolRequestSchema, async (r) => gateway.handleCall(r.params as CallParams));
      await server.connect(transport);
      await transport.handleRequest(req, res, body);
    } finally {
      // the SDK can still refuse the request (a missing Accept header, a wrong content type) before a session exists
      if (!registered) {
        await transport.close().catch(() => {});
        await server.close().catch(() => {});
        await gateway.close().catch(() => {});
      }
    }
  };

  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const url = URL.canParse(req.url ?? "/", "http://localhost") ? new URL(req.url ?? "/", "http://localhost") : null; // URL.parse needs Node 22.1
    if (!url) return json(res, 400, { error: "the request target is not a path" });
    if (req.method === "GET" && url.pathname === "/health") return json(res, 200, { ok: true, sessions: sessions.size, keyid: host.keyid, pendingReceipts: host.pendingReceipts(), refusedReceipts: host.refusedReceipts() });
    if (oauth && discovery && req.method === "GET" && url.pathname === discovery.path) {
      // a page on another origin may read the metadata, so its Origin is not checked; its Host is, against DNS rebinding
      const refused = hostRefusal(req.headers.host);
      return refused ? json(res, 403, { error: refused }) : json(res, 200, resourceMetadata(oauth, host.tools()).metadata);
    }
    if (consent && (req.method === "GET" || req.method === "POST") && consent.paths.has(url.pathname)) {
      // a browser navigation, or the form of the confirmation page: only the Host is checked, against DNS rebinding
      const refused = hostRefusal(req.headers.host);
      if (refused) return json(res, 403, { error: refused });
      const plain = (status: number, text: string, extra: Record<string, string> = {}) => {
        res.writeHead(status, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff", ...extra });
        res.end(text);
      };
      let done: ConsentAnswer;
      if (req.method === "POST") {
        // the confirmation comes from the page this gateway served: a browser sends the Origin of the page with a form post
        const from = req.headers.origin;
        // the origin of the redirect URI, not the Host: behind a proxy the Host may be the gateway's own address
        const sameOrigin = from !== undefined && from === consent.originOf(url.pathname);
        const site = req.headers["sec-fetch-site"];
        if (!sameOrigin || (site !== undefined && site !== "same-origin")) {
          log("agent-custody gateway: vault consent refused: the confirmation did not come from the gateway's own page");
          return plain(403, "This confirmation did not come from the page. Open your link again.");
        }
        if (!/^application\/x-www-form-urlencoded\s*(;|$)/i.test(req.headers["content-type"] ?? "")) return plain(415, "This confirmation is not a form.");
        let text = "";
        for await (const chunk of req) {
          text += chunk;
          if (text.length > 4096) return plain(413, "This confirmation is too large.");
        }
        done = consent.confirm(url.pathname, new URLSearchParams(text));
      } else if (url.searchParams.has("link") && !url.searchParams.has("state")) {
        done = consent.page(url.pathname, url.searchParams);
      } else {
        done = await consent.complete(url.pathname, url.searchParams, req.headers.cookie);
      }
      log(`agent-custody gateway: ${done.log}`);
      const cookie: Record<string, string> = done.setCookie ? { "set-cookie": done.setCookie } : {};
      if (done.location) return plain(done.status, "", { location: done.location, ...cookie });
      if (done.html) {
        res.writeHead(done.status, {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          // strict-origin: with no-referrer a browser sends "Origin: null" with the form post, and the post could not be told from another site's
          "referrer-policy": "strict-origin",
          "x-content-type-options": "nosniff",
          "x-frame-options": "DENY",
          // no form-action: Chromium and WebKit check every redirect after the post against it, and an authorisation endpoint may redirect to a login page on another origin
          "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        });
        return void res.end(done.text);
      }
      return plain(done.status, done.text, cookie);
    }
    if (url.pathname !== path) return json(res, 404, { error: "not found" });
    try {
      const origin = req.headers.origin;
      if (origin !== undefined && !originAllowed(origin)) return rpcError(res, 403, `the origin ${origin} may not use this gateway: a browser client's origin must be in allowedOrigins in the gateway config`);
      const refused = hostRefusal(req.headers.host);
      if (refused) return rpcError(res, 403, refused);
      const sid = req.headers["mcp-session-id"];
      const existing = typeof sid === "string" ? sessions.get(sid) : undefined;
      if (existing) {
        // the grant is checked again on every request of a session; an expired or revoked one ends the session here
        const problem = existing.gateway.problem();
        if (problem) {
          await closeSession(sid as string, `grant ${problem}`);
          if (existing.gateway.kind !== "token") return rpcError(res, 403, `the grant for this session ${problem}; initialize again with a current grant`);
          const expired = `the access token for this session ${problem}; initialize again with a current token`;
          return discovery ? challenge(res, discovery.url, expired, "invalid_token") : rpcError(res, 403, expired);
        }
        existing.lastSeen = Date.now();
        const taken = req.method === "POST" ? await takeBody(req, res) : { body: undefined };
        if (taken) await existing.transport.handleRequest(req, res, taken.body);
        return;
      }
      if (typeof sid === "string") return rpcError(res, 404, "unknown or expired session; initialize again with your grant");
      if (req.method !== "POST") return rpcError(res, 400, "initialize first: POST an initialize request with your grant");
      // the credential first: a caller that has none, or whose is refused, is not read
      const gateway = await authenticate(req, res);
      if (!gateway) return;
      let handedOver = false;
      try {
        const taken = await takeBody(req, res);
        if (!taken) return;
        // an initialize request with an id: one without gets no answer, so the session it opened could never be used
        if (!isJSONRPCRequest(taken.body) || !isInitializeRequest(taken.body)) return rpcError(res, 400, "the first request of a session must be initialize, with an id");
        handedOver = true;
        await openSession(req, res, taken.body, gateway);
      } finally {
        if (!handedOver) await gateway.close().catch(() => {});
      }
    } catch (e) {
      if (!res.headersSent) rpcError(res, 500, e instanceof Error ? e.message : String(e));
    }
  };

  // A handler that rejects answers 500. A rejection that nothing handles ends the process.
  const server: HttpServer = createServer((req, res) => void handler(req, res).catch((e) => {
    try {
      log(`agent-custody gateway: ${req.method} request failed: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}`);
    } catch {}
    if (res.headersSent) return void res.end();
    json(res, 500, { error: "internal error" });
  }));
  const reaper = setInterval(() => {
    const cutoff = Date.now() - idleMs;
    for (const [id, s] of sessions) {
      if (s.lastSeen < cutoff) void closeSession(id, "idle");
      else {
        const problem = s.gateway.problem();
        if (problem) void closeSession(id, `grant ${problem}`);
      }
    }
  }, Math.min(idleMs, 60_000));
  reaper.unref?.();

  await new Promise<void>((resolve) => server.listen(opts.port, bind, resolve));
  const { address, port } = server.address() as AddressInfo;
  // on any other bind a container or a proxy reaches the gateway under names it cannot know, so only allowedHosts is checked there
  const loopback = inRange(address, "127.0.0.0/8") || inRange(address, "::1");
  if (loopback || opts.allowedHosts) {
    const local = loopback ? ["127.0.0.1", "localhost", "[::1]", address.includes(":") ? `[${address}]` : address].map((h) => `${h}:${port}`) : [];
    hosts = new Set([...local, ...(opts.allowedHosts ?? [])].map(normalizeAuthority));
  }
  return {
    url: `http://${bind}:${port}${path}`,
    sessions: () => [...sessions.entries()].map(([id, s]) => ({ id, agent: s.gateway.agentId, principal: authority(s.gateway).principal, since: s.since })),
    async close() {
      clearInterval(reaper);
      for (const id of [...sessions.keys()]) await closeSession(id, "server closing");
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
