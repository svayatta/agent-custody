// An MCP server over HTTP that takes the caller's own credential: one MCP session per gateway session and upstream,
// opened with that credential. Every request carries it, nothing else is sent, no event stream is opened, and answers
// are scrubbed of it. Two sessions never share a connection, even for the same user.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport, StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ErrorCode, McpError, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { CREDENTIAL_WITHHELD, copiesOf, RestRequestRefused, withheldCopies } from "./rest.ts";

/** one HTTP request to the server, its answer included; the MCP client's own default for a request */
export const MCP_REQUEST_TIMEOUT_MS = 60_000;

export interface McpCallerUpstream {
  /** sends the call with the token that `credential` gives, or refuses with RestRequestRefused, sending nothing, when it throws */
  callTool(params: { name: string; arguments?: Record<string, unknown>; _meta?: Record<string, unknown> }, credential: () => Promise<string>): Promise<CallToolResult>;
  close(): Promise<void>;
}

const isTimeout = (e: unknown) => e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError");

export function mcpCallerUpstream(name: string, url: string, opts: { version: string; fetch?: typeof fetch }): McpCallerUpstream {
  const f = opts.fetch ?? fetch;
  let bearer: string | undefined;
  // every token this connection has sent: calls at the same time share the connection, and a request leaves with
  // whichever token was set last, so an answer can echo a token that is not its own call's
  const sent = new Set<string>();
  let connection: Promise<Client> | undefined;
  const flying = new Map<Client, Set<Promise<unknown>>>();
  const withheld = <T>(value: T): T => [...sent].reduce((v, token) => withheldCopies(v, token), value);

  const authorized: typeof fetch = async (input, init) => {
    // no standing stream: a call's answer comes on its own POST
    if ((init?.method ?? "GET").toUpperCase() === "GET") return new Response(null, { status: 405 });
    if (!bearer) throw new Error("no credential for this request");
    const headers = new Headers(init?.headers);
    sent.add(bearer);
    headers.set("authorization", `Bearer ${bearer}`);
    const limit = AbortSignal.timeout(MCP_REQUEST_TIMEOUT_MS);
    return f(input, { ...init, headers, redirect: "manual", signal: init?.signal ? AbortSignal.any([init.signal, limit]) : limit });
  };

  const open = async (): Promise<Client> => {
    const client = new Client({ name: "agent-custody-gateway", version: opts.version });
    try {
      await client.connect(new StreamableHTTPClientTransport(new URL(url), { fetch: authorized, requestInit: { redirect: "manual" } }));
    } catch (e) {
      await client.close().catch(() => undefined);
      const reason = e instanceof StreamableHTTPError && typeof e.code === "number" ? `the server answered ${e.code}` : isTimeout(e) ? `no answer within ${MCP_REQUEST_TIMEOUT_MS} ms` : "the server could not be reached";
      throw new RestRequestRefused(`upstream ${name} did not open an MCP session for the caller: ${reason}`);
    }
    return client;
  };

  // a JSON-RPC error is the server's answer to this call and leaves the connection alone. Anything else (an HTTP error, a closed
  // connection, a timeout) may mean the server lost the session, as a restarted server does, and the next call opens a new one
  const sessionLost = (e: unknown) => !(e instanceof McpError) || e.code === ErrorCode.ConnectionClosed || e.code === ErrorCode.RequestTimeout;

  const drop = async (lost?: Promise<Client>, now = false): Promise<void> => {
    if (lost && connection !== lost) return;
    const kept = connection;
    connection = undefined;
    const client = await kept?.catch(() => undefined);
    if (!client) return;
    // let the calls the server is already running finish, so that their receipts say what happened
    const pending = [...(flying.get(client) ?? [])];
    if (!now) await Promise.allSettled(pending);
    flying.delete(client);
    await client.close().catch(() => undefined);
  };

  return {
    async callTool(params, credential) {
      let token: string;
      try {
        token = await credential();
      } catch (e) {
        throw new RestRequestRefused(e instanceof Error ? e.message : String(e));
      }
      bearer = token;
      sent.add(token);
      const mine = (connection ??= open());
      let client: Client;
      try {
        client = await mine;
      } catch (e) {
        if (connection === mine) connection = undefined;
        throw e;
      }
      const call = client.callTool(params);
      const set = flying.get(client) ?? new Set();
      flying.set(client, set);
      set.add(call);
      try {
        return withheld((await call) as CallToolResult);
      } catch (e) {
        if (sessionLost(e)) void drop(mine);
        throw new Error(withheld(e instanceof Error ? e.message : String(e)));
      } finally {
        set.delete(call);
      }
    },
    async close() {
      bearer = undefined;
      await drop(undefined, true);
    },
  };
}
