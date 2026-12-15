// An MCP server over HTTP that takes the caller's own credential: one MCP session per gateway session and upstream,
// opened with that credential. Every request carries it, nothing else is sent, no event stream is opened, and answers
// are scrubbed of it. Two sessions never share a connection, even for the same user.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport, StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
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
  let connection: Promise<Client> | undefined;

  const authorized: typeof fetch = async (input, init) => {
    // no standing stream: a call's answer comes on its own POST
    if ((init?.method ?? "GET").toUpperCase() === "GET") return new Response(null, { status: 405 });
    if (!bearer) throw new Error("no credential for this request");
    const headers = new Headers(init?.headers);
    headers.set("authorization", `Bearer ${bearer}`);
    const limit = AbortSignal.timeout(MCP_REQUEST_TIMEOUT_MS);
    return f(input, { ...init, headers, redirect: "manual", signal: init?.signal ? AbortSignal.any([init.signal, limit]) : limit });
  };

  const open = async (): Promise<Client> => {
    const client = new Client({ name: "agent-custody-gateway", version: opts.version });
    try {
      await client.connect(new StreamableHTTPClientTransport(new URL(url), { fetch: authorized }));
    } catch (e) {
      await client.close().catch(() => undefined);
      const reason = e instanceof StreamableHTTPError && typeof e.code === "number" ? `the server answered ${e.code}` : isTimeout(e) ? `no answer within ${MCP_REQUEST_TIMEOUT_MS} ms` : "the server could not be reached";
      throw new RestRequestRefused(`upstream ${name} did not open an MCP session for the caller: ${reason}`);
    }
    return client;
  };

  const drop = async (): Promise<void> => {
    const kept = connection;
    connection = undefined;
    await kept?.then((c) => c.close()).catch(() => undefined);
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
      connection ??= open();
      let client: Client;
      try {
        client = await connection;
      } catch (e) {
        connection = undefined;
        throw e;
      }
      try {
        return withheldCopies((await client.callTool(params)) as CallToolResult, token);
      } catch (e) {
        await drop();
        throw new Error((e instanceof Error ? e.message : String(e)).replace(copiesOf(token), CREDENTIAL_WITHHELD));
      }
    },
    async close() {
      bearer = undefined;
      await drop();
    },
  };
}
