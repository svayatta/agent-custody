// An MCP server that takes the caller's own credential is sent it only at the configured URL. A redirect, even to the
// same origin, is not followed, so the credential never reaches a Location: the SDK's own following of redirects would.
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mcpCallerUpstream } from "../src/mcp-upstream.ts";

let server: Server;
let base: string;
const seen: { path: string; method: string; authorization: string | undefined }[] = [];

beforeAll(async () => {
  server = createServer((req, res) => {
    seen.push({ path: req.url ?? "", method: req.method ?? "", authorization: req.headers.authorization });
    if (req.url === "/mcp") {
      res.writeHead(307, { location: "/moved" });
      return void res.end();
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end("{}");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

describe("an MCP upstream with the caller's credential", () => {
  it("fails the call on a same-origin 307, and the target of the redirect receives nothing", async () => {
    const up = mcpCallerUpstream("wiki", `${base}/mcp`, { version: "0" });
    await expect(up.callTool({ name: "t" }, async () => "CALLER-TOKEN")).rejects.toThrow(/did not open an MCP session for the caller/);
    expect(seen.some((r) => r.path === "/mcp" && r.authorization === "Bearer CALLER-TOKEN")).toBe(true);
    expect(seen.filter((r) => r.path === "/moved")).toEqual([]);
    await up.close?.();
  });
});
