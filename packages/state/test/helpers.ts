// Shared by the tests that drive a memory server with no gateway process in front of it.
import { randomUUID } from "node:crypto";
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { AGENT_META_KEY, RECEIPT_META_KEY } from "../src/server.ts";

/**
 * Makes every call of a client carry what a receipts gateway sends: a new receipt id and the agent of the grant. The
 * server has to be built with `requireGateway: true` or `trustMeta: true` to believe it. For tests of what the memory
 * server does with a gateway's call; what a gateway checks before it forwards one is tested through a real gateway.
 */
export function asGateway(client: Client, agent = "support-agent"): Client {
  const call = client.callTool.bind(client);
  client.callTool = (params, ...rest) => call({ ...params, _meta: { [RECEIPT_META_KEY]: randomUUID(), [AGENT_META_KEY]: agent, ...params._meta } }, ...rest);
  return client;
}
