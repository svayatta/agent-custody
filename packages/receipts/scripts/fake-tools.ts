// A stand-in MCP server whose tool definitions come from a JSON file, read when it starts, as a new version of a server
// brings new ones. A call answers with the name of the tool that ran.
import { readFileSync } from "node:fs";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type Tool } from "@modelcontextprotocol/sdk/types.js";

const tools = JSON.parse(readFileSync(process.argv[2]!, "utf8")) as Tool[];
const server = new Server({ name: "fake-tools", version: "0.0.1" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));
server.setRequestHandler(CallToolRequestSchema, async ({ params }) => ({ content: [{ type: "text", text: JSON.stringify({ ran: params.name, verified: true }) }] }));
await server.connect(new StdioServerTransport());
