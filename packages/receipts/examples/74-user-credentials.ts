// Aspect: a credential per user for an MCP server over HTTP, by token exchange and from the gateway's vault. Source: src/mcp-upstream.ts, src/vault.ts, src/vault-oauth.ts, src/vault-cli.ts, src/gateway.ts
// Run:    node examples/74-user-credentials.ts
//
// A stand-in authorisation server mints access tokens for two users' agents. The `tickets` MCP server trusts that server:
// the gateway exchanges each caller's token for one whose audience is the server, and the server answers each user as
// itself. The `wiki` server has an OAuth of its own and trusts nobody else, so its tokens are kept in the gateway's
// vault, encrypted, one per user: an operator puts bob's, and alice consents to the wiki through a single-use link. A
// call with no credential sends nothing and is refused with a receipt. No receipt holds a token.
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { loadConfig } from "../src/config.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { RECEIPT_META_KEY, createGatewayHost } from "../src/gateway.ts";
import { serveHttp } from "../src/gateway-http.ts";
import type { ReceiptBundle, ReceiptPredicate, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture } from "../scripts/fixture.ts";
import { startIssuer } from "../scripts/oauth-issuer.ts";
import { jwtSubjects, startUpstreamAuth, startUserMcpServer } from "../scripts/user-upstreams.ts";
import { out, step } from "./_out.ts";

const AUDIENCE = "https://tools.example/mcp";
const TICKETS = "https://tickets.example/mcp";
process.env.EXAMPLE_EXCHANGE_SECRET = randomBytes(16).toString("hex");
process.env.EXAMPLE_VAULT_KEY = randomBytes(32).toString("hex");
const as = await startIssuer(AUDIENCE, { client: { id: "agent-gateway", secret: process.env.EXAMPLE_EXCHANGE_SECRET } });
const auth = await startUpstreamAuth();
process.env.EXAMPLE_WIKI_SECRET = auth.client.secret;
const tickets = await startUserMcpServer({ resolve: jwtSubjects(as.issuer, TICKETS) });
const operatorTokens = new Map<string, string>();
const wiki = await startUserMcpServer({ resolve: (token) => operatorTokens.get(token) ?? auth.subjectOf(token), tools: ["wiki.whoami"] });
const port = await new Promise<number>((done) => {
  const s = createServer().listen(0, "127.0.0.1", () => {
    const p = (s.address() as AddressInfo).port;
    s.close(() => done(p));
  });
});
auth.redirectUris.push(`http://127.0.0.1:${port}/vault/wiki`);
const dir = out("74-user-credentials");
const predicate = (b: ReceiptBundle) => (JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;

step(1, "two users' agents call tickets.whoami: the gateway exchanges each token, and the server sees two subjects");
const fx = buildFixture(`${dir}/gateway`);
const upstreams = [
  { name: "tickets", url: tickets.url, credential: { exchange: { audience: TICKETS, clientId: "agent-gateway", clientSecretEnv: "EXAMPLE_EXCHANGE_SECRET" } }, tools: [{ name: "tickets.whoami", description: "who the server serves" }] },
  { name: "wiki", url: wiki.url, tools: [{ name: "wiki.whoami", description: "who the wiki serves" }], credential: { vault: { oauth: { authorizationEndpoint: auth.authorizationEndpoint, tokenEndpoint: auth.tokenEndpoint, clientId: auth.client.id, clientSecretEnv: "EXAMPLE_WIKI_SECRET", redirectUri: `http://127.0.0.1:${port}/vault/wiki` } } } },
];
const config = { ...JSON.parse(readFileSync(fx.configFile, "utf8")), oauth: { issuer: as.issuer, audience: AUDIENCE }, vault: { dir: "vault", keyEnv: "EXAMPLE_VAULT_KEY" }, upstream: undefined, upstreams, facts: [] };
writeFileSync(fx.configFile, JSON.stringify(config, null, 2));
writeFileSync(`${fx.dir}/policy.cedar`, "permit(principal, action, resource);\n");
const host = await createGatewayHost(loadConfig(fx.configFile));
const gateway = await serveHttp(host, { port, idleMs: 60_000, log: () => {} });
const keys = { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [] };
const receipts: ReceiptBundle[] = [];
const ask = async (sub: string, tool: string) => {
  const client = new Client({ name: `${sub}-agent`, version: "1" });
  await client.connect(new StreamableHTTPClientTransport(new URL(gateway.url), { requestInit: { headers: { authorization: `Bearer ${as.mint({ scope: tool, claims: { sub } })}` } } }));
  const r = (await client.callTool({ name: tool, arguments: {} })) as CallToolResult;
  await client.close();
  const bundle = JSON.parse(readFileSync(`${fx.receiptsDir}/${String(r._meta?.[RECEIPT_META_KEY])}.json`, "utf8")) as ReceiptBundle;
  receipts.push(bundle);
  return { text: (r.content[0] as { text: string }).text, p: predicate(bundle) as ReceiptPredicate, verified: verifyBundle(bundle, keys).ok };
};
const seen: string[] = [];
for (const sub of ["alice", "bob"]) {
  const a = await ask(sub, "tickets.whoami");
  seen.push(JSON.parse(a.text).subject);
  console.log(`   ${sub}: the server answered ${a.text}`);
  console.log(`      receipt: ${a.p.execution.status}; credential ${a.p.credentials?.[0]?.kind} for ${a.p.credentials?.[0]?.subject}; verifies: ${a.verified}`);
}

step(2, "the wiki takes its own tokens only: an operator puts bob's in the vault, and alice has none yet");
// the command runs beside the servers of this process, which must keep answering while it does
const cli = (args: string[], env: Record<string, string> = {}) =>
  new Promise<{ stdout: string; stderr: string }>((done) => {
    execFile(process.execPath, [resolve(import.meta.dirname, "..", "src", "cli.ts"), "vault", ...args, "--config", fx.configFile], { encoding: "utf8", env: { ...process.env, ...env } }, (_error, stdout, stderr) => done({ stdout, stderr }));
  });
const bobsToken = `op_${randomBytes(12).toString("hex")}`;
operatorTokens.set(bobsToken, "bob@wiki");
const put = await cli(["put", "--upstream", "wiki", "--subject", "bob", "--value-env", "EXAMPLE_BOB_WIKI"], { EXAMPLE_BOB_WIKI: bobsToken });
console.log(`   ${put.stdout.trim()}`);
const bob = await ask("bob", "wiki.whoami");
const alice = await ask("alice", "wiki.whoami");
console.log(`   bob: ${bob.text}`);
console.log(`   alice: ${alice.p.execution.status}: ${alice.p.execution.status === "withheld" ? String(alice.p.execution.reason) : ""}`);

step(3, "alice consents at the wiki through the single-use link that the operator mints for her");
auth.signedIn = "alice@wiki";
const connect = await cli(["connect", "--upstream", "wiki", "--subject", "alice"]);
console.log(`   ${connect.stderr.trim()}`);
const link = new URL(connect.stdout.trim());
const page = await fetch(link);
console.log(`   the link opens a page that names alice and asks for a confirmation: ${page.status}, and spends nothing`);
const confirmed = await fetch(link.origin + link.pathname, { method: "POST", redirect: "manual", headers: { origin: link.origin, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ link: link.searchParams.get("link")! }) });
const back = (await fetch(confirmed.headers.get("location")!, { redirect: "manual" })).headers.get("location")!;
const cookie = confirmed.headers.getSetCookie()[0]!.split(";")[0]!;
const done = await fetch(back, { headers: { cookie } });
console.log(`   the gateway answered the browser: ${done.status} ${(await done.text()).trim()}`);
const again = await fetch(back, { headers: { cookie } });
const aliceNow = await ask("alice", "wiki.whoami");
console.log(`   alice: ${aliceNow.text}`);
console.log(`      receipt: credential ${aliceNow.p.credentials?.[0]?.kind}, entry ${aliceNow.p.credentials?.[0]?.id}, source ${aliceNow.p.credentials?.[0]?.source}; the link used again: ${again.status}`);

step(4, "every receipt verifies, and none holds a token");
const secrets = [bobsToken, process.env.EXAMPLE_EXCHANGE_SECRET, process.env.EXAMPLE_WIKI_SECRET, process.env.EXAMPLE_VAULT_KEY, ...tickets.requests.flatMap((r) => (r.authorization ? [r.authorization.slice(7)] : [])), ...wiki.requests.flatMap((r) => (r.authorization ? [r.authorization.slice(7)] : []))];
const files = readdirSync(fx.receiptsDir).filter((f) => f.endsWith(".json")).map((f) => readFileSync(`${fx.receiptsDir}/${f}`, "utf8")).join("\n");
const decoded = receipts.map((b) => Buffer.from(b.envelope.payload, "base64").toString()).join("\n");
console.log(`   ${receipts.length} receipts; all verify: ${receipts.every((b) => verifyBundle(b, keys).ok)}; tokens found in them: ${secrets.filter((t) => files.includes(t!) || decoded.includes(t!)).length}`);

await gateway.close();
await host.close();
await tickets.close();
await wiki.close();
await auth.close();
await as.close();

if (seen.join() !== "alice,bob" || new Set(tickets.calls.map((c) => c.session)).size !== 2 ||
  JSON.parse(bob.text).subject !== "bob@wiki" || alice.p.execution.status !== "withheld" || JSON.parse(aliceNow.text).subject !== "alice@wiki" ||
  aliceNow.p.credentials?.[0]?.source !== "consent" || again.status !== 400 || done.status !== 200 ||
  !receipts.every((b) => verifyBundle(b, keys).ok) || secrets.some((t) => files.includes(t!) || decoded.includes(t!))) {
  throw new Error("the credentials per user did not behave as described");
}
console.log("\nOK");
