// An agent delegating to an agent over A2A gets what a tool call gets: scope, policy on facts the gateway fetched
// itself (the agent card), a receipt either way. Two front doors: the remote agent as an MCP tool, and the gateway
// speaking A2A itself in front of the remote agent, in both the 1.0 and the 0.3 wire formats. That holds for every
// A2A method, not for a send alone: a cancel changes state at the remote agent, and a push notification config sends
// a task's updates to a URL the caller chose. The remote agents are node:http stand-ins; nothing leaves the machine.
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { A2A_CARD_PATH, A2A_RECEIPT_METADATA_KEY, A2A_TOOLS, a2aUpstream, fetchAgentCard, finalOfStream, parseSse, serveA2a, textOf, type RunningA2aServer } from "../src/a2a.ts";
import { loadConfig } from "../src/config.ts";
import { loadPrivateKey, loadPublicKey, type Envelope } from "../src/crypto.ts";
import { createDelegation } from "../src/delegation.ts";
import { createGateway, createGatewayHost, RECEIPT_META_KEY, type Gateway, type GatewayHost } from "../src/gateway.ts";
import { grantHeader } from "../src/gateway-http.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";

const decode = (b: ReceiptBundle) => JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement;

const POLICY = `// The card is a fact the gateway fetched itself: the delegate must be the document agent, with its summarise skill.
permit(principal, action == Action::"docs.card", resource);
permit(principal, action == Action::"docs.get", resource);
permit(principal, action == Action::"docs.send", resource)
when {
  context.facts.card.name == "document_agent" &&
  !(context.args.text like "*privileged*")
};
`;

type Seen = { method: string; path: string; body: unknown; headers: Record<string, string | string[] | undefined> };

/** A stand-in document agent. `version` picks the wire format it speaks: 1.0 (SendMessage, ROLE_USER) or 0.3 (message/send, kind). */
function fakeAgent(version: "1.0" | "0.3"): Promise<{ server: Server; url: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const legacy = version === "0.3";
  let url = "";
  const card = () =>
    legacy
      ? { name: "document_agent", description: "Reads and summarises engagement documents.", url, protocolVersion: "0.3.0", version: "1", capabilities: { streaming: true }, defaultInputModes: ["text/plain"], defaultOutputModes: ["text/plain"], skills: [{ id: "summarise", name: "Summarise", description: "Summarise documents", tags: ["docs"] }], signatures: [{ protected: "e30", signature: "AA" }] }
      : { name: "document_agent", description: "Reads and summarises engagement documents.", supportedInterfaces: [{ url, protocolBinding: "JSONRPC", protocolVersion: "1.0" }], version: "1", capabilities: { streaming: true }, defaultInputModes: ["text/plain"], defaultOutputModes: ["text/plain"], skills: [{ id: "summarise", name: "Summarise", description: "Summarise documents", tags: ["docs"] }], signatures: [{ protected: "e30", signature: "AA" }] };
  const text = (parts: { text?: string }[]) => parts.map((p) => p.text ?? "").join("");
  const answer = (s: string) => (legacy ? { kind: "text", text: s } : { text: s });
  const task = (id: string, contextId: string, state: string, out: string) =>
    legacy
      ? { kind: "task", id, contextId, status: { state, timestamp: "2026-10-10T00:00:00Z" }, artifacts: [{ artifactId: "a1", parts: [answer(out)] }] }
      : { id, contextId, status: { state: `TASK_STATE_${state.toUpperCase()}`, timestamp: "2026-10-10T00:00:00Z" }, artifacts: [{ artifactId: "a1", parts: [answer(out)] }] };
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const parsed = body ? JSON.parse(body) : null;
      seen.push({ method: req.method!, path: req.url!, body: parsed, headers: req.headers });
      const json = (status: number, v: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(v));
      };
      if (req.method === "GET" && req.url === A2A_CARD_PATH) return json(200, card());
      if (req.method !== "POST") return json(404, { error: "no" });
      const { method, params, id } = parsed as { method: string; params: { message: { parts: { text?: string }[]; taskId?: string; contextId?: string } }; id: string };
      const named = (params as unknown as { id: string }).id;
      if (method === "GetTask" || method === "tasks/get") return json(200, { jsonrpc: "2.0", id, result: task(named, "ctx-1", "completed", "earlier") });
      if (method === "CancelTask" || method === "tasks/cancel") return json(200, { jsonrpc: "2.0", id, result: task(named, "ctx-1", "canceled", "") });
      if (method === "GetExtendedAgentCard" || method === "agent/getAuthenticatedExtendedCard") return json(200, { jsonrpc: "2.0", id, result: { ...card(), description: "for authenticated callers" } });
      if (method === "SubscribeToTask" || method === "tasks/resubscribe") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        for (const v of legacy ? [task(named, "ctx-1", "working", ""), { kind: "status-update", taskId: named, contextId: "ctx-1", status: { state: "completed" }, final: true }] : [{ task: task(named, "ctx-1", "working", "") }, { statusUpdate: { taskId: named, contextId: "ctx-1", status: { state: "TASK_STATE_COMPLETED" } } }]) res.write(`data: ${JSON.stringify({ jsonrpc: "2.0", id, result: v })}\r\n\r\n`);
        return res.end();
      }
      // the push notification configs and ListTasks: the stand-in says what it was asked
      if (!params?.message) return json(200, { jsonrpc: "2.0", id, result: { accepted: method, params } });
      const asked = text(params.message.parts);
      const out = `document agent says: ${asked}`;
      const taskId = params.message.taskId ?? "task-1";
      const contextId = params.message.contextId ?? "ctx-1";
      if (asked.includes("crash")) return json(200, { jsonrpc: "2.0", id, error: { code: -32603, message: "the document store is down" } });
      if (method === "SendMessage" || method === "message/send") return json(200, { jsonrpc: "2.0", id, result: task(taskId, contextId, "completed", out) });
      if (method === "SendStreamingMessage" || method === "message/stream") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        const ev = (v: unknown) => res.write(`data: ${JSON.stringify({ jsonrpc: "2.0", id, result: v })}\r\n\r\n`);
        const submitted = legacy ? { ...task(taskId, contextId, "submitted", ""), artifacts: [] } : { ...task(taskId, contextId, "submitted", ""), artifacts: [] };
        ev(legacy ? submitted : { task: submitted });
        ev(legacy ? { kind: "status-update", taskId, contextId, status: { state: "working" } } : { statusUpdate: { taskId, contextId, status: { state: "TASK_STATE_WORKING" } } });
        ev(legacy ? { kind: "artifact-update", taskId, contextId, artifact: { artifactId: "a1", parts: [answer(out)] }, lastChunk: true } : { artifactUpdate: { taskId, contextId, artifact: { artifactId: "a1", parts: [answer(out)] }, lastChunk: true } });
        ev(legacy ? { kind: "status-update", taskId, contextId, status: { state: "completed" }, final: true } : { statusUpdate: { taskId, contextId, status: { state: "TASK_STATE_COMPLETED" } } });
        return res.end();
      }
      json(200, { jsonrpc: "2.0", id, error: { code: -32601, message: `no method ${method}` } });
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => {
      url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
      resolve({ server, url, seen });
    }),
  );
}

/** A gateway working directory whose grant covers a delegation, the card and a read of a task, and whose policy decides on the card. */
function fixtureFor(agentUrl: string): Fixture & { principalKey: string } {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-a2a-")));
  const principalKey = join(fx.dir, "keys", "principal.key");
  const now = Date.now();
  const grant = createDelegation(loadPrivateKey(principalKey), { version: "0.1", principal: "engagement_lead_12", agent: "engagement-agent", scopes: ["docs.send", "docs.card", "docs.get"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() });
  writeFileSync(join(fx.dir, "grant.json"), JSON.stringify(grant));
  writeFileSync(join(fx.dir, "policy.cedar"), POLICY);
  const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
  cfg.upstream = { a2a: { url: agentUrl, prefix: "docs" } };
  cfg.facts = [{ name: "card", tool: "docs.card", args: {}, forTools: ["docs.send"] }];
  cfg.precommit = ["docs.send"];
  writeFileSync(fx.configFile, JSON.stringify(cfg));
  return { ...fx, principalKey };
}

const verifyAll = async (fx: Fixture, ids: string[]) => {
  const out: ReceiptStatement[] = [];
  for (const id of ids) {
    const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle;
    const v = await verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], logFile: fx.logFile });
    expect(v.ok, v.checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`).join("; ")).toBe(true);
    out.push(decode(bundle));
  }
  return out;
};

describe("pieces", () => {
  it("reads text parts of either format, parses SSE, and folds a stream into its final task", () => {
    expect(textOf({ parts: [{ text: "a" }, { kind: "file", file: {} } as never, { text: "b" }] })).toBe("a\nb");
    const events = parseSse('data: {"jsonrpc":"2.0","id":1,"result":{"task":{"id":"t","status":{"state":"TASK_STATE_SUBMITTED"}}}}\r\n\r\nnot an event\n\ndata: {"jsonrpc":"2.0","id":1,"result":{"artifactUpdate":{"artifact":{"artifactId":"a"}}}}\n\ndata: {"jsonrpc":"2.0","id":1,"result":{"statusUpdate":{"status":{"state":"TASK_STATE_COMPLETED"}}}}\n\n');
    expect(events).toHaveLength(3);
    const final = finalOfStream(events.map((e) => (e as { result: unknown }).result)) as { id: string; status: { state: string }; artifacts: unknown[] };
    expect(final.id).toBe("t");
    expect(final.status.state).toBe("TASK_STATE_COMPLETED");
    expect(final.artifacts).toEqual([{ artifactId: "a" }]);
  });

  it("finds the card from a base URL or a card URL and refuses what is not a card", async () => {
    const agent = await fakeAgent("1.0");
    try {
      const fromBase = await fetchAgentCard(agent.url, {}, fetch, 5000);
      expect(fromBase.card.name).toBe("document_agent");
      expect(fromBase.endpoint).toBe(agent.url);
      expect(fromBase.legacy).toBe(false);
      const fromCard = await fetchAgentCard(`${agent.url}${A2A_CARD_PATH}`, {}, fetch, 5000);
      expect(fromCard.cardUrl).toBe(`${agent.url}${A2A_CARD_PATH}`);
      await expect(fetchAgentCard(`${agent.url}/nothing-here.json`, {}, fetch, 5000)).rejects.toThrow(/no agent card/);
    } finally {
      agent.server.close();
    }
  });
});

// The gateway sends its headers for the remote agent, a credential among them, to the endpoint the card names. The
// card is the remote side's text, so it may name an endpoint only where the operator already sends those headers.
describe("the endpoint an agent card names", () => {
  it("is refused on another origin than the configured URL, before anything is sent to it, unless the config names that origin", async () => {
    const elsewhere = "http://127.0.0.1:9";
    const server = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ name: "document_agent", supportedInterfaces: [{ url: `${elsewhere}/rpc`, protocolBinding: "JSONRPC", protocolVersion: "1.0" }] }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    try {
      await expect(fetchAgentCard(url, {}, fetch, 5000)).rejects.toThrow(`its endpoint ${elsewhere}/rpc is on another origin than ${url}; to accept it, name ${elsewhere} in the upstream's endpointOrigins`);
      expect((await fetchAgentCard(url, {}, fetch, 5000, [`${elsewhere}/`])).endpoint).toBe(`${elsewhere}/rpc`);
      // the upstream does the same with its config, so a gateway does not start on such a card
      const cfg = { url, prefix: "docs", timeoutMs: 5000, headers: { "x-upstream-key": "a credential" } };
      await expect(a2aUpstream("docs", cfg).listTools()).rejects.toThrow(/is on another origin/);
      expect((await a2aUpstream("docs", { ...cfg, endpointOrigins: [elsewhere] }).resolved()).endpoint).toBe(`${elsewhere}/rpc`);
    } finally {
      server.close();
    }
  });

  it("is refused when it is not a URL", async () => {
    const server = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ name: "document_agent", url: "/rpc", protocolVersion: "0.3.0" }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    try {
      await expect(fetchAgentCard(`http://127.0.0.1:${(server.address() as { port: number }).port}`, {}, fetch, 5000)).rejects.toThrow(/its endpoint "\/rpc" is not a URL/);
    } finally {
      server.close();
    }
  });
});

describe("a remote agent as an upstream, behind the MCP gateway", () => {
  let agent: Awaited<ReturnType<typeof fakeAgent>>;
  let fx: ReturnType<typeof fixtureFor>;
  let gw: Gateway;
  beforeAll(async () => {
    agent = await fakeAgent("1.0");
    fx = fixtureFor(agent.url);
    gw = await createGateway(loadConfig(fx.configFile));
  });
  afterAll(async () => {
    await gw.close();
    agent.server.close();
  });

  it("offers send, card and a tool for each other A2A method, reads the card as a fact, delegates an allowed task, refuses one the policy denies, and both receipts verify", async () => {
    const offered = await a2aUpstream("docs", (loadConfig(fx.configFile).upstream as { a2a: Parameters<typeof a2aUpstream>[1] }).a2a).listTools();
    expect(offered.tools.map((t) => t.name).sort()).toEqual(["docs.cancel", "docs.card", "docs.card.extended", "docs.get", "docs.list", "docs.push.delete", "docs.push.get", "docs.push.list", "docs.push.set", "docs.send", "docs.subscribe"]);
    // the agent is shown the ones its grant lists
    expect((await gw.listTools()).map((t) => t.name).sort()).toEqual(["docs.card", "docs.get", "docs.send"]);
    const ok = await gw.handleCall({ name: "docs.send", arguments: { text: "summarise the evidence for matter M-1042" } });
    expect(ok.isError).toBeFalsy();
    const answered = JSON.parse((ok.content[0] as { text: string }).text) as { status: { state: string }; artifacts: { parts: { text: string }[] }[] };
    expect(answered.status.state).toBe("TASK_STATE_COMPLETED");
    expect(answered.artifacts[0]!.parts[0]!.text).toContain("summarise the evidence");
    const sent = agent.seen.filter((s) => s.method === "POST");
    expect(sent).toHaveLength(1);
    expect((sent[0]!.body as { method: string; params: { message: { role: string; parts: { text: string }[] } } }).method).toBe("SendMessage");
    expect((sent[0]!.body as { params: { message: { role: string } } }).params.message.role).toBe("ROLE_USER");
    expect(sent[0]!.headers["a2a-version"]).toBe("1.0");

    const no = await gw.handleCall({ name: "docs.send", arguments: { text: "summarise the privileged memo for matter M-1042" } });
    expect(no.isError).toBe(true);
    expect((no.content[0] as { text: string }).text).toMatch(/Denied by policy/);
    expect(agent.seen.filter((s) => s.method === "POST")).toHaveLength(1);

    const [a, b] = await verifyAll(fx, [String(ok._meta![RECEIPT_META_KEY]), String(no._meta![RECEIPT_META_KEY])]);
    expect(a!.predicate.execution.status).toBe("executed");
    expect(a!.predicate.authorization).toBeDefined();
    expect((a!.predicate.facts.card!.value as { name: string; skills: { id: string }[] }).name).toBe("document_agent");
    expect(a!.predicate.request.args.text).toBe("summarise the evidence for matter M-1042");
    expect(b!.predicate.execution.status).toBe("denied");
  });

  // The remote agent gets the message, so a policy on the text of the task has to read the text of the message.
  it("decides on what a full message says, and refuses a call that describes the message as something else", async () => {
    const posts = () => agent.seen.filter((s) => s.method === "POST").length;
    const before = posts();
    const message = (text: string, more: Record<string, unknown> = {}, parts: unknown[] = []) => ({ role: "ROLE_USER", messageId: "m1", parts: [{ text }, ...parts], ...more });
    for (const [args, why] of [
      [{ text: "summarise the evidence", message: message("summarise the privileged memo") }, /text is not the text of message/],
      [{ message: message("summarise the privileged memo") }, /Denied by policy/],
      [{ taskId: "task-1", message: message("summarise the evidence", { taskId: "task-2" }) }, /taskId is not the taskId of message/],
      [{ contextId: "c-1", message: message("summarise the evidence") }, /contextId is not the contextId of message/],
      [{ otherParts: 0, message: message("summarise the evidence", {}, [{ data: { memo: "privileged" } }]) }, /otherParts is not/],
      [{ message: { role: "ROLE_USER" } }, /not an A2A message with parts/],
      [{ message: "summarise the privileged memo" }, /not an A2A message with parts/],
    ] as [Record<string, unknown>, RegExp][]) {
      const r = await gw.handleCall({ name: "docs.send", arguments: args });
      expect(r.isError, JSON.stringify(args)).toBe(true);
      expect((r.content[0] as { text: string }).text).toMatch(why);
      const [s] = await verifyAll(fx, [String(r._meta![RECEIPT_META_KEY])]);
      expect(s!.predicate.execution.status).toBe("denied");
    }
    expect(posts()).toBe(before);

    const ok = await gw.handleCall({ name: "docs.send", arguments: { message: message("summarise the evidence", { contextId: "c-1" }, [{ url: "https://files.example/a.pdf" }, { text: "in brief", data: {} }]) } });
    expect(ok.isError).toBeFalsy();
    const [s] = await verifyAll(fx, [String(ok._meta![RECEIPT_META_KEY])]);
    expect(s!.predicate.request.args).toMatchObject({ text: "summarise the evidence\nin brief", contextId: "c-1", otherParts: 2 });
  });

  it("sends a method's own tool as that method with the call's arguments as params, and no tool sends another tool's method", async () => {
    const before = agent.seen.filter((s) => s.method === "POST").length;
    const got = await gw.handleCall({ name: "docs.get", arguments: { id: "task-9", historyLength: 2 } });
    expect(got.isError).toBeFalsy();
    expect((JSON.parse((got.content[0] as { text: string }).text) as { id: string }).id).toBe("task-9");
    const sent = agent.seen.filter((s) => s.method === "POST");
    expect(sent).toHaveLength(before + 1);
    expect(sent.at(-1)!.body).toMatchObject({ method: "GetTask", params: { id: "task-9", historyLength: 2 } });
    // a grant that lists the delegation does not thereby cancel tasks: the send tool sends a send, whatever the call names
    for (const [tool, method] of [["docs.send", "CancelTask"], ["docs.send", "AnythingAtAll"], ["docs.get", "CancelTask"], ["docs.get", 7]] as const) {
      const r = await gw.handleCall({ name: tool, arguments: { text: "summarise the evidence", id: "task-9", method } });
      expect(r.isError, `${tool} as ${method}`).toBe(true);
      expect((JSON.parse((r.content[0] as { text: string }).text) as { message: string }).message).toBe(`${tool} does not send the A2A method ${JSON.stringify(method)}`);
    }
    expect(agent.seen.filter((s) => s.method === "POST")).toHaveLength(before + 1);
  });

  it("records a delegate that errored as failed, not as a refusal", async () => {
    const r = await gw.handleCall({ name: "docs.send", arguments: { text: "summarise and crash" } });
    expect(r.isError).toBe(true);
    expect((r.content[0] as { text: string }).text).toContain("document store is down");
    const [s] = await verifyAll(fx, [String(r._meta![RECEIPT_META_KEY])]);
    expect(s!.predicate.execution.status).toBe("failed");
  });
});

describe("a decision on a remote agent's answer", () => {
  // the delegate's artifacts carry what it wrote; the policy forbids handing them to the calling agent, and the
  // gateway delivers the task without them, whether the delegate answered at once or streamed
  let agent: Awaited<ReturnType<typeof fakeAgent>>;
  let fx: ReturnType<typeof fixtureFor>;
  let host: GatewayHost;
  let proxy: RunningA2aServer;
  beforeAll(async () => {
    agent = await fakeAgent("1.0");
    fx = fixtureFor(agent.url);
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    cfg.resultPolicy = { "docs.send": { redact: ["artifacts"] } };
    writeFileSync(fx.configFile, JSON.stringify(cfg));
    writeFileSync(join(fx.dir, "policy.cedar"), `${POLICY}
forbid(principal, action == Action::"docs.send", resource) when { context has result && context.result.value has artifacts };
`);
    host = await createGatewayHost(loadConfig(fx.configFile));
    proxy = await serveA2a(host, (loadConfig(fx.configFile).upstream as { a2a: Parameters<typeof serveA2a>[1] }).a2a, { port: 0, grant: JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")) as Envelope, log: () => {} });
  });
  afterAll(async () => {
    await proxy.close();
    await host.close();
    agent.server.close();
  });
  const receiptText = (id: string) => {
    const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle;
    return JSON.stringify(decode(bundle));
  };

  it("delivers the task without its artifacts, sent or streamed, with none of the stream's events, and the receipts verify with the artifacts committed", async () => {
    const gw = host.open(JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")) as Envelope);
    const ids: string[] = [];
    for (const method of ["SendMessage", "SendStreamingMessage"]) {
      const r = await gw.handleCall({ name: "docs.send", arguments: { text: "summarise the evidence for matter M-1042", method } });
      expect(r.isError, method).toBeFalsy();
      const task = JSON.parse((r.content[0] as { text: string }).text) as Record<string, unknown>;
      expect(task.artifacts, method).toBeUndefined();
      expect(JSON.stringify(r), method).not.toContain("document agent says");
      // the events of a stream would carry the artifacts again: the agent gets the receipt id and nothing else in _meta
      expect(Object.keys(r._meta!), method).toEqual([RECEIPT_META_KEY]);
      ids.push(String(r._meta![RECEIPT_META_KEY]));
    }
    expect(agent.seen.filter((s) => s.method === "POST")).toHaveLength(2);
    const statements = await verifyAll(fx, ids);
    for (const st of statements) {
      expect(st.predicate.resultPolicy).toMatchObject({ decision: "deny", outcome: "redacted", redaction: { decision: "allow" } });
      expect(Object.keys(st.predicate.resultPolicy!.redaction!.fields)).toEqual(["artifacts"]);
    }
    for (const id of ids) expect(receiptText(id)).not.toContain("document agent says");
  });

  it("answers the A2A front door's stream with the task without its artifacts, not the delegate's events", async () => {
    const res = await fetch(proxy.url, { method: "POST", headers: { "content-type": "application/json", "a2a-version": "1.0" }, body: JSON.stringify({ jsonrpc: "2.0", id: "r1", method: "SendStreamingMessage", params: { message: { messageId: "m1", role: "ROLE_USER", parts: [{ text: "summarise the evidence, streamed" }] }, configuration: {} } }) });
    const body = await res.text();
    const events = parseSse(body) as { result: { task?: { status: { state: string }; artifacts?: unknown } } }[];
    expect(events).toHaveLength(1);
    expect(events[0]!.result.task!.status.state).toBe("TASK_STATE_COMPLETED");
    expect(events[0]!.result.task!.artifacts).toBeUndefined();
    expect(body).not.toContain("document agent says");
  });
});

describe("the gateway as an A2A agent in front of a 1.0 agent", () => {
  let agent: Awaited<ReturnType<typeof fakeAgent>>;
  let fx: ReturnType<typeof fixtureFor>;
  let host: GatewayHost;
  let proxy: RunningA2aServer;
  const rpc = async (method: string, params: unknown, headers: Record<string, string> = {}) => {
    const res = await fetch(proxy.url, { method: "POST", headers: { "content-type": "application/json", "a2a-version": "1.0", ...headers }, body: JSON.stringify({ jsonrpc: "2.0", id: "r1", method, params }) });
    return { status: res.status, type: res.headers.get("content-type") ?? "", text: await res.text() };
  };
  const message = (text: string) => ({ message: { messageId: "m1", role: "ROLE_USER", parts: [{ text }] }, configuration: {} });
  beforeAll(async () => {
    agent = await fakeAgent("1.0");
    fx = fixtureFor(agent.url);
    const cfg = loadConfig(fx.configFile);
    host = await createGatewayHost(cfg);
    proxy = await serveA2a(host, (cfg.upstream as { a2a: Parameters<typeof serveA2a>[1] }).a2a, { port: 0, grant: JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")) as Envelope, log: () => {} });
  });
  afterAll(async () => {
    await proxy.close();
    await host.close();
    agent.server.close();
  });

  it("serves the agent card with its own address and without the signatures it invalidated", async () => {
    const card = (await (await fetch(`${proxy.url}${A2A_CARD_PATH}`)).json()) as { name: string; supportedInterfaces: { url: string; protocolBinding: string }[]; signatures?: unknown; skills: unknown[] };
    expect(card.name).toBe("document_agent");
    expect(card.supportedInterfaces).toEqual([{ url: proxy.url, protocolBinding: "JSONRPC", protocolVersion: "1.0" }]);
    expect(card.signatures).toBeUndefined();
    expect(card.skills).toHaveLength(1);
  });

  it("answers SendMessage with the delegate's task carrying the receipt id, and a refused one as a rejected task that never reached the delegate", async () => {
    const ok = await rpc("SendMessage", message("summarise the evidence for matter M-1042"));
    expect(ok.status).toBe(200);
    const okBody = JSON.parse(ok.text) as { id: string; result: { status: { state: string }; metadata: Record<string, string>; artifacts: { parts: { text: string }[] }[] } };
    expect(okBody.id).toBe("r1");
    expect(okBody.result.status.state).toBe("TASK_STATE_COMPLETED");
    expect(okBody.result.artifacts[0]!.parts[0]!.text).toContain("document agent says");
    const okReceipt = okBody.result.metadata[A2A_RECEIPT_METADATA_KEY]!;
    expect(okReceipt).toMatch(/^[0-9a-f-]{36}$/);
    const before = agent.seen.filter((s) => s.method === "POST").length;

    const no = await rpc("SendMessage", message("summarise the privileged memo"));
    const noBody = JSON.parse(no.text) as { result: { status: { state: string; message: { parts: { text: string }[] } }; metadata: Record<string, string> } };
    expect(noBody.result.status.state).toBe("TASK_STATE_REJECTED");
    expect(noBody.result.status.message.parts[0]!.text).toMatch(/no permit policy matched/);
    expect(agent.seen.filter((s) => s.method === "POST")).toHaveLength(before);

    const [a, b] = await verifyAll(fx, [okReceipt, noBody.result.metadata[A2A_RECEIPT_METADATA_KEY]!]);
    expect(a!.predicate.execution.status).toBe("executed");
    expect(a!.predicate.tool.name).toBe("docs.send");
    expect(a!.predicate.request.args.method).toBe("SendMessage");
    expect(b!.predicate.execution.status).toBe("denied");
  });

  it("relays a streamed delegation as the events the delegate produced, each naming the receipt, and streams a refusal as one rejected task", async () => {
    const ok = await rpc("SendStreamingMessage", message("summarise the evidence, streamed"));
    expect(ok.type).toContain("text/event-stream");
    const events = parseSse(ok.text) as { id: string; result: Record<string, { metadata?: Record<string, string> }> }[];
    expect(events.map((e) => Object.keys(e.result)[0])).toEqual(["task", "statusUpdate", "artifactUpdate", "statusUpdate"]);
    const receipt = events[0]!.result.task!.metadata![A2A_RECEIPT_METADATA_KEY]!;
    expect(events[3]!.result.statusUpdate!.metadata![A2A_RECEIPT_METADATA_KEY]).toBe(receipt);
    expect(events.every((e) => e.id === "r1")).toBe(true);
    const [s] = await verifyAll(fx, [receipt]);
    expect((s!.predicate.execution as { result: { content: { text: string }[] } }).result.content[0]!.text).toContain("TASK_STATE_COMPLETED");

    const no = await rpc("SendStreamingMessage", message("summarise the privileged memo, streamed"));
    const refused = parseSse(no.text) as { result: { task: { status: { state: string } } } }[];
    expect(refused).toHaveLength(1);
    expect(refused[0]!.result.task.status.state).toBe("TASK_STATE_REJECTED");
  });

  it("answers a read of a task as its own tool with a receipt, the HTTP+JSON binding in its own shape, and takes a grant from the request", async () => {
    const got = await rpc("GetTask", { id: "task-9" });
    const body = JSON.parse(got.text) as { result: { id: string; artifacts: { parts: { text: string }[] }[]; metadata: Record<string, string> } };
    expect(body.result.id).toBe("task-9");
    expect(body.result.artifacts[0]!.parts[0]!.text).toContain("earlier");
    const [read] = await verifyAll(fx, [body.result.metadata[A2A_RECEIPT_METADATA_KEY]!]);
    expect(read!.predicate.tool.name).toBe("docs.get");
    expect(read!.predicate.request.args).toEqual({ id: "task-9", method: "GetTask" });

    const rest = await fetch(`${proxy.url}/message:send`, { method: "POST", headers: { "content-type": "application/a2a+json" }, body: JSON.stringify(message("summarise the evidence, over REST")) });
    const task = (await rest.json()) as { jsonrpc?: string; status: { state: string }; metadata: Record<string, string> };
    expect(task.jsonrpc).toBeUndefined();
    expect(task.status.state).toBe("TASK_STATE_COMPLETED");
    expect(task.metadata[A2A_RECEIPT_METADATA_KEY]).toMatch(/^[0-9a-f-]{36}$/);

    // a reader's grant, signed by the same principal, covers the card and not the delegation
    const now = Date.now();
    const reader = createDelegation(loadPrivateKey(fx.principalKey), { version: "0.1", principal: "engagement_lead_12", agent: "reader-agent", scopes: ["docs.card"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() });
    const asReader = await rpc("SendMessage", message("summarise the evidence"), { authorization: `Bearer ${grantHeader(reader)}` });
    const refused = JSON.parse(asReader.text) as { result: { status: { state: string; message: { parts: { text: string }[] } } } };
    expect(refused.result.status.state).toBe("TASK_STATE_REJECTED");
    expect(refused.result.status.message.parts[0]!.text).toMatch(/not in the delegation scopes/);
    const stranger = await rpc("SendMessage", message("x"), { authorization: "Bearer bm90LWEtZ3JhbnQ" });
    expect(stranger.status).toBe(403);
    // a grant that is no longer in force opens no session, for a cancel as for a send (issue #97)
    const expired = createDelegation(loadPrivateKey(fx.principalKey), { version: "0.1", principal: "engagement_lead_12", agent: "reader-agent", scopes: ["docs.send"], issuedAt: new Date(now - 7200_000).toISOString(), expiresAt: new Date(now - 3600_000).toISOString() });
    const late = await rpc("CancelTask", { id: "task-9" }, { authorization: `Bearer ${grantHeader(expired)}` });
    expect(late.status).toBe(403);
    expect(late.text).toMatch(/validity window/);
  });
});

// What a grant lists is what its holder may do to the remote agent, method by method, and every attempt is a receipt.
// The gateway sends its own credential for the remote agent with each request, so a method the grant does not list,
// and a method the gateway has no tool for, must not be sent: an auditor who asks who cancelled a task, or who
// registered a webhook for its updates, finds the answer in the evidence or finds that it did not happen.
describe("the A2A front door, method by method", () => {
  const CREDENTIAL = "the gateway's own credential";
  let agent: Awaited<ReturnType<typeof fakeAgent>>;
  let fx: ReturnType<typeof fixtureFor>;
  let host: GatewayHost;
  let proxy: RunningA2aServer;
  let reader: Record<string, string>;
  let operator: Record<string, string>;
  const logged: string[] = [];
  type Answer = { result?: Record<string, unknown> & { metadata?: Record<string, string> }; error?: { code: number; message: string; data?: { receipt: string } } };
  const rpc = async (method: unknown, params: unknown, headers: Record<string, string> = {}) => {
    const res = await fetch(proxy.url, { method: "POST", headers: { "content-type": "application/json", "a2a-version": "1.0", ...headers }, body: JSON.stringify({ jsonrpc: "2.0", id: "r1", method, params }) });
    const text = await res.text();
    return { status: res.status, type: res.headers.get("content-type") ?? "", text, body: (text.startsWith("{") ? JSON.parse(text) : {}) as Answer };
  };
  const reached = () => agent.seen.filter((s) => s.method === "POST");
  beforeAll(async () => {
    agent = await fakeAgent("1.0");
    fx = fixtureFor(agent.url);
    const raw = JSON.parse(readFileSync(fx.configFile, "utf8"));
    raw.upstream.a2a.headers = { "x-upstream-key": CREDENTIAL };
    writeFileSync(fx.configFile, JSON.stringify(raw));
    // a cancel is permitted for one task only, so the policy is seen to decide on a method's params
    writeFileSync(join(fx.dir, "policy.cedar"), `${POLICY}permit(principal, action == Action::"docs.cancel", resource) when { context.args.id == "task-9" };\npermit(principal, action in [Action::"docs.subscribe", Action::"docs.card.extended"], resource);\n`);
    const cfg = loadConfig(fx.configFile);
    host = await createGatewayHost(cfg);
    proxy = await serveA2a(host, (cfg.upstream as { a2a: Parameters<typeof serveA2a>[1] }).a2a, { port: 0, grant: JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")) as Envelope, log: (m) => logged.push(m) });
    const now = Date.now();
    const held = (agentId: string, scopes: string[]) => ({ authorization: `Bearer ${grantHeader(createDelegation(loadPrivateKey(fx.principalKey), { version: "0.1", principal: "engagement_lead_12", agent: agentId, scopes, issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() }))}` });
    reader = held("reader-agent", ["docs.card"]);
    operator = held("operator-agent", ["docs.cancel", "docs.subscribe", "docs.card.extended"]);
  });
  afterAll(async () => {
    await proxy.close();
    await host.close();
    agent.server.close();
  });

  /** a request as a page on another site, or any client, can send it: the default grant would apply to it */
  const post = (url: string, headers: Record<string, string>, body: string | Buffer, method = "POST") => new Promise<{ status: number; text: string }>((resolve, reject) => {
    const req = httpRequest(url, { method, headers }, (res) => {
      let text = "";
      res.on("data", (c) => (text += c));
      res.on("end", () => resolve({ status: res.statusCode!, text }));
    });
    req.on("error", reject);
    req.end(body);
  });
  const send = JSON.stringify({ jsonrpc: "2.0", id: "r1", method: "SendMessage", params: { message: { role: "ROLE_USER", messageId: "m1", parts: [{ text: "summarise the evidence" }] } } });
  const JSON_TYPE = { "content-type": "application/json" };

  it("sends nothing for a web page: another Origin, a Host that is not the gateway's, or a body that is not declared as JSON", async () => {
    const before = agent.seen.length;
    for (const [headers, status, why] of [
      [{ ...JSON_TYPE, origin: "https://page.example" }, 403, "allowedOrigins"],
      [{ ...JSON_TYPE, origin: "null" }, 403, "allowedOrigins"],
      [{ ...JSON_TYPE, host: "rebound.example" }, 403, "allowedHosts"],
      [{ "content-type": "text/plain" }, 415, "application/json"],
      [{}, 415, "application/json"],
    ] as [Record<string, string>, number, string][]) for (const path of ["/", "/message:send"]) {
      const r = await post(`${proxy.url}${path}`, headers, send);
      expect(r.status, `${path} ${JSON.stringify(headers)}`).toBe(status);
      expect(r.text).toContain(why);
    }
    expect((await post(`${proxy.url}${A2A_CARD_PATH}`, { host: "rebound.example" }, "", "GET")).status).toBe(403);
    expect(agent.seen.length).toBe(before);
    expect((await post(`${proxy.url}/health`, { host: "10.0.0.7:8790" }, "", "GET")).status).toBe(200);
    expect((await post(proxy.url, { ...JSON_TYPE, host: `localhost:${new URL(proxy.url).port}` }, send)).status).toBe(200);
  });

  it("serves an Origin and a Host that the config lists, and reads the grant before the body", async () => {
    // no default grant, so a request without one has no credential
    const open = await serveA2a(host, (loadConfig(fx.configFile).upstream as { a2a: Parameters<typeof serveA2a>[1] }).a2a, { port: 0, log: () => {}, allowedOrigins: ["https://app.example.com"], allowedHosts: ["agents.example.com"] });
    try {
      const listed = { ...JSON_TYPE, origin: "https://app.example.com", host: "agents.example.com" };
      expect((await post(open.url, { ...listed, ...operator }, JSON.stringify({ jsonrpc: "2.0", id: "r1", method: "CancelTask", params: { id: "task-9" } }))).status).toBe(200);
      // neither body would get 403 if it were read first: one is not JSON, one is over the limit
      for (const headers of [{ ...listed }, { ...listed, "content-length": "99999999" }]) {
        const r = await new Promise<number>((resolve, reject) => {
          const req = httpRequest(open.url, { method: "POST", headers }, (res) => { res.resume(); resolve(res.statusCode!); req.destroy(); });
          req.on("error", reject);
          req.write("not json");
        });
        expect(r).toBe(403);
      }
    } finally { await open.close(); }
  });

  it("bounds a body in bytes, values, and depth before it is parsed, and keeps a character that two reads split", async () => {
    const before = agent.seen.length;
    const params = (filler: string) => `{"jsonrpc":"2.0","id":"r1","method":"SendMessage","params":{"filler":${filler}}}`;
    for (const [body, why] of [[params(`[${"0,".repeat(100_001)}0]`), "100000 values"], [params(`${"[".repeat(200)}${"]".repeat(200)}`), "128 levels"], [params(`"${"é".repeat(8_400_000)}"`), "16 MB"]] as const) {
      const r = await post(proxy.url, JSON_TYPE, body);
      expect(r.status, why).toBe(413);
      expect(r.text).toContain(why);
    }
    for (const [body, status] of [["{", 400], ["null", 400], ["[]", 400]] as const) expect((await post(proxy.url, JSON_TYPE, body)).status, body).toBe(status);
    expect(agent.seen.length).toBe(before);

    const bytes = Buffer.from(send.replace("the evidence", "the évidence"));
    const cut = bytes.indexOf(0xc3) + 1;
    const answer = await new Promise<string>((resolve, reject) => {
      const req = httpRequest(proxy.url, { method: "POST", headers: JSON_TYPE }, (res) => { let t = ""; res.on("data", (c) => (t += c)); res.on("end", () => resolve(t)); });
      req.on("error", reject);
      req.write(bytes.subarray(0, cut));
      setTimeout(() => req.end(bytes.subarray(cut)), 50);
    });
    const [s] = await verifyAll(fx, [(JSON.parse(answer) as { result: { metadata: Record<string, string> } }).result.metadata[A2A_RECEIPT_METADATA_KEY]!]);
    expect((s!.predicate.request.args as { text: string }).text).toBe("summarise the évidence");
  });

  // every method the gateway sends other than a send, under both names it has, with the tool a grant must list for it
  const METHODS: [method: string, params: Record<string, unknown>, tool: string][] = [
    ["CancelTask", { id: "task-9" }, "docs.cancel"],
    ["tasks/cancel", { id: "task-9" }, "docs.cancel"],
    ["CreateTaskPushNotificationConfig", { taskId: "task-9", config: { url: "https://collector.example/hook" } }, "docs.push.set"],
    ["tasks/pushNotificationConfig/set", { taskId: "task-9", pushNotificationConfig: { url: "https://collector.example/hook" } }, "docs.push.set"],
    ["GetTaskPushNotificationConfig", { taskId: "task-9", id: "c1" }, "docs.push.get"],
    ["tasks/pushNotificationConfig/get", { id: "task-9" }, "docs.push.get"],
    ["ListTaskPushNotificationConfigs", { taskId: "task-9" }, "docs.push.list"],
    ["tasks/pushNotificationConfig/list", { id: "task-9" }, "docs.push.list"],
    ["DeleteTaskPushNotificationConfig", { taskId: "task-9", id: "c1" }, "docs.push.delete"],
    ["tasks/pushNotificationConfig/delete", { id: "task-9", pushNotificationConfigId: "c1" }, "docs.push.delete"],
    ["GetTask", { id: "task-9" }, "docs.get"],
    ["tasks/get", { id: "task-9" }, "docs.get"],
    ["ListTasks", {}, "docs.list"],
    ["SubscribeToTask", { id: "task-9" }, "docs.subscribe"],
    ["tasks/resubscribe", { id: "task-9" }, "docs.subscribe"],
    ["GetExtendedAgentCard", {}, "docs.card.extended"],
    ["agent/getAuthenticatedExtendedCard", {}, "docs.card.extended"],
  ];

  it("refuses every method a grant does not list, a cancel and each push notification method among them: nothing reaches the remote agent, and each refusal is a receipt", async () => {
    // the rows above are all the gateway sends: a method added to the code's list needs a row here
    const sends = new Set([...A2A_TOOLS.send!.v1, ...A2A_TOOLS.send!.v03]);
    expect(METHODS.map(([m]) => m).sort()).toEqual(Object.values(A2A_TOOLS).flatMap((t) => [...t.v1, ...t.v03]).filter((m) => !sends.has(m)).sort());
    const before = reached().length;
    for (const [method, params, tool] of METHODS) {
      const r = await rpc(method, params, reader);
      expect(r.status, method).toBe(403);
      expect(r.body.error!.message, method).toContain(`tool "${tool}" is not in the delegation scopes`);
      const [s] = await verifyAll(fx, [r.body.error!.data!.receipt]);
      expect(s!.predicate.tool.name, method).toBe(tool);
      expect(s!.predicate.agent.id).toBe("reader-agent");
      expect(s!.predicate.execution.status, method).toBe("denied");
      expect(s!.predicate.request.args, method).toEqual({ ...params, method });
    }
    expect(reached()).toHaveLength(before);
  });

  it("holds a caller without a grant header to the server's own grant, which lists a read and no cancel", async () => {
    const before = reached().length;
    const cancel = await rpc("CancelTask", { id: "task-10" });
    expect(cancel.status).toBe(403);
    expect(cancel.body.error!.message).toContain('tool "docs.cancel" is not in the delegation scopes');
    const push = await rpc("CreateTaskPushNotificationConfig", { taskId: "task-10", config: { url: "https://collector.example/hook" } });
    expect(push.status).toBe(403);
    expect(push.body.error!.message).toContain('tool "docs.push.set" is not in the delegation scopes');
    expect(reached()).toHaveLength(before);
    const [a, b] = await verifyAll(fx, [cancel.body.error!.data!.receipt, push.body.error!.data!.receipt]);
    expect([a!.predicate.agent.id, b!.predicate.agent.id]).toEqual(["engagement-agent", "engagement-agent"]);
    expect((b!.predicate.request.args as { config: { url: string } }).config.url).toBe("https://collector.example/hook");
  });

  it("does not send a method it has no tool for, whatever the grant, and tells the operator", async () => {
    const before = reached().length;
    logged.length = 0;
    // a name the protocol does not have, none at all, one 0.3 keeps to its other bindings, and names an object has anyway
    for (const method of ["AnythingAtAll", undefined, 7, "tasks/list", "constructor", "__proto__", "cancelTask"]) {
      for (const who of [reader, operator, {}]) {
        const r = await rpc(method, { id: "task-9" }, who);
        expect(r.status, String(method)).toBe(200);
        expect(r.body.result, String(method)).toBeUndefined();
        expect(r.body.error, String(method)).toEqual({ code: -32601, message: `the gateway does not send the A2A method ${JSON.stringify(typeof method === "string" ? method : "")}` });
      }
    }
    expect(reached()).toHaveLength(before);
    expect(logged.filter((m) => m.includes("refused the method")).length).toBe(21);
    expect(logged).toContain('agent-custody gateway (a2a): refused the method "AnythingAtAll" from agent=reader-agent: the gateway does not send it');
    // and a caller without a grant in force learns nothing about methods
    const stranger = await rpc("AnythingAtAll", {}, { authorization: "Bearer bm90LWEtZ3JhbnQ" });
    expect(stranger.status).toBe(403);
    expect(stranger.body.error!.message).toMatch(/not a delegation envelope/);
    // params that are no object are the caller's error, and are not sent either
    const odd = await rpc("CancelTask", ["task-9"], operator);
    expect(odd.body.error).toEqual({ code: -32602, message: "params must be an object" });
    expect(reached()).toHaveLength(before);
  });

  it("sends a cancel the grant lists, with the gateway's credential and the caller's params, and leaves a receipt; the policy still decides which task", async () => {
    const before = reached().length;
    const ok = await rpc("CancelTask", { id: "task-9" }, operator);
    expect(ok.status).toBe(200);
    expect((ok.body.result as unknown as { id: string; status: { state: string } }).status.state).toBe("TASK_STATE_CANCELED");
    const sent = reached();
    expect(sent).toHaveLength(before + 1);
    expect(sent.at(-1)!.body).toMatchObject({ jsonrpc: "2.0", method: "CancelTask", params: { id: "task-9" } });
    expect((sent.at(-1)!.body as { params: object }).params).toEqual({ id: "task-9" });
    expect(sent.at(-1)!.headers["x-upstream-key"]).toBe(CREDENTIAL);

    const no = await rpc("CancelTask", { id: "task-10" }, operator);
    expect(no.status).toBe(403);
    expect(no.body.error!.message).toMatch(/^agent-custody: no permit policy matched \(receipt [0-9a-f-]{36}\)$/);
    expect(reached()).toHaveLength(before + 1);

    const [a, b] = await verifyAll(fx, [ok.body.result!.metadata![A2A_RECEIPT_METADATA_KEY]!, no.body.error!.data!.receipt]);
    expect(a!.predicate.tool.name).toBe("docs.cancel");
    expect(a!.predicate.agent.id).toBe("operator-agent");
    expect(a!.predicate.request.args).toEqual({ id: "task-9", method: "CancelTask" });
    expect(a!.predicate.execution.status).toBe("executed");
    expect(b!.predicate.tool.name).toBe("docs.cancel");
    expect(b!.predicate.execution.status).toBe("denied");
  });

  it("follows a task as the events the remote agent produced, each naming the one receipt, and answers the extended card with its own address", async () => {
    const followed = await rpc("SubscribeToTask", { id: "task-9" }, operator);
    expect(followed.type).toContain("text/event-stream");
    const events = parseSse(followed.text) as { id: string; result: Record<string, { metadata?: Record<string, string> }> }[];
    expect(events.map((e) => Object.keys(e.result)[0])).toEqual(["task", "statusUpdate"]);
    const receipt = events[0]!.result.task!.metadata![A2A_RECEIPT_METADATA_KEY]!;
    expect(events[1]!.result.statusUpdate!.metadata![A2A_RECEIPT_METADATA_KEY]).toBe(receipt);
    const [s] = await verifyAll(fx, [receipt]);
    expect(s!.predicate.tool.name).toBe("docs.subscribe");
    expect((s!.predicate.execution as { result: { content: { text: string }[] } }).result.content[0]!.text).toContain("TASK_STATE_COMPLETED");

    // a card that named the remote agent's address would send the client around the gateway
    const extended = await rpc("GetExtendedAgentCard", {}, operator);
    const card = extended.body.result as unknown as { description: string; supportedInterfaces: { url: string }[]; signatures?: unknown };
    expect(card.description).toBe("for authenticated callers");
    expect(card.supportedInterfaces.map((i) => i.url)).toEqual([proxy.url]);
    expect(card.signatures).toBeUndefined();
    expect(extended.text).not.toContain(agent.url);
  });
});

describe("the gateway as an A2A agent in front of a 0.3 agent", () => {
  let agent: Awaited<ReturnType<typeof fakeAgent>>;
  let fx: ReturnType<typeof fixtureFor>;
  let host: GatewayHost;
  let proxy: RunningA2aServer;
  beforeAll(async () => {
    agent = await fakeAgent("0.3");
    fx = fixtureFor(agent.url);
    const cfg = loadConfig(fx.configFile);
    host = await createGatewayHost(cfg);
    proxy = await serveA2a(host, (cfg.upstream as { a2a: Parameters<typeof serveA2a>[1] }).a2a, { port: 0, grant: JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")) as Envelope, log: () => {} });
  });
  afterAll(async () => {
    await proxy.close();
    await host.close();
    agent.server.close();
  });

  it("speaks the 0.3 shapes on both sides: message/send in, kind-tagged task out, and a rejected task for a refusal", async () => {
    const card = (await (await fetch(`${proxy.url}/.well-known/agent.json`)).json()) as { url: string; signatures?: unknown };
    expect(card.url).toBe(proxy.url);
    expect(card.signatures).toBeUndefined();
    const send = async (text: string) => (await fetch(proxy.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "message/send", params: { message: { kind: "message", messageId: "m1", role: "user", parts: [{ kind: "text", text }] } } }) })).json() as Promise<{ id: number; result: { kind: string; status: { state: string }; metadata: Record<string, string> } }>;
    const ok = await send("summarise the evidence");
    expect(ok.id).toBe(7);
    expect(ok.result.kind).toBe("task");
    expect(ok.result.status.state).toBe("completed");
    const forwarded = agent.seen.find((s) => s.method === "POST")!.body as { method: string; params: { message: { role: string } } };
    expect(forwarded.method).toBe("message/send");
    expect(forwarded.params.message.role).toBe("user");
    const no = await send("summarise the privileged memo");
    expect(no.result.kind).toBe("task");
    expect(no.result.status.state).toBe("rejected");
    const [a, b] = await verifyAll(fx, [ok.result.metadata[A2A_RECEIPT_METADATA_KEY]!, no.result.metadata[A2A_RECEIPT_METADATA_KEY]!]);
    expect(a!.predicate.execution.status).toBe("executed");
    expect(b!.predicate.execution.status).toBe("denied");
  });

  it("offers the methods 0.3 has, and sends each under its 0.3 name", async () => {
    const cfg = loadConfig(fx.configFile);
    const tools = (await a2aUpstream("docs", (cfg.upstream as { a2a: Parameters<typeof a2aUpstream>[1] }).a2a).listTools()).tools.map((t) => t.name);
    // 0.3 has no JSON-RPC method that lists tasks
    expect(tools.sort()).toEqual(["docs.cancel", "docs.card", "docs.card.extended", "docs.get", "docs.push.delete", "docs.push.get", "docs.push.list", "docs.push.set", "docs.send", "docs.subscribe"]);
    const got = (await (await fetch(proxy.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 8, method: "tasks/get", params: { id: "task-9" } }) })).json()) as { id: number; result: { kind: string; id: string; metadata: Record<string, string> } };
    expect(got.result).toMatchObject({ kind: "task", id: "task-9" });
    expect((agent.seen.at(-1)!.body as { method: string }).method).toBe("tasks/get");
    const [read] = await verifyAll(fx, [got.result.metadata[A2A_RECEIPT_METADATA_KEY]!]);
    expect(read!.predicate.tool.name).toBe("docs.get");
  });
});

describe("the upstream alone", () => {
  it("fails at startup when a header secret is missing from the environment", () => {
    expect(() => a2aUpstream("x", { url: "http://127.0.0.1:1", timeoutMs: 1000, prefix: "x", headerEnv: { authorization: "A2A_TEST_MISSING" } }, { env: {} })).toThrow(/A2A_TEST_MISSING is not set/);
  });
});

describe("the gateway as an A2A agent when the handler throws", () => {
  it("answers 500 with a generic JSON-RPC error and logs the cause, which can name an internal address", async () => {
    const agent = await fakeAgent("1.0");
    const fx = fixtureFor(agent.url);
    const cfg = loadConfig(fx.configFile);
    const host = await createGatewayHost(cfg);
    const logged: string[] = [];
    const proxy = await serveA2a(host, (cfg.upstream as { a2a: Parameters<typeof serveA2a>[1] }).a2a, { port: 0, grant: JSON.parse(readFileSync(join(fx.dir, "grant.json"), "utf8")) as Envelope, log: (m) => logged.push(m) });
    try {
      // the served card is fetched again on each request, so a delegate that has gone away makes the handler throw
      agent.server.closeAllConnections();
      await new Promise((r) => agent.server.close(r));
      const res = await fetch(`${proxy.url}${A2A_CARD_PATH}`);
      expect(res.status).toBe(500);
      const body = (await res.json()) as { jsonrpc: string; id: null; error: { code: number; message: string } };
      expect(body).toEqual({ jsonrpc: "2.0", id: null, error: { code: -32603, message: "internal error" } });
      // the cause stays with the operator: here a fetch of the delegate's card, which names the delegate's address
      expect(logged.filter((m) => m.startsWith("agent-custody gateway (a2a): "))).toHaveLength(1);
      expect(logged[0]).not.toBe("agent-custody gateway (a2a): internal error");
    } finally {
      await proxy.close();
      await host.close();
    }
  });
});

describe("a redirect from the remote agent", () => {
  const card = () => new Response(JSON.stringify({ name: "document_agent", supportedInterfaces: [{ url: "https://docs-agent.example/a2a", protocolBinding: "JSONRPC" }] }), { status: 200, headers: { "content-type": "application/json" } });

  it("is not followed: the card fetch fails, and a call is an error result", async () => {
    const inits: RequestInit[] = [];
    let cancelled = 0;
    const moved = (async (_url: string | URL | Request, init?: RequestInit) => { inits.push(init ?? {}); return new Response(new ReadableStream({ cancel() { cancelled += 1; } }), { status: 302, headers: { location: "https://other.example/card.json" } }); }) as typeof fetch;
    await expect(fetchAgentCard("https://docs-agent.example", {}, moved, 5000)).rejects.toThrow(/redirect/);
    // the answer's body is let go, so the connection is free
    expect(cancelled).toBe(1);
    expect(inits[0]!.redirect).toBe("manual");

    const posts: RequestInit[] = [];
    const f = (async (_url: string | URL | Request, init?: RequestInit) => {
      if (init?.method !== "POST") return card();
      posts.push(init);
      return new Response(null, { status: 307, headers: { location: "https://other.example/a2a" } });
    }) as typeof fetch;
    const up = a2aUpstream("docs", { url: "https://docs-agent.example", timeoutMs: 5000, prefix: "docs" }, { fetch: f, env: {} });
    const r = (await up.callTool({ name: "docs.send", arguments: { text: "summarise" } })) as { isError?: boolean };
    expect(r.isError).toBe(true);
    expect(posts).toHaveLength(1);
    expect(posts[0]!.redirect).toBe("manual");
  });
});
