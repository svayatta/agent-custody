// Stand-ins for the Slack, Jira, and ServiceNow APIs, on loopback only, for the tests and the example of approvals asked
// in a channel. Each records the raw bodies it gets, and can be told to fail.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { SLACK_APPROVE, SLACK_DENY, slackSignature } from "../src/approval-channels.ts";

export type Failure = "500" | "hang" | "redirect" | "not-ok" | "big" | "garbage";
export interface Recorded { method: string; path: string; headers: IncomingMessage["headers"]; body: string }

interface Standin {
  /** the base URL, without a trailing slash */
  url: string;
  requests: Recorded[];
  /** make every answer fail in this way; with no argument, answer normally */
  fail(mode?: Failure): void;
  close(): Promise<void>;
}

async function listen(handler: (req: IncomingMessage, res: ServerResponse, body: string, record: Recorded) => void, state: { requests: Recorded[]; failure?: Failure }): Promise<{ server: Server; url: string }> {
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const record = { method: req.method ?? "", path: req.url ?? "", headers: req.headers, body };
      state.requests.push(record);
      const f = state.failure;
      if (f === "hang") return;
      if (f === "500") { res.writeHead(500, { "content-type": "application/json" }); return void res.end(JSON.stringify({ error: "SECRET_VENDOR_TEXT" })); }
      if (f === "redirect") { res.writeHead(302, { location: "http://127.0.0.1:9/elsewhere" }); return void res.end(); }
      if (f === "big") { res.writeHead(200, { "content-type": "application/json" }); return void res.end(" ".repeat(300_000)); }
      if (f === "garbage") { res.writeHead(200, { "content-type": "application/json" }); return void res.end("not json"); }
      handler(req, res, body, record);
    });
  });
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  return { server, url: `http://127.0.0.1:${(server.address() as { port: number }).port}` };
}

const closer = (server: Server) => () => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); });
const json = (res: ServerResponse, value: unknown) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(value)); };

export interface SlackStandin extends Standin {
  /** the time of the message that chat.postMessage answers with, in epoch seconds, in place of now; undefined clears it */
  clock(epochSeconds: number | undefined): void;
  /** the bodies of chat.postMessage and chat.update, parsed */
  posts: Record<string, any>[];
  updates: Record<string, any>[];
}

/** Slack's chat.postMessage and chat.update. `url` is the API base, to give as `apiUrl`. */
export async function startSlackApi(): Promise<SlackStandin> {
  const state: { requests: Recorded[]; failure?: Failure } = { requests: [] };
  let n = 0;
  let clockAt: number | undefined;
  const posts: Record<string, any>[] = [];
  const updates: Record<string, any>[] = [];
  const { server, url } = await listen((req, res, body) => {
    const parsed = JSON.parse(body || "{}") as Record<string, any>;
    if (req.url === "/api/chat.postMessage") {
      posts.push(parsed);
      if (state.failure === "not-ok") return json(res, { ok: false, error: "channel_not_found" });
      return json(res, { ok: true, channel: parsed.channel, ts: `${clockAt ?? Math.floor(Date.now() / 1000)}.${String(++n).padStart(6, "0")}` });
    }
    if (req.url === "/api/chat.update") {
      updates.push(parsed);
      return json(res, { ok: true });
    }
    res.writeHead(404).end();
  }, state);
  return { url: `${url}/api`, requests: state.requests, posts, updates, fail: (mode) => { state.failure = mode; }, clock: (at) => { clockAt = at; }, close: closer(server) };
}

/** A press of Slack's button, signed as Slack signs it. */
export function slackPress(o: { secret: string; round: string; user: string; team: string; channel: string; messageTs: string; action?: "approve" | "deny"; at?: number; blocks?: unknown[]; responseUrl?: string }): { timestamp: string; signature: string; body: string } {
  const payload = {
    type: "block_actions",
    ...(o.responseUrl ? { response_url: o.responseUrl } : {}),
    user: { id: o.user, team_id: o.team },
    container: { channel_id: o.channel, message_ts: o.messageTs },
    actions: [{ action_id: o.action === "deny" ? SLACK_DENY : SLACK_APPROVE, value: o.round }],
    message: { blocks: o.blocks ?? [{ type: "section", text: { type: "mrkdwn", text: "x" } }, { type: "actions", block_id: "agent-custody", elements: [] }] },
  };
  const body = `payload=${encodeURIComponent(JSON.stringify(payload))}`;
  const timestamp = String(o.at ?? Math.floor(Date.now() / 1000));
  return { timestamp, signature: slackSignature(o.secret, timestamp, body), body };
}

export interface JiraStandin extends Standin {
  /** the bodies of the requests the gateway created */
  created: Record<string, any>[];
  /** what the approval of the last request answers: each approver's decision, and the final one */
  setApproval(o: { decisions?: Record<string, "approved" | "declined" | "pending">; finalDecision?: string; isLastPage?: boolean; dataCenter?: boolean }): void;
  /** the epoch milliseconds that the created request carries; default now */
  clock(epochMillis: number | undefined): void;
}

/** Jira Service Management's request and approval endpoints. */
export async function startJira(): Promise<JiraStandin> {
  const state: { requests: Recorded[]; failure?: Failure } = { requests: [] };
  const created: Record<string, any>[] = [];
  let approval: Parameters<JiraStandin["setApproval"]>[0] = {};
  let epoch: number | undefined;
  const { server, url } = await listen((req, res, body) => {
    if (req.method === "POST" && req.url === "/rest/servicedeskapi/request") {
      created.push(JSON.parse(body));
      return json(res, { issueKey: `APR-${created.length}`, createdDate: { epochMillis: epoch ?? Date.now() } });
    }
    const m = /^\/rest\/servicedeskapi\/request\/([A-Z0-9-]+)\/approval$/.exec(req.url ?? "");
    if (req.method === "GET" && m) {
      const approvers = Object.entries(approval.decisions ?? {}).map(([accountId, approverDecision]) => ({ approver: approval.dataCenter ? { name: accountId, key: accountId } : { accountId }, approverDecision }));
      return json(res, { values: [{ finalDecision: approval.finalDecision ?? "pending", approvers }], isLastPage: approval.isLastPage ?? true });
    }
    res.writeHead(404).end();
  }, state);
  return { url, requests: state.requests, created, fail: (mode) => { state.failure = mode; }, setApproval: (o) => { approval = o; }, clock: (e) => { epoch = e; }, close: closer(server) };
}

export interface ServiceNowStandin extends Standin {
  /** the records the gateway created, and the approvals it created for them */
  records: Record<string, any>[];
  approvals: Record<string, any>[];
  /** set what a listed approver answered */
  setState(approver: string, state: "requested" | "approved" | "rejected"): void;
  /** the time the instance reports for a new record, in place of now; undefined clears it */
  clock(at: number | undefined): void;
}

/** ServiceNow's Table API for a task table and `sysapproval_approver`. */
export async function startServiceNow(): Promise<ServiceNowStandin> {
  const state: { requests: Recorded[]; failure?: Failure } = { requests: [] };
  const records: Record<string, any>[] = [];
  const approvals: Record<string, any>[] = [];
  let clockAt: number | undefined;
  const stamp = () => new Date(clockAt ?? Date.now()).toISOString().slice(0, 19).replace("T", " ");
  const { server, url } = await listen((req, res, body) => {
    const path = (req.url ?? "").split("?")[0]!;
    if (req.method === "POST" && path === "/api/now/table/sysapproval_approver") {
      approvals.push(JSON.parse(body));
      return json(res, { result: { sys_id: "f".repeat(32) } });
    }
    if (req.method === "POST" && /^\/api\/now\/table\/[a-z_]+$/.test(path)) {
      const record = JSON.parse(body);
      records.push(record);
      return json(res, { result: { sys_id: String(records.length).padStart(32, "a"), sys_created_on: stamp() } });
    }
    if (req.method === "GET" && path === "/api/now/table/sysapproval_approver") {
      // only the filter the gateway sends: the approvals of one record, by its sys_id
      const query = new URLSearchParams(String(req.url).split("?")[1] ?? "").get("sysparm_query") ?? "";
      const wanted = /^sysapproval=([0-9a-f]{32})$/.exec(query)?.[1];
      if (!wanted) return json(res, { result: [] });
      return json(res, { result: approvals.filter((a) => a.sysapproval === wanted).map((a) => ({ approver: a.approver, state: a.state })) });
    }
    res.writeHead(404).end();
  }, state);
  return { url, requests: state.requests, records, approvals, fail: (mode) => { state.failure = mode; }, setState: (approver, s) => { for (const a of approvals) if (a.approver === approver) a.state = s; }, clock: (at) => { clockAt = at; }, close: closer(server) };
}
