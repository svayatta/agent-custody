// The receiver for the buttons of a Slack message that the gateway posted (`agent-custody approvals serve`). It runs
// apart from the gateway, which never faces the internet. A press is kept only when Slack's signature verifies; the
// gateway checks every stored press again before it counts one, so this check is a convenience, and a file written
// to the request directory by anyone else counts for nothing.
import { createServer, type Server } from "node:http";
import { z } from "zod";
import { SLACK_API_URL, SLACK_APPROVE, SLACK_DENY, channelRound, readChannelAsked, readSlackPresses, slackPressPayload, slackSignatureOk, storeSlackPress, tallySlackPresses } from "./approval-channels.ts";
import { listApprovalRequests } from "./approval-requests.ts";
import type { GatewayConfig } from "./config.ts";

const MAX_BODY = 65_536;
const WINDOW_SECONDS = 300;

export interface ApprovalReceiver {
  url: string;
  port: number;
  close(): Promise<void>;
}

const Blocks = z.array(z.record(z.string(), z.unknown())).max(50);

/**
 * Serve `POST /slack/actions` for the config's Slack rules in answer mode. It throws when the config has no Slack
 * settings or request directory, or the environment lacks the bot token or the signing secret.
 */
export async function serveApprovalReceiver(cfg: GatewayConfig, options: { port?: number; host?: string; env?: NodeJS.ProcessEnv; fetch?: typeof fetch } = {}): Promise<ApprovalReceiver> {
  const approvals = cfg.approvals;
  const slack = approvals?.channels?.slack;
  if (!approvals?.requests || !slack) throw new Error("approvals serve needs approvals.requests and approvals.channels.slack in the config");
  const env = options.env ?? process.env;
  if (!slack.signingSecretEnv || !slack.teamId) throw new Error("approvals serve needs approvals.channels.slack.signingSecretEnv and teamId in the config");
  const secret = env[slack.signingSecretEnv];
  const token = env[slack.tokenEnv];
  if (!secret) throw new Error(`approvals.channels.slack: environment variable ${slack.signingSecretEnv} is not set`);
  if (!token) throw new Error(`approvals.channels.slack: environment variable ${slack.tokenEnv} is not set`);
  const doFetch = options.fetch ?? fetch;
  const api = (slack.apiUrl ?? SLACK_API_URL).replace(/\/+$/, "");
  const requestsDir = approvals.requests.dir;
  const ruleOf = (tool: string) => (approvals.tools.find((t) => t.tool === tool) ?? approvals.tools.find((t) => t.tool === "*"));

  const update = async (round: string, asked: NonNullable<ReturnType<typeof readChannelAsked>>, rule: { to: string; approvers?: string[] }, minApprovers: number, blocks: unknown, messageTs: string, binding: { principal: string; agent: string; tool: string; args: Record<string, unknown> }) => {
    const parsed = Blocks.safeParse(blocks);
    if (!parsed.success) return;
    const { approvedBy, deniedBy } = tallySlackPresses(readSlackPresses(requestsDir, round), { secret, teamId: slack.teamId!, channel: rule.to, messageTs, round, approvers: rule.approvers ?? [], askedAt: asked.askedAt, expiresAt: asked.expiresAt, binding });
    const mention = (ids: string[]) => ids.map((id) => `<@${id}>`).join(", ");
    const decided = deniedBy.length > 0 || approvedBy.length >= minApprovers;
    const note = deniedBy.length ? `Denied by ${mention(deniedBy)}.` : approvedBy.length >= minApprovers ? `Approved by ${mention(approvedBy)}.` : approvedBy.length ? `Approved by ${mention(approvedBy)}; waiting for ${minApprovers - approvedBy.length} more.` : undefined;
    if (!note) return;
    const kept = decided ? parsed.data.filter((b) => b.type !== "actions") : parsed.data;
    await doFetch(`${api}/chat.update`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json; charset=utf-8" },
      body: JSON.stringify({ channel: rule.to, ts: messageTs, text: note, blocks: [...kept, { type: "context", elements: [{ type: "mrkdwn", text: note }] }] }),
      redirect: "error",
      signal: AbortSignal.timeout(slack.timeoutMs ?? 5000),
    }).then((r) => r.body?.cancel()).catch((e) => console.error(`agent-custody approvals serve: the message was not updated: ${e instanceof Error ? e.message : String(e)}`));
  };

  const handle = async (body: string, headers: { timestamp: string | undefined; signature: string | undefined }): Promise<number> => {
    const { timestamp, signature } = headers;
    if (!timestamp || !/^\d{1,10}$/.test(timestamp) || Math.abs(Date.now() / 1000 - Number(timestamp)) > WINDOW_SECONDS) return 401;
    if (!signature || !slackSignatureOk(secret, timestamp, body, signature)) return 401;
    const press = slackPressPayload(body);
    const ignore = (why: string) => { console.error(`agent-custody approvals serve: a press was not stored: ${why}`); return 200; };
    if (!press || (press.action !== SLACK_APPROVE && press.action !== SLACK_DENY) || !/^[0-9a-f]{64}$/.test(press.value)) return ignore("not a press of the gateway's buttons");
    const request = listApprovalRequests(requestsDir).find((r) => r.nonce && channelRound(r.requestId, r.nonce) === press.value);
    const rule = request ? ruleOf(request.binding.tool) : undefined;
    const slackRule = rule?.channel?.mode === "answer" ? rule.channel.slack : undefined;
    if (!request || !rule || !slackRule) return ignore("no request of an answered Slack rule has this round");
    if (press.team !== slack.teamId || press.channel !== slackRule.to) return ignore("another workspace or channel");
    if (!(slackRule.approvers ?? []).includes(press.user)) return ignore("a user the config does not list");
    storeSlackPress(requestsDir, press.value, { timestamp, signature, body });
    const asked = readChannelAsked(approvals.usedDir, press.value);
    if (asked) {
      let blocks: unknown;
      try { blocks = (JSON.parse(new URLSearchParams(body).get("payload")!) as { message?: { blocks?: unknown } }).message?.blocks; } catch { blocks = undefined; }
      void update(press.value, asked, slackRule, rule.minApprovers, blocks, press.messageTs, request.binding).catch((e) => console.error(`agent-custody approvals serve: ${String(e)}`));
    }
    return 200;
  };

  const server: Server = createServer((req, res) => {
    const done = (status: number, text = "") => { res.writeHead(status, { "content-type": "text/plain" }); res.end(text); };
    const url = (req.url ?? "").split("?")[0];
    if (url === "/health" && req.method === "GET") return done(200, "ok");
    if (url !== "/slack/actions") return done(404);
    if (req.method !== "POST") return done(405);
    if (!String(req.headers["content-type"] ?? "").toLowerCase().startsWith("application/x-www-form-urlencoded")) return done(400);
    const length = Number(req.headers["content-length"] ?? 0);
    if (length > MAX_BODY) return done(413);
    const chunks: Buffer[] = [];
    let size = 0;
    let over = false;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) { over = true; chunks.length = 0; return; }
      if (!over) chunks.push(c);
    });
    req.on("end", () => {
      if (over) return done(413);
      handle(Buffer.concat(chunks).toString("utf8"), { timestamp: req.headers["x-slack-request-timestamp"] as string | undefined, signature: req.headers["x-slack-signature"] as string | undefined })
        .then((status) => done(status))
        .catch((e) => { console.error(`agent-custody approvals serve: ${e instanceof Error ? e.message : String(e)}`); done(500); });
    });
  });
  server.requestTimeout = 10_000;
  server.headersTimeout = 10_000;
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(options.port ?? 8796, options.host ?? "127.0.0.1", resolve); });
  const port = (server.address() as { port: number }).port;
  return { url: `http://${options.host ?? "127.0.0.1"}:${port}`, port, close: () => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }) };
}
