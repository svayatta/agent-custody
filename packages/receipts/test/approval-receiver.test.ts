// The receiver of a Slack message's buttons: it keeps a press only when Slack's signature verifies and the press names
// a listed approver of a request that the config answers in Slack, and it never follows a URL that a payload names.
import { mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { channelRound, recordChannelAsked, slackSignature } from "../src/approval-channels.ts";
import { serveApprovalReceiver, type ApprovalReceiver } from "../src/approval-receiver.ts";
import { pickupChannelRound } from "../src/approval-requests.ts";
import type { GatewayConfig } from "../src/config.ts";
import { slackPress } from "../scripts/channel-fixtures.ts";

const SECRET = "receiver-signing-secret";
const env = { SLACK_TOKEN: "xoxb-receiver", SLACK_SIGNING: SECRET };
const TEAM = "T0TEAM1";
const CHANNEL = "C0APPROVE";
const binding = { principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: { amount: 2500, currency: "GBP" } };

const running: ApprovalReceiver[] = [];
afterEach(async () => { for (const r of running.splice(0)) await r.close(); });

function setup(o: { minApprovers?: 1 | 2; mode?: "answer" | "link" } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "agent-custody-receiver-"));
  const approvals = {
    trustedKeys: [], usedDir: join(dir, "used"), requests: { dir: join(dir, "requests") },
    channels: { consoleUrl: "https://console.example.com/", slack: { tokenEnv: "SLACK_TOKEN", signingSecretEnv: "SLACK_SIGNING", teamId: TEAM, apiUrl: "http://127.0.0.1:1/api" } },
    tools: [{ tool: "stripe.refund", minApprovers: o.minApprovers ?? 1, channel: { slack: { to: CHANNEL, approvers: ["U0ALICE", "U0BOB"] }, mode: o.mode ?? "answer" } }],
  };
  const cfg = { approvals } as unknown as GatewayConfig;
  const pickup = pickupChannelRound(approvals.requests.dir, binding, o.minApprovers ?? 1, "r1", new Date().toISOString(), () => undefined);
  if (pickup.status !== "pending") throw new Error("setup");
  const ts = `${Math.floor(Date.now() / 1000)}.000001`;
  recordChannelAsked(approvals.usedDir, { version: "0.1", round: pickup.round, via: "slack", ref: `${CHANNEL}/${ts}`, askedAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString() });
  return { cfg, dir, round: pickup.round, ts, answers: join(approvals.requests.dir, "answers", pickup.round) };
}

const start = async (cfg: GatewayConfig, fetchImpl?: typeof fetch) => {
  const r = await serveApprovalReceiver(cfg, { port: 0, env, ...(fetchImpl ? { fetch: fetchImpl } : {}) });
  running.push(r);
  return r;
};
const post = (r: ApprovalReceiver, p: { timestamp: string; signature: string; body: string }, headers: Record<string, string> = {}) =>
  fetch(`${r.url}/slack/actions`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", "x-slack-request-timestamp": p.timestamp, "x-slack-signature": p.signature, ...headers }, body: p.body });
const press = (s: ReturnType<typeof setup>, o: Partial<Parameters<typeof slackPress>[0]> = {}) => slackPress({ secret: SECRET, round: s.round, user: "U0ALICE", team: TEAM, channel: CHANNEL, messageTs: s.ts, ...o });
const stored = (s: ReturnType<typeof setup>) => { try { return readdirSync(s.answers).length; } catch { return 0; } };

describe("the receiver of Slack's button presses", () => {
  it("refuses without a valid signature: missing, wrong, stale, from the future, or the wrong length", async () => {
    const s = setup();
    const r = await start(s.cfg);
    const good = press(s);
    expect((await post(r, good, { "x-slack-signature": "" })).status).toBe(401);
    expect((await post(r, { ...good, signature: slackSignature("another-secret", good.timestamp, good.body) })).status).toBe(401);
    expect((await post(r, { ...good, signature: "v0=abcd" })).status).toBe(401);
    expect((await post(r, { ...good, body: good.body + "&x=1" })).status).toBe(401);
    const stale = press(s, { at: Math.floor(Date.now() / 1000) - 400 });
    expect((await post(r, stale)).status).toBe(401);
    const future = press(s, { at: Math.floor(Date.now() / 1000) + 400 });
    expect((await post(r, future)).status).toBe(401);
    expect((await post(r, { ...good, timestamp: "abc" })).status).toBe(401);
    expect(stored(s)).toBe(0);
  });

  it("refuses a body over 64 KiB and another content type", async () => {
    const s = setup();
    const r = await start(s.cfg);
    const big = { timestamp: "1", signature: "v0=" + "0".repeat(64), body: "payload=" + "x".repeat(70_000) };
    expect((await post(r, big)).status).toBe(413);
    expect((await post(r, press(s), { "content-type": "application/json" })).status).toBe(400);
  });

  it("answers 200 and keeps nothing for a press it cannot tie to a listed approver of an answered request", async () => {
    const s = setup();
    const r = await start(s.cfg);
    for (const p of [press(s, { user: "U0STRANGER" }), press(s, { team: "T0OTHER1" }), press(s, { channel: "C0OTHER1" }), press(s, { round: channelRound("0".repeat(64), "1".repeat(64)) })]) {
      expect((await post(r, p)).status).toBe(200);
    }
    expect(stored(s)).toBe(0);
    const link = setup({ mode: "link" });
    const l = await start(link.cfg);
    expect((await post(l, press(link))).status).toBe(200);
    expect(stored(link)).toBe(0);
  });

  it("keeps a valid press once, however often Slack sends it, and tells the message so without following any URL in the payload", async () => {
    const s = setup();
    const calls: { url: string; body: any }[] = [];
    const r = await start(s.cfg, (async (url: string, init: RequestInit) => { calls.push({ url: String(url), body: JSON.parse(String(init.body)) }); return new Response("{\"ok\":true}"); }) as typeof fetch);
    const withUrl = press(s, { responseUrl: "http://127.0.0.1:1/response-url-that-must-not-be-followed" });
    expect((await post(r, withUrl)).status).toBe(200);
    expect((await post(r, withUrl)).status).toBe(200);
    expect(stored(s)).toBe(1);
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(calls.length).toBeGreaterThan(0);
    expect(calls.every((c) => c.url === "http://127.0.0.1:1/api/chat.update")).toBe(true);
    const update = calls[0]!.body;
    expect(update).toMatchObject({ channel: CHANNEL, ts: s.ts });
    // decided: the buttons are gone, and the message says who approved
    expect(update.blocks.some((b: any) => b.type === "actions")).toBe(false);
    expect(JSON.stringify(update.blocks)).toContain("Approved by <@U0ALICE>.");
  });

  it("keeps the buttons while a two-person rule waits for the second", async () => {
    const s = setup({ minApprovers: 2 });
    const calls: any[] = [];
    const r = await start(s.cfg, (async (_url: string, init: RequestInit) => { calls.push(JSON.parse(String(init.body))); return new Response("{}"); }) as typeof fetch);
    await post(r, press(s));
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(calls[0].blocks.some((b: any) => b.type === "actions")).toBe(true);
    expect(JSON.stringify(calls[0].blocks)).toContain("Approved by <@U0ALICE>; waiting for 1 more.");
  });

  it("answers /health, 404 for another path, 405 for another method, and 500 when it cannot store", async () => {
    const s = setup();
    const r = await start(s.cfg);
    expect((await fetch(`${r.url}/health`)).status).toBe(200);
    expect((await fetch(`${r.url}/elsewhere`)).status).toBe(404);
    expect((await fetch(`${r.url}/slack/actions`)).status).toBe(405);
    // a file where the answers directory should be
    writeFileSync(join(s.cfg.approvals!.requests!.dir, "answers"), "not a directory");
    expect((await post(r, press(s))).status).toBe(500);
  });

  it("refuses to start without the Slack settings, the request directory, or the secrets", async () => {
    const s = setup();
    const noSlack = { approvals: { ...s.cfg.approvals, channels: undefined } } as unknown as GatewayConfig;
    await expect(serveApprovalReceiver(noSlack, { port: 0, env })).rejects.toThrow(/approvals.requests and approvals.channels.slack/);
    await expect(serveApprovalReceiver(s.cfg, { port: 0, env: { SLACK_TOKEN: "x" } })).rejects.toThrow(/SLACK_SIGNING is not set/);
    await expect(serveApprovalReceiver(s.cfg, { port: 0, env: { SLACK_SIGNING: "x" } })).rejects.toThrow(/SLACK_TOKEN is not set/);
  });
});

