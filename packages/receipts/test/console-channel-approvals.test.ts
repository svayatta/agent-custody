// The console's Approvals tab for requests that are asked in a channel: a message links to its request by round, and a
// request answered in its channel takes no signature there, because the gateway counts only what it observes in the channel.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { consumeApproval } from "../src/approval.ts";
import { approvalRequestId, channelRound, pickupApproval, pickupChannelRound, readApprovalRequest } from "../src/approval-requests.ts";
import { loadConfig } from "../src/config.ts";
import { serveConsole, type RunningConsole } from "../src/console.ts";
import { CONSOLE_SCRIPT } from "../src/console-page.ts";
import { generateKeyPair, writeKeyPair } from "../src/crypto.ts";
import { buildFixture } from "../scripts/fixture.ts";

const TOKEN = "console-channel-token";
const approver = generateKeyPair();
let con: RunningConsole;
let dir: string;
let configFile: string;
const call = async (path: string, body?: unknown) => {
  const r = await fetch(new URL(path, con.url), { method: body === undefined ? "GET" : "POST", headers: { authorization: `Bearer ${TOKEN}`, "content-type": "application/json" }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  return { status: r.status, body: (await r.json()) as any };
};
const bind = (tool: string) => ({ principal: "user_456", agent: "support-agent", tool, args: { customer_id: "cust_123" } });
const at = new Date().toISOString();

beforeAll(async () => {
  const fx = buildFixture(join(mkdtempSync(join(tmpdir(), "console-channel-")), "fx"));
  writeKeyPair(approver, join(fx.dir, "keys"), "approver");
  const raw = JSON.parse(readFileSync(fx.configFile, "utf8"));
  raw.approvals = {
    trustedKeys: ["keys/approver.pub"], usedDir: "used", requests: { dir: "requests" },
    channels: { consoleUrl: "https://console.example.com/", slack: { tokenEnv: "T", signingSecretEnv: "S", teamId: "T0TEAM1" } },
    tools: [
      { tool: "stripe.refund", channel: { slack: { to: "C0APPROVE", approvers: ["U0ALICE"] }, mode: "answer" } },
      { tool: "customer.lookup", channel: { slack: { to: "C0APPROVE" }, mode: "link" } },
    ],
  };
  writeFileSync(fx.configFile, JSON.stringify(raw));
  configFile = fx.configFile;
  dir = loadConfig(fx.configFile).approvals!.requests!.dir;
  con = await serveConsole({ configFile: fx.configFile, token: TOKEN, port: 0, log: () => {} });
});
afterAll(async () => { await con.close(); });

describe("the console's approvals asked in a channel", () => {
  it("lists each request with the channel its rule asks in and the round that a message links to", async () => {
    const answered = pickupChannelRound(dir, bind("stripe.refund"), 1, "r1", at, () => undefined) as { requestId: string; round: string };
    const linked = pickupApproval(dir, join(dir, "..", "used"), bind("customer.lookup"), 1, "r2", at, () => ({ ok: false, error: "x" }), { nonce: true }) as { requestId: string; nonce: string };
    const { body } = await call("/api/approvals");
    const find = (id: string) => body.requests.find((r: { requestId: string }) => r.requestId === id);
    expect(find(answered.requestId)).toMatchObject({ channel: { via: "slack", mode: "answer" }, round: answered.round });
    expect(find(linked.requestId)).toMatchObject({ channel: { via: "slack", mode: "link" }, round: channelRound(linked.requestId, linked.nonce) });
  });

  it("takes no signature for a request answered in its channel, and still lets an approver deny it", async () => {
    const id = approvalRequestId(bind("stripe.refund"));
    const prepare = await call("/api/approvals/prepare", { requestId: id, expiresInSeconds: 300 });
    expect(prepare.status).toBe(409);
    expect(prepare.body.error).toContain("answered in its channel");
    const sign = await call("/api/approvals/sign", { requestId: id, payload: "x", keyid: "k", sig: "s" });
    expect(sign.status).toBe(409);
    expect((await call("/api/approvals/deny", { requestId: id, reason: "no" })).status).toBe(200);
    expect(readApprovalRequest(dir, id)!.status).toBe("denied");
  });

  it("shows a request answered in its channel as used once the gateway has consumed its round, and offers nothing to do with it", async () => {
    const used = { ...bind("stripe.refund"), args: { customer_id: "cust_used" } };
    const pickup = pickupChannelRound(dir, used, 1, "r3", at, () => undefined) as { requestId: string; round: string };
    expect((await call("/api/approvals")).body.requests.find((r: any) => r.requestId === pickup.requestId).status).toBe("pending");
    consumeApproval(loadConfig(configFile).approvals!.usedDir, pickup.round, "r3", at);
    expect((await call("/api/approvals")).body.requests.find((r: any) => r.requestId === pickup.requestId).status).toBe("used");
  });

  it("still prepares a signature for a request whose message only links to the console", async () => {
    const id = approvalRequestId(bind("customer.lookup"));
    expect((await call("/api/approvals/prepare", { requestId: id, expiresInSeconds: 300 })).status).toBe(200);
  });
});

describe("the page's links by round", () => {
  const { tabOf, roundOf } = (() => {
    const start = CONSOLE_SCRIPT.indexOf("  function hashOf");
    const end = CONSOLE_SCRIPT.indexOf("  function show(");
    return vm.runInNewContext(`var tabs = ['Overview', 'Check', 'Policy', 'Grants', 'Approvals', 'Receipts', 'Audit'];\n${CONSOLE_SCRIPT.slice(start, end)}\n({ tabOf: tabOf, roundOf: roundOf })`, {}) as { tabOf: (h: string) => string | undefined; roundOf: (h: string) => string | null };
  })();
  const round = "ab".repeat(32);
  it("opens the Approvals tab for a link with a round, and reads the round", () => {
    expect(tabOf(`#tab=approvals&round=${round}`)).toBe("Approvals");
    expect(tabOf("#tab=approvals")).toBe("Approvals");
    expect(tabOf("#tab=grants&round=x")).toBe("Grants");
    expect(tabOf("#tab=nothing&round=x")).toBeUndefined();
    expect(roundOf(`#tab=approvals&round=${round}`)).toBe(round);
    expect(roundOf(`#tab=approvals&round=${round}&x=1`)).toBe(round);
  });
  it("reads no round that is not 64 lower-case hex digits", () => {
    for (const bad of ["#tab=approvals", "#tab=approvals&round=abc", `#tab=approvals&round=${round.toUpperCase()}`, `#tab=approvals&round=${round}0`, `#round=${round}x`, "#tab=approvals&xround=" + round]) expect(roundOf(bad)).toBeNull();
  });
});
