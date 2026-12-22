// Approvals asked in Slack, against stand-ins of Slack's API on loopback. What must hold: the gateway asks once for each
// round, only about a call that the policy allows; only a listed approver's signed press counts, once; the receipt says
// the gateway observed it; and no message carries what a capture rule withholds.
import { createServer, type Server } from "node:http";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { APPROVAL_META_KEY, approvalActionDigest, createApproval } from "../src/approval.ts";
import { channelRound, storeSlackPress } from "../src/approval-channels.ts";
import { serveApprovalReceiver, type ApprovalReceiver } from "../src/approval-receiver.ts";
import { APPROVAL_REQUEST_META_KEY, approvalRequestId, approveApprovalRequest, readApprovalRequest } from "../src/approval-requests.ts";
import { loadConfig, type GatewayConfig } from "../src/config.ts";
import { digestOf, generateKeyPair, loadPrivateKey, loadPublicKey, writeKeyPair, type Envelope } from "../src/crypto.ts";
import { createGatewayHost, RECEIPT_META_KEY, type Gateway, type GatewayHost } from "../src/gateway.ts";
import { fileLog } from "../src/log-sink.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { formatReport, verifyBundle } from "../src/verify.ts";
import { startJira, startServiceNow, startSlackApi, slackPress, type JiraStandin, type ServiceNowStandin, type SlackStandin } from "../scripts/channel-fixtures.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";

const TOKEN_ENV = "AGENT_CUSTODY_TEST_SLACK_TOKEN";
const SIGNING_ENV = "AGENT_CUSTODY_TEST_SLACK_SIGNING";
const SIGNING = "signing-secret-for-tests";
const TEAM = "T0TEAM1";
const CHANNEL = "C0APPROVE";
const ALICE = "U0ALICE";
const BOB = "U0BOB";
const CONSOLE = "https://console.example.com/";
const JIRA_ENV = "AGENT_CUSTODY_TEST_JIRA_TOKEN";
const SNOW_ENV = "AGENT_CUSTODY_TEST_SNOW_PASSWORD";
const JIRA_ALICE = "712020:aaaa-alice";
const JIRA_BOB = "712020:bbbb-bob";
const SNOW_ALICE = "a".repeat(32);
const SNOW_BOB = "b".repeat(32);
const args = () => ({ amount: 2500, currency: "GBP", beneficiary: "cust_123", customer_id: "cust_123" });

let slack: SlackStandin;
let jira: JiraStandin;
let snow: ServiceNowStandin;
let upstream: Server;
let upstreamUrl: string;
let refunds = 0;
const hosts: GatewayHost[] = [];
const receivers: ApprovalReceiver[] = [];

beforeAll(async () => {
  process.env[TOKEN_ENV] = "xoxb-test-token";
  process.env[SIGNING_ENV] = SIGNING;
  upstream = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      if (req.method === "POST") refunds++;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(req.method === "GET" ? { id: "cust_123", verified: true } : { refund_id: "re_approved" }));
    });
  });
  await new Promise<void>((resolve, reject) => { upstream.once("error", reject); upstream.listen(0, "127.0.0.1", resolve); });
  upstreamUrl = `http://127.0.0.1:${(upstream.address() as { port: number }).port}`;
  slack = await startSlackApi();
  jira = await startJira();
  snow = await startServiceNow();
  process.env[JIRA_ENV] = "jira-token";
  process.env[SNOW_ENV] = "snow-password";
});
afterEach(async () => {
  for (const h of hosts.splice(0)) await h.close();
  for (const r of receivers.splice(0)) await r.close();
  slack.posts.length = 0;
  slack.updates.length = 0;
  slack.requests.length = 0;
  slack.fail();
  slack.clock(undefined);
  jira.fail();
  snow.fail();
  jira.created.length = 0;
  jira.requests.length = 0;
  jira.setApproval({});
  jira.clock(undefined);
  snow.records.length = 0;
  snow.approvals.length = 0;
  snow.requests.length = 0;
  vi.useRealTimers();
  refunds = 0;
});
afterAll(async () => {
  delete process.env[TOKEN_ENV];
  delete process.env[SIGNING_ENV];
  upstream.closeAllConnections();
  await new Promise<void>((resolve) => upstream.close(() => resolve()));
  await slack.close();
  await jira.close();
  await snow.close();
  delete process.env[JIRA_ENV];
  delete process.env[SNOW_ENV];
});

interface Options {
  mode?: "link" | "answer";
  approvers?: string[];
  minApprovers?: 1 | 2;
  capture?: Record<string, unknown>;
  policy?: string;
  mode_?: "observe" | "enforce";
  precommit?: boolean;
  change?: (raw: Record<string, any>) => void;
  timeoutMs?: number;
  vendor?: "slack" | "jira" | "servicenow";
  /** write the approver's key and list it in trustedKeys, in either mode */
  trustApprover?: boolean;
}

async function fixture(o: Options = {}) {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-channel-approval-")), 6 * 3600_000);
  const raw = JSON.parse(readFileSync(fx.configFile, "utf8"));
  raw.upstream = { rest: { baseUrl: upstreamUrl, tools: [{ name: "customer.lookup", path: "/customer/{customer_id}" }, { name: "stripe.refund", method: "POST", path: "/refund" }] } };
  raw.approvals = {
    trustedKeys: [],
    usedDir: "used-approvals",
    requests: { dir: "requests" },
    channels: { consoleUrl: CONSOLE, slack: { tokenEnv: TOKEN_ENV, signingSecretEnv: SIGNING_ENV, teamId: TEAM, apiUrl: slack.url, ...(o.timeoutMs ? { timeoutMs: o.timeoutMs } : {}) } },
    tools: [{ tool: "stripe.refund", minApprovers: o.minApprovers ?? 1, channel: { slack: { to: CHANNEL, approvers: o.approvers ?? [ALICE, BOB] }, mode: o.mode ?? "answer" } }],
  };
  const approver = generateKeyPair();
  if (o.mode === "link" || o.trustApprover) {
    writeKeyPair(approver, join(fx.dir, "keys"), "approver");
    raw.approvals.trustedKeys = ["keys/approver.pub"];
  }
  if (o.vendor === "jira") {
    raw.approvals.channels = { consoleUrl: CONSOLE, jira: { url: jira.url, user: "bot@example.com", tokenEnv: JIRA_ENV, ...(o.timeoutMs ? { timeoutMs: o.timeoutMs } : {}) } };
    raw.approvals.tools[0].channel = { jira: { serviceDeskId: "1", requestTypeId: "10", approvers: o.approvers ?? [JIRA_ALICE, JIRA_BOB], approversField: "customfield_10050" }, mode: o.mode ?? "answer" };
  }
  if (o.vendor === "servicenow") {
    raw.approvals.channels = { consoleUrl: CONSOLE, servicenow: { url: snow.url, user: "svc", passwordEnv: SNOW_ENV, table: "u_agent_approval", ...(o.timeoutMs ? { timeoutMs: o.timeoutMs } : {}) } };
    raw.approvals.tools[0].channel = { servicenow: { approvers: o.approvers ?? [SNOW_ALICE, SNOW_BOB] }, mode: o.mode ?? "answer" };
  }
  if (o.capture) raw.capture = o.capture;
  if (o.precommit) raw.precommit = ["stripe.refund"];
  if (o.mode_) raw.mode = o.mode_;
  o.change?.(raw);
  writeFileSync(fx.configFile, JSON.stringify(raw));
  writeFileSync(join(fx.dir, "policy.cedar"), o.policy ?? "permit(principal, action, resource);");
  const cfg: GatewayConfig = loadConfig(fx.configFile);
  const host = await createGatewayHost(cfg, { log: fileLog(fx.logFile, loadPrivateKey(join(fx.dir, "keys", "gateway.key"))) });
  hosts.push(host);
  const gw = host.open(JSON.parse(readFileSync(cfg.grantFile!, "utf8")) as Envelope);
  const receiver = o.vendor && o.vendor !== "slack" ? (undefined as unknown as ApprovalReceiver) : await serveApprovalReceiver(cfg, { port: 0 });
  if (receiver) receivers.push(receiver);
  return { fx, cfg, host, gw, receiver, approver };
}

const bundleOf = (fx: Fixture, result: Awaited<ReturnType<Gateway["handleCall"]>>) => JSON.parse(readFileSync(join(fx.receiptsDir, `${String(result._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
const predicateOf = (b: ReceiptBundle) => (JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
const keysOf = (fx: Fixture) => ({ issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)] });
const text = (r: Awaited<ReturnType<Gateway["handleCall"]>>) => (r.content as { text: string }[])[0]?.text ?? "";
const refund = (gw: Gateway, a: Record<string, unknown> = args()) => gw.handleCall({ name: "stripe.refund", arguments: a });
const roundOf = (cfg: GatewayConfig, a: Record<string, unknown> = args()) => {
  const binding = { principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: a };
  const request = readApprovalRequest(cfg.approvals!.requests!.dir, approvalRequestId(binding))!;
  return channelRound(request.requestId, request.nonce!);
};

/** An approver presses a button of the last message, and Slack delivers it to the receiver. */
async function press(receiver: ApprovalReceiver, cfg: GatewayConfig, o: { user?: string; action?: "approve" | "deny"; messageTs?: string; round?: string } = {}) {
  const posted = slack.posts.at(-1)!;
  const round = o.round ?? roundOf(cfg);
  const ts = o.messageTs ?? readdirAsked(cfg, round).ts;
  const p = slackPress({ secret: SIGNING, round, user: o.user ?? ALICE, team: TEAM, channel: posted.channel, messageTs: ts, blocks: posted.blocks, ...(o.action ? { action: o.action } : {}) });
  const res = await fetch(`${receiver.url}/slack/actions`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", "x-slack-request-timestamp": p.timestamp, "x-slack-signature": p.signature }, body: p.body });
  return res.status;
}
function readdirAsked(cfg: GatewayConfig, round: string) {
  const asked = JSON.parse(readFileSync(join(cfg.approvals!.usedDir, "asked", `${round}.json`), "utf8")) as { ref: string };
  return { ts: asked.ref.slice(asked.ref.indexOf("/") + 1), ref: asked.ref };
}

describe("approvals asked in Slack", () => {
  it("posts one message for a call the policy allows, and forwards the same call once after a listed approver presses Approve", async () => {
    const { fx, cfg, gw, receiver } = await fixture({ precommit: true });
    const first = await refund(gw);
    expect(first.isError).toBe(true);
    expect(text(first)).toMatch(/approval required: request [0-9a-f]{64} is waiting for an approver in Slack/);
    expect(refunds).toBe(0);
    expect(slack.posts).toHaveLength(1);
    const post = slack.posts[0]!;
    expect(post.channel).toBe(CHANNEL);
    // Slack must not turn a URL in a value into a link beside the console's
    expect(post.blocks[0].text.verbatim).toBe(true);
    const round = roundOf(cfg);
    const actions = post.blocks.find((b: any) => b.type === "actions").elements;
    expect(actions.map((e: any) => [e.action_id, e.value])).toEqual([["agent-custody-approve", round], ["agent-custody-deny", round]]);
    expect(JSON.stringify(post)).toContain(`https://console.example.com/#tab=approvals&round=${round}`);
    // a retry that nobody has answered posts nothing
    expect((await refund(gw)).isError).toBe(true);
    expect(slack.posts).toHaveLength(1);
    // the approver answers
    expect(await press(receiver, cfg)).toBe(200);
    expect(readdirSync(join(cfg.approvals!.requests!.dir, "answers", round))).toHaveLength(1);
    const done = await refund(gw);
    expect(done.isError, text(done)).toBeFalsy();
    expect(refunds).toBe(1);
    const p = predicateOf(bundleOf(fx, done));
    expect(p.execution.status).toBe("executed");
    expect(p.approval).toMatchObject({ status: "approved", approverKeyids: [], requiredApprovers: 1, channel: { observedBy: "gateway", via: "slack", answeredBy: [ALICE] } });
    expect(p.approval!.channel!.ref).toMatch(/^C0APPROVE\/\d{10}\.\d{6}$/);
    expect(p.approval!.consumedAt).toBeDefined();
    expect(p.approval!.envelope).toBeUndefined();
    expect(slack.posts).toHaveLength(1);
    expect(keysOf(fx)).toBeDefined();
  });

  it("refuses the approved call a second time, and asks again in a new message", async () => {
    const { cfg, gw, receiver } = await fixture();
    await refund(gw);
    await press(receiver, cfg);
    expect((await refund(gw)).isError).toBeFalsy();
    const third = await refund(gw);
    expect(third.isError).toBe(true);
    expect(text(third)).toContain("(the last approval for this call has been used)");
    expect(refunds).toBe(1);
    expect(slack.posts).toHaveLength(2);
  });

  it("forwards the approved call once when two gateways on one directory take the same answer together", async () => {
    const { cfg, gw, receiver } = await fixture();
    const second = await createGatewayHost(cfg);
    hosts.push(second);
    const other = second.open(JSON.parse(readFileSync(cfg.grantFile!, "utf8")) as Envelope);
    await refund(gw);
    await press(receiver, cfg);
    const both = await Promise.all([refund(gw), refund(other)]);
    expect(both.filter((r) => !r.isError)).toHaveLength(1);
    expect(refunds).toBe(1);
    expect(both.filter((r) => r.isError).map(text).join()).toMatch(/has already been used|approval required/);
  });

  it("keeps every argument a capture rule withholds, the action digest, and the request id out of the message", async () => {
    const canary = `CANARY_${"ab12".repeat(4)}`;
    const a = { ...args(), note: canary };
    const { cfg, gw, receiver } = await fixture({ capture: { "stripe.refund": { args: { mode: "digest" } } } });
    await refund(gw, a);
    await press(receiver, cfg, { round: roundOf(cfg, a) });
    const body = slack.requests.map((r) => r.body).join("\n");
    const binding = { principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: a };
    for (const secret of [canary, digestOf(a), approvalRequestId(binding), approvalActionDigest(binding), "2500", "25.00", "cust_123"]) expect(body).not.toContain(secret);
    expect(body).toContain("Some arguments are private, so this message does not show them.");
    // the stand-in got the update too, and it carries none of it either
    await new Promise((r) => setTimeout(r, 100));
    expect(JSON.stringify(slack.updates)).not.toContain(canary);
  });

  it("shows the action digest and the amount when nothing is withheld", async () => {
    const { gw } = await fixture();
    await refund(gw);
    const body = slack.posts[0]!.blocks[0].text.text as string;
    const binding = { principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: args() };
    expect(body).toContain(`Action digest: ${approvalActionDigest(binding)}`);
    expect(body).toContain("Amount: 25.00 `GBP`");
    expect(body).toContain("Beneficiary: `cust_123`");
    expect(body).not.toContain(approvalRequestId(binding));
  });
});

describe("the approval observed in a channel, as a verifier reads it", () => {
  it("labels the approval as observed by the gateway, and needs no approval key", async () => {
    const { fx, cfg, gw, receiver } = await fixture({ precommit: true });
    const asked = await refund(gw);
    // a refusal with no answer by a listed approver does not read as an answer, and does not say that nobody answered
    expect(formatReport(verifyBundle(bundleOf(fx, asked), keysOf(fx)))).toMatch(/approval +observed +denied; asked in Slack \(C0APPROVE\/\d{10}\.\d{6}\); no answer by a listed approver is recorded, observed by the gateway only/);
    await press(receiver, cfg);
    const done = await refund(gw);
    expect(done.isError, text(done)).toBeFalsy();
    const bundle = bundleOf(fx, done);
    const r = verifyBundle(bundle, keysOf(fx));
    expect(r.checks.filter((c) => !c.ok)).toEqual([]);
    const answer = r.checks.find((c) => c.name === "approval answer (observed by the gateway)");
    expect(answer?.detail).toBe(`answered in Slack by ${ALICE}; observed by the gateway only: no approver's or IdP's signature attests it`);
    expect(r.checks.find((c) => c.name === "approval payload binding not checked")?.ok).toBe(true);
    expect(r.checks.find((c) => c.name === "approval valid at forward time")?.ok).toBe(true);
    expect(r.checks.some((c) => c.name === "approval signatures (human keys)")).toBe(false);
    expect(formatReport(r)).toMatch(/approval +observed +approved; answered in Slack \(C0APPROVE\/\d{10}\.\d{6}\) by U0ALICE, observed by the gateway only: no approver's or IdP's signature; consumed /);
  });
});

const requestsDirOf = (cfg: GatewayConfig) => cfg.approvals!.requests!.dir;
const waiting = (r: Awaited<ReturnType<Gateway["handleCall"]>>) => expect(text(r)).toMatch(/approval required: request [0-9a-f]{64} is waiting for an approver/);

describe("when the gateway asks, and what it does with a refusal", () => {
  it("refuses to post when Slack's clock is more than five minutes from the gateway's", async () => {
    const { gw } = await fixture();
    slack.clock(Math.floor(Date.now() / 1000) - 600);
    const r = await refund(gw);
    expect(r.isError).toBe(true);
    expect(text(r)).toContain("approval rejected: the approver was not asked: Slack's clock is more than five minutes from the gateway's");
    slack.clock(undefined);
    waiting(await refund(gw));
  });

  it("posts nothing for a call that the policy denies", async () => {
    const { fx, gw } = await fixture({ policy: "forbid(principal, action, resource);" });
    const r = await refund(gw);
    expect(r.isError).toBe(true);
    expect(text(r)).toContain("Denied by policy");
    expect(slack.posts).toHaveLength(0);
    expect(predicateOf(bundleOf(fx, r)).approval).toMatchObject({ status: "denied" });
  });

  it("asks in observe mode too, and refuses the call until it is answered", async () => {
    const { cfg, gw, receiver } = await fixture({ mode_: "observe" });
    expect((await refund(gw)).isError).toBe(true);
    expect(slack.posts).toHaveLength(1);
    await press(receiver, cfg);
    expect((await refund(gw)).isError).toBeFalsy();
    expect(refunds).toBe(1);
  });

  it("posts once when two identical calls arrive together", async () => {
    const { gw } = await fixture();
    const both = await Promise.all([refund(gw), refund(gw)]);
    expect(both.every((r) => r.isError)).toBe(true);
    expect(slack.posts).toHaveLength(1);
  });

  it("makes a Deny press a denial receipt, and refuses the same call before the policy afterwards", async () => {
    const { fx, cfg, gw, receiver } = await fixture();
    await refund(gw);
    await press(receiver, cfg, { user: BOB, action: "deny" });
    const r = await refund(gw);
    expect(text(r)).toMatch(/an approver denied request [0-9a-f]{64}/);
    expect(r._meta?.[APPROVAL_REQUEST_META_KEY]).toMatchObject({ status: "denied" });
    expect(refunds).toBe(0);
    expect(predicateOf(bundleOf(fx, r)).approval).toMatchObject({ status: "denied", channel: { answeredBy: [BOB] } });
    expect(readApprovalRequest(requestsDirOf(cfg), approvalRequestId({ principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: args() }))!.status).toBe("denied");
    expect(text(await refund(gw))).toMatch(/an approver denied request/);
    expect(slack.posts).toHaveLength(1);
  });

  it("counts none of: a forged file, a press with another secret, an unlisted user, another team, channel, message, or round", async () => {
    const { cfg, gw, receiver } = await fixture();
    await refund(gw);
    const round = roundOf(cfg);
    const { ts } = readdirAsked(cfg, round);
    const base = { secret: SIGNING, round, user: ALICE, team: TEAM, channel: CHANNEL, messageTs: ts };
    const other = channelRound("0".repeat(64), "1".repeat(64));
    const bad = [
      slackPress({ ...base, secret: "another-secret" }),
      slackPress({ ...base, user: "U0STRANGER" }),
      slackPress({ ...base, team: "T0OTHER1" }),
      slackPress({ ...base, channel: "C0OTHER1" }),
      slackPress({ ...base, messageTs: "1700000000.000001" }),
      slackPress({ ...base, round: other }),
      slackPress({ ...base, at: Math.floor(Date.now() / 1000) - 3600 }),
    ];
    for (const p of bad) storeSlackPress(requestsDirOf(cfg), round, p);
    // a file that is not a press at all
    writeFileSync(join(requestsDirOf(cfg), "answers", round, `${"c".repeat(64)}.json`), "{}");
    const r = await refund(gw);
    waiting(r);
    expect(refunds).toBe(0);
    // the receiver itself stores none of the ones it can tell apart
    for (const o of [{ user: "U0STRANGER" }, { round: other }]) await press(receiver, cfg, { ...o, messageTs: ts });
    expect(readdirSync(join(requestsDirOf(cfg), "answers", round))).toHaveLength(bad.length + 1);
    // and a good press still counts
    await press(receiver, cfg);
    expect((await refund(gw)).isError).toBeFalsy();
  });

  it("does not count a press after the window, and opens a new round for the retry", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { cfg, gw } = await fixture();
    await refund(gw);
    const round = roundOf(cfg);
    const { ts } = readdirAsked(cfg, round);
    vi.setSystemTime(Date.now() + 2 * 3600_000);
    storeSlackPress(requestsDirOf(cfg), round, slackPress({ secret: SIGNING, round, user: ALICE, team: TEAM, channel: CHANNEL, messageTs: ts }));
    const r = await refund(gw);
    expect(text(r)).toContain("(the last approval for this call expired before it was approved)");
    expect(slack.posts).toHaveLength(2);
    expect(roundOf(cfg)).not.toBe(round);
    expect(refunds).toBe(0);
  });

  it("needs two distinct listed people when minApprovers is 2", async () => {
    const { fx, cfg, gw, receiver } = await fixture({ minApprovers: 2 });
    await refund(gw);
    await press(receiver, cfg);
    await press(receiver, cfg);
    const partial = await refund(gw);
    waiting(partial);
    // Alice has answered, and the report does not say that nobody has
    const partialReport = formatReport(verifyBundle(bundleOf(fx, partial), keysOf(fx)));
    expect(partialReport).toContain("no answer by a listed approver is recorded");
    expect(partialReport).not.toContain("nobody has answered");
    // nobody has answered as far as the record goes: Alice's approval alone is not an answer, and the refusal is not hers
    expect(predicateOf(bundleOf(fx, partial)).approval?.channel?.answeredBy).toEqual([]);
    await press(receiver, cfg, { user: BOB });
    const r = await refund(gw);
    expect(r.isError, text(r)).toBeFalsy();
    expect(r._meta?.[APPROVAL_REQUEST_META_KEY]).toBeUndefined();
    expect(predicateOf(bundleOf(fx, r)).approval).toMatchObject({ requiredApprovers: 2, channel: { answeredBy: [ALICE, BOB] } });
  });

  for (const failure of ["500", "hang", "redirect", "not-ok", "garbage"] as const) {
    it(`refuses in the gateway's words when Slack fails (${failure}), keeps the vendor's text out of the receipt, and asks again next time`, async () => {
      const { fx, gw } = await fixture({ timeoutMs: 300 });
      slack.fail(failure);
      const r = await refund(gw);
      expect(r.isError).toBe(true);
      expect(text(r)).toMatch(/approval rejected: the approver was not asked: Slack /);
      expect(text(r)).not.toMatch(/SECRET_VENDOR_TEXT|channel_not_found/);
      expect(readFileSync(join(fx.receiptsDir, `${String(r._meta?.[RECEIPT_META_KEY])}.json`), "utf8")).not.toMatch(/SECRET_VENDOR_TEXT|channel_not_found/);
      expect(refunds).toBe(0);
      slack.fail();
      const before = slack.posts.length;
      waiting(await refund(gw));
      expect(slack.posts.length).toBe(before + 1);
    });
  }
});

describe("link mode: the message only links to the console", () => {
  it("posts the link once per round, takes the approver's own signature, and leaves no channel in the receipt", async () => {
    const { fx, cfg, gw, approver } = await fixture({ mode: "link" });
    const first = await refund(gw);
    waiting(first);
    expect(slack.posts).toHaveLength(1);
    expect(JSON.stringify(slack.posts[0])).not.toContain("agent-custody-approve");
    expect(JSON.stringify(slack.posts[0])).toContain("#tab=approvals&round=");
    await refund(gw);
    expect(slack.posts).toHaveLength(1);
    const requestId = approvalRequestId({ principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: args() });
    approveApprovalRequest(requestsDirOf(cfg), requestId, approver, { expiresAt: new Date(Date.now() + 600_000).toISOString(), trusted: [loadPublicKey(join(fx.dir, "keys", "approver.pub"))] });
    const done = await refund(gw);
    expect(done.isError, text(done)).toBeFalsy();
    const p = predicateOf(bundleOf(fx, done));
    expect(p.approval!.channel).toBeUndefined();
    expect(p.approval).toMatchObject({ status: "approved", approverKeyids: [approver.keyid] });
    // the next identical call is a new round, and a new message
    waiting(await refund(gw));
    expect(slack.posts).toHaveLength(2);
    expect(refunds).toBe(1);
  });

  it("does not take a signature for an answer-mode rule from the call's _meta, even a valid one from a trusted key", async () => {
    const { fx, gw, approver } = await fixture({ trustApprover: true });
    const envelope = createApproval(approver, { principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: args(), expiresAt: new Date(Date.now() + 600_000).toISOString() });
    const r = await gw.handleCall({ name: "stripe.refund", arguments: args(), _meta: { [APPROVAL_META_KEY]: envelope } });
    waiting(r);
    expect(refunds).toBe(0);
    expect(predicateOf(bundleOf(fx, r)).approval?.envelope).toBeUndefined();
  });

  it("takes the approver's signature from the call's _meta under a link-mode rule, forwards without posting, and records the envelope", async () => {
    const { fx, gw, approver } = await fixture({ mode: "link" });
    const envelope = createApproval(approver, { principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: args(), expiresAt: new Date(Date.now() + 600_000).toISOString() });
    const r = await gw.handleCall({ name: "stripe.refund", arguments: args(), _meta: { [APPROVAL_META_KEY]: envelope } });
    expect(r.isError, text(r)).toBeFalsy();
    expect(refunds).toBe(1);
    expect(slack.posts).toHaveLength(0);
    const p = predicateOf(bundleOf(fx, r));
    expect(p.approval?.envelope).toBeDefined();
    expect(p.approval?.channel).toBeUndefined();
  });
});

describe("approvals asked in Jira", () => {
  it("opens one request naming the approvers, reads the approval back on retry, and forwards once", async () => {
    const { fx, gw } = await fixture({ vendor: "jira" });
    waiting(await refund(gw));
    waiting(await refund(gw));
    expect(jira.created).toHaveLength(1);
    expect(jira.created[0]).toMatchObject({ serviceDeskId: "1", requestTypeId: "10", requestFieldValues: { customfield_10050: [{ accountId: JIRA_ALICE }, { accountId: JIRA_BOB }] } });
    expect(jira.requests[0]!.headers.authorization).toBe(`Basic ${Buffer.from("bot@example.com:jira-token").toString("base64")}`);
    // an approval by someone the config does not list counts for nothing
    jira.setApproval({ decisions: { "712020:zzzz-stranger": "approved" } });
    waiting(await refund(gw));
    jira.setApproval({ decisions: { [JIRA_BOB]: "approved" } });
    await new Promise((r) => setTimeout(r, 5100));
    const r = await refund(gw);
    expect(r.isError, text(r)).toBeFalsy();
    expect(predicateOf(bundleOf(fx, r)).approval).toMatchObject({ channel: { via: "jira", ref: "APR-1", answeredBy: [JIRA_BOB] } });
    expect(refunds).toBe(1);
  }, 20_000);

  it("does not count the caller's own approval, and forwards on another listed person's", async () => {
    const { fx, gw } = await fixture({ vendor: "jira", approvers: ["user_456", JIRA_BOB] });
    await refund(gw);
    jira.setApproval({ decisions: { user_456: "approved" } });
    waiting(await refund(gw));
    expect(refunds).toBe(0);
    jira.setApproval({ decisions: { user_456: "approved", [JIRA_BOB]: "approved" } });
    await new Promise((r) => setTimeout(r, 5100));
    const r = await refund(gw);
    expect(r.isError, text(r)).toBeFalsy();
    expect(predicateOf(bundleOf(fx, r)).approval).toMatchObject({ channel: { answeredBy: [JIRA_BOB] } });
  }, 20_000);

  it("denies on a final decision of declined that a listed person who approved does not undo", async () => {
    const { fx, gw } = await fixture({ vendor: "jira" });
    await refund(gw);
    jira.setApproval({ decisions: { [JIRA_ALICE]: "approved" }, finalDecision: "declined" });
    const r = await refund(gw);
    expect(text(r)).toMatch(/an approver denied request/);
    expect(refunds).toBe(0);
    expect(predicateOf(bundleOf(fx, r)).approval).toMatchObject({ status: "denied", channel: { answeredBy: [] } });
    // no listed approver denied, so the report does not say that nobody has answered
    const report = formatReport(verifyBundle(bundleOf(fx, r), keysOf(fx)));
    expect(report).toContain("no answer by a listed approver is recorded");
    expect(report).not.toContain("nobody has answered");
  });

  it("refuses to read an approval whose approvers have no account id, as Data Center gives", async () => {
    const { gw } = await fixture({ vendor: "jira" });
    await refund(gw);
    jira.setApproval({ decisions: { [JIRA_ALICE]: "approved" }, dataCenter: true });
    expect(text(await refund(gw))).toContain("approval rejected: the answer from Jira could not be read: Jira gave no account id: answer mode needs Jira Cloud");
    expect(refunds).toBe(0);
  });

  it("takes a declined final decision as a denial receipt", async () => {
    const { fx, gw } = await fixture({ vendor: "jira" });
    await refund(gw);
    jira.setApproval({ decisions: { [JIRA_ALICE]: "declined" }, finalDecision: "declined" });
    const r = await refund(gw);
    expect(text(r)).toMatch(/an approver denied request/);
    expect(predicateOf(bundleOf(fx, r)).approval).toMatchObject({ status: "denied", channel: { via: "jira", answeredBy: [JIRA_ALICE] } });
  });

  it("refuses when Jira's clock is more than five minutes from the gateway's", async () => {
    const { gw } = await fixture({ vendor: "jira" });
    jira.clock(Date.now() - 600_000);
    expect(text(await refund(gw))).toContain("approval rejected: the approver was not asked: Jira's clock is more than five minutes from the gateway's");
  });

  it("refuses when Jira fails, and when its answer is paged", async () => {
    const { gw } = await fixture({ vendor: "jira" });
    await refund(gw);
    jira.setApproval({ isLastPage: false });
    expect(text(await refund(gw))).toContain("approval rejected: the answer from Jira could not be read: Jira answered something unexpected");
    jira.fail("500");
    await new Promise((r) => setTimeout(r, 5100));
    expect(text(await refund(gw))).toContain("the answer from Jira could not be read: Jira answered 500");
    expect(refunds).toBe(0);
  }, 20_000);
});

describe("approvals asked in ServiceNow", () => {
  it("creates the record and one approval for each listed approver, and reads them back", async () => {
    const { fx, gw } = await fixture({ vendor: "servicenow" });
    waiting(await refund(gw));
    expect(snow.records).toHaveLength(1);
    expect(snow.records[0]).toMatchObject({ correlation_display: "agent-custody" });
    expect(snow.approvals.map((a) => a.approver)).toEqual([SNOW_ALICE, SNOW_BOB]);
    expect(snow.approvals[0]).toMatchObject({ state: "requested", source_table: "u_agent_approval" });
    expect(snow.requests[0]!.headers.authorization).toBe(`Basic ${Buffer.from("svc:snow-password").toString("base64")}`);
    snow.setState(SNOW_ALICE, "approved");
    await new Promise((r) => setTimeout(r, 5100));
    const r = await refund(gw);
    expect(r.isError, text(r)).toBeFalsy();
    expect(predicateOf(bundleOf(fx, r)).approval).toMatchObject({ channel: { via: "servicenow", answeredBy: [SNOW_ALICE] } });
  }, 20_000);

  it("takes a rejected approval as a denial receipt", async () => {
    const { gw } = await fixture({ vendor: "servicenow" });
    await refund(gw);
    snow.setState(SNOW_BOB, "rejected");
    expect(text(await refund(gw))).toMatch(/an approver denied request/);
  });

  for (const order of [["approved", "rejected"], ["rejected", "approved"]] as const) {
    it(`denies when one listed person has two approval rows, ${order.join(" then ")}`, async () => {
      const { gw } = await fixture({ vendor: "servicenow" });
      await refund(gw);
      snow.approvals.splice(0, snow.approvals.length, { ...snow.approvals[0], state: order[0] }, { ...snow.approvals[0], state: order[1] });
      expect(text(await refund(gw))).toMatch(/an approver denied request/);
      expect(refunds).toBe(0);
    });
  }

  it("reads only the approvals of its own record", async () => {
    const { gw } = await fixture({ vendor: "servicenow" });
    await refund(gw);
    // another record's approval by a listed person is not this call's
    snow.approvals.push({ sysapproval: "c".repeat(32), approver: SNOW_ALICE, state: "approved" });
    expect(text(await refund(gw))).toMatch(/is waiting for an approver/);
    expect(refunds).toBe(0);
  });
});
