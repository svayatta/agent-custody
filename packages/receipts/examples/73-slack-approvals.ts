// Aspect: approvals asked in Slack, and the approval that the gateway observes. Source: src/approval-channels.ts, src/approval-receiver.ts, src/gateway.ts, src/verify.ts
// Run:    node examples/73-slack-approvals.ts
//
// A refund needs a person's approval, and the person answers in Slack. The gateway posts a message that names the agent
// and the tool, links to the request in the console, and leaves out the argument that the capture rule keeps private.
// The approver presses Approve. Slack signs the press with the app's signing secret, and `agent-custody approvals serve`
// keeps it. The agent sends the call again, the gateway checks the press again, and the refund is forwarded once. The
// receipt names Slack, the message, and the approver, and a verifier labels the approval as observed by the gateway: no
// approver's key and no IdP's key attests it. Slack here is a stand-in on loopback.
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { channelRound, readChannelAsked } from "../src/approval-channels.ts";
import { serveApprovalReceiver } from "../src/approval-receiver.ts";
import { approvalRequestId, readApprovalRequest } from "../src/approval-requests.ts";
import { loadConfig } from "../src/config.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { createGateway, RECEIPT_META_KEY } from "../src/gateway.ts";
import type { ReceiptBundle } from "../src/receipt.ts";
import { formatReport, verifyBundle } from "../src/verify.ts";
import { buildFixture } from "../scripts/fixture.ts";
import { slackPress, startSlackApi } from "../scripts/channel-fixtures.ts";
import { out, step } from "./_out.ts";

step(1, "a stand-in Slack API on loopback, and a gateway whose refund rule asks in Slack");
const slack = await startSlackApi();
process.env.EXAMPLE_SLACK_TOKEN = "xoxb-example";
process.env.EXAMPLE_SLACK_SIGNING = "example-signing-secret";
const fx = buildFixture(out("73-slack-approvals"));
const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
// the note is private: the capture rule keeps everything but the amount and the currency out of the receipt
cfg.capture = { "*": { args: { mode: "digest", clear: ["amount", "currency"] } } };
cfg.approvals = {
  trustedKeys: [], usedDir: "approvals-used", requests: { dir: "approval-requests" },
  channels: { consoleUrl: "https://console.example.com/", slack: { tokenEnv: "EXAMPLE_SLACK_TOKEN", signingSecretEnv: "EXAMPLE_SLACK_SIGNING", teamId: "T0EXAMPLE", apiUrl: slack.url } },
  tools: [{ tool: "stripe.refund", channel: { slack: { to: "C0APPROVE", approvers: ["U0ALICE"] }, mode: "answer" } }],
};
writeFileSync(fx.configFile, JSON.stringify(cfg, null, 2));
const config = loadConfig(fx.configFile);
const gateway = await createGateway(config);
const receiver = await serveApprovalReceiver(config, { port: 0 });
const args = { customer_id: "cust_123", amount: 2500, currency: "GBP", note: "the customer's private note" };
const refund = () => gateway.handleCall({ name: "stripe.refund", arguments: args });
const text = (r: { content?: unknown }) => (r.content as { text: string }[])[0]!.text;
const bundleOf = (r: { _meta?: Record<string, unknown> }) => JSON.parse(readFileSync(`${fx.receiptsDir}/${String(r._meta?.[RECEIPT_META_KEY])}.json`, "utf8")) as ReceiptBundle;

try {
  step(2, "the agent sends a refund: it is refused, and the gateway posts one message to the approvers");
  const waiting = await refund();
  assert.equal(waiting.isError, true);
  assert.match(text(waiting), /is waiting for an approver in Slack/);
  assert.equal(slack.posts.length, 1);
  const message = slack.posts[0]!.blocks[0].text.text as string;
  console.log(message.split("\n").map((l) => `   | ${l}`).join("\n"));
  assert.match(message, /console\.example\.com\/#tab=approvals&round=/);
  assert.doesNotMatch(JSON.stringify(slack.posts), /private note/);

  step(3, "Alice presses Approve; Slack signs the press, and the receiver keeps it");
  const request = readApprovalRequest(config.approvals!.requests!.dir, approvalRequestId({ principal: "user_456", agent: "support-agent", tool: "stripe.refund", args }))!;
  const round = channelRound(request.requestId, request.nonce!);
  const ref = readChannelAsked(config.approvals!.usedDir, round)!.ref;
  const press = slackPress({ secret: "example-signing-secret", round, user: "U0ALICE", team: "T0EXAMPLE", channel: "C0APPROVE", messageTs: ref.slice(ref.indexOf("/") + 1) });
  const sent = await fetch(`${receiver.url}/slack/actions`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", "x-slack-request-timestamp": press.timestamp, "x-slack-signature": press.signature }, body: press.body });
  assert.equal(sent.status, 200);

  step(4, "the agent sends the same refund again: the gateway checks the press again and forwards it once");
  const approved = await refund();
  assert.equal(approved.isError, undefined);
  console.log(`   forwarded: ${JSON.stringify(approved.content)}`);

  step(5, "a verifier labels the approval as observed by the gateway, and needs no approval key");
  const report = verifyBundle(bundleOf(approved), { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)] });
  assert.equal(report.ok, true);
  const answer = report.checks.find((c) => c.name === "approval answer (observed by the gateway)")!;
  console.log(`   ${answer.name}: ${answer.detail}`);
  assert.match(answer.detail!, /^answered in Slack by U0ALICE; observed by the gateway only/);
  assert.match(formatReport(report), /answered in Slack \(C0APPROVE\/\d+\.\d+\) by U0ALICE, observed by the gateway only/);

  step(6, "a third send is refused: the approval was used once, and the gateway asks again in a new message");
  const third = await refund();
  assert.equal(third.isError, true);
  assert.match(text(third), /the last approval for this call has been used/);
  assert.equal(slack.posts.length, 2);
} finally {
  await receiver.close();
  await gateway.close();
  await slack.close();
}
console.log("\nOK");
