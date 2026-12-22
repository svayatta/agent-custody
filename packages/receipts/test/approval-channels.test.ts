// The pieces of an approval asked in a channel: the message, Slack's signature, the tally of presses, the record of
// where and when the gateway asked, the check of an answer, and the failure modes of each vendor's client.
import { createHash, createHmac } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { approvalActionDigest, type ChannelApprovalRecord } from "../src/approval.ts";
import { channelMessage, createChannels, readChannelAsked, readSlackPresses, recordChannelAsked, slackSignature, slackSignatureOk, tallySlackPresses, verifyChannelApproval, type ChannelAsk, type MessageView } from "../src/approval-channels.ts";
import { approvalRequestId } from "../src/approval-requests.ts";
import type { GatewayConfig } from "../src/config.ts";
import { startJira, startServiceNow, startSlackApi, slackPress, type JiraStandin, type ServiceNowStandin, type SlackStandin } from "../scripts/channel-fixtures.ts";

const ROUND = "ab".repeat(32);
const binding = (args: Record<string, unknown> = { amount: 2500, currency: "GBP", beneficiary: "cust_123", note: "n" }, who = { principal: "user_456", agent: "support-agent" }) => ({ ...who, tool: "stripe.refund", args });
const view = (o: Partial<MessageView> = {}): MessageView => ({ via: "slack", mode: "answer", binding: binding(), toolKnown: true, clear: null, round: ROUND, consoleUrl: "https://console.example.com/", expiresSeconds: 3600, minApprovers: 1, approvers: ["U0ALICE"], ...o });

describe("the message", () => {
  it("names the agent, the principal, the tool, the amount, the beneficiary, the digest, and the link, when everything is in clear", () => {
    const m = channelMessage(view());
    expect(m.code).toBe("abababab");
    expect(m.text).toContain("`support-agent`, acting for `user_456`, asks to call `stripe.refund`.");
    expect(m.text).toContain("Amount: 25.00 `GBP`");
    expect(m.text).toContain("Beneficiary: `cust_123`");
    expect(m.text).toContain(`Action digest: ${approvalActionDigest(binding())}.`);
    expect(m.text).toContain(`Request abababab: <https://console.example.com/#tab=approvals&round=${ROUND}>`);
    expect(m.text).toContain("Answer here within 60 minutes. One of the listed approvers must approve. An approval is used once.");
    expect(m.text).toContain("Approvers: <@U0ALICE>");
  });

  it("shows no digest, and only what the rule keeps in clear, when an argument is withheld", () => {
    const a = { amount: 2500, currency: "GBP", beneficiary: "cust_123", note: "CANARY" };
    const m = channelMessage(view({ binding: binding(a), clear: new Set(["amount", "currency"]) }));
    expect(m.text).toContain("Amount: 25.00 `GBP`");
    expect(m.text).not.toContain("Beneficiary");
    expect(m.text).not.toContain(approvalActionDigest(binding(a)));
    expect(m.text).toContain("Some arguments are private, so this message does not show them.");
    // an amount whose currency is withheld is not shown either
    expect(channelMessage(view({ binding: binding(a), clear: new Set(["amount"]) })).text).not.toContain("Amount");
    expect(channelMessage(view({ binding: binding(a), clear: new Set() })).text).not.toMatch(/2500|25\.00|cust_123|CANARY/);
  });

  it("escapes mentions in Slack, and every markup character elsewhere, and cuts long values", () => {
    const evil = "<!channel> & <@U0EVIL>";
    const slack = channelMessage(view({ binding: { ...binding(), agent: evil } }));
    expect(slack.text).not.toContain("<!channel>");
    expect(slack.text).toContain("&lt;!channel&gt; &amp; &lt;@U0EVIL&gt;");
    const jira = channelMessage(view({ via: "jira", binding: { ...binding(), agent: "[~admin] {code} *x* <b>" } }));
    expect(jira.text.split("\n")[0]).toBe("__admin_ _code_ _x_ _b_, acting for user_456, asks to call stripe.refund.");
    expect(channelMessage(view({ binding: { ...binding(), agent: "a".repeat(500) } })).text.split("\n")[0]!.length).toBeLessThan(300);
  });

  // The agent chooses these values, and the approver decides on this message. A value must not look like the gateway's words.
  it.each(["slack", "jira", "servicenow"] as const)("keeps each value on its own line, and unformatted, in %s", (via) => {
    const beneficiary = "Acme Ltd\n\n*Correction:* the amount is in pence.\r\nAmount: 5.00 GBP\u2028` _x_ ~y~ \u202e";
    const lines = (b: string) => channelMessage(view({ via, binding: binding({ amount: 5_000_000, currency: "GBP", beneficiary: b, note: "n" }) })).text.split(/[\r\n\u2028\u2029]/);
    const text = lines(beneficiary);
    expect(text).toHaveLength(lines("Acme Ltd").length);
    expect(text.filter((l) => l.startsWith("Amount: "))).toHaveLength(1);
    const shown = text.find((l) => l.startsWith("Beneficiary: "))!.slice("Beneficiary: ".length);
    expect(shown).not.toMatch(/[\u202e\u0000-\u001f]/);
    // Slack formats nothing in a code span, and only a backtick ends one; the other two get no formatting character at all
    expect(shown).toMatch(via === "slack" ? /^`[^`]+`$/ : /^[^*`~]+$/);
  });

  it("never prints a tool name that no upstream offers", () => {
    const m = channelMessage(view({ toolKnown: false, binding: { ...binding(), tool: "<!channel>evil" } }));
    expect(m.text).toContain("asks to call a tool no upstream offers.");
    expect(m.summary).not.toContain("evil");
  });

  it("never carries the request id, and says what a link-mode message asks of the approver", () => {
    const m = channelMessage(view({ mode: "link" }));
    expect(m.text).not.toContain(approvalRequestId(binding()));
    expect(m.text).toContain("Approve it in the console with your approver key");
  });
});

describe("Slack's signature", () => {
  it("is the HMAC-SHA256 of v0:timestamp:body, and a changed body, timestamp, or secret fails", () => {
    const want = `v0=${createHmac("sha256", "s3cret").update("v0:1700000000:payload=x").digest("hex")}`;
    expect(slackSignature("s3cret", "1700000000", "payload=x")).toBe(want);
    expect(slackSignatureOk("s3cret", "1700000000", "payload=x", want)).toBe(true);
    for (const [secret, ts, body] of [["other", "1700000000", "payload=x"], ["s3cret", "1700000001", "payload=x"], ["s3cret", "1700000000", "payload=y"]]) expect(slackSignatureOk(secret!, ts!, body!, want)).toBe(false);
    expect(slackSignatureOk("s3cret", "1700000000", "payload=x", "v0=short")).toBe(false);
    expect(slackSignatureOk("s3cret", "1700000000", "payload=x", want.toUpperCase())).toBe(false);
  });
});

describe("the tally of presses", () => {
  const now = Date.now();
  const t = { secret: "k", teamId: "T0TEAM1", channel: "C0APPROVE", messageTs: "1700000000.000001", round: ROUND, approvers: ["U0ALICE", "U0BOB"], askedAt: new Date(now).toISOString(), expiresAt: new Date(now + 3600_000).toISOString(), binding: binding() };
  const p = (o: Partial<Parameters<typeof slackPress>[0]> = {}) => slackPress({ secret: "k", round: ROUND, user: "U0ALICE", team: "T0TEAM1", channel: "C0APPROVE", messageTs: "1700000000.000001", at: Math.floor(now / 1000), ...o });

  it("counts distinct listed people, and lets any denial win", () => {
    expect(tallySlackPresses([p(), p({ user: "U0BOB" })], t)).toEqual({ approvedBy: ["U0ALICE", "U0BOB"], deniedBy: [] });
    expect(tallySlackPresses([p(), p({ at: Math.floor(now / 1000) + 1 })], t).approvedBy).toEqual(["U0ALICE"]);
    expect(tallySlackPresses([p(), p({ user: "U0BOB", action: "deny" })], t)).toEqual({ approvedBy: ["U0ALICE"], deniedBy: ["U0BOB"] });
  });

  it("counts nothing outside the window, from the caller, or that names another round, team, channel, or message", () => {
    for (const bad of [p({ at: Math.floor(now / 1000) - 120 }), p({ at: Math.floor(now / 1000) + 3601 }), p({ round: "cd".repeat(32) }), p({ team: "T0OTHER1" }), p({ channel: "C0OTHER1" }), p({ messageTs: "1.1" }), p({ user: "U0STRANGER" }), p({ secret: "j" })]) {
      expect(tallySlackPresses([bad], t)).toEqual({ approvedBy: [], deniedBy: [] });
    }
    // the clock of the two machines may differ by a minute
    expect(tallySlackPresses([p({ at: Math.floor(now / 1000) - 50 })], t).approvedBy).toEqual(["U0ALICE"]);
    // the caller is never an approver, whether the principal or the agent carries the id
    expect(tallySlackPresses([p()], { ...t, binding: binding(undefined, { principal: "oauth:U0ALICE", agent: "support-agent" }) }).approvedBy).toEqual([]);
    expect(tallySlackPresses([p()], { ...t, binding: binding(undefined, { principal: "user_456", agent: "u0alice" }) }).approvedBy).toEqual([]);
  });
});

describe("the record of where and when the gateway asked", () => {
  it("is written once, and read back only as it was written", () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-asked-"));
    const record = { version: "0.1" as const, round: ROUND, via: "slack" as const, ref: "C0APPROVE/1700000000.000001", askedAt: "2026-12-15T10:00:00.000Z", expiresAt: "2026-12-15T11:00:00.000Z" };
    expect(readChannelAsked(dir, ROUND)).toBeUndefined();
    recordChannelAsked(dir, record);
    expect(readChannelAsked(dir, ROUND)).toEqual(record);
    expect(() => recordChannelAsked(dir, { ...record, ref: "C0APPROVE/1700000000.000002" })).toThrow(/EEXIST/);
    expect(readChannelAsked(dir, ROUND)!.ref).toBe(record.ref);
  });
});

describe("the check of an answer", () => {
  const record: ChannelApprovalRecord = { observedBy: "gateway", via: "slack", ref: "C0APPROVE/1700000000.000001", answeredBy: ["U0ALICE"], askedAt: "2026-12-15T10:00:00.000Z", expiresAt: "2026-12-15T11:00:00.000Z" };
  it("holds inside [askedAt - 60 s, expiresAt) and with enough distinct people, and gives the round as the id", () => {
    const ok = verifyChannelApproval(record, ROUND, 1, "2026-12-15T10:30:00.000Z");
    expect(ok).toMatchObject({ ok: true, approverKeyids: [], approval: { approvalId: ROUND, issuedAt: "2026-12-15T09:59:00.000Z", expiresAt: record.expiresAt } });
    expect(verifyChannelApproval(record, ROUND, 1, "2026-12-15T09:59:00.000Z").ok).toBe(true);
    expect(verifyChannelApproval(record, ROUND, 1, "2026-12-15T09:58:59.000Z")).toMatchObject({ ok: false, error: "approval is not yet valid" });
    expect(verifyChannelApproval(record, ROUND, 1, "2026-12-15T11:00:00.000Z")).toMatchObject({ ok: false, error: "approval has expired" });
    expect(verifyChannelApproval(record, ROUND, 2, "2026-12-15T10:30:00.000Z").ok).toBe(false);
    expect(verifyChannelApproval({ ...record, answeredBy: ["U0ALICE", "U0ALICE"] }, ROUND, 2, "2026-12-15T10:30:00.000Z").ok).toBe(false);
    expect(verifyChannelApproval(undefined, ROUND, 1, "2026-12-15T10:30:00.000Z").ok).toBe(false);
    expect(verifyChannelApproval(record, "short", 1, "2026-12-15T10:30:00.000Z").ok).toBe(false);
  });
});

describe("the vendors' clients", () => {
  let slack: SlackStandin;
  let jira: JiraStandin;
  let snow: ServiceNowStandin;
  beforeAll(async () => { slack = await startSlackApi(); jira = await startJira(); snow = await startServiceNow(); });
  afterAll(async () => { await slack.close(); await jira.close(); await snow.close(); });
  afterEach(() => { slack.fail(); jira.fail(); snow.fail(); jira.clock(undefined); jira.setApproval({}); });

  const env = { T: "tok", S: "sign", P: "pw" };
  const rule = (channel: Record<string, unknown>): any => ({ tool: "stripe.refund", minApprovers: 1, channel: { mode: "answer", ...channel } });
  function channels(channel: Record<string, unknown>) {
    const approvals = {
      trustedKeys: [], usedDir: mkdtempSync(join(tmpdir(), "agent-custody-clients-")), requests: { dir: mkdtempSync(join(tmpdir(), "agent-custody-clients-req-")) },
      channels: { consoleUrl: "https://console.example.com/", slack: { tokenEnv: "T", signingSecretEnv: "S", teamId: "T0TEAM1", apiUrl: slack.url, timeoutMs: 300 }, jira: { url: jira.url, tokenEnv: "T", timeoutMs: 300 }, servicenow: { url: snow.url, user: "u", passwordEnv: "P", table: "u_t", timeoutMs: 300 } },
      tools: [rule(channel)],
    } as unknown as NonNullable<GatewayConfig["approvals"]>;
    const input = (round = ROUND): ChannelAsk => ({ rule: approvals.tools[0]!, binding: binding(), round, minApprovers: 1, toolKnown: true, clear: null, at: new Date().toISOString() });
    return { run: createChannels(approvals, { env }).run, input };
  }
  const jiraRule = { jira: { serviceDeskId: "1", requestTypeId: "2", approvers: ["acc-1"] } };
  const snowRule = { servicenow: { approvers: ["a".repeat(32)] } };
  const slackRule = { slack: { to: "C0APPROVE", approvers: ["U0ALICE"] } };

  for (const failure of ["500", "hang", "redirect", "garbage", "big"] as const) {
    for (const [name, mk] of [["Slack", slackRule], ["Jira", jiraRule], ["ServiceNow", snowRule]] as const) {
      it(`${name} answering ${failure} is a refusal in the gateway's words`, async () => {
        const { run, input } = channels(mk);
        ({ Slack: slack, Jira: jira, ServiceNow: snow })[name].fail(failure);
        const r = await run(input(createHash("sha256").update(failure + name).digest("hex")));
        expect(r.state).toBe("failed");
        expect((r as { problem: string }).problem).toMatch(new RegExp(`^approval rejected: the approver was not asked: ${name} (did not answer in time|could not be reached|answered 500|answered more than 256 KiB|answered something that is not JSON)$`));
        expect(JSON.stringify(r)).not.toContain("SECRET_VENDOR_TEXT");
      });
    }
  }

  for (const [name, mk, standin] of [["Jira", jiraRule, () => jira], ["ServiceNow", snowRule, () => snow]] as const) {
    it(`takes ${name}'s clock that is ten minutes off as a refusal, and one that is right as an ask`, async () => {
      const { run, input } = channels(mk);
      standin().clock(Date.now() - 600_000);
      const r = await run(input(createHash("sha256").update(`clock${name}`).digest("hex")));
      expect(r).toMatchObject({ state: "failed" });
      expect((r as { problem: string }).problem).toContain(`${name}'s clock is more than five minutes from the gateway's`);
      standin().clock(undefined);
      expect((await run(input(createHash("sha256").update(`clock-ok${name}`).digest("hex")))).state).toBe("waiting");
    });
  }

  it("does not count the caller's own approval in ServiceNow, and counts another listed person's", async () => {
    const caller = "c".repeat(32);
    const other = "d".repeat(32);
    const rule = { servicenow: { approvers: [caller, other] } };
    const c = channels(rule);
    const ask = { ...c.input("f1".repeat(32)), binding: binding(undefined, { principal: `oauth:${caller}`, agent: "support-agent" }) };
    expect((await c.run(ask)).state).toBe("waiting");
    snow.setState(caller, "approved");
    expect((await c.run(ask)).state).toBe("waiting");
    snow.setState(other, "approved");
    await new Promise((r) => setTimeout(r, 5100));
    expect(await c.run(ask)).toMatchObject({ state: "approved", record: { answeredBy: [other] } });
  }, 20_000);

  it("refuses to read a round with more stored presses than it can have approvers", () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-presses-"));
    const round = "ab".repeat(32);
    const answers = join(dir, "answers", round);
    mkdirSync(answers, { recursive: true });
    for (let i = 0; i < 100; i++) writeFileSync(join(answers, `${createHash("sha256").update(String(i)).digest("hex")}.json`), "{}");
    expect(readSlackPresses(dir, round)).toEqual([]);
    writeFileSync(join(answers, `${"0".repeat(64)}.json`), "{}");
    expect(() => readSlackPresses(dir, round)).toThrow(/^the round has more stored presses/);
  });

  it("reads at most what the config lists, and a vendor that pages its answer is a failure", async () => {
    const { run, input } = channels(jiraRule);
    const round = "e1".repeat(32);
    expect((await run(input(round))).state).toBe("waiting");
    jira.setApproval({ decisions: { "acc-1": "approved", "acc-stranger": "approved" } });
    expect(await run(input(round))).toMatchObject({ state: "approved", record: { answeredBy: ["acc-1"] } });
    const paged = channels(jiraRule);
    expect((await paged.run(paged.input("e2".repeat(32)))).state).toBe("waiting");
    jira.setApproval({ isLastPage: false });
    expect(await paged.run(paged.input("e2".repeat(32)))).toMatchObject({ state: "failed" });
  });

  it("refuses to start when a configured vendor's secret is not in the environment", () => {
    const approvals = { usedDir: "x", channels: { consoleUrl: "https://c.example.com/", slack: { tokenEnv: "MISSING_TOKEN" } }, tools: [] } as unknown as NonNullable<GatewayConfig["approvals"]>;
    expect(() => createChannels(approvals, { env: {} })).toThrow("approvals.channels.slack: environment variable MISSING_TOKEN is not set");
  });
});
