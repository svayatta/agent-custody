// Approvals asked in Slack, Jira, or ServiceNow. The gateway posts a message, or opens a ticket, once for each round of a
// request, after the grant, the rate limits and the policy have allowed the call. In `link` mode the message only links to
// the console, where the approver signs as usual. In `answer` mode the approver answers there, and the gateway records
// what it observed: no approver's key and no IdP's key attests it, and every verifier says so. Nothing a vendor writes
// reaches a receipt or a refusal: the gateway's own words do. The request directory is untrusted storage, so where and
// when the gateway asked come only from `usedDir/asked`, and a Slack press counts only when its HMAC verifies again here.
import { createHmac, timingSafeEqual } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { approvalAction, approvalActionDigest, approvalConsumed, type ApprovalBinding, type ChannelApprovalRecord } from "./approval.ts";
import { approverIsCaller, majorUnits } from "./approval-idp.ts";
import { channelRound } from "./approval-requests.ts";
import { sha256Hex } from "./crypto.ts";
import type { GatewayConfig } from "./config.ts";
import { takeLock } from "./lock.ts";
import { readCapped } from "./web-bot-auth.ts";
import { oneLine } from "./one-line.ts";

export { channelRound };
export type ChannelVia = ChannelApprovalRecord["via"];

/** An answer counts from this long before the vendor's time of the message, for the clocks of two machines. */
export const CHANNEL_CLOCK_SKEW_SECONDS = 60;
export const DEFAULT_CHANNEL_TIMEOUT_MS = 5000;
export const SLACK_API_URL = "https://slack.com/api";
export const SLACK_APPROVE = "agent-custody-approve";
export const SLACK_DENY = "agent-custody-deny";

const MAX_VENDOR_BODY = 262_144;
const MAX_PRESS_BYTES = 65_536;
const MAX_PRESSES = 100;
const VENDOR_CLOCK_SKEW_MS = 300_000;
const READ_CACHE_MS = 5000;
const READ_CACHE_SIZE = 1000;

type ApprovalsConfig = NonNullable<GatewayConfig["approvals"]>;
type ToolRule = ApprovalsConfig["tools"][number];
type ChannelRule = NonNullable<ToolRule["channel"]>;

const Timestamp = z.iso.datetime({ offset: true });
const Round = z.string().regex(/^[0-9a-f]{64}$/);

// --- where and when the gateway asked: the trusted record -------------------------------------------------------------

const AskedSchema = z.strictObject({
  version: z.literal("0.1"),
  round: Round,
  via: z.enum(["slack", "jira", "servicenow"]),
  ref: z.string().regex(/^[A-Za-z0-9._/-]{1,200}$/),
  askedAt: Timestamp,
  expiresAt: Timestamp,
});
export type ChannelAsked = z.infer<typeof AskedSchema>;

const askedFile = (usedDir: string, round: string) => join(usedDir, "asked", `${Round.parse(round)}.json`);

/** Where and when the round was asked, or undefined when it was not, or the record is not one. */
export function readChannelAsked(usedDir: string, round: string): ChannelAsked | undefined {
  try {
    const parsed = AskedSchema.safeParse(JSON.parse(readFileSync(askedFile(usedDir, round), "utf8")));
    return parsed.success && parsed.data.round === round && Date.parse(parsed.data.expiresAt) > Date.parse(parsed.data.askedAt) ? parsed.data : undefined;
  } catch {
    return undefined;
  }
}

/** Write the record once, durably. A second write for the round throws. */
export function recordChannelAsked(usedDir: string, record: ChannelAsked): void {
  AskedSchema.parse(record);
  mkdirSync(join(usedDir, "asked"), { recursive: true, mode: 0o700 });
  const fd = openSync(askedFile(usedDir, record.round), "wx", 0o600);
  try {
    writeFileSync(fd, JSON.stringify(record) + "\n");
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  const dir = openSync(join(usedDir, "asked"), "r");
  try {
    fsyncSync(dir);
  } finally {
    closeSync(dir);
  }
}

// --- the message ------------------------------------------------------------------------------------------------------

/** Everything the message may say. It has no request id, and no argument value outside `clear`. */
export interface MessageView {
  via: ChannelVia;
  mode: "link" | "answer";
  binding: ApprovalBinding;
  /** the tool is one an upstream offers; otherwise its name is text the agent chose */
  toolKnown: boolean;
  /** the argument names the capture rule keeps in clear; null when it keeps all of them */
  clear: Set<string> | null;
  round: string;
  consoleUrl: string;
  expiresSeconds: number;
  minApprovers: 1 | 2;
  approvers: string[];
}

export interface ChannelMessage {
  /** the first eight hex digits of the round, which the console shows beside the request */
  code: string;
  summary: string;
  /** the body: lines joined by a newline */
  text: string;
  link: string;
}

/** In a code span Slack formats nothing, and the reader sees where the value ends. The value itself cannot end the span or the line. */
const slackEscape = (s: string) => `\`${oneLine(s).replace(/`/g, "'").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")}\``;
const plainEscape = (s: string) => s.replace(/[^A-Za-z0-9 +\-_.,:@/]/g, "_");
const cut = (s: string) => (s.length > 200 ? `${s.slice(0, 200)}...` : s);

/**
 * The message for a round, in the gateway's words. A value shows only when the capture rule keeps its argument in
 * clear, and the action digest only when every argument is in clear: the digest is unsalted, so it would confirm a
 * guess of a private one. Throws when the call's fields are malformed; the caller then asks nobody.
 */
export function channelMessage(view: MessageView): ChannelMessage {
  const action = approvalAction(view.binding);
  const esc = (s: string) => (view.via === "slack" ? slackEscape : plainEscape)(cut(s));
  const code = view.round.slice(0, 8);
  const inClear = (name: string) => view.clear === null || view.clear.has(name);
  const named = (field: "amount" | "currency" | "beneficiary") => view.binding.fields?.[field] ?? field;
  const present = (field: "amount" | "currency" | "beneficiary") => Object.hasOwn(view.binding.args, named(field));
  const tool = view.toolKnown ? esc(view.binding.tool) : "a tool no upstream offers";
  const link = new URL(view.consoleUrl);
  link.hash = `tab=approvals&round=${view.round}`;
  const lines = [`${esc(view.binding.agent)}, acting for ${esc(view.binding.principal)}, asks to call ${tool}.`];
  const moneyShown = action.amount !== undefined && inClear(named("amount")) && (!present("currency") || inClear(named("currency")));
  if (moneyShown) lines.push(`Amount: ${majorUnits(action.amount!, action.currency)}${action.currency !== undefined ? ` ${esc(action.currency)}` : ""}`);
  if (action.beneficiary !== undefined && inClear(named("beneficiary"))) lines.push(`Beneficiary: ${esc(action.beneficiary)}`);
  const everyArgInClear = view.clear === null || Object.keys(view.binding.args).every((k) => view.clear!.has(k));
  lines.push(everyArgInClear ? `Action digest: ${approvalActionDigest(view.binding)}. The full call is in the console.` : "Some arguments are private, so this message does not show them. The full call is in the console.");
  lines.push(view.via === "slack" ? `Request ${code}: <${link.href}>` : `Request ${code}: ${link.href}`);
  const minutes = Math.max(1, Math.round(view.expiresSeconds / 60));
  lines.push(view.mode === "answer"
    ? `Answer here within ${minutes} minutes. ${view.minApprovers === 1 ? "One" : "Two"} of the listed approvers must approve. An approval is used once.`
    : "Approve it in the console with your approver key; the agent then sends the call again, and it goes through once.");
  if (view.via === "slack" && view.approvers.length) lines.push(`Approvers: ${view.approvers.map((id) => `<@${id}>`).join(" ")}`);
  return { code, summary: `Approve ${tool} for ${esc(view.binding.agent)} (request ${code})`, text: lines.join("\n"), link: link.href };
}

// --- Slack's signature, and the presses that the receiver stores ------------------------------------------------------

/** Slack's request signature: `v0=` and the HMAC-SHA256 of `v0:<timestamp>:<body>` under the signing secret. */
export function slackSignature(secret: string, timestamp: string, body: string): string {
  return `v0=${createHmac("sha256", secret).update(`v0:${timestamp}:${body}`).digest("hex")}`;
}

/** True when `signature` is the signature of this timestamp and body. Compared in constant time, after a length check. */
export function slackSignatureOk(secret: string, timestamp: string, body: string, signature: string): boolean {
  if (!/^v0=[0-9a-f]{64}$/.test(signature)) return false;
  const want = Buffer.from(slackSignature(secret, timestamp, body));
  const got = Buffer.from(signature);
  return want.length === got.length && timingSafeEqual(want, got);
}

const PressSchema = z.strictObject({
  version: z.literal("0.1"),
  timestamp: z.string().regex(/^\d{1,10}$/),
  signature: z.string().regex(/^v0=[0-9a-f]{64}$/),
  body: z.string(),
});
export type SlackPress = Omit<z.infer<typeof PressSchema>, "version">;

const answersDir = (requestsDir: string, round: string) => join(requestsDir, "answers", Round.parse(round));

/** Keep a press exactly as Slack sent it. It counts only when the gateway verifies it again. "duplicate" when it is already stored. */
export function storeSlackPress(requestsDir: string, round: string, press: SlackPress): "stored" | "duplicate" {
  const dir = answersDir(requestsDir, round);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    writeFileSync(join(dir, `${sha256Hex(press.signature)}.json`), JSON.stringify({ version: "0.1", ...press }) + "\n", { flag: "wx", mode: 0o600 });
    return "stored";
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "EEXIST") return "duplicate";
    throw e;
  }
}

/** The stored presses of a round: at most 100 files of at most 64 KiB. A file that is not a press is skipped. */
export function readSlackPresses(requestsDir: string, round: string): SlackPress[] {
  const dir = answersDir(requestsDir, round);
  let names: string[];
  try {
    names = readdirSync(dir).filter((n) => /^[0-9a-f]{64}\.json$/.test(n));
  } catch {
    return [];
  }
  // a round with more presses than listed people can have is not read in part: a denial could be left out
  if (names.length > MAX_PRESSES) throw new ChannelError("the round has more stored presses than the gateway reads");
  const presses: SlackPress[] = [];
  for (const name of names) {
    try {
      if (statSync(join(dir, name)).size > MAX_PRESS_BYTES) continue;
      const parsed = PressSchema.safeParse(JSON.parse(readFileSync(join(dir, name), "utf8")));
      if (parsed.success) presses.push({ timestamp: parsed.data.timestamp, signature: parsed.data.signature, body: parsed.data.body });
    } catch {
      // not a press
    }
  }
  return presses;
}

export interface SlackTallyInput {
  secret: string;
  teamId: string;
  channel: string;
  messageTs: string;
  round: string;
  approvers: string[];
  askedAt: string;
  expiresAt: string;
  binding: ApprovalBinding;
}

/** What a press of Slack's button says, once its form body is read: a block_actions payload, exactly one action. */
export function slackPressPayload(body: string): { user: string; team: string; channel: string; messageTs: string; action: string; value: string } | undefined {
  try {
    const raw = new URLSearchParams(body).get("payload");
    const p = raw === null ? undefined : (JSON.parse(raw) as Record<string, any>);
    if (!p || p.type !== "block_actions" || !Array.isArray(p.actions) || p.actions.length !== 1) return undefined;
    const a = p.actions[0];
    const fields = [p.user?.id, p.user?.team_id, p.container?.channel_id, p.container?.message_ts, a?.action_id, a?.value];
    if (!fields.every((f) => typeof f === "string")) return undefined;
    return { user: p.user.id, team: p.user.team_id, channel: p.container.channel_id, messageTs: p.container.message_ts, action: a.action_id, value: a.value };
  } catch {
    return undefined;
  }
}

/**
 * Who answered, from the stored presses. A press counts when its HMAC verifies under the signing secret, it names this
 * round, the configured workspace and channel, and the gateway's own message, its user is a listed approver who is not
 * the caller, and it was made inside the window. Distinct people only. A denial by any one of them denies.
 */
export function tallySlackPresses(presses: SlackPress[], t: SlackTallyInput): { approvedBy: string[]; deniedBy: string[] } {
  const approvedBy: string[] = [];
  const deniedBy: string[] = [];
  const from = Date.parse(t.askedAt) - CHANNEL_CLOCK_SKEW_SECONDS * 1000;
  const until = Date.parse(t.expiresAt);
  for (const press of presses) {
    if (!slackSignatureOk(t.secret, press.timestamp, press.body, press.signature)) continue;
    const p = slackPressPayload(press.body);
    if (!p || p.value !== t.round || p.team !== t.teamId || p.channel !== t.channel || p.messageTs !== t.messageTs) continue;
    if (p.action !== SLACK_APPROVE && p.action !== SLACK_DENY) continue;
    if (!t.approvers.includes(p.user) || approverIsCaller(p.user, undefined, t.binding)) continue;
    const clicked = Number(press.timestamp) * 1000;
    if (!(clicked >= from && clicked < until)) continue;
    const into = p.action === SLACK_APPROVE ? approvedBy : deniedBy;
    if (!into.includes(p.user)) into.push(p.user);
  }
  return { approvedBy, deniedBy };
}

// --- the check the gateway makes of a record --------------------------------------------------------------------------

/**
 * The gateway's check of an answer given in a channel, for this round at `at`: enough distinct people answered, and `at`
 * is inside the window. The answer has the shape of `verifyApproval`'s, with the round as the id to consume.
 */
export function verifyChannelApproval(record: ChannelApprovalRecord | undefined, round: string, minApprovers: 1 | 2, at: string): { ok: true; approval: { approvalId: string; issuedAt: string; expiresAt: string }; approverKeyids: string[] } | { ok: false; error: string } {
  try {
    if (!record) return { ok: false, error: "no answer from the channel" };
    if (record.observedBy !== "gateway" || !Round.safeParse(round).success) return { ok: false, error: "the answer in the channel is not an observation of the gateway's" };
    if (new Set(record.answeredBy).size < minApprovers) return { ok: false, error: `${minApprovers} approver${minApprovers === 1 ? " has" : "s have"} not yet answered in ${DISPLAY[record.via]}` };
    const issuedAt = new Date(Date.parse(record.askedAt) - CHANNEL_CLOCK_SKEW_SECONDS * 1000).toISOString();
    const t = Date.parse(at);
    if (!(t >= Date.parse(issuedAt))) return { ok: false, error: "approval is not yet valid" };
    if (t >= Date.parse(record.expiresAt)) return { ok: false, error: "approval has expired" };
    return { ok: true, approval: { approvalId: round, issuedAt, expiresAt: record.expiresAt }, approverKeyids: [] };
  } catch {
    return { ok: false, error: "the answer in the channel could not be checked" };
  }
}

const DISPLAY: Record<ChannelVia, string> = { slack: "Slack", jira: "Jira", servicenow: "ServiceNow" };

// --- the vendors ------------------------------------------------------------------------------------------------------

/** A failure in the gateway's own words: the text of a vendor's answer is never in it. */
class ChannelError extends Error {}

interface Asking {
  /** what the vendor's message or ticket is called, for the record */
  ref: string;
  askedAt: Date;
}
interface Answers {
  approvedBy: string[];
  deniedBy: string[];
  /** the vendor says it is declined, whoever declined it */
  declined?: boolean;
}

interface Settings {
  fetch: typeof fetch;
  signal: AbortSignal | undefined;
}

async function vendorJson(s: Settings, name: string, timeoutMs: number, overall: AbortSignal, url: string, init: RequestInit): Promise<unknown> {
  const signals = [AbortSignal.timeout(timeoutMs), overall, ...(s.signal ? [s.signal] : [])];
  let res: Response;
  try {
    res = await s.fetch(url, { ...init, redirect: "error", signal: AbortSignal.any(signals) });
  } catch (e) {
    throw new ChannelError(signals.some((x) => x.aborted) || (e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError")) ? `${name} did not answer in time` : `${name} could not be reached`);
  }
  if (res.status < 200 || res.status > 299) {
    await res.body?.cancel().catch(() => undefined);
    throw new ChannelError(`${name} answered ${res.status}`);
  }
  let body: Buffer | null;
  try {
    body = await readCapped(res, MAX_VENDOR_BODY);
  } catch {
    throw new ChannelError(`${name} did not answer in time`);
  }
  if (!body) throw new ChannelError(`${name} answered more than 256 KiB`);
  try {
    return JSON.parse(body.toString("utf8"));
  } catch {
    throw new ChannelError(`${name} answered something that is not JSON`);
  }
}

const obj = (v: unknown): Record<string, unknown> | undefined => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined);
const base = (url: string) => url.replace(/\/+$/, "");

function checkClock(at: Date, name: string): Date {
  if (Number.isNaN(at.getTime()) || Math.abs(at.getTime() - Date.now()) > VENDOR_CLOCK_SKEW_MS) throw new ChannelError(`${name}'s clock is more than five minutes from the gateway's`);
  return at;
}

interface Vendor {
  ask(m: ChannelMessage, view: MessageView, overall: AbortSignal): Promise<Asking>;
  /** answer mode only */
  read(asked: ChannelAsked, round: string, binding: ApprovalBinding, overall: AbortSignal): Promise<Answers>;
  timeoutMs: number;
}

function slackVendor(rule: NonNullable<ChannelRule["slack"]>, cfg: NonNullable<ApprovalsConfig["channels"]>["slack"] & {}, token: string, secret: string | undefined, usedRequestsDir: string, s: Settings): Vendor {
  const timeoutMs = cfg.timeoutMs ?? DEFAULT_CHANNEL_TIMEOUT_MS;
  const api = base(cfg.apiUrl ?? SLACK_API_URL);
  return {
    timeoutMs,
    async ask(m, view, overall) {
      const blocks: unknown[] = [{ type: "section", text: { type: "mrkdwn", text: `*${m.summary}*\n${m.text}`, verbatim: true } }];
      if (view.mode === "answer") {
        blocks.push({ type: "actions", block_id: "agent-custody", elements: [
          { type: "button", action_id: SLACK_APPROVE, text: { type: "plain_text", text: "Approve" }, style: "primary", value: view.round },
          { type: "button", action_id: SLACK_DENY, text: { type: "plain_text", text: "Deny" }, style: "danger", value: view.round },
        ] });
      }
      const answer = obj(await vendorJson(s, "Slack", timeoutMs, overall, `${api}/chat.postMessage`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json; charset=utf-8" },
        body: JSON.stringify({ channel: rule.to, text: m.summary, blocks, unfurl_links: false, unfurl_media: false }),
      }));
      if (answer?.ok !== true) {
        if (typeof answer?.error === "string" && /^[a-z_]{1,64}$/.test(answer.error)) console.error(`agent-custody gateway: Slack did not accept the approval message: ${answer.error}`);
        throw new ChannelError("Slack did not accept the message");
      }
      const ts = answer.ts;
      if (typeof ts !== "string" || !/^\d{10}\.\d{1,9}$/.test(ts) || answer.channel !== rule.to) throw new ChannelError("Slack answered something unexpected");
      return { ref: `${rule.to}/${ts}`, askedAt: checkClock(new Date(Number(ts.split(".")[0]) * 1000), "Slack") };
    },
    async read(asked, round, binding) {
      if (!secret || !cfg.teamId) throw new ChannelError("Slack answers need the signing secret and the team id");
      const messageTs = asked.ref.slice(asked.ref.indexOf("/") + 1);
      return tallySlackPresses(readSlackPresses(usedRequestsDir, round), { secret, teamId: cfg.teamId, channel: rule.to, messageTs, round, approvers: rule.approvers ?? [], askedAt: asked.askedAt, expiresAt: asked.expiresAt, binding });
    },
  };
}

function jiraVendor(rule: NonNullable<ChannelRule["jira"]>, cfg: NonNullable<NonNullable<ApprovalsConfig["channels"]>["jira"]>, token: string, s: Settings): Vendor {
  const timeoutMs = cfg.timeoutMs ?? DEFAULT_CHANNEL_TIMEOUT_MS;
  const api = `${base(cfg.url)}/rest/servicedeskapi/request`;
  const headers = { authorization: cfg.user !== undefined ? `Basic ${Buffer.from(`${cfg.user}:${token}`).toString("base64")}` : `Bearer ${token}`, accept: "application/json" };
  return {
    timeoutMs,
    async ask(m, view, overall) {
      const approvers = view.mode === "answer" ? (rule.approvers ?? []) : [];
      const answer = obj(await vendorJson(s, "Jira", timeoutMs, overall, api, {
        method: "POST",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify({ serviceDeskId: rule.serviceDeskId, requestTypeId: rule.requestTypeId, requestFieldValues: { summary: m.summary, description: m.text, ...(rule.approversField && approvers.length ? { [rule.approversField]: approvers.map((accountId) => ({ accountId })) } : {}) } }),
      }));
      const key = answer?.issueKey;
      const epoch = obj(answer?.createdDate)?.epochMillis;
      if (typeof key !== "string" || !/^[A-Z][A-Z0-9_]{0,30}-\d{1,12}$/.test(key) || typeof epoch !== "number" || !Number.isSafeInteger(epoch)) throw new ChannelError("Jira answered something unexpected");
      return { ref: key, askedAt: checkClock(new Date(epoch), "Jira") };
    },
    async read(asked, _round, binding, overall) {
      const answer = obj(await vendorJson(s, "Jira", timeoutMs, overall, `${api}/${encodeURIComponent(asked.ref)}/approval`, { method: "GET", headers }));
      const values = answer?.values;
      if (!Array.isArray(values) || answer?.isLastPage === false) throw new ChannelError("Jira answered something unexpected");
      const listed = new Set(rule.approvers ?? []);
      const out: Answers = { approvedBy: [], deniedBy: [] };
      for (const v of values) {
        const approval = obj(v);
        if (!approval || !Array.isArray(approval.approvers ?? [])) throw new ChannelError("Jira answered something unexpected");
        if (approval.finalDecision === "declined") out.declined = true;
        for (const entry of (approval.approvers ?? []) as unknown[]) {
          const e = obj(entry);
          const id = obj(e?.approver)?.accountId;
          if (e?.approver !== undefined && id === undefined) throw new ChannelError("Jira gave no account id: answer mode needs Jira Cloud");
          if (typeof id !== "string" || !listed.has(id) || approverIsCaller(id, undefined, binding)) continue;
          const into = e?.approverDecision === "approved" ? out.approvedBy : e?.approverDecision === "declined" ? out.deniedBy : undefined;
          if (into && !into.includes(id)) into.push(id);
        }
      }
      return out;
    },
  };
}

function servicenowVendor(rule: NonNullable<ChannelRule["servicenow"]>, cfg: NonNullable<NonNullable<ApprovalsConfig["channels"]>["servicenow"]>, password: string, s: Settings): Vendor {
  const timeoutMs = cfg.timeoutMs ?? DEFAULT_CHANNEL_TIMEOUT_MS;
  const api = `${base(cfg.url)}/api/now/table`;
  const headers = { authorization: `Basic ${Buffer.from(`${cfg.user}:${password}`).toString("base64")}`, accept: "application/json" };
  const post = (overall: AbortSignal, table: string, body: unknown) => vendorJson(s, "ServiceNow", timeoutMs, overall, `${api}/${table}`, { method: "POST", headers: { ...headers, "content-type": "application/json" }, body: JSON.stringify(body) });
  return {
    timeoutMs,
    async ask(m, view, overall) {
      const answer = obj(obj(await post(overall, cfg.table, { short_description: m.summary.slice(0, 160), description: m.text, correlation_id: view.round, correlation_display: "agent-custody" }))?.result);
      const id = answer?.sys_id;
      const created = answer?.sys_created_on;
      if (typeof id !== "string" || !/^[0-9a-f]{32}$/.test(id) || typeof created !== "string" || !/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(created)) throw new ChannelError("ServiceNow answered something unexpected");
      const askedAt = checkClock(new Date(`${created.replace(" ", "T")}Z`), "ServiceNow");
      if (view.mode === "answer") {
        for (const approver of rule.approvers ?? []) await post(overall, "sysapproval_approver", { sysapproval: id, approver, state: "requested", source_table: cfg.table, document_id: id });
      }
      return { ref: id, askedAt };
    },
    async read(asked, _round, binding, overall) {
      const query = `sysparm_query=sysapproval%3D${asked.ref}&sysparm_fields=approver,state&sysparm_exclude_reference_link=true&sysparm_limit=100`;
      const answer = obj(await vendorJson(s, "ServiceNow", timeoutMs, overall, `${api}/sysapproval_approver?${query}`, { method: "GET", headers }));
      if (!Array.isArray(answer?.result)) throw new ChannelError("ServiceNow answered something unexpected");
      const listed = new Set(rule.approvers ?? []);
      const out: Answers = { approvedBy: [], deniedBy: [] };
      for (const row of answer.result as unknown[]) {
        const r = obj(row);
        const who = typeof r?.approver === "string" ? r.approver : obj(r?.approver)?.value;
        if (typeof who !== "string" || !listed.has(who) || approverIsCaller(who, undefined, binding)) continue;
        const into = r?.state === "approved" ? out.approvedBy : r?.state === "rejected" ? out.deniedBy : undefined;
        if (into && !into.includes(who)) into.push(who);
      }
      return out;
    },
  };
}

// --- the host's side --------------------------------------------------------------------------------------------------

export interface ChannelAsk {
  rule: ToolRule;
  binding: ApprovalBinding;
  round: string;
  minApprovers: 1 | 2;
  /** the tool is one an upstream offers */
  toolKnown: boolean;
  /** the argument names the capture rule keeps in clear, null for all of them */
  clear: Set<string> | null;
  /** the time of the call */
  at: string;
}

export type ChannelResult =
  | { state: "waiting"; record?: ChannelApprovalRecord }
  | { state: "approved"; record: ChannelApprovalRecord }
  | { state: "denied"; record: ChannelApprovalRecord }
  /** the approver was not asked, or the answer could not be read; `problem` is the gateway's own words */
  | { state: "failed"; problem: string; record?: ChannelApprovalRecord };

export interface Channels {
  /** why the last approval of this round is over (used, expired, or asked elsewhere), or undefined while it is open */
  over(round: string, via: ChannelVia, at: string): string | undefined;
  /** Ask the round once, and in answer mode read what was answered. It never throws. */
  run(input: ChannelAsk): Promise<ChannelResult>;
}

function envOf(env: NodeJS.ProcessEnv, where: string, name: string): string {
  const value = env[name];
  if (!value) throw new Error(`${where}: environment variable ${name} is not set`);
  return value;
}

/**
 * The gateway's side of the channels. It throws when a configured vendor's secret is not in the environment, so that a
 * gateway never starts unable to ask. `run` asks a round once, under a lock, and records where and when in `usedDir`.
 */
export function createChannels(approvals: ApprovalsConfig, options: { env?: NodeJS.ProcessEnv; fetch?: typeof fetch; signal?: AbortSignal } = {}): Channels {
  const env = options.env ?? process.env;
  const settings: Settings = { fetch: options.fetch ?? fetch, signal: options.signal };
  const cfg = approvals.channels!;
  const secrets = {
    slack: cfg.slack ? envOf(env, "approvals.channels.slack", cfg.slack.tokenEnv) : undefined,
    slackSigning: cfg.slack?.signingSecretEnv ? envOf(env, "approvals.channels.slack", cfg.slack.signingSecretEnv) : undefined,
    jira: cfg.jira ? envOf(env, "approvals.channels.jira", cfg.jira.tokenEnv) : undefined,
    servicenow: cfg.servicenow ? envOf(env, "approvals.channels.servicenow", cfg.servicenow.passwordEnv) : undefined,
  };
  const requestsDir = approvals.requests?.dir ?? "";
  const expiresSeconds = cfg.expiresSeconds ?? approvals.maxLifetimeSeconds ?? 3600;
  const cache = new Map<string, { at: number; answers: Answers }>();

  const vendorOf = (rule: ChannelRule): { via: ChannelVia; vendor: Vendor } => {
    if (rule.slack) return { via: "slack", vendor: slackVendor(rule.slack, cfg.slack!, secrets.slack!, secrets.slackSigning, requestsDir, settings) };
    if (rule.jira) return { via: "jira", vendor: jiraVendor(rule.jira, cfg.jira!, secrets.jira!, settings) };
    return { via: "servicenow", vendor: servicenowVendor(rule.servicenow!, cfg.servicenow!, secrets.servicenow!, settings) };
  };
  const approversOf = (rule: ChannelRule) => (rule.slack ?? rule.jira ?? rule.servicenow)?.approvers ?? [];

  const record = (asked: ChannelAsked, answeredBy: string[], listed: string[]): ChannelApprovalRecord => ({ observedBy: "gateway", via: asked.via, ref: asked.ref, answeredBy: [...answeredBy].sort((a, b) => listed.indexOf(a) - listed.indexOf(b)), askedAt: asked.askedAt, expiresAt: asked.expiresAt });

  async function read(vendor: Vendor, asked: ChannelAsked, round: string, binding: ApprovalBinding): Promise<Answers> {
    const hit = cache.get(round);
    // Slack's presses are read from disk, which costs the vendor nothing
    if (hit && asked.via !== "slack" && Date.now() - hit.at < READ_CACHE_MS) return hit.answers;
    const answers = await vendor.read(asked, round, binding, AbortSignal.timeout(3 * vendor.timeoutMs));
    if (asked.via !== "slack") {
      if (cache.size >= READ_CACHE_SIZE) cache.delete(cache.keys().next().value!);
      cache.set(round, { at: Date.now(), answers });
    }
    return answers;
  }

  return {
    over(round, via, at) {
      if (approvalConsumed(approvals.usedDir, round)) return "has been used";
      const asked = readChannelAsked(approvals.usedDir, round);
      if (asked && asked.via !== via) return "was asked in another channel";
      if (asked && Date.parse(at) >= Date.parse(asked.expiresAt)) return "expired before it was approved";
      return undefined;
    },

    async run(input) {
      const channel = input.rule.channel!;
      const { via, vendor } = vendorOf(channel);
      const name = DISPLAY[via];
      try {
        let asked = readChannelAsked(approvals.usedDir, input.round);
        if (!asked) {
          mkdirSync(join(approvals.usedDir, "asked"), { recursive: true, mode: 0o700 });
          const release = takeLock(join(approvals.usedDir, "asked", `${input.round}.lock`), 3 * vendor.timeoutMs + 10_000);
          // another call is asking this round now
          if (!release) return { state: "waiting" };
          try {
            asked = readChannelAsked(approvals.usedDir, input.round);
            if (!asked) {
              const view: MessageView = { via, mode: channel.mode, binding: input.binding, toolKnown: input.toolKnown, clear: input.clear, round: input.round, consoleUrl: cfg.consoleUrl, expiresSeconds, minApprovers: input.minApprovers, approvers: approversOf(channel) };
              let message: ChannelMessage;
              try {
                message = channelMessage(view);
              } catch {
                return { state: "failed", problem: "approval rejected: the approver was not asked: the call's approval fields are malformed" };
              }
              let sent: Asking;
              try {
                sent = await vendor.ask(message, view, AbortSignal.timeout(3 * vendor.timeoutMs));
              } catch (e) {
                const why = e instanceof ChannelError ? e.message : `${name} could not be reached`;
                return { state: "failed", problem: `approval rejected: the approver was not asked: ${why}` };
              }
              const askedAt = sent.askedAt.toISOString();
              asked = { version: "0.1", round: input.round, via, ref: sent.ref, askedAt, expiresAt: new Date(sent.askedAt.getTime() + expiresSeconds * 1000).toISOString() };
              recordChannelAsked(approvals.usedDir, asked);
              return { state: "waiting", record: record(asked, [], []) };
            }
          } finally {
            release();
          }
        }
        if (channel.mode !== "answer") return { state: "waiting" };
        const answers = await read(vendor, asked, input.round, input.binding).catch((e) => {
          throw new ChannelError(`approval rejected: the answer from ${name} could not be read: ${e instanceof ChannelError ? e.message : `${name} could not be reached`}`);
        });
        if (answers.deniedBy.length || answers.declined) return { state: "denied", record: record(asked, answers.deniedBy, approversOf(channel)) };
        if (answers.approvedBy.length >= input.minApprovers) return { state: "approved", record: record(asked, answers.approvedBy, approversOf(channel)) };
        return { state: "waiting", record: record(asked, [], []) };
      } catch (e) {
        if (e instanceof ChannelError) return { state: "failed", problem: e.message };
        return { state: "failed", problem: `approval rejected: the approver was not asked: the gateway could not record the request (${e instanceof Error ? e.message.replace(/[^A-Za-z0-9 .,:_/-]/g, "_") : "storage"})` };
      }
    },
  };
}
