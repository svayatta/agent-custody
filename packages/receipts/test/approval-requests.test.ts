// Human in the loop over signed approvals. What must hold: the request store only carries requests and signed
// envelopes, so nothing written to it can make the gateway forward a call that no trusted approver signed for exactly.
import { spawnSync } from "node:child_process";
import { sign } from "node:crypto";
import { createServer, type Server } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { APPROVAL_TYPE, approvalStatement, consumeApproval, createApproval, type ApprovalBinding } from "../src/approval.ts";
import { APPROVAL_REQUEST_META_KEY, approvalRequestId, channelRound, pickupChannelRound, approvalRequestPayload, approvalRequestSigners, approveApprovalRequest, denyApprovalRequest, listApprovalRequests, pickupApproval, readApprovalRequest, signApprovalRequest } from "../src/approval-requests.ts";
import { loadConfig, type GatewayConfig } from "../src/config.ts";
import { digestOf, generateKeyPair, loadPublicKey, pae, writeKeyPair, type Envelope } from "../src/crypto.ts";
import { createGatewayHost, RECEIPT_META_KEY, type Gateway, type GatewayHost } from "../src/gateway.ts";
import type { ReceiptBundle, ReceiptPredicate, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";

const args = (amount = 2500) => ({ amount, currency: "GBP", beneficiary: "cust_123", customer_id: "cust_123" });
const binding = (a: Record<string, unknown> = args()): ApprovalBinding => ({ principal: "user_456", agent: "support-agent", tool: "stripe.refund", args: a });
const approver = generateKeyPair();
const second = generateKeyPair();
const stranger = generateKeyPair();
const in10m = () => new Date(Date.now() + 600_000).toISOString();
const trusted = [approver, second];

let server: Server;
let url: string;
let refunds: unknown[] = [];
const hosts: GatewayHost[] = [];

beforeAll(async () => {
  server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      if (req.method === "POST") refunds.push(JSON.parse(body));
      res.writeHead(200, { "content-type": "application/json", connection: "close" });
      res.end(JSON.stringify(req.method === "GET" ? { id: "cust_123", verified: true } : { refund_id: "re_1" }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
});
afterEach(async () => {
  for (const h of hosts.splice(0)) await h.close();
  refunds = [];
});
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

async function gateway(opts: { minApprovers?: 1 | 2; requests?: boolean } = {}) {
  const fx: Fixture = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-approval-requests-")));
  writeKeyPair(approver, join(fx.dir, "keys"), "approver");
  writeKeyPair(second, join(fx.dir, "keys"), "second-approver");
  const raw = JSON.parse(readFileSync(fx.configFile, "utf8"));
  raw.upstream = { rest: { baseUrl: url, tools: [{ name: "customer.lookup", path: "/customer/{customer_id}" }, { name: "stripe.refund", method: "POST", path: "/refund" }] } };
  raw.approvals = {
    trustedKeys: ["keys/approver.pub", "keys/second-approver.pub"],
    usedDir: "used-approvals",
    maxLifetimeSeconds: 900,
    ...(opts.requests === false ? {} : { requests: { dir: "approval-requests" } }),
    tools: [{ tool: "stripe.refund", minApprovers: opts.minApprovers ?? 1 }],
  };
  writeFileSync(fx.configFile, JSON.stringify(raw));
  writeFileSync(join(fx.dir, "policy.cedar"), "permit(principal, action, resource);");
  const cfg: GatewayConfig = loadConfig(fx.configFile);
  const host = await createGatewayHost(cfg);
  hosts.push(host);
  const gw: Gateway = host.open(JSON.parse(readFileSync(cfg.grantFile!, "utf8")) as Envelope);
  const send = (a: Record<string, unknown> = args()) => gw.handleCall({ name: "stripe.refund", arguments: a });
  const bundleOf = (r: Awaited<ReturnType<Gateway["handleCall"]>>) => JSON.parse(readFileSync(join(fx.receiptsDir, `${String(r._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
  const predicate = (r: Awaited<ReturnType<Gateway["handleCall"]>>): ReceiptPredicate => (JSON.parse(Buffer.from(bundleOf(r).envelope.payload, "base64").toString()) as ReceiptStatement).predicate;
  const dir = join(fx.dir, "approval-requests");
  return { fx, cfg, send, bundleOf, predicate, dir };
}
const textOf = (r: { content?: unknown }) => (r.content as { text: string }[])[0]!.text;

describe("human in the loop: approval requests", () => {
  it("refuses a protected call without an approval, leaves a request for it, and names the request to the agent", async () => {
    const { send, dir } = await gateway();
    const r = await send();
    const requestId = approvalRequestId(binding());
    expect(r.isError).toBe(true);
    expect(textOf(r)).toContain(`request ${requestId} is waiting for an approver`);
    expect(r._meta?.[APPROVAL_REQUEST_META_KEY]).toEqual({ requestId, status: "pending" });
    expect(refunds).toEqual([]);
    const request = readApprovalRequest(dir, requestId)!;
    expect(request).toMatchObject({ status: "pending", requiredApprovers: 1, binding: binding(), receiptId: r._meta?.[RECEIPT_META_KEY] });
    // the same call refused again names the same request, and does not open a second one
    await send();
    expect(listApprovalRequests(dir)).toHaveLength(1);
  });

  it("forwards the same call once after an approver signs it, with an approval the verifier accepts, and only once", async () => {
    const { send, dir, bundleOf, predicate, fx } = await gateway();
    const requestId = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    expect(approveApprovalRequest(dir, requestId.requestId, approver, { expiresAt: in10m(), trusted }).status).toBe("approved");
    const ok = await send();
    expect(ok.isError, textOf(ok)).toBeFalsy();
    expect(refunds).toEqual([args()]);
    expect(predicate(ok).approval).toMatchObject({ status: "approved", approverKeyids: [approver.keyid] });
    const v = verifyBundle(bundleOf(ok), { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], approvalKeys: [approver, second] });
    expect(v.ok, JSON.stringify(v.checks.filter((c) => !c.ok))).toBe(true);
    // the approval was consumed: the same call again is refused and opens a new request, saying why
    const again = await send();
    expect(again.isError).toBe(true);
    expect(textOf(again)).toContain("the last approval for this call has been used");
    expect(refunds).toHaveLength(1);
    expect(readApprovalRequest(dir, requestId.requestId)!.status).toBe("pending");
  });

  it("does not use an approval for a call with any other argument, which is its own request", async () => {
    const { send, dir } = await gateway();
    const first = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    approveApprovalRequest(dir, first.requestId, approver, { expiresAt: in10m(), trusted });
    const changed = await send(args(2501));
    expect(changed.isError).toBe(true);
    expect((changed._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string }).requestId).not.toBe(first.requestId);
    expect(refunds).toEqual([]);
  });

  it("never forwards on an envelope in the store that no trusted key signed, or that signs another call", async () => {
    const { send, dir } = await gateway();
    const { requestId } = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    const file = join(dir, `${requestId}.json`);
    const forge = (envelope: Envelope) => writeFileSync(file, JSON.stringify({ ...readApprovalRequest(dir, requestId), status: "approved", envelope }));
    forge(createApproval(stranger, { ...binding(), expiresAt: in10m() }));
    const r1 = await send();
    expect(textOf(r1)).toContain("the last approval for this call was not accepted");
    forge(createApproval(approver, { ...binding(args(1)), expiresAt: in10m() }));
    const r2 = await send();
    expect(textOf(r2)).toContain("approval argsDigest does not match this call");
    writeFileSync(file, "not json");
    expect((await send()).isError).toBe(true);
    expect(refunds).toEqual([]);
  });

  it("needs two approvers with distinct keys under a two-person rule", async () => {
    const { send, dir } = await gateway({ minApprovers: 2 });
    const { requestId } = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    expect(approveApprovalRequest(dir, requestId, approver, { expiresAt: in10m(), trusted }).status).toBe("pending");
    expect(() => approveApprovalRequest(dir, requestId, approver, { expiresAt: in10m(), trusted })).toThrow(/different key/);
    expect((await send()).isError).toBe(true);
    expect(refunds).toEqual([]);
    expect(approveApprovalRequest(dir, requestId, second, { expiresAt: in10m(), trusted }).status).toBe("approved");
    expect((await send()).isError).toBeFalsy();
    expect(refunds).toHaveLength(1);
  });

  it("keeps refusing a call an approver denied, and says so", async () => {
    const { send, dir } = await gateway();
    const { requestId } = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    denyApprovalRequest(dir, requestId, { reason: "the customer was refunded by phone" });
    const r = await send();
    expect(textOf(r)).toContain(`an approver denied request ${requestId}`);
    // the reason is the request file's free text: it never reaches the agent or the signed receipt
    expect(textOf(r)).not.toContain("refunded by phone");
    expect(r._meta?.[APPROVAL_REQUEST_META_KEY]).toEqual({ requestId, status: "denied" });
    expect(() => approveApprovalRequest(dir, requestId, approver, { expiresAt: in10m(), trusted })).toThrow(/already denied/);
    expect(refunds).toEqual([]);
  });

  it("never adds an approver's signature to an envelope planted in the store for a call nobody reviewed", async () => {
    // one approver: a pending request carries no signature, so a planted one is refused outright
    const one = await gateway();
    const a = (await one.send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    const fileA = join(one.dir, `${a.requestId}.json`);
    const planted = createApproval(stranger, { ...binding(args(999_999)), expiresAt: in10m() });
    writeFileSync(fileA, JSON.stringify({ ...readApprovalRequest(one.dir, a.requestId), envelope: planted }));
    expect(() => approveApprovalRequest(one.dir, a.requestId, approver, { expiresAt: in10m(), trusted })).toThrow(/needs one approver, yet carries a signature/);
    expect(readApprovalRequest(one.dir, a.requestId)!.envelope!.signatures.map((s) => s.keyid)).toEqual([stranger.keyid]);

    // two approvers: the envelope already there must pass the gateway's checks for this call before it is countersigned
    const two = await gateway({ minApprovers: 2 });
    const b = (await two.send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    const fileB = join(two.dir, `${b.requestId}.json`);
    for (const envelope of [
      createApproval(stranger, { ...binding(args(999_999)), expiresAt: in10m() }),
      createApproval(approver, { ...binding(args(999_999)), expiresAt: in10m() }),
      createApproval(approver, { ...binding(), issuedAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 3_600_000).toISOString() }),
    ]) {
      writeFileSync(fileB, JSON.stringify({ ...readApprovalRequest(two.dir, b.requestId), envelope }));
      expect(() => approveApprovalRequest(two.dir, b.requestId, second, { expiresAt: in10m(), trusted, maxLifetimeSeconds: 900 })).toThrow(/does not stand/);
      expect(readApprovalRequest(two.dir, b.requestId)!.envelope!.signatures).toHaveLength(1);
    }
    expect(refunds).toEqual([]);
  });

  it("uses a request from the store only when its id and its digest are those of the call it holds", async () => {
    const { send, dir } = await gateway();
    const { requestId } = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    const file = join(dir, `${requestId}.json`);
    const written = readApprovalRequest(dir, requestId)!;
    for (const changed of [
      { ...written, binding: binding(args(999_999)) },
      { ...written, binding: binding(args(999_999)), argsDigest: digestOf(args(999_999)) },
      { ...written, argsDigest: digestOf(args(999_999)) },
    ]) {
      writeFileSync(file, JSON.stringify(changed));
      expect(readApprovalRequest(dir, requestId)).toBeUndefined();
      expect(listApprovalRequests(dir)).toEqual([]);
      expect(() => approveApprovalRequest(dir, requestId, approver, { expiresAt: in10m(), trusted })).toThrow(/is not a request for the call that its id names/);
      expect(JSON.parse(readFileSync(file, "utf8")).envelope).toBeUndefined();
    }
    // the gateway opens the request again from the call that it received
    expect((await send()).isError).toBe(true);
    expect(readApprovalRequest(dir, requestId)).toMatchObject({ status: "pending", binding: binding() });
    expect(refunds).toEqual([]);
  });

  it("gives an approver only the statement of the request's call to sign, never a payload from the store", async () => {
    const { send, dir } = await gateway({ minApprovers: 2 });
    const { requestId } = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    const file = join(dir, `${requestId}.json`);
    const written = readApprovalRequest(dir, requestId)!;
    const spaced = Buffer.from(JSON.stringify(approvalStatement({ ...binding(), expiresAt: in10m() }), null, 1));
    for (const envelope of [
      createApproval(stranger, { ...binding(args(999_999)), expiresAt: in10m() }),
      createApproval(approver, { ...binding(args(999_999)), expiresAt: in10m() }),
      // a trusted key signed this call, but the payload is not the bytes of the statement
      { payloadType: APPROVAL_TYPE, payload: spaced.toString("base64"), signatures: [{ keyid: approver.keyid, sig: sign(null, pae(APPROVAL_TYPE, spaced), approver.privateKey).toString("base64") }] },
    ]) {
      writeFileSync(file, JSON.stringify({ ...written, envelope }));
      expect(() => approvalRequestPayload(dir, requestId, { expiresAt: in10m(), trusted, maxLifetimeSeconds: 900 })).toThrow(/does not stand/);
    }
    // a first signature that stands is countersigned over the same statement
    writeFileSync(file, JSON.stringify(written));
    const first = approveApprovalRequest(dir, requestId, approver, { expiresAt: in10m(), trusted });
    expect(approvalRequestPayload(dir, requestId, { expiresAt: in10m(), trusted })).toMatchObject({ payload: first.envelope!.payload, signedBy: [approver.keyid] });
    expect(refunds).toEqual([]);
  });

  it("names one request for one call, whatever the order of the field mapping's keys, with the whole digest as its id", () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-approval-requests-"));
    const call = { amt: 2500, ccy: "GBP" };
    const reordered: ApprovalBinding = { ...binding(call), fields: { currency: "ccy", amount: "amt" } };
    const { requestId } = pickupApproval(dir, join(dir, "used"), reordered, 1, "receipt-one", new Date().toISOString(), () => ({ ok: true }));
    expect(requestId).toMatch(/^[0-9a-f]{64}$/);
    expect(requestId).toBe(approvalRequestId({ ...binding(call), fields: { amount: "amt", currency: "ccy" } }));
    expect(listApprovalRequests(dir).map((r) => r.requestId)).toEqual([requestId]);
    expect(approveApprovalRequest(dir, requestId, approver, { expiresAt: in10m(), trusted }).status).toBe("approved");
  });

  it("opens the request again beside a file that an earlier version wrote under a shorter id", async () => {
    const { send, dir } = await gateway();
    const { requestId } = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    const old = requestId.slice(0, 32);
    writeFileSync(join(dir, `${old}.json`), JSON.stringify({ ...readApprovalRequest(dir, requestId), requestId: old }));
    rmSync(join(dir, `${requestId}.json`));
    expect(listApprovalRequests(dir)).toEqual([]);
    expect((await send())._meta?.[APPROVAL_REQUEST_META_KEY]).toEqual({ requestId, status: "pending" });
    expect(listApprovalRequests(dir).map((r) => r.requestId)).toEqual([requestId]);
  });

  it("refuses a signature over a payload that is not the bytes of the statement, and names only verified signers", async () => {
    const { send, dir } = await gateway({ minApprovers: 2 });
    const { requestId } = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    const spaced = Buffer.from(JSON.stringify(approvalStatement({ ...binding(), expiresAt: in10m() }), null, 1));
    const sig = sign(null, pae(APPROVAL_TYPE, spaced), approver.privateKey).toString("base64");
    expect(() => signApprovalRequest(dir, requestId, { payload: spaced.toString("base64"), keyid: approver.keyid, sig }, trusted, { maxLifetimeSeconds: 900 })).toThrow(/not the statement of this call/);
    expect(readApprovalRequest(dir, requestId)!.envelope).toBeUndefined();
    // a key id in the file is the directory's word: only a signature that verifies over this call's statement counts
    const written = readApprovalRequest(dir, requestId)!;
    writeFileSync(join(dir, `${requestId}.json`), JSON.stringify({ ...written, envelope: createApproval(stranger, { ...binding(), expiresAt: in10m() }) }));
    expect(approvalRequestSigners(readApprovalRequest(dir, requestId)!, trusted)).toEqual([]);
    writeFileSync(join(dir, `${requestId}.json`), JSON.stringify({ ...written, envelope: createApproval(approver, { ...binding(args(1)), expiresAt: in10m() }) }));
    expect(approvalRequestSigners(readApprovalRequest(dir, requestId)!, trusted)).toEqual([]);
    writeFileSync(join(dir, `${requestId}.json`), JSON.stringify(written));
    expect(approvalRequestSigners(approveApprovalRequest(dir, requestId, approver, { expiresAt: in10m(), trusted }), trusted)).toEqual([approver.keyid]);
  });

  it("opens the request again, and takes a first signature again, when a partial approval expired before the second approver signed", async () => {
    const { send, dir } = await gateway({ minApprovers: 2 });
    const { requestId } = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
    const lapsed = () => approveApprovalRequest(dir, requestId, approver, { at: ago(20), expiresAt: ago(10), trusted, maxLifetimeSeconds: 900 });
    expect(lapsed().status).toBe("pending");
    // the gateway's side: the same call opens the request again, with no signature
    const r = await send();
    expect(textOf(r)).toContain("the last approval for this call expired before every approver signed");
    expect(readApprovalRequest(dir, requestId)).toMatchObject({ status: "pending", receiptId: r._meta?.[RECEIPT_META_KEY] });
    expect(readApprovalRequest(dir, requestId)!.envelope).toBeUndefined();
    // the approver's side: the next signature starts a new statement, and the other approver countersigns it
    lapsed();
    const fresh = approveApprovalRequest(dir, requestId, second, { expiresAt: in10m(), trusted });
    expect(fresh.status).toBe("pending");
    expect(fresh.envelope!.signatures.map((s) => s.keyid)).toEqual([second.keyid]);
    expect(approveApprovalRequest(dir, requestId, approver, { expiresAt: in10m(), trusted }).status).toBe("approved");
    expect((await send()).isError).toBeFalsy();
    expect(refunds).toHaveLength(1);
  });

  it("refuses an approver key the gateway does not trust, writing nothing", async () => {
    const { send, dir } = await gateway();
    const { requestId } = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    expect(() => approveApprovalRequest(dir, requestId, stranger, { expiresAt: in10m(), trusted })).toThrow(/not accepted/);
    expect(readApprovalRequest(dir, requestId)).toMatchObject({ status: "pending" });
    expect(readApprovalRequest(dir, requestId)!.envelope).toBeUndefined();
  });

  it("leaves no request when approvals.requests is not configured", async () => {
    const { send, dir } = await gateway({ requests: false });
    const r = await send();
    expect(r.isError).toBe(true);
    expect(r._meta?.[APPROVAL_REQUEST_META_KEY]).toBeUndefined();
    expect(existsSync(dir)).toBe(false);
  });

  it("the approvals command lists, shows, and approves a request, refusing an expiry the gateway would not accept", async () => {
    const { send, dir, fx } = await gateway();
    const { requestId } = (await send())._meta?.[APPROVAL_REQUEST_META_KEY] as { requestId: string };
    const cli = (...a: string[]) => spawnSync(process.execPath, ["--import", "tsx", join(import.meta.dirname, "../src/cli.ts"), "approvals", ...a], { encoding: "utf8", timeout: 30_000 });
    const list = cli("list", "--config", fx.configFile);
    expect(list.status, list.stderr).toBe(0);
    expect(list.stdout).toContain(`${requestId}  pending`);
    const show = cli("show", requestId, "--config", fx.configFile);
    expect(JSON.parse(show.stdout)).toMatchObject({ requestId, tool: "stripe.refund", arguments: args() });
    const tooLong = cli("approve", requestId, "--config", fx.configFile, "--key", join(fx.dir, "keys/approver.key"), "--expires", "1h");
    expect(tooLong.status).not.toBe(0);
    expect(tooLong.stderr).toContain("longer than the gateway accepts");
    const ok = cli("approve", requestId, "--config", fx.configFile, "--key", join(fx.dir, "keys/approver.key"), "--expires", "5m");
    expect(ok.status, ok.stderr).toBe(0);
    expect(readApprovalRequest(dir, requestId)!.status).toBe("approved");
    const last = await send();
    expect(last.isError, textOf(last)).toBeFalsy();
  });
});

describe("requests asked in a channel: the nonce and the round", () => {
  const at = "2026-12-15T10:00:00.000Z";
  const fresh = () => mkdtempSync(join(tmpdir(), "agent-custody-rounds-"));
  const never = () => ({ ok: false as const, error: "no" });

  it("gives a pending request a fresh nonce only when a channel asks for one, and keeps every other field", () => {
    const dir = fresh();
    const plain = pickupApproval(dir, join(dir, "used"), binding(), 1, "r1", at, never);
    expect(plain).toEqual({ requestId: approvalRequestId(binding()), status: "pending" });
    const before = readApprovalRequest(dir, plain.requestId)!;
    expect(before.nonce).toBeUndefined();
    const withNonce = pickupApproval(dir, join(dir, "used"), binding(), 1, "r2", at, never, { nonce: true });
    const after = readApprovalRequest(dir, plain.requestId)!;
    expect(after).toEqual({ ...before, nonce: (withNonce as { nonce: string }).nonce });
    expect(after.nonce).toMatch(/^[0-9a-f]{64}$/);
    // the same nonce on the next call
    expect((pickupApproval(dir, join(dir, "used"), binding(), 1, "r3", at, never, { nonce: true }) as { nonce: string }).nonce).toBe(after.nonce);
  });

  it("keeps the nonce through a signature and through a denial", () => {
    const dir = fresh();
    const { nonce } = pickupApproval(dir, join(dir, "used"), binding(), 1, "r1", at, never, { nonce: true }) as { nonce: string };
    const id = approvalRequestId(binding());
    expect(approveApprovalRequest(dir, id, approver, { expiresAt: in10m(), trusted }).nonce).toBe(nonce);
    const other = fresh();
    pickupApproval(other, join(other, "used"), binding(), 1, "r1", at, never, { nonce: true });
    expect(denyApprovalRequest(other, id).nonce).toBeDefined();
  });

  it("takes an open round as it is, and opens a new one, with the reason, when the round is over or the request is not a round's", () => {
    const dir = fresh();
    const pick = (over: (round: string) => string | undefined = () => undefined, min: 1 | 2 = 1) => pickupChannelRound(dir, binding(), min, "r1", at, over);
    const first = pick() as { requestId: string; status: "pending"; round: string; previous?: string };
    expect(first.status).toBe("pending");
    const file = readApprovalRequest(dir, first.requestId)!;
    expect(first.round).toBe(channelRound(first.requestId, file.nonce!));
    // an open round is returned as it is, with no write
    expect(pick()).toEqual({ requestId: first.requestId, status: "pending", round: first.round });
    expect(readApprovalRequest(dir, first.requestId)).toEqual(file);
    // a round that is over starts another, and says why
    const second = pick((r) => (r === first.round ? "has been used" : undefined)) as typeof first;
    expect(second.round).not.toBe(first.round);
    expect(second.previous).toBe("has been used");
    // another number of approvers is another request
    const third = pick(() => undefined, 2) as typeof first;
    expect(third.round).not.toBe(second.round);
    expect(third.previous).toBeUndefined();
    expect(readApprovalRequest(dir, first.requestId)!.requiredApprovers).toBe(2);
  });

  it("reports a denial as it is, and counts no signature as an answer", async () => {
    const dir = fresh();
    const first = pickupChannelRound(dir, binding(), 1, "r1", at, () => undefined) as { requestId: string; round: string };
    approveApprovalRequest(dir, first.requestId, approver, { expiresAt: in10m(), trusted, at: new Date().toISOString() });
    expect(readApprovalRequest(dir, first.requestId)!.status).toBe("approved");
    const again = pickupChannelRound(dir, binding(), 1, "r2", new Date().toISOString(), () => undefined) as { round: string };
    expect(again.round).not.toBe(first.round);
    expect(readApprovalRequest(dir, first.requestId)!.status).toBe("pending");
    denyApprovalRequest(dir, first.requestId);
    expect(pickupChannelRound(dir, binding(), 1, "r3", at, () => undefined)).toEqual({ requestId: first.requestId, status: "denied" });
  });

  it("the approvals command marks a channel request, shows its round, and refuses to sign one answered in the channel", async () => {
    const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-channel-cli-")));
    writeKeyPair(approver, join(fx.dir, "keys"), "approver");
    const raw = JSON.parse(readFileSync(fx.configFile, "utf8"));
    raw.approvals = {
      trustedKeys: ["keys/approver.pub"], usedDir: "used", requests: { dir: "requests" },
      channels: { consoleUrl: "https://console.example.com/", slack: { tokenEnv: "T", signingSecretEnv: "S", teamId: "T0TEAM1" } },
      tools: [{ tool: "stripe.refund", channel: { slack: { to: "C0APPROVE", approvers: ["U0ALICE"] }, mode: "answer" } }],
    };
    writeFileSync(fx.configFile, JSON.stringify(raw));
    const cfg = loadConfig(fx.configFile);
    const picked = pickupChannelRound(cfg.approvals!.requests!.dir, binding(), 1, "r1", new Date().toISOString(), () => undefined) as { requestId: string; round: string };
    const cli = (...a: string[]) => spawnSync(process.execPath, ["--import", "tsx", join(import.meta.dirname, "../src/cli.ts"), "approvals", ...a], { encoding: "utf8", timeout: 30_000 });
    expect(cli("list", "--config", fx.configFile).stdout).toContain("(answer in Slack)");
    expect(JSON.parse(cli("show", picked.requestId, "--config", fx.configFile).stdout).channel).toEqual({ via: "slack", mode: "answer", round: picked.round });
    const refused = cli("approve", picked.requestId, "--config", fx.configFile, "--key", join(fx.dir, "keys/approver.key"));
    expect(refused.status).not.toBe(0);
    expect(refused.stderr).toContain(`request ${picked.requestId} is answered in Slack: the gateway takes no signature for it`);
    expect(readApprovalRequest(cfg.approvals!.requests!.dir, picked.requestId)!.status).toBe("pending");
    // once the gateway has consumed the round, the request is shown as used: not waiting, and not listed as pending
    consumeApproval(cfg.approvals!.usedDir, picked.round, "r1", new Date().toISOString());
    expect(JSON.parse(cli("show", picked.requestId, "--config", fx.configFile).stdout).status).toBe("used");
    expect(cli("list", "--config", fx.configFile).stdout).toContain("no approval requests waiting");
    expect(cli("list", "--all", "--config", fx.configFile).stdout).toMatch(/used +\d{4}-/);
  });
});
