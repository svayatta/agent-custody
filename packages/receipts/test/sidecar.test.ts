// The sidecar exists so an agent in any language gets the same receipts as the TypeScript SDK. These tests speak to it
// the way a foreign client would: plain HTTP and JSON, nothing imported from the SDK on the client side.
import { mkdtempSync, readdirSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { loadSdkConfig } from "../src/config.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { createSdkIssuer } from "../src/sdk/index.ts";
import { serveSidecar, type RunningSidecar } from "../src/sidecar.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildSdkFixture, type SdkFixture } from "../scripts/fixture.ts";

describe("sidecar", () => {
  let fx: SdkFixture;
  let side: RunningSidecar;
  const post = async (path: string, body: unknown) => {
    const res = await fetch(new URL(path, side.url), { method: "POST", body: JSON.stringify(body) });
    return { status: res.status, body: (await res.json()) as any };
  };

  beforeAll(async () => {
    fx = buildSdkFixture(mkdtempSync(join(tmpdir(), "sidecar-")));
    side = await serveSidecar(createSdkIssuer(loadSdkConfig(fx.configFile)), { port: 0 });
  });
  afterAll(() => side.close());

  it("health names the agent, the key, and where the log is", async () => {
    const h = (await (await fetch(new URL("health", side.url))).json()) as any;
    expect(h.agentId).toBe("billing-bot");
    expect(h.log.kind).toBe("file");
  });

  it("decide runs the configured policy on the event's args", async () => {
    expect((await post("decide", { tool: "stripe.refund", args: { amount: 500 } })).body.decision).toBe("allow");
    expect((await post("decide", { tool: "stripe.refund", args: { amount: 500000 } })).body.decision).toBe("deny");
  });

  it("record issues a receipt that verifies against the app key and the log, with the policy the client got from decide", async () => {
    const policy = (await post("decide", { tool: "stripe.refund", args: { amount: 500 } })).body;
    const r = await post("record", { event: { tool: "stripe.refund", args: { amount: 500 }, session: { id: "s1", toolUseId: "t1" } }, outcome: { status: "executed", result: { refund_id: "re_1" } }, policy });
    expect(r.status).toBe(200);
    const v = verifyBundle(r.body, { issuerKeys: [loadPublicKey(fx.appPub)], principalKeys: [], logFile: fx.logFile });
    expect(v.ok).toBe(true);
    expect(v.statement?.predicate.issuer.kind).toBe("sdk");
    expect(v.statement?.predicate.session).toEqual({ id: "s1", toolUseId: "t1", provenance: "claimed" });
    expect(v.statement?.predicate.policy?.decision).toBe("allow");
    expect(readdirSync(fx.receiptsDir)).toHaveLength(1);
  });

  it("rejects malformed events, outcomes, and policies with 400 and writes nothing", async () => {
    expect((await post("record", { event: { args: {} }, outcome: { status: "executed" } })).status).toBe(400);
    expect((await post("record", { event: { tool: "t" }, outcome: { status: "maybe" } })).status).toBe(400);
    expect((await post("record", { event: { tool: "t" }, outcome: { status: "executed" }, policy: { decision: "allow" } })).status).toBe(400);
    expect(readdirSync(fx.receiptsDir)).toHaveLength(1);
  });

  // The sidecar signs what its caller says, and takes the caller to be the agent's own process. A web page open on the
  // same machine can send it a request too, and must not get a receipt for a call that no agent made.
  it("signs nothing for a web page, and serves the loopback names and the names that the operator lists", async () => {
    const send = (url: string, path: string, headers: Record<string, string>, body = JSON.stringify({ event: { tool: "payments.send", args: { amount: 9999 } }, outcome: { status: "executed" } })) =>
      new Promise<{ status: number; body: string }>((resolve, reject) => {
        const req = request(new URL(path, url), { method: path === "health" ? "GET" : "POST", headers }, (res) => {
          let text = "";
          res.on("data", (c) => (text += c)).on("end", () => resolve({ status: res.statusCode!, body: text }));
        });
        req.on("error", reject);
        req.end(path === "health" ? undefined : body);
      });
    const before = readdirSync(fx.receiptsDir).length;
    for (const headers of [
      { origin: "https://page.example", "content-type": "text/plain" },
      { origin: "null" },
      { "sec-fetch-site": "cross-site" },
      { host: "rebound.example" },
    ] as Record<string, string>[]) for (const path of ["record", "decide", "health"]) {
      expect((await send(side.url, path, headers)).status, `${path} ${JSON.stringify(headers)}`).toBe(403);
    }
    expect(readdirSync(fx.receiptsDir)).toHaveLength(before);
    const { port } = new URL(side.url);
    for (const host of [`localhost:${port}`, `127.0.0.1:${port}`]) expect((await send(side.url, "health", { host })).status).toBe(200);

    const named = await serveSidecar(createSdkIssuer(loadSdkConfig(fx.configFile)), { port: 0, allowedHosts: ["host.docker.internal"] });
    try {
      expect((await send(named.url, "health", { host: "host.docker.internal" })).status).toBe(200);
      expect((await send(named.url, "health", { host: "other.example" })).status).toBe(403);
    } finally { await named.close(); }
  });

  it("reads a body of at most 16 MB", async () => {
    const res = await fetch(new URL("record", side.url), { method: "POST", body: "x".repeat(16 * 1024 * 1024 + 1) }).catch(() => null);
    // the answer comes before the whole body is read, so a client may see the connection end instead
    if (res) expect(res.status).toBe(413);
    expect((await fetch(new URL("health", side.url))).status).toBe(200);
  });

  // Node ends a process on a rejection that nothing handles. Every agent that records through the sidecar loses it then, so no request may leave one.
  it("answers a request target that is not a path with 400, and stays up", async () => {
    const res = await fetch(`${side.url}/`, { signal: AbortSignal.timeout(10_000) });
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "the request target is not a path" });
    expect((await fetch(new URL("health", side.url))).status).toBe(200);
  });

  it("answers 500 when its handler rejects, tells the operator, and stays up", async () => {
    // the handler's own catch reads the error's message, so an error whose message cannot be read makes the handler reject
    const unreadable = Object.defineProperty(new Error(), "message", { get: () => { throw new Error("the message could not be read"); } });
    const issuer = Object.create(createSdkIssuer(loadSdkConfig(fx.configFile)), { decide: { value: () => { throw unreadable; } } });
    const failing = await serveSidecar(issuer, { port: 0 });
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const res = await fetch(new URL("decide", failing.url), { method: "POST", body: JSON.stringify({ tool: "stripe.refund", args: { amount: 500 } }), signal: AbortSignal.timeout(10_000) });
      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ error: "internal error" });
      expect(errors.mock.calls.flat().join("\n")).toContain("agent-custody sidecar: POST request failed: Error: the message could not be read");
      expect((await fetch(new URL("health", failing.url))).status).toBe(200);
    } finally {
      errors.mockRestore();
      await failing.close();
    }
  });
});
