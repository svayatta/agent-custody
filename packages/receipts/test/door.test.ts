// The door in front of a stand-in shop: an unknown arrival reads the catalogue and is refused a refund; a verified agent
// refunds within the policy and is refused above it, below zero, and at zero; a grant signed by a stranger, an expired
// grant, and a grant for other routes leave the arrival claimed; a declared name alone is claimed and never reaches the
// Cedar principal; a request that can change something is committed to the log before it is relayed, and not relayed
// when the log refuses; a redirect to the origin's own address comes back through the door; the policy decides before
// the body limit; observe mode relays and records; the origin down is an error receipt. A path cannot move the relay to
// another host or dodge a route by its encoding; every cookie the origin sets arrives; the proxy chain is the proxy's;
// a response too large to relay is still recorded as the origin's act. Every receipt the door writes verifies with
// public keys, the right principal and agent provenance, and the arrival fact the policy decided on.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createServer, request, type Server } from "node:http";
import { connect, type AddressInfo, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { checkDoorConfig, isDoorConfig } from "../src/check.ts";
import { loadDoorConfig } from "../src/config.ts";
import { generateKeyPair, loadPublicKey, publicKeyToPem, sha256Hex, type Envelope } from "../src/crypto.ts";
import { createDelegation, delegateFrom, grantDigest } from "../src/delegation.ts";
import { writeRevokedGrants } from "../src/revocation.ts";
import { isCommitment } from "../src/capture.ts";
import { AGENT_HEADER, ARRIVAL_FACT, CLASS_HEADER, RECEIPT_HEADER, cedarArgs, createDoorHost, createRateTracker, matchRoute, RATE_BURST_MS, RATE_MINUTE_MS, normalizePath, queryOf, remoteOf, serveDoor, verifyChallengeToken, MAX_CHALLENGE_TOKEN, type Arrival, type ChallengeCheck, type DoorHost, type RunningDoor } from "../src/door.ts";
import { DoorNonce, durableNonceStore, type DurableObjectNamespaceLike, type DurableObjectStateLike } from "../src/door-worker.ts";
import { grantHeader } from "../src/gateway-http.ts";
import type { LogSink } from "../src/log-sink.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { simulatePolicy } from "../src/simulate.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildDoorFixture, startOrigin, type DoorFixture, type Origin } from "../scripts/door-fixture.ts";
import { contentDigestMatches, createMemoryNonceStore, createWebBotAuthVerifier, DIRECTORY_MEDIA_TYPE, DIRECTORY_PATH, jwkThumbprint, parseDictionary, signatureBase, type NonceStore, type SfInnerList, type SignedRequest, type WebBotAuthOptions } from "../src/web-bot-auth.ts";

// The policy engine is the real one unless a test arms a fault: an engine that throws must refuse, never relay.
const policyFault = vi.hoisted(() => ({ throwNext: false }));
vi.mock("../src/policy.ts", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/policy.ts")>();
  return {
    ...real,
    evaluate: (...a: Parameters<typeof real.evaluate>) => {
      if (policyFault.throwNext) {
        policyFault.throwNext = false;
        throw new Error("the policy engine failed");
      }
      return real.evaluate(...a);
    },
  };
});

let origin: Origin;
let fx: DoorFixture;
let host: DoorHost;
let door: RunningDoor;

const decode = (b: ReceiptBundle) => JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement;
const receipt = (id: string | null) => JSON.parse(readFileSync(join(fx.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle;
const verified = (bundle: ReceiptBundle) => verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.doorPub)], principalKeys: [loadPublicKey(fx.principalPub)], logFile: fx.logFile });
const grantFor = (agent: string, scopes: string[], key = fx.principalKey, ttlMs = 3600_000) => createDelegation(key, { version: "0.1", principal: "shop-owner", agent, scopes, issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + ttlMs).toISOString() });
const call = async (method: string, path: string, init: { headers?: Record<string, string>; body?: unknown } = {}) => {
  const res = await fetch(`${door.url}${path}`, { method, headers: { ...(init.body !== undefined ? { "content-type": "application/json" } : {}), ...(init.headers ?? {}) }, ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}) });
  const text = await res.text();
  const id = res.headers.get(RECEIPT_HEADER);
  const bundle = receipt(id);
  const st = decode(bundle);
  return { res, text, id, bundle, st, p: st.predicate, arrival: st.predicate.facts[ARRIVAL_FACT]!.value as Arrival };
};

/** A local origin that answers each request the way `respond` says, for the failures the stand-in shop cannot produce. */
const rawOrigin = async (respond: (res: import("node:http").ServerResponse) => void): Promise<{ url: string; hits: () => number; close: () => Promise<void> }> => {
  let hits = 0;
  const server: Server = createServer((req, res) => {
    hits += 1;
    req.resume();
    respond(res);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, hits: () => hits, close: () => { server.closeAllConnections(); return new Promise<void>((r) => server.close(() => r())); } };
};
/** A port nothing listens on: bound once and released. */
const closedPort = async (): Promise<number> => {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const { port } = s.address() as AddressInfo;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
};
const bundleAt = (dir: string, res: Response) => JSON.parse(readFileSync(join(dir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle;

beforeAll(async () => {
  origin = await startOrigin();
  fx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-")), origin.url);
  host = await createDoorHost(loadDoorConfig(fx.configFile));
  door = await serveDoor(host, { port: 0, log: () => {} });
}, 60_000);

afterAll(async () => {
  await door?.close();
  await host?.close();
  await origin?.close();
});

describe("routes", () => {
  const routes = [{ name: "catalogue", methods: ["GET" as const], path: "/catalogue/*" }, { name: "refund", methods: ["POST" as const], path: "/refunds" }, { name: "api", path: "/api/*" }];
  it("the first matching route wins: exact, prefix, method, and the unmatched name otherwise", () => {
    expect(matchRoute(routes, "other", "GET", "/catalogue/shoes")).toBe("catalogue");
    expect(matchRoute(routes, "other", "GET", "/catalogue")).toBe("catalogue");
    expect(matchRoute(routes, "other", "POST", "/catalogue/shoes")).toBe("other");
    expect(matchRoute(routes, "other", "POST", "/refunds")).toBe("refund");
    expect(matchRoute(routes, "other", "POST", "/refunds/1")).toBe("other");
    expect(matchRoute(routes, "other", "DELETE", "/api/orders/1")).toBe("api");
    expect(matchRoute(routes, "other", "GET", "/")).toBe("other");
  });

  // An origin that merges slashes or ignores a trailing slash reads these as the paths beside them. If the door matched
  // them as something else, `//admin/users` would reach the admin page under the route for the rest of the site.
  it("empty segments are merged and a trailing slash matches as none, so the door and the origin read one path", () => {
    expect(normalizePath("//admin/users")).toEqual({ path: "/admin/users", relay: "/admin/users" });
    expect(normalizePath("/admin//users")).toEqual({ path: "/admin/users", relay: "/admin/users" });
    expect(normalizePath("/refunds/")).toEqual({ path: "/refunds/", relay: "/refunds/" });
    expect(normalizePath("//")).toEqual({ path: "/", relay: "/" });
    const site = [{ name: "admin", path: "/admin/*" }, { name: "site", path: "*" }];
    expect(matchRoute(site, "other", "GET", (normalizePath("//admin/users") as { path: string }).path)).toBe("admin");
    expect(matchRoute(site, "other", "GET", (normalizePath("/admin//x") as { path: string }).path)).toBe("admin");
    expect(matchRoute(site, "other", "GET", "/admin/")).toBe("admin");
    expect(matchRoute(routes, "other", "POST", "/refunds/")).toBe("refund");
    expect(matchRoute(routes, "other", "GET", "/catalogue/")).toBe("catalogue");
    expect(matchRoute(routes, "other", "GET", "/cataloguex")).toBe("other");
    expect(matchRoute([{ name: "root", path: "/*" }], "other", "GET", "/x")).toBe("root");
  });

  it("a query parameter named after an Object member is a parameter: no inherited value, no prototype change", () => {
    const q = queryOf(new URL("http://door/x?constructor=acme&toString=1&__proto__=x&hasOwnProperty=2&a=1&a=2"));
    expect(Object.getPrototypeOf(q)).toBe(Object.prototype);
    expect(Object.keys(q).sort()).toEqual(["__proto__", "a", "constructor", "hasOwnProperty", "toString"]);
    expect(q.constructor).toBe("acme");
    expect(Object.getOwnPropertyDescriptor(q, "__proto__")?.value).toBe("x");
    expect(q.a).toEqual(["1", "2"]);
  });

  it("the policy reads a copy of the arguments Cedar accepts: nulls dropped, numbers that are not safe integers as strings", () => {
    expect(cedarArgs({ a: null, b: 1.5, c: 7, d: [1, null, 2.5], e: { f: null, g: 12345678901234567890 } })).toEqual({ b: "1.5", c: 7, d: [1, "2.5"], e: { g: "12345678901234567000" } });
    const own = cedarArgs(JSON.parse('{"__proto__":{"x":1}}')) as Record<string, unknown>;
    expect(Object.getPrototypeOf(own)).toBe(Object.prototype);
    expect(Object.hasOwn(own, "__proto__")).toBe(true);
  });
});

describe("rate", () => {
  it("counts one source's arrivals in the last 10 and 60 seconds, this one included, and forgets what is older", () => {
    let t = 1_000_000;
    const tracker = createRateTracker(() => t);
    expect(tracker.hit("remote:1.2.3.4")).toEqual({ burst: 1, minute: 1 });
    t += 5_000;
    expect(tracker.hit("remote:1.2.3.4")).toEqual({ burst: 2, minute: 2 });
    expect(tracker.hit("remote:9.9.9.9")).toEqual({ burst: 1, minute: 1 });
    t += 6_000;
    expect(tracker.hit("remote:1.2.3.4")).toEqual({ burst: 2, minute: 3 });
    t += 55_000;
    expect(tracker.hit("remote:1.2.3.4")).toEqual({ burst: 1, minute: 2 });
    tracker.close();
  });

  it("bounds itself: a client choosing a new key on every request cannot grow the map, nor make a key of any length", () => {
    const t = 1_000_000;
    const tracker = createRateTracker(() => t, { maxSources: 3, maxKeyLength: 16 });
    try {
      for (let i = 0; i < 100; i++) tracker.hit(`remote:10.0.0.${i}`);
      expect(tracker.size()).toBe(3);
      // the least recently seen go first: a source still arriving keeps its count
      tracker.hit("remote:keep");
      tracker.hit("remote:a");
      tracker.hit("remote:b");
      expect(tracker.hit("remote:keep")).toEqual({ burst: 2, minute: 2 });
      tracker.hit("remote:c");
      expect(tracker.hit("remote:keep")).toEqual({ burst: 3, minute: 3 });
      // a key past the length limit is kept as its digest, and still counts as one source
      const long = `remote:${"x".repeat(10_000)}`;
      tracker.hit(long);
      expect(tracker.hit(long)).toEqual({ burst: 2, minute: 2 });
    } finally {
      tracker.close();
    }
  });

  it("an arrival exactly 10 s old is outside the burst window, and one exactly 60 s old outside the minute", () => {
    let t = 1_000_000;
    const tracker = createRateTracker(() => t);
    tracker.hit("remote:a");
    t += RATE_BURST_MS;
    expect(tracker.hit("remote:a")).toEqual({ burst: 1, minute: 2 });
    t += RATE_MINUTE_MS - RATE_BURST_MS;
    expect(tracker.hit("remote:a")).toEqual({ burst: 1, minute: 2 });
    t += 1;
    expect(tracker.hit("remote:a")).toEqual({ burst: 2, minute: 3 });
    tracker.close();
  });

  // One flooding address must not make each of its arrivals cost more than the last: the door counts before it reads
  // the body or asks the policy, on the event loop every other arrival shares.
  it("one arrival costs the same however many came before it in the window, and the counts stay exact", () => {
    let t = 1_000_000;
    const tracker = createRateTracker(() => t);
    const timed = (n: number) => {
      const start = performance.now();
      for (let i = 0; i < n; i++) {
        t += 0.5;
        tracker.hit("remote:flood");
      }
      return (performance.now() - start) / n;
    };
    const early = timed(20_000);
    const late = timed(200_000);
    // 2000 arrivals a second for 110 s: the minute holds 120 000 of them, the burst 20 000, and this one at the same instant
    expect(tracker.hit("remote:flood")).toEqual({ burst: 20_001, minute: 120_001 });
    expect(late).toBeLessThan(Math.max(early * 5, 0.01));
    tracker.close();
  });

  // A step of the wall clock (NTP, a VM resume) must not keep an hour-old burst inside the windows: a source that paused
  // would be refused for the length of the step.
  it("the default clock is monotonic: after the wall clock steps back an hour, a source that paused a minute counts from 1", () => {
    // the sweep's timer stays real, so the count below is the windows' and not the sweep's
    vi.useFakeTimers({ toFake: ["Date", "performance"] });
    const tracker = createRateTracker();
    try {
      for (let i = 0; i < 31; i++) tracker.hit("remote:paused");
      vi.advanceTimersByTime(RATE_MINUTE_MS + 1_000);
      vi.setSystemTime(Date.now() - 3600_000);
      expect(tracker.hit("remote:paused")).toEqual({ burst: 1, minute: 1 });
    } finally {
      tracker.close();
      vi.useRealTimers();
    }
    // an injected clock that goes back is held at the last time seen, so the windows never run backwards
    let t = 1_000_000;
    const held = createRateTracker(() => t);
    held.hit("remote:b");
    t -= 3600_000;
    expect(held.hit("remote:b")).toEqual({ burst: 2, minute: 2 });
    t = 1_000_000 + RATE_MINUTE_MS;
    expect(held.hit("remote:b")).toEqual({ burst: 1, minute: 1 });
    held.close();
  });

  it("the minute sweep keeps a source still arriving and drops the quiet ones, which then count from 1", () => {
    vi.useFakeTimers();
    try {
      const tracker = createRateTracker(() => Date.now());
      for (let i = 0; i < 1500; i++) tracker.hit(`remote:10.0.2.${i}`);
      tracker.hit("remote:active");
      // 40 s on, only the active source arrives; the sweep runs at 60 s, when its first arrival and the quiet ones are 60 s old
      vi.advanceTimersByTime(40_000);
      for (let i = 0; i < 3; i++) tracker.hit("remote:active");
      vi.advanceTimersByTime(30_000);
      expect(tracker.size()).toBe(1);
      expect(tracker.hit("remote:active")).toEqual({ burst: 1, minute: 4 });
      expect(tracker.hit("remote:10.0.2.7")).toEqual({ burst: 1, minute: 1 });
      tracker.close();
    } finally {
      vi.useRealTimers();
    }
  });

  it("drops a source with no arrival in the last minute even when no more traffic comes", () => {
    vi.useFakeTimers();
    try {
      const tracker = createRateTracker(() => Date.now());
      for (let i = 0; i < 50; i++) tracker.hit(`remote:10.0.1.${i}`);
      expect(tracker.size()).toBe(50);
      vi.advanceTimersByTime(2 * RATE_MINUTE_MS);
      expect(tracker.size()).toBe(0);
      tracker.close();
    } finally {
      vi.useRealTimers();
    }
  });
});

// A grant stands until it expires unless the door can be told otherwise. Revocation is the operator's way to withdraw a
// passport that leaked or an agent that misbehaves, now, at a running door, without rotating the principal's key.
describe("revoked grants", () => {
  const cliPath = join(import.meta.dirname, "..", "src", "cli.ts");
  let rfx: DoorFixture;
  let rhost: DoorHost;
  let rdoor: RunningDoor;
  const revokedFile = () => join(rfx.dir, "revoked.json");
  const rgrant = (agent: string, extra: { agentKey?: string } = {}) => createDelegation(rfx.principalKey, { version: "0.1", principal: "shop-owner", agent, scopes: ["refund"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 3600_000).toISOString(), ...extra });
  const refund = async (grant: Envelope, order: string) => {
    const res = await fetch(`${rdoor.url}/refunds`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${grantHeader(grant)}` }, body: JSON.stringify({ order, amount: 100 }) });
    await res.text();
    const bundle = bundleAt(rfx.receiptsDir, res);
    const st = decode(bundle);
    const ok = verifyBundle(bundle, { issuerKeys: [loadPublicKey(rfx.doorPub)], principalKeys: [loadPublicKey(rfx.principalPub)], logFile: rfx.logFile }).ok;
    return { res, st, ok, arrival: st.predicate.facts[ARRIVAL_FACT]!.value as Arrival };
  };

  beforeAll(async () => {
    rfx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-revoked-")), origin.url, { revokedGrants: "revoked.json" });
    rhost = await createDoorHost(loadDoorConfig(rfx.configFile));
    rdoor = await serveDoor(rhost, { port: 0, log: () => {} });
  }, 60_000);
  afterAll(async () => {
    await rdoor?.close();
    await rhost?.close();
  });

  it("`agent-custody revoke --config door.json` withdraws a grant at a running door: the next arrival is claimed, refused, and its receipt verifies", async () => {
    const grant = rgrant("refund-agent");
    const grantFile = join(rfx.dir, "grant.json");
    writeFileSync(grantFile, JSON.stringify(grant));
    const before = await refund(grant, "o_r1");
    expect(before.res.status).toBe(200);
    expect(before.arrival).toMatchObject({ class: "verified", grant: "verified" });

    const cli = spawnSync(process.execPath, [cliPath, "revoke", "--config", rfx.configFile, "--grant", grantFile], { encoding: "utf8" });
    expect(cli.status, cli.stderr).toBe(0);
    expect(cli.stdout).toMatch(/revoked refund-agent's grant from shop-owner/);
    expect(cli.stdout).toMatch(/door classifies it as revoked/);
    expect(JSON.parse(readFileSync(revokedFile(), "utf8"))).toEqual([grantDigest(grant)]);

    const after = await refund(grant, "o_r2");
    expect(after.res.status).toBe(403);
    expect(after.arrival).toMatchObject({ class: "claimed", subject: "refund-agent", grant: "revoked", grantError: "the grant has been revoked" });
    // a revoked grant attests nothing: the principal is claimed, the Cedar principal is not the agent
    expect(after.st.predicate.principal).toEqual({ id: null, provenance: "claimed" });
    expect(after.st.predicate.delegation).toBeUndefined();
    expect(after.st.predicate.policy?.decision).toBe("deny");
    expect(after.ok).toBe(true);

    // another grant from the same principal is untouched
    expect((await refund(rgrant("other-agent"), "o_r3")).res.status).toBe(200);
  });

  it("revoking a grant revokes the grants delegated from it, and the reason says it was a link above", async () => {
    const parentAgent = generateKeyPair();
    const parent = rgrant("lead-agent", { agentKey: publicKeyToPem(parentAgent.publicKey) });
    const child = delegateFrom(parent, parentAgent, { agent: "helper-agent", scopes: ["refund"] });
    expect((await refund(child, "o_d1")).arrival).toMatchObject({ class: "verified", subject: "helper-agent" });
    writeRevokedGrants(revokedFile(), [...(JSON.parse(readFileSync(revokedFile(), "utf8")) as string[]), grantDigest(parent)]);
    const after = await refund(child, "o_d2");
    expect(after.res.status).toBe(403);
    expect(after.arrival).toMatchObject({ class: "claimed", subject: "helper-agent", grant: "revoked", grantError: "a grant above it in its chain has been revoked" });
    expect(after.ok).toBe(true);
  });

  it("a revocation file that cannot be read revokes every grant until it can: fail closed, never open", async () => {
    const saved = readFileSync(revokedFile(), "utf8");
    const grant = rgrant("steady-agent");
    try {
      writeFileSync(revokedFile(), "{ not json");
      const during = await refund(grant, "o_u1");
      expect(during.res.status).toBe(403);
      expect(during.arrival).toMatchObject({ class: "claimed", grant: "revoked" });
      expect(during.arrival.grantError).toMatch(/cannot be checked against the revocation list/);
      expect(during.ok).toBe(true);
    } finally {
      writeFileSync(revokedFile(), saved);
    }
    expect((await refund(grant, "o_u2")).res.status).toBe(200);
  });

  it("a door whose revocation file cannot be read at start refuses to start; a missing file is an empty list", async () => {
    const bad = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-revoked-bad-")), origin.url, { revokedGrants: "revoked.json" });
    writeFileSync(join(bad.dir, "revoked.json"), JSON.stringify({ digests: [] }));
    await expect(createDoorHost(loadDoorConfig(bad.configFile))).rejects.toThrow(/expected a JSON array of grant digests/);
    expect(checkDoorConfig(bad.configFile).filter((f) => f.level === "error").map((f) => f.check)).toContain("revokedGrants");
    const missing = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-revoked-missing-")), origin.url, { revokedGrants: "revoked.json" });
    const h = await createDoorHost(loadDoorConfig(missing.configFile));
    await h.close();
    expect(checkDoorConfig(missing.configFile).find((f) => f.check === "revokedGrants")?.level).toBe("ok");
  });

  it("`check` warns when a door trusts principals and has no revocation file", () => {
    expect(checkDoorConfig(fx.configFile).find((f) => f.check === "revokedGrants")).toMatchObject({ level: "warn" });
  });
});

describe("the door", () => {
  it("a challenge token is verified with the provider and the outcome is a signal: absent refused with the way in, failed refused with the reason, passed relayed without the token, provider down recorded as unavailable", async () => {
    process.env.DOOR_TEST_TURNSTILE = "secret-1";
    const gated = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-challenge-")), origin.url, { challenge: { provider: "turnstile", siteKey: "site-1", secretEnv: "DOOR_TEST_TURNSTILE", hostnames: ["Shop.example"] } });
    writeFileSync(join(gated.dir, "policy.cedar"), 'permit(principal, action == Action::"refund", resource) when { context.facts.arrival.challenge.outcome == "passed" };\n');
    const asked: Array<Record<string, string>> = [];
    const stub: typeof fetch = async (input, init) => {
      const u = String(input instanceof Request ? input.url : input);
      if (!u.startsWith("https://challenges.cloudflare.com/")) return fetch(input, init);
      const form = Object.fromEntries(new URLSearchParams(String(init?.body)));
      asked.push(form);
      if (form.response === "down") throw new Error("ECONNREFUSED");
      return new Response(JSON.stringify(form.response === "good" ? { success: true, hostname: "shop.example" } : { success: false, "error-codes": ["invalid-input-response"] }), { headers: { "content-type": "application/json" } });
    };
    const h = await createDoorHost(loadDoorConfig(gated.configFile), { fetch: stub });
    const d = await serveDoor(h, { port: 0, log: () => {} });
    const post = (token?: string) => fetch(`${d.url}/refunds`, { method: "POST", headers: { "content-type": "application/json", ...(token ? { "x-agent-custody-challenge": token } : {}) }, body: JSON.stringify({ order: "o-1", amount: 500 }) });
    const arrivalOf = (res: Response) => (decode(JSON.parse(readFileSync(join(gated.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle).predicate.facts[ARRIVAL_FACT]!.value as Arrival);
    try {
      const none = await post();
      expect(none.status).toBe(403);
      expect(await none.json()).toMatchObject({ challenge: { provider: "turnstile", siteKey: "site-1", header: "x-agent-custody-challenge" } });
      expect(arrivalOf(none)).toMatchObject({ class: "unknown", challenge: { provider: "turnstile", outcome: "absent" } });
      const bad = await post("bad");
      expect(bad.status).toBe(403);
      expect(arrivalOf(bad).challenge).toEqual({ provider: "turnstile", outcome: "failed", error: "invalid-input-response" });
      const seenBefore = origin.seen.length;
      const good = await post("good");
      expect(good.status).toBe(200);
      expect((await good.json()).ok).toBe(true);
      expect(arrivalOf(good)).toMatchObject({ class: "unknown", challenge: { provider: "turnstile", outcome: "passed" } });
      const relayed = origin.seen[seenBefore]!;
      expect(relayed.headers["x-agent-custody-challenge"]).toBeUndefined();
      const down = await post("down");
      expect(down.status).toBe(403);
      expect(arrivalOf(down).challenge).toMatchObject({ outcome: "unavailable", error: "ECONNREFUSED" });
      expect(asked.map((q) => q.response)).toEqual(["bad", "good", "down"]);
      expect(asked[0]).toMatchObject({ secret: "secret-1" });
      // without trustProxy the socket's address may be a proxy's: it is not sent as the client's
      expect(asked[0]!.remoteip).toBeUndefined();
    } finally {
      await d.close();
      await h.close();
    }
    try {
      expect(checkDoorConfig(gated.configFile).filter((f) => f.level === "error")).toEqual([]);
    } finally {
      delete process.env.DOOR_TEST_TURNSTILE;
    }
    expect(checkDoorConfig(gated.configFile).filter((f) => f.level === "error").map((f) => f.message)).toEqual([expect.stringContaining("DOOR_TEST_TURNSTILE")]);
    await expect(createDoorHost(loadDoorConfig(gated.configFile), { fetch: stub })).rejects.toThrow("DOOR_TEST_TURNSTILE");
  });

  // A policy treats `failed` as the arrival's fault and `unavailable` as the provider's. A rotated secret must not make
  // every person look like an attacker, and a flood of junk tokens must not reach the provider at all.
  it("each provider answer maps to the outcome it means: token faults fail, provider and secret faults are unavailable, and no answer is unavailable", async () => {
    let calls = 0;
    const signals: (AbortSignal | null | undefined)[] = [];
    const urls: string[] = [];
    const forms: URLSearchParams[] = [];
    const answers: Record<string, (signal?: AbortSignal | null) => Response | Promise<Response>> = {
      "invalid-input-response": () => Response.json({ success: false, "error-codes": ["invalid-input-response"] }),
      "timeout-or-duplicate": () => Response.json({ success: false, "error-codes": ["timeout-or-duplicate"] }),
      "already-seen-response": () => Response.json({ success: false, "error-codes": ["already-seen-response"] }),
      "invalid-input-secret": () => Response.json({ success: false, "error-codes": ["invalid-input-secret"] }),
      "internal-error": () => Response.json({ success: false, "error-codes": ["internal-error"] }),
      "sitekey-secret-mismatch": () => Response.json({ success: false, "error-codes": ["sitekey-secret-mismatch"] }),
      "no-codes": () => Response.json({ success: false }),
      "status-500": () => new Response("busy", { status: 500 }),
      "status-429": () => new Response("slow down", { status: 429 }),
      "not-json": () => new Response("<html>maintenance</html>", { status: 200, headers: { "content-type": "text/html" } }),
      "never": (signal) => new Promise<Response>((_r, reject) => signal?.addEventListener("abort", () => reject(signal.reason))),
      "hcaptcha-good": () => Response.json({ success: true, hostname: "shop.example" }),
    };
    const stub: typeof fetch = async (input, init) => {
      calls += 1;
      urls.push(String(input));
      signals.push(init?.signal);
      const form = new URLSearchParams(String(init?.body));
      forms.push(form);
      return answers[form.get("response")!]!(init?.signal);
    };
    const check = (token: string, provider: ChallengeCheck["provider"] = "turnstile") => verifyChallengeToken({ provider, secret: "s", token, hostnames: ["shop.example"], siteKey: "site-9", timeoutMs: 200 }, stub);
    for (const token of ["invalid-input-response", "timeout-or-duplicate", "already-seen-response", "no-codes"]) expect(await check(token)).toMatchObject({ outcome: "failed" });
    expect(await check("timeout-or-duplicate")).toEqual({ provider: "turnstile", outcome: "failed", error: "timeout-or-duplicate" });
    for (const token of ["invalid-input-secret", "internal-error", "sitekey-secret-mismatch"]) expect(await check(token)).toEqual({ provider: "turnstile", outcome: "unavailable", error: `the provider could not check the token: ${token}` });
    expect(await check("status-500")).toMatchObject({ outcome: "unavailable", error: "the provider answered 500" });
    expect(await check("status-429")).toMatchObject({ outcome: "unavailable", error: "the provider answered 429" });
    expect(await check("not-json")).toMatchObject({ outcome: "unavailable" });
    expect(await check("never")).toMatchObject({ outcome: "unavailable", error: expect.stringMatching(/timeout|aborted/i) });
    // every call carries its own timeout signal
    expect(signals.every((sig) => sig instanceof AbortSignal)).toBe(true);
    // Turnstile's secret is tied to one widget: no sitekey. hCaptcha's belongs to the account: the sitekey goes with it
    expect(forms.every((f) => !f.has("sitekey"))).toBe(true);
    expect(urls.every((u) => u === "https://challenges.cloudflare.com/turnstile/v0/siteverify")).toBe(true);
    expect(await check("hcaptcha-good", "hcaptcha")).toEqual({ provider: "hcaptcha", outcome: "passed" });
    expect(urls.at(-1)).toBe("https://api.hcaptcha.com/siteverify");
    expect(forms.at(-1)!.get("sitekey")).toBe("site-9");
    // a value no provider would issue is refused without a call
    const before = calls;
    expect(await check("x".repeat(MAX_CHALLENGE_TOKEN + 1))).toMatchObject({ outcome: "failed", error: expect.stringContaining(`longer than ${MAX_CHALLENGE_TOKEN}`) });
    expect(calls).toBe(before);
  });

  it("a passed challenge must come from one of the site's hostnames and its action, over a call that never follows a redirect", async () => {
    const answers: Record<string, () => Response> = {
      good: () => Response.json({ success: true, hostname: "shop.example", action: "refund" }),
      elsewhere: () => Response.json({ success: true, hostname: "evil.example", action: "refund" }),
      nohost: () => Response.json({ success: true, action: "refund" }),
      login: () => Response.json({ success: true, hostname: "shop.example", action: "login" }),
      redirect: () => new Response(null, { status: 307, headers: { location: "https://evil.example/collect" } }),
    };
    const seen: RequestInit[] = [];
    const stub: typeof fetch = async (_input, init) => { seen.push(init!); return answers[String(new URLSearchParams(String(init?.body)).get("response"))]!(); };
    const check = (token: string, extra: Partial<ChallengeCheck> = {}) => verifyChallengeToken({ provider: "turnstile", secret: "s", token, hostnames: ["shop.example"], action: "refund", timeoutMs: 1000, ...extra }, stub);
    expect(await check("good")).toEqual({ provider: "turnstile", outcome: "passed" });
    expect(await check("elsewhere")).toMatchObject({ outcome: "failed", error: expect.stringContaining("evil.example") });
    expect(await check("nohost")).toMatchObject({ outcome: "failed", error: expect.stringContaining("no hostname") });
    expect(await check("login")).toMatchObject({ outcome: "failed", error: expect.stringContaining("action login, not refund") });
    expect(await check("login", { action: undefined })).toMatchObject({ outcome: "passed" });
    // a 307 would resend the secret and the token to its Location: the call does not follow it, and the outcome is unavailable
    expect(await check("redirect")).toMatchObject({ outcome: "unavailable", error: expect.stringContaining("redirect (307)") });
    expect(seen.every((init) => init.redirect === "manual")).toBe(true);
    expect(new URLSearchParams(String(seen[0]!.body)).has("remoteip")).toBe(false);
    await check("good", { remoteIp: "203.0.113.9" });
    expect(new URLSearchParams(String(seen.at(-1)!.body)).get("remoteip")).toBe("203.0.113.9");
  });

  it("bounds the challenge checks waiting on the provider: past the limit an arrival is unavailable, never relayed", async () => {
    process.env.DOOR_TEST_TURNSTILE = "secret-1";
    const gated = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-inflight-")), origin.url, { trustProxy: true, challenge: { provider: "turnstile", siteKey: "site-1", secretEnv: "DOOR_TEST_TURNSTILE", hostnames: ["shop.example"], maxInFlight: 1 } });
    writeFileSync(join(gated.dir, "policy.cedar"), 'permit(principal, action == Action::"refund", resource) when { context.facts.arrival.challenge.outcome == "passed" };\n');
    let release!: () => void;
    const held = new Promise<void>((r) => { release = r; });
    let started!: () => void;
    const waiting = new Promise<void>((r) => { started = r; });
    const forms: URLSearchParams[] = [];
    const stub: typeof fetch = async (input, init) => {
      const u = String(input instanceof Request ? input.url : input);
      if (!u.startsWith("https://challenges.cloudflare.com/")) return fetch(input, init);
      forms.push(new URLSearchParams(String(init?.body)));
      started();
      await held;
      return Response.json({ success: true, hostname: "shop.example" });
    };
    const h = await createDoorHost(loadDoorConfig(gated.configFile), { fetch: stub });
    const d = await serveDoor(h, { port: 0, log: () => {} });
    const post = () => fetch(`${d.url}/refunds`, { method: "POST", headers: { "content-type": "application/json", "x-agent-custody-challenge": "t", "x-forwarded-for": "198.51.100.7" }, body: JSON.stringify({ order: "o-1", amount: 500 }) });
    const arrivalOf = (res: Response) => (decode(JSON.parse(readFileSync(join(gated.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle).predicate.facts[ARRIVAL_FACT]!.value as Arrival);
    try {
      const first = post();
      await waiting;
      const second = await post();
      expect(second.status).toBe(403);
      expect(arrivalOf(second).challenge).toMatchObject({ outcome: "unavailable", error: expect.stringContaining("1 challenge checks") });
      release();
      expect((await first).status).toBe(200);
      expect(forms).toHaveLength(1);
      // with trustProxy the door knows the client's address, and the provider may check the token against it
      expect(forms[0]!.get("remoteip")).toBe("198.51.100.7");
    } finally {
      release();
      await d.close();
      await h.close();
      delete process.env.DOOR_TEST_TURNSTILE;
    }
  });

  it("every arrival carries its source's rate, by address for an unverified arrival and by agent for a verified one, and a policy can refuse on it", async () => {
    const paced = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-rate-")), origin.url);
    writeFileSync(join(paced.dir, "policy.cedar"), 'permit(principal, action, resource);\nforbid(principal, action, resource) when { context.facts.arrival.rate.burst > 2 };\n');
    const h = await createDoorHost(loadDoorConfig(paced.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    const arrivalOf = (res: Response) => (decode(JSON.parse(readFileSync(join(paced.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle).predicate.facts[ARRIVAL_FACT]!.value as Arrival);
    try {
      const first = await fetch(`${d.url}/catalogue/shoes`);
      const second = await fetch(`${d.url}/catalogue/hats`);
      const third = await fetch(`${d.url}/admin`);
      expect([first.status, second.status, third.status]).toEqual([200, 200, 403]);
      expect(arrivalOf(first).rate).toEqual({ by: "remote", burst: 1, minute: 1 });
      expect(arrivalOf(second).rate).toEqual({ by: "remote", burst: 2, minute: 2 });
      expect(arrivalOf(third).rate).toEqual({ by: "remote", burst: 3, minute: 3 });
      expect(JSON.parse(await third.text()).reason).toBe("policy1");
      const agent = await fetch(`${d.url}/api/orders`, { headers: { authorization: `Bearer ${grantHeader(grantFor("shopping-agent", ["api"], paced.principalKey))}` } });
      expect(agent.status).toBe(200);
      expect(arrivalOf(agent)).toMatchObject({ class: "verified", rate: { by: "agent", burst: 1, minute: 1 } });
      // The count is keyed on the agent only when a grant verified. A declared name or a grant from an untrusted key
      // counts by address, so nobody can spend, or reset, a verified agent's count by naming it.
      const declared = await fetch(`${d.url}/catalogue/x`, { headers: { [AGENT_HEADER]: "crawler-9" } });
      const forged = await fetch(`${d.url}/api/orders`, { headers: { authorization: `Bearer ${grantHeader(grantFor("crawler-9", ["api"], generateKeyPair()))}` } });
      expect(arrivalOf(declared).rate?.by).toBe("remote");
      expect(arrivalOf(forged).rate?.by).toBe("remote");
      const real = await fetch(`${d.url}/api/orders`, { headers: { authorization: `Bearer ${grantHeader(grantFor("crawler-9", ["api"], paced.principalKey))}` } });
      expect(arrivalOf(real)).toMatchObject({ class: "verified", rate: { by: "agent", burst: 1, minute: 1 } });
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("an unknown arrival reads the catalogue: relayed, receipted as door/unknown with a claimed principal, and the receipt verifies", async () => {
    const r = await call("GET", "/catalogue/shoes?size=9&size=10&colour=red");
    expect(r.res.status).toBe(200);
    expect(r.res.headers.get(CLASS_HEADER)).toBe("unknown");
    expect(r.res.headers.get("x-origin")).toBe("shop");
    expect(JSON.parse(r.text)).toMatchObject({ ok: true, method: "GET", path: "/catalogue/shoes?size=9&size=10&colour=red" });
    expect(r.p.issuer).toMatchObject({ kind: "door", framework: "http" });
    expect(r.p.principal).toEqual({ id: null, provenance: "claimed" });
    expect(r.p.agent).toEqual({ id: "unknown", provenance: "claimed" });
    expect(r.p.delegation).toBeUndefined();
    expect(r.p.tool).toEqual({ name: "catalogue", provenance: "observed" });
    expect(r.p.request.args).toMatchObject({ method: "GET", path: "/catalogue/shoes", query: { size: ["9", "10"], colour: "red" }, bodyBytes: 0 });
    expect(r.arrival).toMatchObject({ class: "unknown", subject: "unknown", grant: "absent", signature: "absent", route: "catalogue" });
    expect(r.p.policy).toMatchObject({ decision: "allow", provenance: "observed" });
    expect(r.p.execution).toMatchObject({ status: "executed", provenance: "observed" });
    const v = verified(r.bundle);
    expect(v.checks.filter((c) => !c.ok)).toEqual([]);
    expect(v.checks.map((c) => c.name)).toContain("door receipt carries a policy decision");
    expect(v.checks.map((c) => c.name)).toContain("principal is claimed, not attested");
    // what the origin saw: the arrival's address and the receipt id travel with the relayed request
    const seen = origin.seen.at(-1)!;
    expect(seen.headers[RECEIPT_HEADER]).toBe(r.id);
    expect(seen.headers[CLASS_HEADER]).toBe("unknown");
    expect(seen.headers["x-forwarded-for"]).toBe("127.0.0.1");
  });

  it("an unknown arrival asking for a refund is refused with 403 and a denied receipt that verifies; nothing reached the origin", async () => {
    const before = origin.seen.length;
    const r = await call("POST", "/refunds", { body: { order: "o_1", amount: 1000 } });
    expect(r.res.status).toBe(403);
    expect(JSON.parse(r.text)).toMatchObject({ error: "refused by the door's policy", receipt: r.id });
    expect(r.p.execution).toMatchObject({ status: "denied" });
    expect(r.p.request.args).toMatchObject({ body: { order: "o_1", amount: 1000 }, bodyDigest: sha256Hex(JSON.stringify({ order: "o_1", amount: 1000 })) });
    expect(verified(r.bundle).ok).toBe(true);
    expect(origin.seen.length).toBe(before);
  });

  it("a verified agent refunds within the policy: the grant is the passport, the principal and agent are attested, and the grant does not reach the origin", async () => {
    const grant = grantFor("shopping-agent", ["refund", "api"]);
    const r = await call("POST", "/refunds", { headers: { authorization: `Bearer ${grantHeader(grant)}` }, body: { order: "o_2", amount: 4500 } });
    expect(r.res.status).toBe(200);
    expect(r.res.headers.get(CLASS_HEADER)).toBe("verified");
    expect(r.p.principal).toMatchObject({ id: "shop-owner", provenance: "attested" });
    expect(r.p.agent).toEqual({ id: "shopping-agent", provenance: "attested" });
    expect(r.p.delegation).toMatchObject({ provenance: "attested" });
    expect(r.arrival).toMatchObject({ class: "verified", subject: "shopping-agent", grant: "verified" });
    const v = verified(r.bundle);
    expect(v.checks.filter((c) => !c.ok)).toEqual([]);
    expect(v.checks.map((c) => c.name)).toContain("delegation binds principal and agent");
    expect(v.checks.map((c) => c.name)).toContain("executed tool within delegated scope");
    expect(origin.seen.at(-1)!.headers.authorization).toBeUndefined();
    expect(JSON.parse(origin.seen.at(-1)!.body)).toEqual({ order: "o_2", amount: 4500 });
  });

  it("the same verified agent is refused above the limit, at zero, and below zero: a bound has two ends", async () => {
    const grant = grantFor("shopping-agent", ["refund"]);
    for (const amount of [9000, 0, -1, -5000]) {
      const r = await call("POST", "/refunds", { headers: { authorization: `Bearer ${grantHeader(grant)}` }, body: { order: "o_3", amount } });
      expect(r.res.status, `amount ${amount}`).toBe(403);
      expect(r.arrival.class).toBe("verified");
      expect(r.p.execution).toMatchObject({ status: "denied" });
      expect(r.p.authorization).toBeUndefined();
      expect(verified(r.bundle).ok).toBe(true);
    }
  });

  it("a request that can change something is committed to the log before it is relayed; a read is not", async () => {
    const refund = await call("POST", "/refunds", { headers: { authorization: `Bearer ${grantHeader(grantFor("shopping-agent", ["refund"]))}` }, body: { order: "o_7", amount: 100 } });
    expect(refund.res.status).toBe(200);
    expect(refund.p.authorization).toBeDefined();
    const v = verified(refund.bundle);
    expect(v.checks.filter((c) => !c.ok)).toEqual([]);
    expect(v.checks.map((c) => c.name)).toEqual(expect.arrayContaining(["authorization names this call", "authorization log inclusion proof", "authorization logged before execution"]));
    expect(refund.p.authorization!.inclusion.leafIndex).toBeLessThan(refund.bundle.inclusion.leafIndex);
    // the committed statement is on disk in its own right, as evidence should the receipt never be written
    const committed = JSON.parse(readFileSync(join(fx.receiptsDir, `${refund.id}.authorization.json`), "utf8")) as ReceiptBundle;
    expect(decode(committed).predicate.receiptId).toBe(refund.id);
    const read = await call("GET", "/catalogue/socks");
    expect(read.p.authorization).toBeUndefined();
  });

  it("a route named in precommit is committed whatever the method", async () => {
    const pre = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-precommit-")), origin.url, { precommit: ["catalogue"] });
    const h = await createDoorHost(loadDoorConfig(pre.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const res = await fetch(`${d.url}/catalogue/socks`);
      expect(res.status).toBe(200);
      const bundle = JSON.parse(readFileSync(join(pre.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle;
      expect(decode(bundle).predicate.authorization).toBeDefined();
      expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(pre.doorPub)], principalKeys: [] }).ok).toBe(true);
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("when the log will not commit the request, it is not relayed: 503 and a withheld receipt in the outbox; observe mode relays and says so", async () => {
    const refusing: LogSink = { kind: "file", where: "refusing", append: async () => { throw new Error("the log is full"); } };
    const dir = mkdtempSync(join(tmpdir(), "agent-custody-door-refused-"));
    const fxr = buildDoorFixture(dir, origin.url);
    const h = await createDoorHost(loadDoorConfig(fxr.configFile), { log: refusing });
    const d = await serveDoor(h, { port: 0, log: () => {} });
    const before = origin.seen.length;
    try {
      const res = await fetch(`${d.url}/refunds`, { method: "POST", headers: { authorization: `Bearer ${grantHeader(grantFor("shopping-agent", ["refund"], fxr.principalKey))}`, "content-type": "application/json" }, body: JSON.stringify({ order: "o_8", amount: 100 }) });
      expect(res.status).toBe(503);
      expect(res.headers.get("x-agent-custody-log-pending")).toBe("true");
      expect(origin.seen.length).toBe(before);
      const outbox = JSON.parse(readFileSync(join(fxr.receiptsDir, "outbox", `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as { envelope: ReceiptBundle["envelope"] };
      expect(decode({ envelope: outbox.envelope } as ReceiptBundle).predicate.execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("the log did not commit") });
    } finally {
      await d.close();
      await h.close();
    }
    const errors: string[] = [];
    const quiet = console.error;
    console.error = (m: string) => { errors.push(String(m)); };
    const obs = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-refused-observe-")), origin.url, { mode: "observe" });
    const ho = await createDoorHost(loadDoorConfig(obs.configFile), { log: refusing });
    const dobs = await serveDoor(ho, { port: 0, log: () => {} });
    try {
      const res = await fetch(`${dobs.url}/refunds`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ order: "o_8b", amount: 100 }) });
      expect(res.status).toBe(200);
      expect(origin.seen.length).toBe(before + 1);
      expect(errors.some((e) => e.includes("observe mode") && e.includes("relayed without it"))).toBe(true);
    } finally {
      console.error = quiet;
      await dobs.close();
      await ho.close();
    }
  });

  it("a redirect to the origin's own address is rewritten to a path, so the client's next request passes the door too", async () => {
    const res = await fetch(`${door.url}/catalogue/redirect`, { redirect: "manual" });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/catalogue/after?from=redirect");
    expect(decode(receipt(res.headers.get(RECEIPT_HEADER))).predicate.execution).toMatchObject({ status: "executed", result: { status: 302 } });
  });

  it("a grant from a stranger, an expired grant, and a grant for other routes leave the arrival claimed and refused, with the reason in the arrival fact", async () => {
    const stranger = await call("POST", "/refunds", { headers: { authorization: `Bearer ${grantHeader(grantFor("shopping-agent", ["refund"], generateKeyPair()))}` }, body: { order: "o_4", amount: 100 } });
    expect(stranger.res.status).toBe(403);
    expect(stranger.arrival).toMatchObject({ class: "claimed", subject: "shopping-agent", grant: "invalid" });
    expect(stranger.p.principal).toEqual({ id: null, provenance: "claimed" });
    expect(stranger.p.agent).toEqual({ id: "shopping-agent", provenance: "claimed" });
    expect(verified(stranger.bundle).ok).toBe(true);

    const expired = await call("POST", "/refunds", { headers: { authorization: `Bearer ${grantHeader(grantFor("shopping-agent", ["refund"], fx.principalKey, -1))}` }, body: { order: "o_5", amount: 100 } });
    expect(expired.arrival).toMatchObject({ class: "claimed", grant: "invalid" });
    expect(expired.arrival.grantError).toMatch(/window/);

    const elsewhere = await call("POST", "/refunds", { headers: { [`x-agent-custody-grant`]: grantHeader(grantFor("read-agent", ["api"])) }, body: { order: "o_6", amount: 100 } });
    expect(elsewhere.res.status).toBe(403);
    expect(elsewhere.arrival).toMatchObject({ class: "claimed", subject: "read-agent", grant: "out-of-scope" });
    expect(elsewhere.p.delegation).toBeUndefined();
    expect(verified(elsewhere.bundle).ok).toBe(true);
  });

  it("a declared name without a grant is claimed: it may read the catalogue and is refused the API", async () => {
    const read = await call("GET", "/catalogue/hats", { headers: { [AGENT_HEADER]: "crawler-7" } });
    expect(read.res.status).toBe(200);
    expect(read.arrival).toMatchObject({ class: "claimed", subject: "crawler-7", declared: "crawler-7", grant: "absent" });
    expect(read.p.agent).toEqual({ id: "crawler-7", provenance: "claimed" });
    const api = await call("GET", "/api/orders", { headers: { [AGENT_HEADER]: "crawler-7" } });
    expect(api.res.status).toBe(403);
    expect(verified(api.bundle).ok).toBe(true);
    // a replay decides as the door did, for "unknown": a permit that names the claimed agent changes nothing
    expect(simulatePolicy('permit(principal == Agent::"crawler-7", action, resource);', [api.p])).toMatchObject({ evaluated: 1, changes: [] });
  });

  it("a permit that names an agent is satisfied by that agent's verified grant alone, never by a declared name or a rejected grant; `check` warns about the permit", async () => {
    const named = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-named-")), origin.url);
    writeFileSync(join(named.dir, "policy.cedar"), 'permit(principal == Agent::"crawler-7", action == Action::"api", resource);\n');
    const h = await createDoorHost(loadDoorConfig(named.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const declared = await fetch(`${d.url}/api/orders`, { headers: { [AGENT_HEADER]: "crawler-7" } });
      expect(declared.status).toBe(403);
      const forged = await fetch(`${d.url}/api/orders`, { headers: { authorization: `Bearer ${grantHeader(grantFor("crawler-7", ["api"], generateKeyPair()))}` } });
      expect(forged.status).toBe(403);
      const elsewhere = await fetch(`${d.url}/api/orders`, { headers: { authorization: `Bearer ${grantHeader(grantFor("crawler-7", ["refund"], named.principalKey))}` } });
      expect(elsewhere.status).toBe(403);
      const real = await fetch(`${d.url}/api/orders`, { headers: { authorization: `Bearer ${grantHeader(grantFor("crawler-7", ["api"], named.principalKey))}` } });
      expect(real.status).toBe(200);
    } finally {
      await d.close();
      await h.close();
    }
    const warnings = checkDoorConfig(named.configFile).filter((f) => f.level === "warn" && f.check === "policy").map((f) => f.message);
    expect(warnings.some((m) => m.includes('Agent::"crawler-7"') && m.includes('arrival.class == "verified"'))).toBe(true);
    expect(checkDoorConfig(fx.configFile).filter((f) => f.level === "warn" && f.check === "policy")).toEqual([]);
  });

  it("an arrival at no configured route is the unmatched action and the policy refuses it", async () => {
    const r = await call("GET", "/admin");
    expect(r.res.status).toBe(403);
    expect(r.p.tool.name).toBe("other");
  });

  it("the origin answering 500 is a failed receipt; the status is relayed", async () => {
    const r = await call("GET", "/api/broken", { headers: { authorization: `Bearer ${grantHeader(grantFor("ops-agent", ["api"]))}` } });
    expect(r.res.status).toBe(500);
    expect(r.p.execution).toMatchObject({ status: "failed", result: { status: 500 } });
    expect(verified(r.bundle).ok).toBe(true);
  });

  it("the policy decides before the body limit: an oversized body on a refused route is denied, on an allowed route it is withheld with 413, and both receipts verify", async () => {
    const small = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-small-")), origin.url, { maxBodyBytes: 64 });
    const h = await createDoorHost(loadDoorConfig(small.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    const check = (bundle: ReceiptBundle) => verifyBundle(bundle, { issuerKeys: [loadPublicKey(small.doorPub)], principalKeys: [loadPublicKey(small.principalPub)], logFile: small.logFile });
    const before = origin.seen.length;
    try {
      const big = JSON.stringify({ pad: "x".repeat(200) });
      const refused = await fetch(`${d.url}/refunds`, { method: "POST", headers: { "content-type": "application/json" }, body: big });
      expect(refused.status).toBe(403);
      const denied = JSON.parse(readFileSync(join(small.receiptsDir, `${refused.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle;
      expect(decode(denied).predicate.execution).toMatchObject({ status: "denied" });
      expect(decode(denied).predicate.request.args).toMatchObject({ bodyOversized: true });
      expect(decode(denied).predicate.request.args).not.toHaveProperty("bodyDigest");
      expect(check(denied).checks.filter((c) => !c.ok)).toEqual([]);

      const grant = grantHeader(grantFor("ops-agent", ["api"], small.principalKey));
      const allowed = await fetch(`${d.url}/api/orders`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${grant}` }, body: big });
      expect(allowed.status).toBe(413);
      const withheld = JSON.parse(readFileSync(join(small.receiptsDir, `${allowed.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle;
      expect(decode(withheld).predicate.policy).toMatchObject({ decision: "allow" });
      expect(decode(withheld).predicate.execution).toMatchObject({ status: "withheld" });
      expect(decode(withheld).predicate.authorization).toBeUndefined();
      expect(check(withheld).checks.filter((c) => !c.ok)).toEqual([]);
      expect(origin.seen.length).toBe(before);
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("the origin down is an error receipt and a 502 that says it could not be reached", async () => {
    const url = `http://127.0.0.1:${await closedPort()}`;
    const dead = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-dead-")), url, { origin: { url, timeoutMs: 2000 } });
    const h = await createDoorHost(loadDoorConfig(dead.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const res = await fetch(`${d.url}/catalogue/x`);
      expect(res.status).toBe(502);
      expect(await res.json()).toMatchObject({ error: "the origin could not be reached" });
      const bundle = JSON.parse(readFileSync(join(dead.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle;
      expect(decode(bundle).predicate.execution).toMatchObject({ status: "error", error: expect.stringContaining("could not be reached") });
      expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(dead.doorPub)], principalKeys: [] }).ok).toBe(true);
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("observe mode relays what the policy would refuse and marks the decision unenforced", async () => {
    const obs = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-observe-")), origin.url, { mode: "observe" });
    const h = await createDoorHost(loadDoorConfig(obs.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const res = await fetch(`${d.url}/refunds`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ order: "o_9", amount: 100 }) });
      expect(res.status).toBe(200);
      const bundle = JSON.parse(readFileSync(join(obs.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle;
      const p = decode(bundle).predicate;
      expect(p.policy).toMatchObject({ decision: "deny", enforced: false });
      expect(p.execution.status).toBe("executed");
      expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(obs.doorPub)], principalKeys: [] }).ok).toBe(true);
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("a policy change on disk applies to the next arrival; one that does not parse is refused and the policy in force stays", async () => {
    const before = host.policyDigest();
    const policyFile = join(fx.dir, "policy.cedar");
    const original = readFileSync(policyFile, "utf8");
    writeFileSync(policyFile, "permit(principal, action == Action::\"other\", resource);\n");
    const opened = await call("GET", "/admin");
    expect(opened.res.status).toBe(200);
    expect(host.policyDigest()).not.toBe(before);
    writeFileSync(policyFile, "permit(principal, action == Action::\"other\" resource;\n");
    const still = await call("GET", "/admin");
    expect(still.res.status).toBe(200);
    writeFileSync(policyFile, original);
    const closed = await call("GET", "/admin");
    expect(closed.res.status).toBe(403);
    expect(host.policyDigest()).toBe(before);
  });

  it("`check` recognises a door config and reports what the door would fail on", () => {
    expect(isDoorConfig(fx.configFile)).toBe(true);
    const good = checkDoorConfig(fx.configFile);
    expect(good.filter((f) => f.level === "error")).toEqual([]);
    expect(good.map((f) => f.check)).toEqual(expect.arrayContaining(["config", "key", "principal keys", "policy", "routes", "origin", "paths"]));
    // a mistyped key is a config the door refuses, so check names it and stops there, as for any other config error
    const typo = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-check-typo-")), origin.url, { routs: [] });
    expect(checkDoorConfig(typo.configFile).filter((f) => f.level === "error")).toEqual([{ level: "error", check: "config", message: 'unknown key "routs" (did you mean "routes"?)' }]);
    const broken = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-check-")), origin.url, { trustedPrincipalKeys: [], origin: { url: "http://shop.example", headerEnv: { "x-secret": "DOOR_TEST_UNSET_VARIABLE" } }, splunk: { url: "https://splunk.example:8088", tokenEnv: "DOOR_TEST_UNSET_SPLUNK" }, otel: { url: "https://otel.example", headersEnv: { authorization: "DOOR_TEST_UNSET_OTEL" } } });
    writeFileSync(join(broken.dir, "policy.cedar"), "permit(principal, action, resource");
    const findings = checkDoorConfig(broken.configFile);
    const messages = findings.filter((f) => f.level === "error").map((f) => `${f.check}: ${f.message}`);
    expect(messages.some((m) => m.startsWith("policy:"))).toBe(true);
    expect(messages.some((m) => m.startsWith("credentials:") && m.includes("DOOR_TEST_UNSET_VARIABLE"))).toBe(true);
    expect(messages.some((m) => m.startsWith("credentials:") && m.includes("DOOR_TEST_UNSET_SPLUNK"))).toBe(true);
    expect(messages.some((m) => m.startsWith("credentials:") && m.includes("DOOR_TEST_UNSET_OTEL"))).toBe(true);
    expect(good.map((f) => f.check)).toContain("precommit");
    expect(findings.filter((f) => f.level === "warn").map((f) => f.check)).toEqual(expect.arrayContaining(["principal keys", "origin"]));
  });

  // The request may have left: a client told "could not be reached" retries, and a refund the origin booked runs twice.
  it("a timeout or a body that stops after the headers is an unknown outcome: 504, do not retry, and the receipt says the origin may have acted", async () => {
    const stalls = await rawOrigin((res) => { res.writeHead(200, { "content-type": "text/plain" }); res.write("partial"); });
    const silent = await rawOrigin(() => {});
    try {
      for (const o of [stalls, silent]) {
        const f = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-stall-")), o.url, { origin: { url: o.url, timeoutMs: 300 } });
        const h = await createDoorHost(loadDoorConfig(f.configFile));
        const d = await serveDoor(h, { port: 0, log: () => {} });
        try {
          const res = await fetch(`${d.url}/catalogue/x`);
          expect(res.status).toBe(504);
          expect(await res.json()).toMatchObject({ error: expect.stringContaining("may have acted on the request") });
          const p = decode(bundleAt(f.receiptsDir, res)).predicate;
          expect(p.execution).toMatchObject({ status: "error", error: expect.stringContaining("the origin may have acted on the request") });
          expect(p.execution).not.toMatchObject({ error: expect.stringContaining("could not be reached") });
          expect(o.hits()).toBe(1);
        } finally {
          await d.close();
          await h.close();
        }
      }
    } finally {
      await stalls.close();
      await silent.close();
    }
  });

  it("past maxInFlight the next arrival is answered 503 before its body is read, with no receipt; the slot frees when the first is answered", async () => {
    let release: () => void = () => {};
    const held = new Promise<void>((r) => { release = r; });
    const slow = await rawOrigin((res) => { void held.then(() => res.end("ok")); });
    const f = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-busy-")), slow.url, { origin: { url: slow.url }, maxInFlight: 1 });
    const h = await createDoorHost(loadDoorConfig(f.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const first = fetch(`${d.url}/catalogue/a`);
      while (slow.hits() === 0) await new Promise((r) => setTimeout(r, 10));
      const busy = await fetch(`${d.url}/catalogue/b`);
      expect(busy.status).toBe(503);
      expect(busy.headers.get("retry-after")).toBe("1");
      expect(busy.headers.get(RECEIPT_HEADER)).toBeNull();
      expect(slow.hits()).toBe(1);
      release();
      expect((await first).status).toBe(200);
      expect((await fetch(`${d.url}/catalogue/c`)).status).toBe(200);
    } finally {
      release();
      await d.close();
      await h.close();
      await slow.close();
    }
  });

  // A client that sends its headers and never its body costs itself nothing and holds a slot. If one client could hold
  // them all, it would close the door to everyone.
  it("clients that hold back their bodies do not keep out an ordinary request, and each gets 408 with a receipt", async () => {
    const f = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-held-")), origin.url, { maxInFlight: 8, bodyTimeoutMs: 400 });
    const h = await createDoorHost(loadDoorConfig(f.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    const held: { socket: Socket; answer: string; closed: boolean }[] = [];
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      for (let i = 0; i < 12; i++) {
        const one = { socket: connect(Number(new URL(d.url).port), "127.0.0.1"), answer: "", closed: false };
        one.socket.on("data", (c) => (one.answer += c)).on("close", () => (one.closed = true)).on("error", () => {});
        one.socket.write("GET /catalogue/shoes HTTP/1.1\r\nHost: shop\r\nContent-Length: 10\r\n\r\n");
        held.push(one);
      }
      // a quarter of the slots waits for bodies from this address, and the others are refused at once
      await vi.waitFor(() => expect(held.filter((o) => o.answer.startsWith("HTTP/1.1 503"))).toHaveLength(10));
      expect(held.filter((o) => o.answer === "")).toHaveLength(2);
      expect((await fetch(`${d.url}/catalogue/shoes`)).status).toBe(200);

      await vi.waitFor(() => expect(held.filter((o) => o.answer.startsWith("HTTP/1.1 408") && o.closed)).toHaveLength(2), { timeout: 5000 });
      const id = /x-agent-custody-receipt: (\S+)/i.exec(held.find((o) => o.answer.startsWith("HTTP/1.1 408"))!.answer)![1]!;
      const bundle = JSON.parse(readFileSync(join(f.receiptsDir, `${id}.json`), "utf8")) as ReceiptBundle;
      expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(f.doorPub)], principalKeys: [], logFile: f.logFile }).ok).toBe(true);
      expect(decode(bundle).predicate.execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("did not arrive within 400 ms") });

      // the places are free again: a body that arrives is read and decided
      const posted = await fetch(`${d.url}/refunds`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
      expect(posted.status).toBe(403);
      expect(errors).not.toHaveBeenCalled();
    } finally {
      errors.mockRestore();
      for (const o of held) o.socket.destroy();
      await d.close();
      await h.close();
    }
  });

  // The door decides on the request line. An origin that takes the method or the path from a header would act on
  // something that the door never decided, and the receipt would name the wrong act.
  it("no header that asks the origin for another method or path is passed on", async () => {
    const names = ["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override", "X-Original-URL", "X-Rewrite-URL", "X_HTTP_Method_Override", "x_original_url"];
    const before = origin.seen.length;
    const r = await call("GET", "/catalogue/shoes", { headers: { ...Object.fromEntries(names.map((n) => [n, n.toLowerCase().includes("ur") ? "/admin/users" : "DELETE"])), "x-kept": "1" } });
    expect(r.res.status).toBe(200);
    const seen = origin.seen.slice(before)[0]!;
    expect(seen.headers["x-kept"]).toBe("1");
    expect(names.map((n) => n.toLowerCase()).filter((n) => n in seen.headers)).toEqual([]);
  });

  // The threat model promises a record of every attempt. A body that made the digest throw left none.
  it("a JSON body that nests too deep for the policy is receipted by its digest", async () => {
    const deep = `{"a":${"[".repeat(30_000)}${"]".repeat(30_000)}}`;
    const send = (path: string, headers: Record<string, string> = {}) => fetch(`${door.url}${path}`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: deep });
    const refused = await send("/refunds");
    expect(refused.status).toBe(403);
    const bundle = receipt(refused.headers.get(RECEIPT_HEADER));
    expect(verified(bundle).ok).toBe(true);

    // the policy for refunds reads the amount: an agent that may refund is refused too, because the policy was not given the body
    const f = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-deep-")), origin.url, { capture: { "*": { args: { mode: "clear" }, result: { mode: "clear" }, facts: { mode: "clear" } } } });
    writeFileSync(join(f.configFile, "..", "policy.cedar"), 'permit(principal, action, resource) unless { context.args has body && context.args.body has blocked };');
    const h = await createDoorHost(loadDoorConfig(f.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    const hits = origin.seen.length;
    try {
      const res = await fetch(`${d.url}/refunds`, { method: "POST", headers: { "content-type": "application/json" }, body: deep });
      expect(res.status).toBe(403);
      const b = bundleAt(f.receiptsDir, res);
      expect(verifyBundle(b, { issuerKeys: [loadPublicKey(f.doorPub)], principalKeys: [], logFile: f.logFile }).ok).toBe(true);
      const p = decode(b).predicate;
      expect(p.execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("nests deeper than 64 levels") });
      expect(p.request.args).toMatchObject({ bodyBytes: deep.length, bodyDigest: sha256Hex(Buffer.from(deep)) });
      expect(p.request.args).not.toHaveProperty("body");
      expect(origin.seen.length).toBe(hits);
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("the defaults bound what an arrival holds: a 1 MiB body, a 32 MiB response, 256 at once", () => {
    const cfg = loadDoorConfig(fx.configFile);
    expect([cfg.maxBodyBytes, cfg.maxResponseBytes, cfg.maxInFlight]).toEqual([1024 * 1024, 32 * 1024 * 1024, 256]);
  });

  it("an arrival at `//api/orders` falls under the API route and the origin is sent `/api/orders`; `/catalogue//shoes/` under the catalogue", async () => {
    const api = await call("GET", "//api/orders");
    expect(api.p.tool.name).toBe("api");
    expect(api.res.status).toBe(403);
    const obs = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-merge-")), origin.url, { mode: "observe" });
    const h = await createDoorHost(loadDoorConfig(obs.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const res = await fetch(`${d.url}//api//orders`);
      expect(decode(bundleAt(obs.receiptsDir, res)).predicate.tool.name).toBe("api");
      expect(origin.seen.at(-1)?.path).toBe("/api/orders");
      const shoes = await fetch(`${d.url}/catalogue//shoes/`);
      expect(decode(bundleAt(obs.receiptsDir, shoes)).predicate.tool.name).toBe("catalogue");
      expect(origin.seen.at(-1)?.path).toBe("/catalogue/shoes/");
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("a parameter named `constructor` or `__proto__` is recorded and decided as a parameter: a permitted read stays permitted", async () => {
    const r = await call("GET", "/catalogue/shoes?constructor=acme&__proto__=x&toString=1");
    expect(r.res.status).toBe(200);
    expect(r.p.policy).toMatchObject({ decision: "allow", errors: [] });
    expect(r.p.request.args).toMatchObject({ query: { constructor: "acme", toString: "1" } });
    expect(Object.getOwnPropertyDescriptor((r.p.request.args as { query: object }).query, "__proto__")?.value).toBe("x");
    expect(origin.seen.at(-1)?.path).toBe("/catalogue/shoes?constructor=acme&__proto__=x&toString=1");
  });

  it("a body with a null or a non-integer number is decided by the policy, not refused by Cedar; the receipt keeps the body as sent", async () => {
    const passport = { authorization: `Bearer ${grantHeader(grantFor("shopping-agent", ["api", "refund"]))}` };
    const order = { order: "o_9", coupon: null, price: 9.99, big: 1.5e300 };
    const r = await call("POST", "/api/orders", { headers: passport, body: order });
    expect(r.res.status).toBe(200);
    expect(r.p.policy).toMatchObject({ decision: "allow", errors: [] });
    expect(r.p.request.args).toMatchObject({ body: order });
    // a rule that compares a non-integer as a number errors, and that rule's deny is the answer
    const half = await call("POST", "/refunds", { headers: passport, body: { order: "o_10", amount: 45.5 } });
    expect(half.res.status).toBe(403);
    const errors = JSON.stringify(half.p.policy?.errors);
    expect(errors).not.toContain("null");
    expect(errors).not.toContain("RawCedarValueJson");
  });

  it("the path cannot move the relay: `/.//host/x` reaches the origin as a path and the other host hears nothing", async () => {
    const other = await startOrigin();
    const obs = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-escape-")), origin.url, { mode: "observe", origin: { url: origin.url, headers: { "x-door-secret": "s3cret" } } });
    const h = await createDoorHost(loadDoorConfig(obs.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    const before = origin.seen.length;
    try {
      const evil = other.url.replace("http://", "");
      const res = await fetch(`${d.url}/.//${evil}/steal`, { headers: { cookie: "session=1" } });
      expect(res.status).toBe(200);
      expect(other.seen).toEqual([]);
      expect(origin.seen.length).toBe(before + 1);
      expect(origin.seen.at(-1)).toMatchObject({ path: `/${evil}/steal`, headers: { "x-door-secret": "s3cret", cookie: "session=1" } });
      expect(decode(JSON.parse(readFileSync(join(obs.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle).predicate.request.args).toMatchObject({ path: `/${evil}/steal` });
    } finally {
      await d.close();
      await h.close();
      await other.close();
    }
  });

  it("an origin with a path keeps it: the arrival's path goes under it, and a redirect under it comes back as a door path", async () => {
    const based = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-based-")), `${origin.url}/api/v1/`);
    const targets: string[] = [];
    const stub: typeof fetch = async (input) => {
      targets.push(String(input));
      return new Response("{}", { status: 302, headers: { location: `${origin.url}/api/v1/catalogue/after?x=1`, "content-type": "application/json" } });
    };
    const h = await createDoorHost(loadDoorConfig(based.configFile), { fetch: stub });
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const res = await fetch(`${d.url}/catalogue/shoes?size=9`, { redirect: "manual" });
      expect(res.status).toBe(302);
      expect(targets).toEqual([`${origin.url}/api/v1/catalogue/shoes?size=9`]);
      expect(res.headers.get("location")).toBe("/catalogue/after?x=1");
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("every redirect to the origin's host becomes a door path, so the client never follows it around the door", async () => {
    const based = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-escape-")), `${origin.url}/api/v1/`);
    const host = new URL(origin.url);
    let location = "";
    const stub: typeof fetch = async () => new Response("{}", { status: 302, headers: { location, "content-type": "application/json" } });
    const h = await createDoorHost(loadDoorConfig(based.configFile), { fetch: stub });
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const cases: [string, string][] = [
        // outside the origin's path: before, left absolute, and the browser went straight to the origin
        [`${origin.url}/admin`, "/admin"],
        // normalised out of the prefix by the URL parser
        [`${origin.url}/api/v1/../../admin?x=1`, "/admin?x=1"],
        // the same host on another scheme or port
        [`https://${host.hostname}:1/api/v1/x`, "/x"],
        // relative forms resolve against the origin, then come back as door paths
        ["/admin", "/admin"],
        ["after", "/catalogue/after"],
        // another host is not the origin: relayed as sent
        ["https://elsewhere.example/x", "https://elsewhere.example/x"],
      ];
      for (const [sent, want] of cases) {
        location = sent;
        const res = await fetch(`${d.url}/catalogue/shoes`, { redirect: "manual" });
        expect(res.headers.get("location"), sent).toBe(want);
      }
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("a route is matched on the target as the client sent it: a backslash, a dot segment, a control character, a number sign, or a semicolon is never resolved and never relayed, and a target that does not parse has a receipt", async () => {
    for (const path of ["/a\\b", "/a/../b", "/a/./b", "/a/.%2e/b", "/a%00b", "/a\tb", "/a%0ab", "/a%7fb", "/a#b", "/a#/../b", "/a;b", "/a%3bb", "/a%3Bb", "/a/..;/b", "/a;v=1/b"]) expect(normalizePath(path), JSON.stringify(path)).toHaveProperty("problem");
    // an encoded number sign is one character of a segment, and the origin gets it encoded
    expect(normalizePath("/a%23b")).toEqual({ path: "/a#b", relay: "/a%23b" });
    const { request } = await import("node:http");
    const port = Number(new URL(door.url).port);
    // node:http sends the target as written; fetch resolves it before it sends
    const raw = (target: string) =>
      new Promise<{ status: number; tool: string; path: string }>((resolve, reject) => {
        request({ host: "127.0.0.1", port, path: target, method: "GET" }, (res) => {
          res.resume();
          res.on("end", () => {
            const st = decode(receipt(String(res.headers[RECEIPT_HEADER])));
            resolve({ status: res.statusCode!, tool: st.predicate.tool.name, path: (st.predicate.facts[ARRIVAL_FACT]!.value as Arrival).path });
          });
        }).on("error", reject).end();
      });
    expect(await raw("/catalogue/shoes")).toEqual({ status: 200, tool: "catalogue", path: "/catalogue/shoes" });
    expect(await raw(`${door.url}/catalogue/shoes?x=1`)).toEqual({ status: 200, tool: "catalogue", path: "/catalogue/shoes" });
    const before = origin.seen.length;
    for (const target of ["/admin\\..\\catalogue/shoes", "/admin/../catalogue/shoes", "/admin/%2e%2e/catalogue/shoes", "/admin/.%2E/catalogue/shoes", "/catalogue\\shoes", "/catalogue/./shoes", "/catalogue/%2e/shoes", `${door.url}/admin\\..\\catalogue/shoes`, "/catalogue/shoes#/../../admin", "/catalogue#/shoes", "/catalogue/shoes;v=1", "/catalogue/shoes%3Bv=1", "/catalogue/..;/catalogue/shoes", "http://127.0.0.1:99999/catalogue/shoes", "http://[/catalogue/shoes"]) {
      const r = await raw(target);
      expect(r, target).toMatchObject({ status: 403, tool: "other" });
      expect(r.path, target).not.toBe("/catalogue/shoes");
    }
    expect(origin.seen.length).toBe(before);
  });

  it("a route is matched on the decoded path and the origin is sent that form; a path that decodes to a slash or a dot segment is refused with 400 and a withheld receipt", async () => {
    expect(normalizePath("/%61dmin/x")).toEqual({ path: "/admin/x", relay: "/admin/x" });
    expect(normalizePath("/a%20b/%25")).toEqual({ path: "/a b/%", relay: "/a%20b/%25" });
    expect(normalizePath("/host:8/a@b/c=d&e+f")).toEqual({ path: "/host:8/a@b/c=d&e+f", relay: "/host:8/a@b/c=d&e+f" });
    expect(normalizePath("/a%2fb")).toMatchObject({ problem: expect.stringContaining("slash") });
    expect(normalizePath("/a%5cb")).toMatchObject({ problem: expect.stringContaining("slash") });
    expect(normalizePath("/%2e%2e/x")).toMatchObject({ problem: expect.stringContaining("dot segment") });
    expect(normalizePath("/%zz")).toMatchObject({ problem: expect.stringContaining("does not percent-decode") });

    const before = origin.seen.length;
    const refund = await call("POST", "/%72efunds", { body: { amount: 100 } });
    expect(refund.res.status).toBe(403);
    expect(refund.p.tool.name).toBe("refund");
    expect(refund.arrival.path).toBe("/refunds");
    expect(origin.seen.length).toBe(before);

    const read = await call("GET", "/%63atalogue/sh%6fes");
    expect(read.res.status).toBe(200);
    expect(read.p.tool.name).toBe("catalogue");
    expect(read.p.request.args).toMatchObject({ path: "/catalogue/shoes" });
    expect(origin.seen.at(-1)?.path).toBe("/catalogue/shoes");

    // the URL parser resolves `%2e%2e` as a dot segment before the door sees it: the route is the one for /admin
    const dotted = await call("GET", "/catalogue/%2e%2e/admin");
    expect(dotted.res.status).toBe(403);
    expect(dotted.p.tool.name).toBe("other");
    expect(dotted.arrival.path).toBe("/admin");
    // a path that does not decode cleanly falls under the unmatched route, and the policy decides first: refused here
    const bad = await call("GET", "/catalogue/a%2fb");
    expect(bad.res.status).toBe(403);
    expect(bad.p.tool.name).toBe("other");
    expect(origin.seen.at(-1)?.path).toBe("/catalogue/shoes");

    // where the policy would relay it, it is withheld with 400
    const obs = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-malformed-")), origin.url, { mode: "observe" });
    const h = await createDoorHost(loadDoorConfig(obs.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      for (const path of ["/catalogue/a%2fb", "/catalogue/%zz", "/a%5cb"]) {
        const res = await fetch(`${d.url}${path}`);
        expect(res.status).toBe(400);
        const bundle = JSON.parse(readFileSync(join(obs.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle;
        expect(decode(bundle).predicate.execution).toMatchObject({ status: "withheld", reason: expect.stringContaining("the path was not relayed") });
        expect(decode(bundle).predicate.tool.name).toBe("other");
        expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(obs.doorPub)], principalKeys: [loadPublicKey(obs.principalPub)], logFile: obs.logFile }).checks.filter((c) => !c.ok)).toEqual([]);
      }
      expect(origin.seen.at(-1)?.path).toBe("/catalogue/shoes");
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("every cookie the origin sets reaches the client", async () => {
    const res = await fetch(`${door.url}/catalogue/cookies`);
    expect(res.status).toBe(200);
    expect(res.headers.getSetCookie()).toEqual(["session=1; HttpOnly", "csrf=2"]);
  });

  it("a request with `Expect: 100-continue` is relayed; the door answers the expectation itself", async () => {
    const grant = grantHeader(grantFor("ops-agent", ["api"]));
    const body = JSON.stringify({ order: 1 });
    const { port } = new URL(door.url);
    const status = await new Promise<number>((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port, method: "POST", path: "/api/orders", headers: { expect: "100-continue", "content-type": "application/json", "content-length": Buffer.byteLength(body), authorization: `Bearer ${grant}` } }, (res) => { res.resume(); res.on("end", () => resolve(res.statusCode ?? 0)); });
      req.on("continue", () => req.end(body));
      req.on("error", reject);
    });
    expect(status).toBe(200);
    expect(origin.seen.at(-1)).toMatchObject({ path: "/api/orders", body });
    expect(origin.seen.at(-1)?.headers).not.toHaveProperty("expect");
  });

  it("with trustProxy the arrival's address is the last one the proxy appended, and the proxy's chain and scheme are kept on the relay; without it the client's headers are replaced", async () => {
    const headers = { "x-forwarded-for": "6.6.6.6, 203.0.113.9", "x-forwarded-proto": "https", "x-forwarded-host": "shop.example" };
    // an origin that reads the client's address from any of these would otherwise trust what the client wrote
    // and the same under `_` names, which Rack and PHP read as `-`
    const spoofed = { forwarded: "for=10.0.0.5", "x-real-ip": "10.0.0.5", "true-client-ip": "10.0.0.5", "cf-connecting-ip": "10.0.0.5", "x-forwarded-port": "443", "x-forwarded-prefix": "/admin", true_client_ip: "10.0.0.5", x_forwarded_port: "443" };
    const direct = await call("GET", "/catalogue/x", { headers: { ...headers, ...spoofed, x_agent_custody_class: "verified" } });
    expect(direct.arrival.remote).toBe("127.0.0.1");
    const seenDirect = origin.seen.at(-1)!.headers;
    expect(seenDirect).toMatchObject({ "x-forwarded-for": "127.0.0.1", "x-forwarded-proto": "http", "x-forwarded-host": `127.0.0.1:${new URL(door.url).port}`, "x-real-ip": "127.0.0.1" });
    for (const name of ["forwarded", "true-client-ip", "cf-connecting-ip", "x-forwarded-port", "x-forwarded-prefix", "true_client_ip", "x_forwarded_port", "x_agent_custody_class"]) expect(seenDirect[name]).toBeUndefined();

    const behind = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-proxied-")), origin.url, { trustProxy: true });
    const h = await createDoorHost(loadDoorConfig(behind.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const res = await fetch(`${d.url}/catalogue/x`, { headers: { ...headers, ...spoofed } });
      const arrival = decode(JSON.parse(readFileSync(join(behind.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle).predicate.facts[ARRIVAL_FACT]!.value as Arrival;
      expect(arrival.remote).toBe("203.0.113.9");
      // behind the proxy you run, these are that proxy's to set, and they are relayed as it sent them
      expect(origin.seen.at(-1)?.headers).toMatchObject({ "x-forwarded-for": "6.6.6.6, 203.0.113.9, 127.0.0.1", "x-forwarded-proto": "https", "x-forwarded-host": "shop.example", ...spoofed });
    } finally {
      await d.close();
      await h.close();
    }
    expect(remoteOf({ headers: { "x-forwarded-for": ["1.1.1.1", "2.2.2.2 , 3.3.3.3"] }, socket: { remoteAddress: "127.0.0.1" } } as never, true)).toBe("3.3.3.3");
    expect(remoteOf({ headers: { "x-forwarded-for": "" }, socket: { remoteAddress: "127.0.0.1" } } as never, true)).toBe("127.0.0.1");
  });

  it("a response larger than the limit is not held or relayed: the client gets 502, the receipt records that the origin answered, by size", async () => {
    let pulled = 0;
    const chunk = new Uint8Array(1024 * 1024);
    const stub: typeof fetch = async () => new Response(new ReadableStream({ pull(c) { pulled += 1; c.enqueue(chunk); } }), { status: 200, headers: { "content-type": "application/octet-stream" } });
    const big = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-big-")), origin.url);
    const h = await createDoorHost(loadDoorConfig(big.configFile), { fetch: stub });
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const res = await fetch(`${d.url}/catalogue/huge`);
      expect(res.status).toBe(502);
      expect(await res.json()).toMatchObject({ error: expect.stringContaining("Do not retry") });
      expect(pulled).toBeLessThan(40);
      const bundle = JSON.parse(readFileSync(join(big.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")) as ReceiptBundle;
      expect(decode(bundle).predicate.execution).toMatchObject({ status: "executed", result: { status: 200, bodyOversized: true, bodyBytes: 33 * 1024 * 1024 } });
      expect(decode(bundle).predicate.execution).not.toHaveProperty("result.bodyDigest");
      expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(big.doorPub)], principalKeys: [loadPublicKey(big.principalPub)], logFile: big.logFile }).checks.filter((c) => !c.ok)).toEqual([]);
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("when the receipt cannot be written after the origin acted, the client is told that, with the receipt id, not that nothing was relayed", async () => {
    const stuck = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-stuck-")), origin.url);
    const h = await createDoorHost(loadDoorConfig(stuck.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    const errors: string[] = [];
    const stderr = console.error;
    console.error = (m: string) => { errors.push(m); };
    chmodSync(stuck.receiptsDir, 0o500);
    try {
      const res = await fetch(`${d.url}/catalogue/x`);
      expect(res.status).toBe(500);
      expect(await res.json()).toMatchObject({ error: "the door could not record this request", outcome: expect.stringContaining("the origin acted on the request"), receipt: res.headers.get(RECEIPT_HEADER) });
      expect(origin.seen.at(-1)?.path).toBe("/catalogue/x");
      expect(errors.some((m) => m.includes("was not written"))).toBe(true);
    } finally {
      chmodSync(stuck.receiptsDir, 0o700);
      console.error = stderr;
      await d.close();
      await h.close();
    }
  });

  // A query can carry an API key and a form body a password. A config that sets no rule still keeps them out of the
  // receipt file and the log, and the receipt still verifies.
  it("without a capture rule the receipt withholds the query and the body, keeps the method, path, headers, and size in clear, and verifies", async () => {
    const secret = `sk_live_${Date.now()}`;
    const plain = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-default-capture-")), origin.url, { capture: undefined });
    const h = await createDoorHost(loadDoorConfig(plain.configFile));
    const d = await serveDoor(h, { port: 0, log: () => {} });
    try {
      const read = await fetch(`${d.url}/catalogue/shoes?api_key=${secret}`);
      expect(read.status).toBe(200);
      const login = await fetch(`${d.url}/api/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "a@b.c", password: secret }) });
      expect(login.status).toBe(403);
      for (const res of [read, login]) {
        const bundle = bundleAt(plain.receiptsDir, res);
        const args = decode(bundle).predicate.request.args as Record<string, unknown>;
        expect(args).toMatchObject({ method: expect.any(String), path: expect.any(String), headers: expect.any(Object), bodyBytes: expect.any(Number) });
        // the withheld fields leave one salted commitment, `$rest`, in their place
        expect(args.query).toBeUndefined();
        expect(args.body).toBeUndefined();
        expect(isCommitment(args.$rest)).toBe(true);
        expect(JSON.stringify(bundle)).not.toContain(secret);
        expect(Buffer.from(bundle.envelope.payload, "base64").toString()).not.toContain(secret);
        expect(verifyBundle(bundle, { issuerKeys: [loadPublicKey(plain.doorPub)], principalKeys: [loadPublicKey(plain.principalPub)], logFile: plain.logFile }).checks.filter((c) => !c.ok)).toEqual([]);
      }
      expect(readFileSync(plain.logFile, "utf8")).not.toContain(secret);
    } finally {
      await d.close();
      await h.close();
    }
  });

  it("the well-known endpoint names the key and the policy, and counts the receipts not yet in the log", async () => {
    const res = await fetch(`${door.url}/.well-known/agent-custody-door`);
    expect(await res.json()).toMatchObject({ keyid: host.keyid, policyDigest: host.policyDigest(), pendingReceipts: host.pendingReceipts(), refusedReceipts: 0 });
  });
});

// Web Bot Auth. The published vectors come from RFC 9421 (appendix B.1.4, the Ed25519 test key; B.2.6, a request signed
// with it) and draft-meunier-web-bot-auth-architecture-05 (appendix A.2.1 and A.2.3, signed with the same key). The
// draft's A.2.2 (Signature-Agent as a dictionary) prints a signature that does not verify against its own printed base,
// so that layout is signed here with the RFC's published private key. Every directory is built in the test and served by
// a stubbed fetch: nothing here reaches the network.
describe("web bot auth", () => {
  const RFC_X = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
  const RFC_D = "n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU";
  const RFC_KEYID = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";
  const rfcPublic = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: RFC_X }, format: "jwk" });
  const rfcPrivate = createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x: RFC_X, d: RFC_D }, format: "jwk" });
  const AGENT = "https://crawler.example";
  const AUTHORITY = "shop.example";

  const signed = (target: string, authority: string, headers: Record<string, string>): SignedRequest => ({ method: "GET", target, authority, header: (n) => (Object.hasOwn(headers, n) ? [headers[n]!] : undefined) });
  const directory = (...xs: string[]) => ({ keys: xs.map((x) => ({ kty: "OKP", crv: "Ed25519", x })) });
  /** a fetch that serves directories by origin, counts what it was asked for, and hands anything else to the real fetch (the local origin) */
  const directories = (served: Record<string, () => Response>) => {
    const asked: string[] = [];
    const f = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      const origin = new URL(url).origin;
      if (url.startsWith("https://")) {
        asked.push(url);
        expect(init?.redirect).toBe("manual");
        expect(init?.signal).toBeInstanceOf(AbortSignal);
        const serve = served[origin];
        if (!serve || new URL(url).pathname !== DIRECTORY_PATH) throw new TypeError("fetch failed");
        return serve();
      }
      return fetch(input, init);
    }) as typeof fetch;
    return { f, asked };
  };
  const jwks = (body: unknown, type = DIRECTORY_MEDIA_TYPE) => () => new Response(JSON.stringify(body), { headers: { "content-type": type } });
  const options = (over: Partial<WebBotAuthOptions> = {}): WebBotAuthOptions => ({ agents: [AGENT], authorities: [AUTHORITY], requireNonce: true, maxAgeSeconds: 300, clockSkewSeconds: 60, timeoutMs: 1000, maxDirectoryBytes: 64 * 1024, cacheSeconds: 300, maxNonces: 1000, ...over });

  /** Signs a request the way a Web Bot Auth agent does: `@authority` and the Signature-Agent member, created now, a fresh nonce. */
  let nonceCounter = 0;
  const signHeaders = (key: KeyObject, keyid: string, o: { authority?: string; agent?: string; created?: number; expires?: number; nonce?: string | null; components?: string; extra?: Record<string, string>; target?: string } = {}) => {
    const created = o.created ?? Math.floor(Date.now() / 1000);
    const expires = o.expires ?? created + 60;
    const nonce = o.nonce === null ? "" : `;nonce="${o.nonce ?? `n${process.pid}-${++nonceCounter}-${Math.random()}`}"`;
    const headers: Record<string, string> = { "signature-agent": `agent1="${o.agent ?? AGENT}"`, ...(o.extra ?? {}) };
    const input = `sig1=(${o.components ?? '"@authority" "signature-agent";key="agent1"'});created=${created};keyid="${keyid}";alg="ed25519";expires=${expires}${nonce};tag="web-bot-auth"`;
    headers["signature-input"] = input;
    const base = signatureBase(signed(o.target ?? "/", o.authority ?? AUTHORITY, headers), parseDictionary(input).get("sig1") as SfInnerList);
    headers.signature = `sig1=:${edSign(null, Buffer.from(base), key).toString("base64")}:`;
    return headers;
  };
  const freshKey = () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const x = publicKey.export({ format: "jwk" }).x!;
    return { privateKey, x, keyid: jwkThumbprint(x) };
  };

  it("builds the RFC 9421 B.2.6 signature base, and the RFC's published Ed25519 signature verifies over it", () => {
    const input = parseDictionary('sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"').get("sig-b26") as SfInnerList;
    const headers: Record<string, string> = { date: "Tue, 20 Apr 2021 02:07:55 GMT", "content-type": "application/json", "content-length": "18" };
    const base = signatureBase({ ...signed("/foo?param=Value&Pet=dog", "example.com", headers), method: "POST" }, input);
    expect(base).toBe('"date": Tue, 20 Apr 2021 02:07:55 GMT\n"@method": POST\n"@path": /foo\n"@authority": example.com\n"content-type": application/json\n"content-length": 18\n"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"');
    expect(edVerify(null, Buffer.from(base), rfcPublic, Buffer.from("wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==", "base64"))).toBe(true);
    // the draft's keyid is the RFC 7638 thumbprint of that key
    expect(jwkThumbprint(RFC_X)).toBe(RFC_KEYID);
  });

  it("verifies the draft's A.2.1 signature over @authority alone, and refuses it at the door, which needs a Signature-Agent to find the key", async () => {
    const headers = {
      "signature-input": `sig1=("@authority");created=1735689600;keyid="${RFC_KEYID}";alg="ed25519";expires=4889289600;nonce="g0iqFa9e1ffijlyOScDkXpfSmTbYpRNSGPJrQ1It20ahwgzB3jOUcdgLgFxUg7RMtW4V8IILaKKtA+YuSyIgJQ==";tag="web-bot-auth"`,
      signature: "sig1=:FFASViSdcgsyaqqYiCnkHreeZzbNKcTzDvZC5uVlP/dn9IbWj8j0o4wKFTH3rBnUiSUBduwm1Gp5VlIPCp01Ag==:",
    };
    const req = signed("/", "example.com", headers);
    const base = signatureBase(req, parseDictionary(headers["signature-input"]).get("sig1") as SfInnerList);
    expect(edVerify(null, Buffer.from(base), rfcPublic, Buffer.from("FFASViSdcgsyaqqYiCnkHreeZzbNKcTzDvZC5uVlP/dn9IbWj8j0o4wKFTH3rBnUiSUBduwm1Gp5VlIPCp01Ag==", "base64"))).toBe(true);
    const v = createWebBotAuthVerifier(options({ authorities: ["example.com"] }), directories({}).f, () => 1735689660_000);
    expect(await v.verify(req)).toMatchObject({ outcome: "invalid", error: "no Signature-Agent field names the signer's directory" });
  });

  it("verifies the draft's A.2.3 request against a directory that publishes the RFC key, once: the same nonce again is a replay", async () => {
    const SA = "https://signature-agent.test";
    const headers = {
      "signature-agent": `"${SA}"`,
      "signature-input": `sig2=("@authority" "signature-agent");created=1735689600;keyid="${RFC_KEYID}";alg="ed25519";expires=1735693200;nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth"`,
      signature: "sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:",
    };
    const { f, asked } = directories({ [SA]: jwks(directory(RFC_X)) });
    const v = createWebBotAuthVerifier(options({ agents: [SA], authorities: ["example.com"] }), f, () => 1735689660_000);
    const req = signed("/", "example.com", headers);
    expect(await v.verify(req)).toEqual({ outcome: "verified", agent: SA, keyid: RFC_KEYID, label: "sig2", nonce: true, covered: ["@authority", "signature-agent"] });
    expect(asked).toEqual([`${SA}${DIRECTORY_PATH}`]);
    expect(await v.verify(req)).toMatchObject({ outcome: "invalid", error: "sig2 repeats a nonce already used" });
    // the published request, an hour after it expired
    const late = createWebBotAuthVerifier(options({ agents: [SA], authorities: ["example.com"] }), f, () => 1735693200_000 + 61_000);
    expect(await late.verify(req)).toMatchObject({ outcome: "invalid", error: expect.stringContaining("expired") });
    // and the A.2.2 layout, Signature-Agent as a dictionary member, signed with the RFC's private key
    const dict = signHeaders(rfcPrivate, RFC_KEYID, { agent: SA, authority: "example.com", created: 1735689600, expires: 4889289600 });
    expect(await v.verify(signed("/", "example.com", dict))).toMatchObject({ outcome: "verified", agent: SA, keyid: RFC_KEYID });
  });

  it("refuses, through a nonce store two doors share, a signature replayed to the other door, and is unavailable when the store cannot answer", async () => {
    // two door processes (or Worker isolates) behind one site: each one's memory alone would accept the other's nonce once
    const k = freshKey();
    const { f } = directories({ [AGENT]: jwks(directory(k.x)) });
    const shared = createMemoryNonceStore(1000);
    const claims: string[] = [];
    const store: NonceStore = { claim: (key, until) => { claims.push(key); return shared.claim(key, until); } };
    const first = createWebBotAuthVerifier(options(), f, undefined, store);
    const second = createWebBotAuthVerifier(options(), f, undefined, store);
    const headers = signHeaders(k.privateKey, k.keyid, { nonce: "once" });
    expect((await first.verify(signed("/", AUTHORITY, headers))).outcome).toBe("verified");
    expect(await second.verify(signed("/", AUTHORITY, headers))).toMatchObject({ outcome: "invalid", error: "sig1 repeats a nonce already used" });
    expect(claims).toEqual([`${AGENT} ${k.keyid} once`, `${AGENT} ${k.keyid} once`]);
    // a forged signature with a fresh nonce claims nothing, so it cannot spend the nonce of the request it copies
    await second.verify(signed("/", AUTHORITY, signHeaders(freshKey().privateKey, k.keyid, { nonce: "spent?" })));
    expect(claims).toHaveLength(2);
    expect(first.nonces()).toBeUndefined();

    const down = createWebBotAuthVerifier(options(), f, undefined, { claim: async () => { throw new Error("connection reset"); } });
    expect(await down.verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid)))).toMatchObject({ outcome: "unavailable", error: "the door could not reach its nonce store, so it cannot refuse a replay: connection reset", agent: AGENT, keyid: k.keyid });
    const full = createWebBotAuthVerifier(options(), f, undefined, { claim: () => "full" });
    expect(await full.verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid)))).toMatchObject({ outcome: "unavailable", error: "the door's nonce store is full and cannot record another" });
  });

  it("holds one signer to its share of the nonce store whatever its nonces hold, and refuses a nonce that is not 1 to 256 base64 characters", async () => {
    const k = freshKey();
    const { f } = directories({ [AGENT]: jwks(directory(k.x)) });
    // 200 nonces in all, so two for one signer
    const v = createWebBotAuthVerifier(options({ maxNonces: 200 }), f);
    for (const nonce of ["bucket1 n", "bucket2 n", " ", "a b c", "semi;colon", "quote'", "x".repeat(257)]) {
      expect(await v.verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid, { nonce }))), nonce.slice(0, 12)).toMatchObject({ outcome: "invalid", error: expect.stringContaining("nonce") });
    }
    expect(v.nonces()).toBe(0);
    for (const nonce of ["e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI+vowzk=", "0f3c2a1e-7a1e-4c1b-9be7-9210210a7aa1"]) expect((await v.verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid, { nonce })))).outcome).toBe("verified");
    expect(await v.verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid, { nonce: "x".repeat(256) })))).toMatchObject({ outcome: "unavailable" });
    expect(v.nonces()).toBe(2);
  });

  it("holds one agent to its share of the nonce store whatever number of keys it signs with, and uses no directory of more than 32 keys", async () => {
    const keys = [freshKey(), freshKey(), freshKey()];
    // 200 nonces in all, so two for one agent
    const v = createWebBotAuthVerifier(options({ maxNonces: 200 }), directories({ [AGENT]: jwks(directory(...keys.map((k) => k.x))) }).f);
    const outcomes: string[] = [];
    for (const k of keys) outcomes.push((await v.verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid)))).outcome);
    expect(outcomes).toEqual(["verified", "verified", "unavailable"]);
    expect(v.nonces()).toBe(2);
    const k = freshKey();
    const dir = (others: number) => directories({ [AGENT]: jwks(directory(...Array.from({ length: others }, () => freshKey().x), k.x)) }).f;
    expect((await createWebBotAuthVerifier(options(), dir(31)).verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid)))).outcome).toBe("verified");
    expect(await createWebBotAuthVerifier(options(), dir(32)).verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid)))).toMatchObject({ outcome: "invalid", error: expect.stringContaining("more than 32 keys") });
  });

  it("the Worker's Durable Object keeps a nonce through an alarm that runs before its hold time is over", async () => {
    const stored = new Map<string, unknown>();
    let alarmAt: number | undefined;
    const state: DurableObjectStateLike = {
      storage: { get: async (key) => stored.get(key), put: async (key, v) => void stored.set(key, v), setAlarm: async (at) => void (alarmAt = at), deleteAll: async () => stored.clear() },
      blockConcurrencyWhile: (run) => run(),
    };
    const object = new DoorNonce(state);
    const claim = async (until: number) => ((await (await object.fetch(new Request("https://door-nonce/claim", { method: "POST", body: JSON.stringify({ until }) }))).json()) as { claim: string }).claim;
    const until = Date.now() + 60_000;
    expect(await claim(until)).toBe("claimed");
    alarmAt = undefined;
    await object.alarm();
    expect(await claim(until)).toBe("replayed");
    // the object asks for the alarm again, at the time the nonce is free
    expect(alarmAt).toBeGreaterThanOrEqual(until);
    stored.set("until", Date.now() - 1);
    await object.alarm();
    expect(stored.size).toBe(0);
    expect(await claim(until)).toBe("claimed");
  });

  it("keeps a replay out through the Worker's Durable Object when the object's clock runs ahead of the isolate's", async () => {
    // The isolate decides with its clock; the object forgets with its own. An object 5 s ahead must not forget a nonce
    // in the last seconds the isolate still accepts its signature, or the replay is a passport at every isolate.
    const k = freshKey();
    const { f } = directories({ [AGENT]: jwks(directory(k.x)) });
    const created = 1_900_000_000;
    let isolateMs = created * 1000 + 1000;
    const objectAheadMs = 5000;
    const objects = new Map<string, { nonce: DoorNonce; alarm?: number }>();
    const ns: DurableObjectNamespaceLike = {
      idFromName: (name) => name,
      get: (id: unknown) => ({
        async fetch(url: string, init: RequestInit) {
          let o = objects.get(id as string);
          if (!o) {
            const stored = new Map<string, unknown>();
            const slot: { nonce?: DoorNonce; alarm?: number } = {};
            const state: DurableObjectStateLike = {
              storage: { get: async (key) => stored.get(key), put: async (key, v) => void stored.set(key, v), setAlarm: async (at) => void (slot.alarm = at), deleteAll: async () => stored.clear() },
              blockConcurrencyWhile: (run) => run(),
            };
            slot.nonce = new DoorNonce(state);
            o = slot as { nonce: DoorNonce; alarm?: number };
            objects.set(id as string, o);
          }
          // the alarm fires by the object's clock
          if (o.alarm !== undefined && o.alarm <= Date.now()) {
            o.alarm = undefined;
            await o.nonce.alarm();
          }
          return o.nonce.fetch(new Request(url, init));
        },
      }),
    };
    const objectClock = vi.spyOn(Date, "now").mockImplementation(() => isolateMs + objectAheadMs);
    try {
      const v = createWebBotAuthVerifier(options(), f, () => isolateMs, durableNonceStore(ns));
      const req = signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid, { created, expires: created + 60 }));
      expect((await v.verify(req)).outcome).toBe("verified");
      // one second before the isolate's deadline (expires + clockSkewSeconds): the object is already 4 s past it
      isolateMs = (created + 60 + 60 - 1) * 1000;
      expect(await v.verify(req)).toMatchObject({ outcome: "invalid", error: "sig1 repeats a nonce already used" });
      isolateMs = (created + 60 + 60 + 2) * 1000;
      expect(await v.verify(req)).toMatchObject({ outcome: "invalid", error: expect.stringContaining("expired") });
    } finally {
      objectClock.mockRestore();
    }
  });

  it("refuses a signature with no nonce when one is required, and without the requirement bounds its replay by maxAgeSeconds", async () => {
    const k = freshKey();
    const { f } = directories({ [AGENT]: jwks(directory(k.x)) });
    const t = 1_800_000_000;
    let now = t * 1000;
    const headers = signHeaders(k.privateKey, k.keyid, { nonce: null, created: t, expires: t + 3600 });
    const strict = createWebBotAuthVerifier(options(), f, () => now);
    expect(await strict.verify(signed("/", AUTHORITY, headers))).toMatchObject({ outcome: "invalid", error: "sig1 has no nonce, and this door requires one" });
    const loose = createWebBotAuthVerifier(options({ requireNonce: false, maxAgeSeconds: 30, clockSkewSeconds: 5 }), f, () => now);
    expect((await loose.verify(signed("/", AUTHORITY, headers))).outcome).toBe("verified");
    expect((await loose.verify(signed("/", AUTHORITY, headers))).outcome).toBe("verified");
    now = (t + 36) * 1000;
    expect(await loose.verify(signed("/", AUTHORITY, headers))).toMatchObject({ outcome: "invalid", error: expect.stringContaining("more than the 30 s") });
    const future = signHeaders(k.privateKey, k.keyid, { created: t + 600, expires: t + 900 });
    expect(await strict.verify(signed("/", AUTHORITY, future))).toMatchObject({ outcome: "invalid", error: expect.stringContaining("in the future") });
  });

  it("fetches only configured agents' directories, over https, from their own origin, within the size cap, as the right media type, and keeps them", async () => {
    const k = freshKey();
    let calls = 0;
    const { f, asked } = directories({
      [AGENT]: () => { calls += 1; return jwks(directory(k.x))(); },
      "https://hop.example": () => new Response(null, { status: 302, headers: { location: `${AGENT}${DIRECTORY_PATH}` } }),
      "https://big.example": jwks({ keys: [{ kty: "OKP", crv: "Ed25519", x: k.x, pad: "x".repeat(70_000) }] }),
      "https://plain.example": jwks(directory(k.x), "application/json"),
      "https://down.example": () => new Response("no", { status: 503 }),
    });
    const v = createWebBotAuthVerifier(options({ agents: [AGENT, "https://hop.example", "https://big.example", "https://plain.example", "https://down.example", "https://gone.example"] }), f);
    const check = (o: Parameters<typeof signHeaders>[2]) => v.verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid, o)));
    expect((await check({})).outcome).toBe("verified");
    expect((await check({})).outcome).toBe("verified");
    expect(calls).toBe(1);
    expect(await check({ agent: "https://hop.example" })).toMatchObject({ outcome: "invalid", error: expect.stringContaining("a directory is served from the signature agent's own origin") });
    expect(await check({ agent: "https://big.example" })).toMatchObject({ outcome: "invalid", error: expect.stringContaining("larger than 65536 bytes") });
    expect(await check({ agent: "https://plain.example" })).toMatchObject({ outcome: "invalid", error: expect.stringContaining("not application/http-message-signatures-directory+json") });
    expect(await check({ agent: "https://down.example" })).toMatchObject({ outcome: "unavailable", error: expect.stringContaining("answered 503") });
    expect(await check({ agent: "https://gone.example" })).toMatchObject({ outcome: "unavailable", error: expect.stringContaining("could not be fetched") });
    const before = asked.length;
    // not configured, not https, not an origin, inline: refused without a fetch
    expect(await check({ agent: "https://stranger.example" })).toMatchObject({ outcome: "invalid", error: "https://stranger.example is not a signature agent this door is configured to check" });
    expect(await check({ agent: "http://crawler.example" })).toMatchObject({ outcome: "invalid", error: expect.stringContaining("is not https") });
    expect(await check({ agent: "https://crawler.example/keys.json" })).toMatchObject({ outcome: "invalid", error: expect.stringContaining("not an origin or its directory") });
    expect(await check({ agent: `data:${DIRECTORY_MEDIA_TYPE};base64,${Buffer.from(JSON.stringify(directory(k.x))).toString("base64")}` })).toMatchObject({ outcome: "invalid", error: expect.stringContaining("is not https") });
    expect(asked.length).toBe(before);
    // a directory URL at the agent's own origin is the agent
    expect((await check({ agent: `${AGENT}${DIRECTORY_PATH}` })).outcome).toBe("verified");
  });

  it("refuses a key the directory does not publish, a signature that does not cover the Signature-Agent, an algorithm other than ed25519, and a component it does not check", async () => {
    const k = freshKey();
    const other = freshKey();
    const { f } = directories({ [AGENT]: jwks(directory(k.x)) });
    const v = createWebBotAuthVerifier(options(), f);
    expect(await v.verify(signed("/", AUTHORITY, signHeaders(other.privateKey, other.keyid)))).toMatchObject({ outcome: "invalid", error: `keyid ${other.keyid} is not an Ed25519 key in ${AGENT}'s directory` });
    // a signature by another key under the published keyid
    expect(await v.verify(signed("/", AUTHORITY, signHeaders(other.privateKey, k.keyid)))).toMatchObject({ outcome: "invalid", error: expect.stringContaining("does not verify") });
    expect(await v.verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid, { components: '"@authority"' })))).toMatchObject({ outcome: "invalid", error: "sig1 does not cover signature-agent" });
    expect(await v.verify(signed("/", AUTHORITY, signHeaders(k.privateKey, k.keyid, { components: '"signature-agent";key="agent1"' })))).toMatchObject({ outcome: "invalid", error: "sig1 does not cover @authority" });
    const rsa = signHeaders(k.privateKey, k.keyid);
    rsa["signature-input"] = rsa["signature-input"]!.replace('alg="ed25519"', 'alg="rsa-pss-sha512"');
    expect(await v.verify(signed("/", AUTHORITY, rsa))).toMatchObject({ outcome: "invalid", error: expect.stringContaining("ed25519 only") });
    const targetUri = signHeaders(k.privateKey, k.keyid);
    targetUri["signature-input"] = targetUri["signature-input"]!.replace('key="agent1")', 'key="agent1" "@target-uri")');
    expect(await v.verify(signed("/", AUTHORITY, targetUri))).toMatchObject({ outcome: "invalid", error: expect.stringContaining("@target-uri is not one this door checks") });
    // a signature over the method and path checks them
    const covered = signHeaders(k.privateKey, k.keyid, { components: '"@authority" "signature-agent";key="agent1" "@method" "@path"', target: "/api/orders" });
    expect((await v.verify(signed("/api/orders", AUTHORITY, covered))).outcome).toBe("verified");
    const moved = signHeaders(k.privateKey, k.keyid, { components: '"@authority" "signature-agent";key="agent1" "@method" "@path"', target: "/api/orders" });
    expect(await v.verify(signed("/api/refunds", AUTHORITY, moved))).toMatchObject({ outcome: "invalid", error: expect.stringContaining("does not verify") });
  });

  describe("at the door", () => {
    let wfx: DoorFixture;
    let whost: DoorHost;
    let wdoor: RunningDoor;
    let dirs: ReturnType<typeof directories>;
    const key = freshKey();
    const hopKey = freshKey();
    const port = () => Number(new URL(wdoor.url).port);
    /** node:http, because fetch will not send a Host of the test's choosing */
    const send = (path: string, headers: Record<string, string>) => new Promise<{ status: number; arrival: Arrival; p: ReceiptStatement["predicate"]; bundle: ReceiptBundle }>((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port: port(), path, method: "GET", headers: { host: AUTHORITY, ...headers } }, (res) => {
        res.resume();
        res.on("end", () => {
          const bundle = JSON.parse(readFileSync(join(wfx.receiptsDir, `${res.headers[RECEIPT_HEADER]}.json`), "utf8")) as ReceiptBundle;
          const p = decode(bundle).predicate;
          resolve({ status: res.statusCode!, arrival: p.facts[ARRIVAL_FACT]!.value as Arrival, p, bundle });
        });
      });
      req.on("error", reject);
      req.end();
    });
    const verifiedHere = (bundle: ReceiptBundle) => verifyBundle(bundle, { issuerKeys: [loadPublicKey(wfx.doorPub)], principalKeys: [loadPublicKey(wfx.principalPub)], logFile: wfx.logFile });
    const grantFor2 = (agent: string) => grantHeader(createDelegation(wfx.principalKey, { version: "0.1", principal: "shop-owner", agent, scopes: ["api"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: new Date(Date.now() + 600_000).toISOString() }));

    beforeAll(async () => {
      wfx = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-wba-")), origin.url, { webBotAuth: { agents: [AGENT, "https://hop.example"], authorities: [AUTHORITY] } });
      dirs = directories({ [AGENT]: jwks(directory(key.x)), "https://hop.example": () => new Response(null, { status: 307, headers: { location: `${AGENT}${DIRECTORY_PATH}` } }) });
      whost = await createDoorHost(loadDoorConfig(wfx.configFile), { fetch: dirs.f });
      wdoor = await serveDoor(whost, { port: 0, log: () => {} });
    }, 60_000);
    afterAll(async () => {
      await wdoor?.close();
      await whost?.close();
    });

    it("a request signed per Web Bot Auth against its agent's directory is verified as that agent, observed, and its receipt verifies", async () => {
      const r = await send("/api/orders", signHeaders(key.privateKey, key.keyid));
      expect(r.status).toBe(200);
      expect(r.arrival).toMatchObject({ class: "verified", subject: AGENT, grant: "absent", signature: "verified", signatureAgent: AGENT, signatureKeyid: key.keyid, rate: { by: "agent" } });
      expect(r.arrival.signatureError).toBeUndefined();
      expect(r.p.agent).toEqual({ id: AGENT, provenance: "observed" });
      expect(r.p.principal).toEqual({ id: null, provenance: "claimed" });
      expect(r.p.delegation).toBeUndefined();
      const v = verifiedHere(r.bundle);
      expect(v.checks.filter((c) => !c.ok)).toEqual([]);
      expect(v.checks.map((c) => c.name)).toContain("principal is claimed, not attested");
      // the signature travels on to the origin, as the draft asks of a proxy
      expect(origin.seen.at(-1)!.headers["signature-input"]).toContain('tag="web-bot-auth"');
    });

    it("a bad signature, an expired one, a wrong @authority, a key missing from the directory, and a directory on another origin are claimed and refused", async () => {
      const tampered = signHeaders(key.privateKey, key.keyid);
      tampered.signature = tampered.signature!.replace(/:(.)/, (_m, c: string) => `:${c === "A" ? "B" : "A"}`);
      const old = Math.floor(Date.now() / 1000) - 3600;
      const cases: [string, Record<string, string>, Record<string, string>, RegExp][] = [
        ["bad signature", tampered, {}, /does not verify/],
        ["expired", signHeaders(key.privateKey, key.keyid, { created: old, expires: old + 60 }), {}, /expired/],
        ["wrong @authority", signHeaders(key.privateKey, key.keyid, { authority: "other.example" }), { host: "other.example" }, /@authority other\.example is not an authority this door serves/],
        ["key missing", signHeaders(hopKey.privateKey, hopKey.keyid), {}, /is not an Ed25519 key in https:\/\/crawler\.example's directory/],
        ["another origin", signHeaders(key.privateKey, key.keyid, { agent: "https://hop.example" }), {}, /redirected to https:\/\/crawler\.example/],
      ];
      for (const [name, headers, extra, error] of cases) {
        const r = await send("/api/orders", { ...headers, ...extra });
        expect({ name, status: r.status }).toEqual({ name, status: 403 });
        expect(r.arrival).toMatchObject({ class: "claimed", subject: "unknown", signature: "invalid", rate: { by: "remote" } });
        expect(r.arrival.signatureError).toMatch(error);
        expect(r.p.agent).toEqual({ id: "unknown", provenance: "claimed" });
        expect(verifiedHere(r.bundle).ok).toBe(true);
      }
    });

    it("a grant presented in a request its agent signed is bound to its sender; under another agent's signature it is wrong-sender", async () => {
      const bound = await send("/api/orders", { ...signHeaders(key.privateKey, key.keyid), authorization: `Bearer ${grantFor2(AGENT)}` });
      expect(bound.status).toBe(200);
      expect(bound.arrival).toMatchObject({ class: "verified", subject: AGENT, grant: "verified", signature: "verified", signatureAgent: AGENT });
      expect(bound.p.agent).toEqual({ id: AGENT, provenance: "attested" });
      expect(bound.p.delegation).toBeDefined();
      expect(verifiedHere(bound.bundle).checks.filter((c) => !c.ok)).toEqual([]);
      const stolen = await send("/api/orders", { ...signHeaders(key.privateKey, key.keyid), authorization: `Bearer ${grantFor2("shopping-agent")}` });
      expect(stolen.status).toBe(403);
      expect(stolen.arrival).toMatchObject({ class: "claimed", subject: "shopping-agent", grant: "wrong-sender", signature: "verified", grantError: `the grant names agent "shopping-agent", and the request is signed by ${AGENT}` });
      expect(stolen.p.delegation).toBeUndefined();
      // without a signature the same grant is verified, bearer-grade, as before
      const bearer = await send("/api/orders", { authorization: `Bearer ${grantFor2("shopping-agent")}` });
      expect(bearer.arrival).toMatchObject({ class: "verified", grant: "verified", signature: "absent" });
    });

    const whole = '"@authority" "signature-agent";key="agent1" "content-digest"';
    const keyed = (member: string) => `"@authority" "signature-agent";key="agent1" "content-digest";key="${member}"`;
    const digest = (name: string, text: string) => `${name}=:${createHash(name.replace("-", "")).update(text).digest("base64")}:`;
    /** A signed POST with a Content-Digest field, or the authz check of one, and the arrival that the door recorded. */
    const post = (body: string, field: string, o: { grant?: string; components?: string; to?: { port: number; fx: DoorFixture }; authz?: boolean } = {}) => new Promise<Arrival>((resolve, reject) => {
      const headers = { host: AUTHORITY, "content-type": "application/json", ...signHeaders(key.privateKey, key.keyid, { components: o.components ?? whole, extra: { "content-digest": field } }), ...(o.grant ? { authorization: `Bearer ${o.grant}` } : {}) };
      const check = o.authz ? { path: "/check", method: "GET", headers: { ...headers, "x-original-method": "POST", "x-original-uri": "/api/orders" } } : { path: "/api/orders", method: "POST", headers };
      const req = request({ host: "127.0.0.1", port: o.to?.port ?? port(), ...check }, (res) => {
        res.resume();
        res.on("end", () => resolve(decode(JSON.parse(readFileSync(join((o.to?.fx ?? wfx).receiptsDir, `${res.headers[RECEIPT_HEADER]}.json`), "utf8")) as ReceiptBundle).predicate.facts[ARRIVAL_FACT]!.value as Arrival));
      });
      req.on("error", reject);
      req.end(o.authz ? undefined : body);
    });
    const one = '{"order":1}';
    const two = '{"order":2}';

    it("a signature that covers Content-Digest counts only when that field matches the body the door read", async () => {
      expect(await post(one, digest("sha-256", one))).toMatchObject({ class: "verified", subject: AGENT, signature: "verified" });
      for (const components of [whole, keyed("sha-256")]) {
        const other = await post(two, digest("sha-256", one), { components });
        expect(other, components).toMatchObject({ class: "claimed", signature: "invalid", signatureAgent: AGENT });
        expect(other.signatureError).toMatch(/Content-Digest/);
      }
      // under a grant, the grant is bearer-grade and the signature binds nothing
      expect(await post(two, digest("sha-256", one), { grant: grantFor2(AGENT) })).toMatchObject({ class: "verified", grant: "verified", signature: "invalid" });
      expect(await post(two, digest("sha-256", two), { grant: grantFor2(AGENT) })).toMatchObject({ class: "verified", grant: "verified", signature: "verified" });
    });

    it("every sha-256 and sha-512 member of Content-Digest must match the body, and a signature covers one member only when it is one of those two", async () => {
      expect(await post(one, digest("sha-512", one))).toMatchObject({ class: "verified", signature: "verified" });
      expect(await post(two, digest("sha-512", one))).toMatchObject({ class: "claimed", signature: "invalid" });
      const both = `${digest("sha-256", one)}, ${digest("sha-512", one)}`;
      expect(await post(one, both)).toMatchObject({ signature: "verified" });
      expect(await post(one, both, { components: keyed("sha-512") })).toMatchObject({ signature: "verified" });
      for (const field of [`${digest("sha-256", one)}, ${digest("sha-512", two)}`, `${digest("sha-256", two)}, ${digest("sha-512", one)}`]) {
        for (const components of [whole, keyed("sha-256"), keyed("sha-512")]) expect(await post(one, field, { components }), `${components} ${field}`).toMatchObject({ signature: "invalid" });
      }
      // a member of another algorithm is not checked against the body, so a signature that covers only it says nothing of the body
      for (const body of [one, two]) {
        const other = await post(body, `${digest("md5", one)}, ${digest("sha-256", body)}`, { components: keyed("md5") });
        expect(other, body).toMatchObject({ class: "claimed", signature: "invalid" });
        expect(other.signatureError).toMatch(/sha-256 or sha-512/);
      }
      // the member the signature covers is one the check reads
      const body = Buffer.from(one);
      expect(contentDigestMatches(digest("sha-256", one), body)).toBe(true);
      expect(contentDigestMatches(digest("sha-256", one), body, ["sha-256"])).toBe(true);
      expect(contentDigestMatches(digest("sha-256", one), body, ["sha-512"])).toBe(false);
      expect(contentDigestMatches(digest("md5", one), body)).toBe(false);
    });

    it("a signature that covers Content-Digest does not count when the door did not read the whole body: a body over maxBodyBytes, or an authz check", async () => {
      for (const extra of [{ maxBodyBytes: 64 }, { authz: true, trustProxy: true }]) {
        const fx2 = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-wba-digest-")), origin.url, { webBotAuth: { agents: [AGENT], authorities: [AUTHORITY] }, ...extra });
        const host2 = await createDoorHost(loadDoorConfig(fx2.configFile), { fetch: dirs.f });
        const door2 = await serveDoor(host2, { port: 0, log: () => {} });
        try {
          const big = JSON.stringify({ pad: "x".repeat(200) });
          const to = { port: Number(new URL(door2.url).port), fx: fx2 };
          for (const components of [whole, keyed("sha-256")]) {
            const a = await post(big, digest("sha-256", big), { to, components, authz: "authz" in extra });
            expect(a, JSON.stringify(extra)).toMatchObject({ class: "claimed", signature: "invalid", signatureAgent: AGENT });
            expect(a.signatureError).toMatch(/did not read the body/);
          }
        } finally {
          await door2.close();
          await host2.close();
        }
      }
    });

    it("the same signed request twice: the second is a replay", async () => {
      const headers = signHeaders(key.privateKey, key.keyid);
      expect((await send("/api/orders", headers)).arrival.signature).toBe("verified");
      const again = await send("/api/orders", headers);
      expect(again.status).toBe(403);
      expect(again.arrival).toMatchObject({ class: "claimed", signature: "invalid", signatureError: "sig1 repeats a nonce already used" });
    });

    it("a door without webBotAuth records a signature as unchecked, a claim, and check says which", async () => {
      const r = await call("GET", "/api/orders", { headers: signHeaders(key.privateKey, key.keyid) });
      expect(r.res.status).toBe(403);
      expect(r.arrival).toMatchObject({ class: "claimed", signature: "unchecked" });
      expect(checkDoorConfig(fx.configFile).find((f) => f.check === "web bot auth")?.message).toContain("unchecked");
      expect(checkDoorConfig(wfx.configFile).find((f) => f.check === "web bot auth")).toMatchObject({ level: "ok", message: expect.stringContaining(AGENT) });
      const loose = buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-wba-loose-")), origin.url, { webBotAuth: { agents: [AGENT], authorities: [AUTHORITY], requireNonce: false } });
      expect(checkDoorConfig(loose.configFile).filter((f) => f.check === "web bot auth" && f.level === "warn")).toHaveLength(1);
      expect(() => loadDoorConfig(buildDoorFixture(mkdtempSync(join(tmpdir(), "agent-custody-door-wba-bad-")), origin.url, { webBotAuth: { agents: ["http://crawler.example"], authorities: [AUTHORITY] } }).configFile)).toThrow(/https origin/);
    });
  });
});

// The paths a door takes when something around it fails: each must refuse or stop, never relay on a guess.
describe("failures around the door", () => {
  const fresh = (name: string, extra: Record<string, unknown> = {}) => buildDoorFixture(mkdtempSync(join(tmpdir(), `agent-custody-door-${name}-`)), origin.url, extra);
  const served = async (f: DoorFixture, options: Parameters<typeof createDoorHost>[1] = {}) => {
    const h = await createDoorHost(loadDoorConfig(f.configFile), options);
    const d = await serveDoor(h, { port: 0, log: () => {} });
    return { h, d, close: async () => { await d.close(); await h.close(); } };
  };

  it("a policy engine that throws is a deny: the arrival is refused, the origin never hears of it, and the receipt records the error and verifies", async () => {
    const before = origin.seen.length;
    policyFault.throwNext = true;
    const r = await call("GET", "/catalogue/socks");
    expect(policyFault.throwNext).toBe(false);
    expect(r.res.status).toBe(403);
    expect(origin.seen.length).toBe(before);
    expect(r.p.policy).toMatchObject({ decision: "deny", errors: ["the policy engine failed"] });
    expect(r.p.execution.status).toBe("denied");
    expect(verified(r.bundle).ok).toBe(true);
    // the next arrival is decided by the engine as before
    expect((await call("GET", "/catalogue/socks")).res.status).toBe(200);
  });

  it("a policy that does not parse stops the door at start; one that cannot be read later leaves the policy in force", async () => {
    const bad = fresh("bad-policy");
    writeFileSync(join(bad.dir, "policy.cedar"), "permit(principal, action, resource");
    await expect(createDoorHost(loadDoorConfig(bad.configFile))).rejects.toThrow(/does not parse/);

    const gone = fresh("gone-policy");
    const s = await served(gone);
    const errors: string[] = [];
    const quiet = console.error;
    console.error = (m: string) => { errors.push(String(m)); };
    try {
      const digest = s.h.policyDigest();
      const policyFile = join(gone.dir, "policy.cedar");
      renameSync(policyFile, `${policyFile}.away`);
      const read = await fetch(`${s.d.url}/catalogue/hats`);
      expect(read.status).toBe(200);
      const refund = await fetch(`${s.d.url}/refunds`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ order: "o_g", amount: 100 }) });
      expect(refund.status).toBe(403);
      expect(s.h.policyDigest()).toBe(digest);
      expect(errors.some((e) => e.includes("cannot read") && e.includes(`policy ${digest} stays in force`))).toBe(true);
      renameSync(`${policyFile}.away`, policyFile);
    } finally {
      console.error = quiet;
      await s.close();
    }
  });

  it("a capture config the door cannot honour stops it at start: no key variable, or encrypted capture without a key; with the key it starts", async () => {
    const variable = "DOOR_TEST_CAPTURE_KEY";
    delete process.env[variable];
    const unset = fresh("capture-unset", { captureKeyEnv: variable });
    await expect(createDoorHost(loadDoorConfig(unset.configFile))).rejects.toThrow(`environment variable ${variable} is not set`);
    const keyless = fresh("capture-keyless", { capture: { refund: { args: { mode: "encrypted" } } } });
    await expect(createDoorHost(loadDoorConfig(keyless.configFile))).rejects.toThrow("capture for refund uses mode encrypted, which needs captureKeyEnv");
    process.env[variable] = "11".repeat(32);
    try {
      const keyed = fresh("capture-keyed", { captureKeyEnv: variable, capture: { refund: { args: { mode: "encrypted" } } } });
      const h = await createDoorHost(loadDoorConfig(keyed.configFile));
      await h.close();
    } finally {
      delete process.env[variable];
    }
  });

  it("an origin header from the environment reaches the origin and never the receipt; an unset variable stops the door at start", async () => {
    const variable = "DOOR_TEST_ORIGIN_KEY";
    delete process.env[variable];
    const unset = fresh("origin-env-unset", { origin: { url: origin.url, headerEnv: { "x-shop-key": variable } } });
    await expect(createDoorHost(loadDoorConfig(unset.configFile))).rejects.toThrow(`environment variable ${variable} is not set`);
    process.env[variable] = "shop-secret-value";
    const set = fresh("origin-env-set", { origin: { url: origin.url, headerEnv: { "x-shop-key": variable } } });
    const s = await served(set);
    try {
      const res = await fetch(`${s.d.url}/catalogue/belts`);
      expect(res.status).toBe(200);
      expect(origin.seen.at(-1)!.headers["x-shop-key"]).toBe("shop-secret-value");
      expect(readFileSync(join(set.receiptsDir, `${res.headers.get(RECEIPT_HEADER)}.json`), "utf8")).not.toContain("shop-secret-value");
    } finally {
      delete process.env[variable];
      await s.close();
    }
  });

  it("a source past 64 expired arrivals has its window compacted, and its counts stay exact", () => {
    let t = 0;
    const tracker = createRateTracker(() => t);
    for (let i = 0; i < 100; i++) tracker.hit("remote:busy");
    t = RATE_MINUTE_MS + 1;
    // 100 arrivals have left the minute: the compaction drops them, and the counts are this arrival alone
    expect(tracker.hit("remote:busy")).toEqual({ burst: 1, minute: 1 });
    t += 1;
    expect(tracker.hit("remote:busy")).toEqual({ burst: 2, minute: 2 });
    t += RATE_BURST_MS;
    expect(tracker.hit("remote:busy")).toEqual({ burst: 1, minute: 3 });
  });

  it("a route whose path is `*` takes every path its methods allow", () => {
    const routes = [{ name: "reads", methods: ["GET" as const], path: "*" }, { name: "rest", path: "*" }];
    expect(matchRoute(routes, "other", "GET", "/anything/at/all")).toBe("reads");
    expect(matchRoute(routes, "other", "DELETE", "/anything")).toBe("rest");
  });

  it("an origin answer with no body is relayed and recorded as zero bytes", async () => {
    const empty = await rawOrigin((res) => { res.writeHead(204); res.end(); });
    const f = fresh("empty-body", { origin: { url: empty.url } });
    const s = await served(f);
    try {
      const res = await fetch(`${s.d.url}/catalogue/x`);
      expect(res.status).toBe(204);
      const st = decode(bundleAt(f.receiptsDir, res));
      expect(st.predicate.execution).toMatchObject({ status: "executed", result: { status: 204, bodyBytes: 0, bodyDigest: sha256Hex(Buffer.alloc(0)) } });
    } finally {
      await s.close();
      await empty.close();
    }
  });

  it("an origin on a port fetch refuses to dial was never reached: 502, not the 504 that says the origin may have acted", async () => {
    // 6000 (X11) is on the fetch standard's list of bad ports: the request is refused before a connection is made
    const url = "http://127.0.0.1:6000";
    const f = fresh("bad-port", { origin: { url, timeoutMs: 2000 } });
    const s = await served(f);
    try {
      const res = await fetch(`${s.d.url}/catalogue/x`);
      expect(res.status).toBe(502);
      expect(decode(bundleAt(f.receiptsDir, res)).predicate.execution).toMatchObject({ status: "error", error: expect.stringContaining("could not be reached") });
    } finally {
      await s.close();
    }
  });

  it("a JSON content type with a body that is not JSON is decided without the body: the policy sees no amount and refuses the refund", async () => {
    const res = await fetch(`${door.url}/refunds`, { method: "POST", headers: { authorization: `Bearer ${grantHeader(grantFor("shopping-agent", ["refund"]))}`, "content-type": "application/json" }, body: "{ amount: 100" });
    expect(res.status).toBe(403);
    const st = decode(bundleAt(fx.receiptsDir, res));
    expect((st.predicate.request.args as { body?: unknown }).body).toBeUndefined();
    expect(st.predicate.policy?.decision).toBe("deny");
    expect(verified(bundleAt(fx.receiptsDir, res)).ok).toBe(true);
  });

  it("with autoFlush the door retries its outbox on a timer, and stops when it is closed", async () => {
    let appends = 0;
    const refusing: LogSink = { kind: "file", where: "refusing", append: async () => { appends += 1; throw new Error("the log is down"); } };
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    const f = fresh("autoflush");
    const s = await served(f, { log: refusing, autoFlush: true });
    try {
      const res = await fetch(`${s.d.url}/catalogue/x`);
      expect(res.status).toBe(200);
      expect(s.h.pendingReceipts()).toBe(1);
      const tried = appends;
      vi.advanceTimersByTime(30_000);
      await vi.waitFor(() => expect(appends).toBeGreaterThan(tried));
      expect(s.h.pendingReceipts()).toBe(1);
      await s.close();
      const afterClose = appends;
      vi.advanceTimersByTime(60_000);
      await new Promise((r) => setTimeout(r, 50));
      expect(appends).toBe(afterClose);
    } finally {
      vi.useRealTimers();
    }
  });

  it("a handler that fails before it answers gets a 500 that says the outcome is unknown, and the failure is logged", async () => {
    const logged: string[] = [];
    const failing: DoorHost = { keyid: "k", policyDigest: () => "p", pendingReceipts: () => 0, refusedReceipts: () => 0, flushOutbox: async () => ({ flushed: 0, remaining: 0 }) as never, close: async () => {}, handle: async () => { throw new Error("the disk is gone"); } };
    const d = await serveDoor(failing, { port: 0, log: (m) => logged.push(m) });
    try {
      const res = await fetch(`${d.url}/catalogue/x`);
      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ error: "the door failed before it could answer; whether the origin acted on the request is unknown", receipt: null });
      expect(logged).toEqual(["agent-custody door: the disk is gone"]);
    } finally {
      await d.close();
    }
  });
});
