// The egress witness in front of a locked-down agent. Why each case matters: a direct call to a payment provider must be
// refused and still leave a signed record of the attempt; an agent is named only by a credential the witness checked, so
// a guessed id or a missing credential cannot satisfy a rule about that agent and is never relayed; an allowed tunnel is
// relayed byte for byte and its receipt says where it went and how much, never what; a plain HTTP request never carries
// the agent's proxy secret to the destination; observe mode relays and records the deny; an unreachable destination, the
// in-flight limit, the idle timeout, and a witness that stops each end in a receipt or say plainly why there is none.
// A relayed connection is committed to the log before any byte moves, so the bypass is on record even if the witness dies;
// a log that refuses means nothing is relayed. A permit for a host name never becomes a request to an internal address,
// because a name the agent chose, or a DNS answer someone else chose, would otherwise reach the metadata service. A
// connection still committing or connecting when the witness stops cannot outlive close(). An address the agent writes as
// a literal is never looked up, so the same guard has to see it: the witness's own loopback, the metadata service, and
// the private network are dialled only when the config names the address, in observe mode too, where no policy stands
// in the way.
// One connection, from an agent or from a destination, never ends the process that every other agent's tunnel runs through.
// Every receipt verifies with public keys alone. A Rego policy file decides on the same request as Cedar, an unverified
// agent is not its principal either, and a reload that does not compile leaves the policy in force: a broken edit must
// never open, or silently close, the agent's network.
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createServer, request, type IncomingMessage, type Server } from "node:http";
import { connect, createServer as createTcpServer, type AddressInfo, type LookupFunction } from "node:net";
import { internalAddress, isAddressLiteral, isAddressRange, mayDial, sameAddress } from "../src/addresses.ts";
import type { LogSink } from "../src/log-sink.ts";
import { tmpdir } from "node:os";
import { PassThrough } from "node:stream";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { loadEgressConfig } from "../src/config.ts";
import { loadPublicKey, sha256Hex } from "../src/crypto.ts";
import { RECEIPT_HEADER } from "../src/door.ts";
import { DESTINATION_FACT, checkProxyCredential, createEgressHost, dialGuard, type EgressOptions, destinationName, normalizeHost, parseAuthority, serveEgress, type Destination, type EgressResult } from "../src/egress.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { evaluate, policyDigest } from "../src/policy.ts";
import { compileRego, evaluateRego } from "../src/policy-rego.ts";
import { EGRESS_AGENT, EGRESS_SECRET, buildEgressFixture, connectThrough, proxyAuth, startEcho, type EchoServer, type EgressFixture } from "../scripts/egress-fixture.ts";

const decode = (b: ReceiptBundle) => JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement;
const good = proxyAuth(EGRESS_AGENT, EGRESS_SECRET);

async function waitForReceipt(fx: EgressFixture, id: string): Promise<ReceiptBundle> {
  const file = join(fx.receiptsDir, `${id}.json`);
  for (let i = 0; i < 200 && !existsSync(file); i++) await new Promise((r) => setTimeout(r, 25));
  return JSON.parse(readFileSync(file, "utf8")) as ReceiptBundle;
}
const verified = (fx: EgressFixture, b: ReceiptBundle) => verifyBundle(b, { issuerKeys: [loadPublicKey(fx.witnessPub)], principalKeys: [], logFile: fx.logFile });
const failing = (r: ReturnType<typeof verifyBundle>) => r.checks.filter((c) => !c.ok).map((c) => c.name);

async function start(extra: Record<string, unknown> = {}, policy?: string, options: EgressOptions = {}) {
  const fx = buildEgressFixture(mkdtempSync(join(tmpdir(), "egress-")), extra, policy);
  const host = await createEgressHost(loadEgressConfig(fx.configFile), options);
  const running = await serveEgress(host, { port: 0, log: () => {} });
  const port = Number(new URL(running.url).port);
  return { fx, host, running, port, async stop() { await host.close(); await running.close(); } };
}

describe("parsing what the agent asked for", () => {
  it("reads a CONNECT authority and refuses anything that is not host:port", () => {
    expect(parseAuthority("API.Stripe.com.:443")).toEqual({ host: "api.stripe.com", port: 443 });
    expect(parseAuthority("[::1]:8443")).toEqual({ host: "::1", port: 8443 });
    // an IPv4 address written another way is decided on as the address getaddrinfo would dial, as a plain request's URL is
    expect(parseAuthority("010.0.0.1:443")).toEqual({ host: "8.0.0.1", port: 443 });
    expect(parseAuthority("2130706433:443")).toEqual({ host: "127.0.0.1", port: 443 });
    expect(parseAuthority("0x7f.1:443")).toEqual({ host: "127.0.0.1", port: 443 });
    for (const bad of ["api.stripe.com", "api.stripe.com:0", "api.stripe.com:70000", "a b:443", "[nothost]:443", "user@host:443", "host:443/path", ":443", "a..b:443", "a%2eb:443", "example.123:443", "1.2.3.256:443"]) expect(parseAuthority(bad), bad).toBeNull();
    expect(destinationName("::1", 443)).toBe("[::1]:443");
    expect(normalizeHost("Example.COM")).toBe("example.com");
    expect(normalizeHost("2130706433")).toBeNull();
  });

  it("classes loopback, private, shared, link-local, and metadata addresses as internal, in IPv4, IPv6, mapped, NAT64, and 6to4 form", () => {
    for (const a of ["127.0.0.1", "10.1.2.3", "172.31.255.255", "192.168.0.1", "169.254.169.254", "192.0.0.192", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "::", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "not-an-address"]) expect(internalAddress(a), a).toBe(true);
    for (const a of ["1.1.1.1", "104.16.1.1", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:1.1.1.1"]) expect(internalAddress(a), a).toBe(false);
    // a DNS64 answer can wrap an internal IPv4 address in the NAT64 prefix
    for (const a of ["64:ff9b::a9fe:a9fe", "64:ff9b::169.254.169.254", "64:ff9b::7f00:1", "64:ff9b:1::1"]) expect(internalAddress(a), a).toBe(true);
    expect(internalAddress("64:ff9b::808:808")).toBe(false);
    // every IPv6 form that carries an IPv4 address is as internal as that address, and a prefix that is not routable is internal whatever it carries
    for (const a of ["::127.0.0.1", "::7f00:1", "::8.8.8.8", "::ffff:0:127.0.0.1", "::ffff:0:8.8.8.8", "2002:7f00:0001::", "2002:a9fe:a9fe::1", "2002:0a00:0001::1", "2001:0:7f00:1::1", "2001::1", "2001:db8::1", "3fff::1", "fec0::1", "feff::1", "100::1", "ff02::1", "fc00::1", "[::127.0.0.1]", "fe80::1%eth0"]) expect(internalAddress(a), a).toBe(true);
    for (const a of ["2002:0808:0808::1", "2001:4860:4860::8888", "2001:200::1", "100:0:0:1::1", "2a00:1450::1", "64:ff9b::1.1.1.1"]) expect(internalAddress(a), a).toBe(false);
    // segment routing identifiers and the old 6bone block are not routed
    for (const a of ["5f00::1", "3ffe::1"]) expect(internalAddress(a), a).toBe(true);
    for (const a of ["5f01::1", "3ffd::1", "[2606:4700::1111]"]) expect(internalAddress(a), a).toBe(false);
    // brackets go around a whole IPv6 address, as one pair; any other use is not an address
    for (const a of ["[1.1.1.1]", "[2606:4700::1111", "2606:4700::1111]", "[[2606:4700::1111]]", "1.1.1.1%eth0"]) {
      expect(internalAddress(a), a).toBe(true);
      expect(isAddressLiteral(a), a).toBe(false);
    }
    expect(sameAddress("[::1]", "::1")).toBe(true);
    expect(sameAddress("::1", "0:0:0:0:0:0:0:1")).toBe(true);
    expect(sameAddress("10.0.0.1", "::ffff:10.0.0.1")).toBe(true);
    expect(sameAddress("8.8.8.8", "169.254.169.254")).toBe(false);
    // leading zeros are not an address, in all three verifiers: Python's ipaddress refuses them too
    expect(isAddressLiteral("010.0.0.1")).toBe(false);
    expect(internalAddress("010.0.0.1")).toBe(true);
  });

  it("one decision says whether an address is dialled: a public one is, an internal one only when it is named, by itself or by a range", () => {
    for (const a of ["1.1.1.1", "2606:4700::1111"]) expect(mayDial(a), a).toBe(true);
    for (const a of ["127.0.0.1", "169.254.169.254", "10.20.0.5", "::1", "fd00::1", "not an address"]) expect(mayDial(a), a).toBe(false);
    const named = ["10.20.0.5", "192.168.7.0/24", "fd00:1::/32"];
    for (const a of ["10.20.0.5", "::ffff:10.20.0.5", "192.168.7.200", "fd00:1::9"]) expect(mayDial(a, named), a).toBe(true);
    // the next address, the next range, the metadata address, and a NAT64 or a 6to4 address that carries a named IPv4 address
    for (const a of ["10.20.0.6", "192.168.8.1", "fd00:2::9", "169.254.169.254", "127.0.0.1", "64:ff9b::a14:5", "2002:a14:5::1"]) expect(mayDial(a, named), a).toBe(false);
    // an entry that does not read names nothing, so a typing mistake cannot open a range
    expect(mayDial("10.20.0.5", ["10.20.0.5/40", "10.20.0", "internal.example"])).toBe(false);
    for (const r of ["10.20.0.5", "10.20.0.0/16", "0.0.0.0/0", "::1", "fd00::/8"]) expect(isAddressRange(r), r).toBe(true);
    for (const r of ["10.20.0.0/33", "10.20.0/16", "10.20.0.5/", "10.20.0.0/016", "fd00::/129", "internal.example", "", "10.20.0.0/16/8"]) expect(isAddressRange(r), r).toBe(false);
  });

  it("names an agent only when its secret matches; a guessed id is a claim", () => {
    const agents = new Map([[EGRESS_AGENT, Buffer.from(sha256Hex(EGRESS_SECRET), "hex")]]);
    expect(checkProxyCredential(good, agents)).toEqual({ credential: "verified", agent: EGRESS_AGENT });
    expect(checkProxyCredential(proxyAuth(EGRESS_AGENT, "guess"), agents)).toEqual({ credential: "invalid", declared: EGRESS_AGENT });
    expect(checkProxyCredential(proxyAuth("nobody", EGRESS_SECRET), agents)).toEqual({ credential: "invalid", declared: "nobody" });
    expect(checkProxyCredential("Bearer abc", agents)).toEqual({ credential: "invalid" });
    expect(checkProxyCredential(undefined, agents)).toEqual({ credential: "absent" });
  });
});

describe("the witness, enforcing", () => {
  let w: Awaited<ReturnType<typeof start>>;
  let echo: EchoServer;
  beforeAll(async () => { w = await start(); echo = await startEcho(); });
  afterAll(async () => { await w.stop(); await echo.close(); });

  it("refuses a direct call to a payment provider and receipts the attempt, without opening a connection", async () => {
    const a = await connectThrough(w.port, "api.stripe.com:443", good);
    expect(a.status).toBe(403);
    expect(JSON.parse(a.body).error).toBe("refused by the egress policy");
    a.socket.destroy();
    const b = await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!);
    const p = decode(b).predicate;
    expect(p.issuer).toMatchObject({ kind: "egress", framework: "connect" });
    expect(p.agent).toEqual({ id: EGRESS_AGENT, provenance: "observed" });
    expect(p.tool).toEqual({ name: "api.stripe.com:443", provenance: "observed" });
    expect(p.execution.status).toBe("denied");
    expect(p.facts[DESTINATION_FACT]!.value).toMatchObject({ host: "api.stripe.com", port: 443, scheme: "connect", credential: "verified" });
    const r = verified(w.fx, b);
    expect(failing(r)).toEqual([]);
    expect(r.checks.find((c) => c.name === "egress destination observed")?.detail).toContain("not a record of what was sent");
  });

  it("relays an allowed tunnel byte for byte and records where it went and how much, not what", async () => {
    const a = await connectThrough(w.port, `127.0.0.1:${echo.port}`, good);
    expect(a.status).toBe(200);
    const reply = await new Promise<string>((resolve) => { a.socket.once("data", (c) => resolve(c.toString())); a.socket.write("hello"); });
    expect(reply).toBe("echo:hello");
    a.socket.end();
    const b = await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!);
    const p = decode(b).predicate;
    expect(p.execution.status).toBe("executed");
    const result = (p.execution as { result: EgressResult }).result;
    expect(result).toMatchObject({ peer: "127.0.0.1", bytesUp: 5, bytesDown: 10, end: "closed" });
    expect(JSON.stringify(p)).not.toContain("hello");
    // committed to the log before the 200, so the open is on record whatever happens to the closing receipt
    expect(p.authorization?.inclusion.leafIndex).toBeLessThan(b.inclusion.leafIndex);
    expect(failing(verified(w.fx, b))).toEqual([]);
  });

  it("refuses with 407 when no credential is sent, and the receipt names nobody", async () => {
    const a = await connectThrough(w.port, `127.0.0.1:${echo.port}`);
    expect(a.status).toBe(407);
    expect(a.headers["proxy-authenticate"]).toBe('Basic realm="agent-custody egress"');
    a.socket.destroy();
    const b = await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!);
    const p = decode(b).predicate;
    expect(p.agent).toEqual({ id: "unknown", provenance: "claimed" });
    expect(p.execution.status).toBe("denied");
    expect(failing(verified(w.fx, b))).toEqual([]);
  });

  it("a guessed secret cannot satisfy a rule about the agent it names: refused, the name kept only as a claim", async () => {
    const a = await connectThrough(w.port, `127.0.0.1:${echo.port}`, proxyAuth(EGRESS_AGENT, "guess"));
    expect(a.status).toBe(407);
    a.socket.destroy();
    const p = decode(await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!)).predicate;
    expect(p.agent).toEqual({ id: "unknown", provenance: "claimed" });
    expect((p.facts[DESTINATION_FACT]!.value as Destination)).toMatchObject({ credential: "invalid", declared: EGRESS_AGENT });
    expect(p.policy?.decision).toBe("deny");
  });

  it("records an unreachable destination as an error, since no byte reached it", async () => {
    const closed = createTcpServer();
    const port = await new Promise<number>((r) => closed.listen(0, "127.0.0.1", () => r((closed.address() as AddressInfo).port)));
    await new Promise<void>((r) => closed.close(() => r()));
    const a = await connectThrough(w.port, `127.0.0.1:${port}`, good);
    expect(a.status).toBe(502);
    a.socket.destroy();
    const b = await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!);
    expect(decode(b).predicate.execution).toMatchObject({ status: "error" });
    expect(failing(verified(w.fx, b))).toEqual([]);
  });

  it("relays plain HTTP without the agent's proxy secret, with the Host the policy decided on", async () => {
    let seen: Record<string, string | string[] | undefined> = {};
    const origin: Server = createServer((req, res) => { seen = req.headers; req.resume(); res.end("plain answer"); });
    const oport = await new Promise<number>((r) => origin.listen(0, "127.0.0.1", () => r((origin.address() as AddressInfo).port)));
    const answer = await new Promise<{ status: number; id: string; body: string }>((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port: w.port, method: "POST", path: `http://127.0.0.1:${oport}/docs?q=1`, headers: { "proxy-authorization": good, host: "evil.example", "content-type": "text/plain" } }, (res) => {
        let body = "";
        res.on("data", (c) => (body += c));
        res.on("end", () => resolve({ status: res.statusCode!, id: res.headers[RECEIPT_HEADER] as string, body }));
      });
      req.on("error", reject);
      req.end("abc");
    });
    await new Promise<void>((r) => origin.close(() => r()));
    expect(answer).toMatchObject({ status: 200, body: "plain answer" });
    expect(seen["proxy-authorization"]).toBeUndefined();
    expect(seen.host).toBe(`127.0.0.1:${oport}`);
    const b = await waitForReceipt(w.fx, answer.id);
    const p = decode(b).predicate;
    expect(p.issuer.framework).toBe("http");
    expect(p.request.args).toEqual({ method: "POST", host: "127.0.0.1", port: oport });
    expect((p.execution as { result: EgressResult }).result).toMatchObject({ status: 200, bytesUp: 3, bytesDown: 12, end: "closed" });
    expect(failing(verified(w.fx, b))).toEqual([]);
  });

  // The receipt covers one request. Bytes that follow the headers with no length and no chunks are a second one to a
  // server that reads them, and the policy never saw it.
  it("frames the body of a GET that came in chunks, so the destination cannot read it as another request", async () => {
    let seen = "";
    const origin = createTcpServer((s) => { s.on("error", () => undefined); s.on("data", (c) => { seen += c; if (seen.endsWith("0\r\n\r\n")) s.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"); }); setTimeout(() => s.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"), 1_000).unref(); });
    const oport = await new Promise<number>((r) => origin.listen(0, "127.0.0.1", () => r((origin.address() as AddressInfo).port)));
    const hidden = "POST /admin/delete HTTP/1.1\r\nHost: other.internal\r\n\r\n";
    const status = await new Promise<number>((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port: w.port, method: "GET", path: `http://127.0.0.1:${oport}/`, headers: { "proxy-authorization": good, "transfer-encoding": "chunked" } }, (res) => { res.resume(); resolve(res.statusCode!); });
      req.on("error", reject);
      req.end(hidden);
    });
    await new Promise<void>((r) => origin.close(() => r()));
    expect(status).toBe(200);
    const [head, ...body] = seen.split("\r\n\r\n");
    expect(head!.toLowerCase()).toContain("transfer-encoding: chunked");
    expect(body.join("\r\n\r\n")).toBe(`${hidden.length.toString(16)}\r\n${hidden}\r\n0\r\n\r\n`);
  });

  it("a destination that answers with a status that is not one is an error on the receipt, and the witness goes on", async () => {
    for (const status of ["000", "999"]) {
      const origin = createTcpServer((s) => { s.on("error", () => undefined); s.once("data", () => s.end(`HTTP/1.1 ${status} X\r\ncontent-length: 2\r\n\r\nok`)); });
      const oport = await new Promise<number>((r) => origin.listen(0, "127.0.0.1", () => r((origin.address() as AddressInfo).port)));
      const answer = await new Promise<{ status: number; id: string }>((resolve, reject) => {
        const req = request({ host: "127.0.0.1", port: w.port, path: `http://127.0.0.1:${oport}/`, headers: { "proxy-authorization": good } }, (res) => { res.resume(); resolve({ status: res.statusCode!, id: res.headers[RECEIPT_HEADER] as string }); });
        req.on("error", reject);
        req.end();
      });
      await new Promise<void>((r) => origin.close(() => r()));
      expect(answer.status, status).toBe(504);
      const b = await waitForReceipt(w.fx, answer.id);
      expect(decode(b).predicate.execution, status).toMatchObject({ status: "error", error: expect.stringContaining(`the status ${Number(status)}`) });
      expect(failing(verified(w.fx, b)), status).toEqual([]);
    }
    expect((await fetch(`${w.running.url}/.well-known/agent-custody-egress`)).status).toBe(200);
  });

  it("handles an error on the agent's socket before it answers, on each way that a CONNECT is refused", async () => {
    // a reset that arrives while the witness answers is an error event on the socket: without a handler it ends the process
    const full = await start({ maxInFlight: 1 });
    const echo = await startEcho();
    try {
      const holding = await connectThrough(full.port, `127.0.0.1:${echo.port}`, good);
      for (const [host, target, status] of [[w.host, "nope", 400], [w.host, "api.stripe.com:443", 407], [full.host, `127.0.0.1:${echo.port}`, 503]] as const) {
        const socket = new PassThrough();
        let handlers = -1;
        const end = socket.end.bind(socket) as (...a: unknown[]) => PassThrough;
        socket.end = ((...a: unknown[]) => { handlers = socket.listenerCount("error"); return end(...a); }) as typeof socket.end;
        await host.handleConnect({ url: target, headers: {}, method: "CONNECT", socket: {} } as unknown as IncomingMessage, socket, Buffer.alloc(0));
        expect(handlers, target).toBeGreaterThan(0);
        expect(String(socket.read()), target).toContain(`HTTP/1.1 ${status} `);
      }
      holding.socket.destroy();
    } finally { await full.stop(); await echo.close(); }
  });

  it("goes on after connections that ask for no target and reset", async () => {
    for (let i = 0; i < 20; i++) await new Promise<void>((resolve) => {
      const s = connect(w.port, "127.0.0.1", () => s.write("CONNECT nope HTTP/1.1\r\nhost: nope\r\n\r\n", () => s.resetAndDestroy()));
      s.on("error", () => undefined);
      s.on("close", () => resolve());
    });
    expect((await fetch(`${w.running.url}/.well-known/agent-custody-egress`)).status).toBe(200);
  });

  it("answers for itself in origin form and refuses https:// in a plain request", async () => {
    const wk = await fetch(`${w.running.url}/.well-known/agent-custody-egress`).then((r) => r.json()) as { keyid: string };
    expect(wk.keyid).toBe(w.host.keyid);
    expect(wk).toMatchObject({ pendingReceipts: w.host.pendingReceipts(), refusedReceipts: 0 });
    const status = await new Promise<number>((resolve) => {
      request({ host: "127.0.0.1", port: w.port, path: "https://api.stripe.com/v1/charges", headers: { "proxy-authorization": good } }, (res) => { res.resume(); resolve(res.statusCode!); }).end();
    });
    expect(status).toBe(400);
  });
});

describe("the witness's limits and modes", () => {
  it("observe mode relays a denied destination and records the deny as not enforced", async () => {
    const echo = await startEcho();
    // the stand-in destination is on loopback, so this witness's config names it; the next tests are a config that does not
    const w = await start({ mode: "observe", internalAddresses: ["127.0.0.1"] }, "forbid(principal, action, resource);\n");
    try {
      const a = await connectThrough(w.port, `127.0.0.1:${echo.port}`, good);
      expect(a.status).toBe(200);
      a.socket.end();
      const b = await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!);
      expect(decode(b).predicate.policy).toMatchObject({ decision: "deny", enforced: false });
      expect(failing(verified(w.fx, b))).toEqual([]);
    } finally { await w.stop(); await echo.close(); }
  });

  it("past maxInFlight answers 503 and writes no receipt; an idle tunnel is closed and receipted as idle", async () => {
    const echo = await startEcho();
    const w = await start({ maxInFlight: 1, idleTimeoutMs: 300 });
    try {
      const first = await connectThrough(w.port, `127.0.0.1:${echo.port}`, good);
      expect(first.status).toBe(200);
      const second = await connectThrough(w.port, `127.0.0.1:${echo.port}`, good);
      expect(second.status).toBe(503);
      expect(second.headers[RECEIPT_HEADER]).toBeUndefined();
      second.socket.destroy();
      const b = await waitForReceipt(w.fx, first.headers[RECEIPT_HEADER]!);
      expect((decode(b).predicate.execution as { result: EgressResult }).result.end).toBe("idle-timeout");
    } finally { await w.stop(); await echo.close(); }
  });

  it("a witness that stops closes its tunnels and receipts each as witness-stopped before it returns", async () => {
    const echo = await startEcho();
    const w = await start();
    try {
      const a = await connectThrough(w.port, `127.0.0.1:${echo.port}`, good);
      expect(a.status).toBe(200);
      await w.host.close();
      const file = join(w.fx.receiptsDir, `${a.headers[RECEIPT_HEADER]}.json`);
      expect(existsSync(file)).toBe(true);
      const p = decode(JSON.parse(readFileSync(file, "utf8")) as ReceiptBundle).predicate;
      expect((p.execution as { result: EgressResult }).result.end).toBe("witness-stopped");
    } finally { await w.running.close(); await echo.close(); }
  });

  const ANY = `permit(principal == Agent::"${EGRESS_AGENT}", action, resource);\n`;
  const resolver = (answers: Record<string, string>): LookupFunction => ((name: string, _o: unknown, cb: (e: Error | null, a?: { address: string; family: number }[]) => void) => {
    const address = answers[name];
    if (address === undefined) return; // never answers: a destination that is still connecting
    cb(null, [{ address, family: address.includes(":") ? 6 : 4 }]);
  }) as unknown as LookupFunction;

  it("a permitted host name that resolves to an internal address is never dialled", async () => {
    let reached = 0;
    const inside = createTcpServer((s) => { reached += 1; s.destroy(); });
    const port = await new Promise<number>((r) => inside.listen(0, "127.0.0.1", () => r((inside.address() as AddressInfo).port)));
    const w = await start({}, ANY, { lookup: resolver({ "docs.example": "127.0.0.1", "metadata.example": "169.254.169.254" }) });
    try {
      for (const name of ["docs.example", "metadata.example"]) {
        const a = await connectThrough(w.port, `${name}:${port}`, good);
        expect(a.status, name).toBe(502);
        a.socket.destroy();
        const b = await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!);
        expect(decode(b).predicate.execution).toMatchObject({ status: "error" });
        expect(String((decode(b).predicate.execution as { error: string }).error)).toContain("internal addresses");
        expect(failing(verified(w.fx, b))).toEqual([]);
      }
      const plain = await new Promise<number>((resolve) => {
        request({ host: "127.0.0.1", port: w.port, path: `http://docs.example:${port}/`, headers: { "proxy-authorization": good } }, (res) => { res.resume(); resolve(res.statusCode!); }).end();
      });
      expect(plain).toBe(502);
      expect(reached).toBe(0);
      // the same address as a literal is dialled: this config names it (the fixture's internalAddresses) and the policy
      // permits it. Naming it did not open it to the two host names above
      const literal = await connectThrough(w.port, `127.0.0.1:${port}`, good);
      expect(literal.status).toBe(200);
      literal.socket.destroy();
    } finally { await w.stop(); await new Promise<void>((r) => inside.close(() => r())); }
  });

  const listening = async (onConnection: () => void) => {
    const server = createTcpServer((s) => { onConnection(); s.destroy(); });
    const port = await new Promise<number>((r) => server.listen(0, "127.0.0.1", () => r((server.address() as AddressInfo).port)));
    return { port, close: () => new Promise<void>((r) => server.close(() => r())) };
  };
  const resolved = (lookup: LookupFunction, name: string) => new Promise<string>((done) => {
    (lookup as unknown as (n: string, o: object, cb: (e: Error | null, a?: string) => void) => void)(name, {}, (e, a) => done(e ? `error: ${e.message}` : a!));
  });

  it("the guard answers for a literal, which is never looked up, and filters the answer for a name", async () => {
    expect(dialGuard("203.0.113.7").refused).toBeUndefined();
    for (const host of ["127.0.0.1", "169.254.169.254", "10.20.0.5", "::1", "::ffff:a9fe:a9fe"]) expect(dialGuard(host).refused, host).toBe(`${host} is an internal address`);
    expect(dialGuard("10.20.0.5", { internal: ["10.20.0.0/16"] }).refused).toBeUndefined();
    expect(dialGuard("10.21.0.5", { internal: ["10.20.0.0/16"] }).refused).toBe("10.21.0.5 is an internal address");
    // a name is not refused here: the lookup the guard returns decides when the answer is known. A public answer is used;
    // an internal one is dropped even when the list names it, since the list is for an address somebody wrote down
    const guard = dialGuard("docs.example", { internal: ["127.0.0.1"], resolve: resolver({ "docs.example": "203.0.113.7", "inside.example": "127.0.0.1" }) });
    expect(guard.refused).toBeUndefined();
    expect(await resolved(guard.lookup, "docs.example")).toBe("203.0.113.7");
    expect(await resolved(guard.lookup, "inside.example")).toContain("resolves only to internal addresses");
  });

  it("observe mode never dials an internal address the config does not name, whatever the policy says, and receipts the attempt", async () => {
    let reached = 0;
    const inside = await listening(() => { reached += 1; });
    try {
      for (const policy of ["forbid(principal, action, resource);\n", ANY]) {
        const w = await start({ mode: "observe", internalAddresses: undefined }, policy);
        try {
          // loopback comes first: a witness that dials it fails here, before anything is asked to leave this machine
          for (const target of [`127.0.0.1:${inside.port}`, `2130706433:${inside.port}`, `[::1]:${inside.port}`, "169.254.169.254:80", "10.255.255.1:8080", "[fd00::1]:443", "[::ffff:169.254.169.254]:80"]) {
            const a = await connectThrough(w.port, target, good);
            expect(a.status, target).toBe(502);
            expect(JSON.parse(a.body).detail, target).toContain("is an internal address");
            a.socket.destroy();
            const b = await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!);
            const p = decode(b).predicate;
            expect(p.execution, target).toMatchObject({ status: "error" });
            // the receipt says why, and names the setting that would open it
            expect(String((p.execution as { error: string }).error), target).toMatch(/is an internal address.*internalAddresses/);
            expect(p.facts[DESTINATION_FACT]!.value, target).toMatchObject({ internal: true });
            expect(p.policy, target).toMatchObject({ enforced: false });
            expect(failing(verified(w.fx, b)), target).toEqual([]);
          }
          const plain = await new Promise<number>((resolve) => {
            request({ host: "127.0.0.1", port: w.port, path: `http://127.0.0.1:${inside.port}/`, headers: { "proxy-authorization": good } }, (res) => { res.resume(); resolve(res.statusCode!); }).end();
          });
          expect(plain).toBe(502);
        } finally { await w.stop(); }
      }
      expect(reached).toBe(0);
    } finally { await inside.close(); }
  });

  it("a rule that permits every destination does not reach an internal address: the config names the ones that may be dialled", async () => {
    let reached = 0;
    const inside = await listening(() => { reached += 1; });
    const unnamed = await start({ internalAddresses: undefined }, ANY);
    const named = await start({ internalAddresses: ["127.0.0.0/8"] }, ANY);
    try {
      const a = await connectThrough(unnamed.port, `127.0.0.1:${inside.port}`, good);
      expect(a.status).toBe(502);
      a.socket.destroy();
      const b = await waitForReceipt(unnamed.fx, a.headers[RECEIPT_HEADER]!);
      // the policy's allow is on the receipt as it was decided; what stopped the connection is the witness, and it says so
      expect(decode(b).predicate.policy).toMatchObject({ decision: "allow" });
      expect(decode(b).predicate.execution).toMatchObject({ status: "error" });
      expect(failing(verified(unnamed.fx, b))).toEqual([]);
      expect(reached).toBe(0);
      const relayed = await connectThrough(named.port, `127.0.0.1:${inside.port}`, good);
      expect(relayed.status).toBe(200);
      relayed.socket.destroy();
      expect(reached).toBe(1);
    } finally { await unnamed.stop(); await named.stop(); await inside.close(); }
  });

  it("a policy can permit any public destination without an internal one, because the destination fact says which it is", async () => {
    const PUBLIC_ONLY = `permit(principal == Agent::"${EGRESS_AGENT}", action, resource) when { !context.facts.destination.internal };\n`;
    let reached = 0;
    const inside = await listening(() => { reached += 1; });
    // loopback is named in the config, so only the policy stands between the agent and it. The name never resolves, so
    // the allowed connection ends at the connect timeout without leaving this machine
    const w = await start({ internalAddresses: ["127.0.0.1"], connectTimeoutMs: 300 }, PUBLIC_ONLY, { lookup: resolver({}) });
    try {
      const a = await connectThrough(w.port, `127.0.0.1:${inside.port}`, good);
      expect(a.status).toBe(403);
      a.socket.destroy();
      const refused = decode(await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!)).predicate;
      expect(refused.execution.status).toBe("denied");
      expect(refused.facts[DESTINATION_FACT]!.value).toMatchObject({ host: "127.0.0.1", internal: true });
      expect(reached).toBe(0);
      const o = await connectThrough(w.port, "docs.example:443", good);
      expect(o.status).toBe(502);
      o.socket.destroy();
      const allowed = decode(await waitForReceipt(w.fx, o.headers[RECEIPT_HEADER]!)).predicate;
      expect(allowed.policy).toMatchObject({ decision: "allow" });
      expect(allowed.facts[DESTINATION_FACT]!.value).toMatchObject({ host: "docs.example", internal: false });
      expect(String((allowed.execution as { error: string }).error)).toContain("no connection within 300 ms");
    } finally { await w.stop(); await inside.close(); }
  });

  it("a config whose internalAddresses holds something that is not an address or a range does not load", () => {
    for (const entry of ["internal.example", "10.20.0.0/33", "10.20.0"]) {
      const fx = buildEgressFixture(mkdtempSync(join(tmpdir(), "egress-")), { internalAddresses: [entry] });
      expect(() => loadEgressConfig(fx.configFile), entry).toThrow(/an IP address or a CIDR range/);
    }
  });

  it("a connection still connecting when the witness stops is answered and receipted, and close() does not wait for it", async () => {
    const w = await start({ connectTimeoutMs: 60_000 }, ANY, { lookup: resolver({}) });
    try {
      const pending = connectThrough(w.port, "slow.example:443", good);
      await new Promise((r) => setTimeout(r, 200));
      const t0 = Date.now();
      await w.host.close();
      expect(Date.now() - t0).toBeLessThan(2_000);
      const a = await pending;
      expect(a.status).toBe(503);
      a.socket.destroy();
      const p = decode(await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!)).predicate;
      expect(p.execution).toMatchObject({ status: "error", error: "the witness stopped before the connection opened" });
      expect(p.authorization).toBeDefined();
    } finally { await w.running.close(); }
  });

  it("decides a numeric host on the address it names, so a forbid on that address cannot be dodged by spelling it differently", async () => {
    const echo = await startEcho();
    const w = await start({}, `${ANY}forbid(principal, action, resource) when { context.facts.destination.host == "127.0.0.1" || context.facts.destination.host == "8.0.0.1" };\n`);
    try {
      for (const spelled of ["2130706433", "0x7f.1", "127.0.0.1"]) {
        const a = await connectThrough(w.port, `${spelled}:${echo.port}`, good);
        expect(a.status, spelled).toBe(403);
        a.socket.destroy();
        const p = decode(await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!)).predicate;
        expect(p.tool.name).toBe(`127.0.0.1:${echo.port}`);
      }
      const octal = await connectThrough(w.port, "010.0.0.1:443", good);
      // refused by the forbid on 8.0.0.1, so nothing leaves this machine: tests never use the network
      expect(octal.status).toBe(403);
      octal.socket.destroy();
      expect(decode(await waitForReceipt(w.fx, octal.headers[RECEIPT_HEADER]!)).predicate.tool.name).toBe("8.0.0.1:443");
    } finally { await w.stop(); await echo.close(); }
  });

  it("relays nothing when the log will not commit the connection first", async () => {
    const echo = await startEcho();
    const refusing: LogSink = { kind: "file", where: "refusing", append: async () => { throw new Error("the log is full"); } };
    const w = await start({}, undefined, { log: refusing });
    try {
      const a = await connectThrough(w.port, `127.0.0.1:${echo.port}`, good);
      expect(a.status).toBe(503);
      expect(JSON.parse(a.body).reason).toContain("the log did not commit the connection");
      a.socket.destroy();
    } finally { await w.stop(); await echo.close(); }
  });

  it("refuses to start without an agent's secret in the environment", async () => {
    const fx = buildEgressFixture(mkdtempSync(join(tmpdir(), "egress-")), { agents: [{ id: "other", secretEnv: "EGRESS_TEST_UNSET_VARIABLE" }] });
    delete process.env.EGRESS_TEST_UNSET_VARIABLE;
    await expect(createEgressHost(loadEgressConfig(fx.configFile))).rejects.toThrow(/EGRESS_TEST_UNSET_VARIABLE is not set/);
  });
});

// A .rego policy is compiled by the opa binary. Without it on PATH these are skipped on a developer's machine; CI installs
// opa, so there a missing binary fails instead of passing quietly.
const opaOnPath = spawnSync("opa", ["version"]).status === 0;

describe.skipIf(!opaOnPath && !process.env.CI)("the witness, deciding by a Rego policy", () => {
  const REGO = `package agentcustody

allow if {
	input.principal == "${EGRESS_AGENT}"
	input.context.facts.destination.host == "127.0.0.1"
}

deny contains "payments go through the gateway" if endswith(input.action, ".stripe.com:443")
`;
  const startRego = (policy = REGO, extra: Record<string, unknown> = {}) => start({ policyFile: "policy.rego", ...extra }, policy);

  it("relays what the Rego policy allows and refuses what it denies, with the reason, the digest, and a receipt that verifies", async () => {
    const echo = await startEcho();
    const w = await startRego();
    try {
      expect(w.host.policyDigest()).toBe(policyDigest(REGO));
      const a = await connectThrough(w.port, `127.0.0.1:${echo.port}`, good);
      expect(a.status).toBe(200);
      a.socket.end();
      const allowed = await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!);
      expect(decode(allowed).predicate.policy).toMatchObject({ decision: "allow", reasons: ["data.agentcustody.allow"], errors: [], policyDigest: policyDigest(REGO), provenance: "observed" });
      expect(failing(verified(w.fx, allowed))).toEqual([]);

      const r = await connectThrough(w.port, "api.stripe.com:443", good);
      expect(r.status).toBe(403);
      expect(JSON.parse(r.body).reason).toBe("data.agentcustody.deny; payments go through the gateway");
      r.socket.destroy();
      const refused = await waitForReceipt(w.fx, r.headers[RECEIPT_HEADER]!);
      const p = decode(refused).predicate;
      expect(p.policy).toMatchObject({ decision: "deny", reasons: ["data.agentcustody.deny"], errors: ["payments go through the gateway"], policyDigest: policyDigest(REGO) });
      expect(p.execution.status).toBe("denied");
      expect(failing(verified(w.fx, refused))).toEqual([]);
      // nothing allows a host the policy does not name: default deny
      const other = await connectThrough(w.port, "8.8.8.8:443", good);
      expect(other.status).toBe(403);
      other.socket.destroy();
      // the deny rule names stripe.com's hosts, not a lookalike that only ends in the same letters
      const lookalike = await connectThrough(w.port, "evilstripe.com:443", good);
      expect(lookalike.status).toBe(403);
      expect(JSON.parse(lookalike.body).reason).toBe("no permit policy matched");
      lookalike.socket.destroy();
    } finally { await w.stop(); await echo.close(); }
  });

  it("an agent whose secret did not verify is not the Rego principal, even in observe mode", async () => {
    const echo = await startEcho();
    const w = await startRego(REGO, { mode: "observe" });
    try {
      const a = await connectThrough(w.port, `127.0.0.1:${echo.port}`, proxyAuth(EGRESS_AGENT, "guess"));
      expect(a.status).toBe(407);
      a.socket.destroy();
      const p = decode(await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!)).predicate;
      expect(p.agent).toEqual({ id: "unknown", provenance: "claimed" });
      // the policy saw "unknown", so the allow on the named agent did not hold
      expect(p.policy!.decision).toBe("deny");
      expect(p.facts[DESTINATION_FACT]!.value).toMatchObject({ credential: "invalid", declared: EGRESS_AGENT });
    } finally { await w.stop(); await echo.close(); }
  });

  it("a Rego file that does not compile is not loaded: at start the witness refuses to run, on reload the policy in force stays", async () => {
    const broken = "package agentcustody\nallow if {\n";
    await expect(startRego(broken)).rejects.toThrow(/policy .*policy\.rego does not compile: .*rego_parse_error/);

    const echo = await startEcho();
    const w = await startRego();
    const file = join(w.fx.dir, "policy.rego");
    const replace = (text: string) => { writeFileSync(`${file}.new`, text); renameSync(`${file}.new`, file); };
    try {
      replace(broken);
      // the broken file is compiled once, not again on each connection: opa build blocks every tunnel while it runs
      const errors = vi.spyOn(console, "error").mockImplementation(() => undefined);
      try {
        for (let i = 0; i < 3; i++) {
          const a = await connectThrough(w.port, `127.0.0.1:${echo.port}`, good);
          expect(a.status).toBe(200);
          a.socket.end();
          expect(decode(await waitForReceipt(w.fx, a.headers[RECEIPT_HEADER]!)).predicate.policy!.policyDigest).toBe(policyDigest(REGO));
        }
        expect(errors.mock.calls.filter(([m]) => String(m).includes("POLICY NOT RELOADED"))).toHaveLength(1);
      } finally { errors.mockRestore(); }
      expect(w.host.policyDigest()).toBe(policyDigest(REGO));

      // a valid file replaces it from the next connection
      const closed = "package agentcustody\n\nallow := false\n";
      replace(closed);
      const b = await connectThrough(w.port, `127.0.0.1:${echo.port}`, good);
      expect(b.status).toBe(403);
      b.socket.destroy();
      expect(decode(await waitForReceipt(w.fx, b.headers[RECEIPT_HEADER]!)).predicate.policy!.policyDigest).toBe(policyDigest(closed));
    } finally { await w.stop(); await echo.close(); }
  });

  it("the Rego policy in the docs decides as the lockdown Cedar policy it translates", () => {
    const cedar = readFileSync(join(import.meta.dirname, "..", "..", "..", "deploy", "gateway", "lockdown", "config", "egress-policy.cedar"), "utf8");
    const blocks = [join(import.meta.dirname, "..", "docs", "egress.md"), join(import.meta.dirname, "..", "..", "..", "site", "reference", "egress.md")]
      .map((f) => [...readFileSync(f, "utf8").matchAll(/```rego\n([\s\S]*?)```/g)].map((m) => m[1]!));
    expect(blocks.map((b) => b.length)).toEqual([1, 1]);
    expect(blocks[1]![0]).toBe(blocks[0]![0]);
    const { policy, errors } = compileRego(blocks[0]![0]!);
    expect(errors).toEqual([]);
    const req = (agent: string, host: string, port: number, credential = "verified") => ({
      agentId: agent, tool: destinationName(host, port),
      context: { args: { method: "CONNECT", host, port }, facts: { [DESTINATION_FACT]: { host, port, scheme: "connect", credential, remote: "10.0.0.5" } } },
    });
    const cases = [
      req(EGRESS_AGENT, "registry.npmjs.org", 443), req(EGRESS_AGENT, "docs.python.org", 443), req(EGRESS_AGENT, "registry.npmjs.org", 80),
      req("other-agent", "registry.npmjs.org", 443), req("unknown", "docs.python.org", 443, "invalid"),
      req("other-agent", "api.example.com", 443), req("other-agent", "a.b.example.com", 443), req("other-agent", "example.com", 443),
      req("other-agent", "api.example.com", 80), req("unknown", "api.example.com", 443, "absent"), req("other-agent", "example.com.evil.test", 443),
      req(EGRESS_AGENT, "api.stripe.com", 443),
    ];
    const decisions = cases.map((c) => [c.tool, c.agentId, evaluate(cedar, c).decision, evaluateRego(policy!, "d", c).decision]);
    for (const [tool, agent, fromCedar, fromRego] of decisions) expect(fromRego, `${agent} ${tool}`).toBe(fromCedar);
    // both kinds of answer are exercised
    expect(new Set(decisions.map((d) => d[2]))).toEqual(new Set(["allow", "deny"]));
  });
});
