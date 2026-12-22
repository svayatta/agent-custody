// A REST API behind the gateway gets exactly what an MCP upstream gets: scope, policy on facts the gateway fetched
// itself, pre-commit, and a receipt per call. The agent never holds the API's credentials.
import { createServer, type Server } from "node:http";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { createGateway, RECEIPT_META_KEY, type Gateway } from "../src/gateway.ts";
import type { ReceiptBundle, ReceiptStatement } from "../src/receipt.ts";
import { buildRequest, RestRequestRefused, restUpstream } from "../src/rest.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";
import { OPERATION_META_KEY } from "../src/operations.ts";

const decode = (b: ReceiptBundle) => JSON.parse(Buffer.from(b.envelope.payload, "base64").toString()) as ReceiptStatement;

/** A stand-in for a payments API: a customer lookup, a refund that needs a bearer token, and a 402 for one customer. */
function fakeApi(): Promise<{ server: Server; url: string; seen: { method: string; path: string; auth: string | undefined; body: string }[] }> {
  const seen: { method: string; path: string; auth: string | undefined; body: string }[] = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push({ method: req.method!, path: req.url!, auth: req.headers.authorization, body });
      const send = (status: number, v: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(v));
      };
      const m = /^\/v1\/customers\/([^/?]+)/.exec(req.url!);
      if (req.method === "GET" && m) return send(200, { id: decodeURIComponent(m[1]!), verified: m[1] !== "cust_bad", plan: "pro" });
      if (req.method === "POST" && req.url === "/v1/refunds") {
        if (req.headers.authorization !== "Bearer sk_test_777") return send(401, { error: "no key" });
        const b = JSON.parse(body) as { customer_id: string; amount: number };
        if (b.customer_id === "cust_broke") return send(402, { error: "insufficient funds" });
        return send(200, { refund_id: "re_1", customer_id: b.customer_id, amount: b.amount, status: "succeeded" });
      }
      send(404, { error: "no such route" });
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${(server.address() as { port: number }).port}`, seen })));
}

describe("buildRequest", () => {
  const tool = { name: "t", method: "GET" as const, path: "/v1/customers/{id}/orders", body: "json" as const, inputSchema: { type: "object" } };
  it("substitutes path parameters, sends the rest as query on GET and as a JSON body otherwise, and refuses a missing path argument", () => {
    const g = buildRequest("https://api.example.com/", tool, { id: "cust 1", limit: 5 });
    expect(g.url.toString()).toBe("https://api.example.com/v1/customers/cust%201/orders?limit=5");
    expect(g.body).toBeNull();
    const p = buildRequest("https://api.example.com", { ...tool, method: "POST", path: "/v1/refunds" }, { customer_id: "c", amount: 5 });
    expect(p.url.pathname).toBe("/v1/refunds");
    expect(JSON.parse(p.body!)).toEqual({ customer_id: "c", amount: 5 });
    const q = buildRequest("https://api.example.com", { ...tool, method: "POST", path: "/v1/search", query: ["q"] }, { q: "x", page: 2 });
    expect(q.url.search).toBe("?q=x");
    expect(JSON.parse(q.body!)).toEqual({ page: 2 });
    expect(() => buildRequest("https://api.example.com", tool, { limit: 5 })).toThrow(/needs argument "id"/);
  });

  it("refuses a path argument that is empty, a dot segment, or holds a separator, read as NFKC text that is percent-decoded until it is stable", () => {
    const notes = { ...tool, method: "POST" as const, path: "/customers/{id}/notes" };
    const refused = ["..", ".", "", "%2e%2E", "%2E.", "%252e%252e", "%25252e%25252e", "\uFF0E\uFF0E", "\u2024\u2024", "\u2025", "%EF%BC%8E%EF%BC%8E", ".. ", "..\t", "..\u0000", "\u200B..", " ", "%20",
      "a/../../b", "a/b", "a%2Fb", "a%252fb", "\uFF0Fb", "..\\", "..\\..\\b", "a%5Cb", "\uFF3C", `%${"25".repeat(12)}2e`];
    for (const id of refused) {
      expect(() => buildRequest("https://api.example.com/v1/", notes, { id }), JSON.stringify(id)).toThrow(/cannot fill a path parameter/);
      expect(() => buildRequest("https://api.example.com/v1/", { ...tool, path: "/customers/{id}" }, { id }), JSON.stringify(id)).toThrow(RestRequestRefused);
    }
    // a control or format character, in the text or between the parts of an escape; `;`; an escape that is not UTF-8
    for (const id of ["%\t2e%\t2e", "%2\ne%2\ne", "%\r2f", "a\u0007b", "a%09b", "a\u200Bb", "a\uE000b", "..;", ".;", "a;b", "a%3Bb", "a%253bb", "\uFF1B", "%c0%ae%c0%ae", "%c0%af", "%e0%80%af", "caf%E9", "a\uD800"]) {
      expect(() => buildRequest("https://api.example.com/v1/", notes, { id }), JSON.stringify(id)).toThrow(RestRequestRefused);
    }
    // dots inside a longer value, and a `%` that is no escape, are plain text; the value goes out as it came
    for (const [id, segment] of [["a..b", "a..b"], ["...", "..."], ["50%", "50%25"], ["a%zzb", "a%25zzb"], ["a b", "a%20b"], ["caf\u00e9", "caf%C3%A9"]]) expect(buildRequest("https://api.example.com/v1/", notes, { id }).url.pathname).toBe(`/v1/customers/${segment}/notes`);
    expect(() => buildRequest("https://api.example.com/v1/", notes, {})).toThrow(RestRequestRefused);
  });

  it("checks a path argument only in the path: a parameter in the query of a template takes any text", () => {
    const search = { ...tool, path: "/search?q={q}" };
    for (const [q, query] of [["", "?q="], [".", "?q=."], ["a/b", "?q=a%2Fb"]]) expect(buildRequest("https://api.example.com/v1/", search, { q }).url.search).toBe(query);
    // text that is not well formed has no encoded form, in the path or in the query
    expect(() => buildRequest("https://api.example.com/v1/", search, { q: "a\uD800" })).toThrow(RestRequestRefused);
    expect(buildRequest("https://api.example.com/v1/", { ...tool, path: "/customers/{id}?expand=orders" }, { id: "c1", limit: 5 }).url.toString()).toBe("https://api.example.com/v1/customers/c1?expand=orders&limit=5");
  });

  it("refuses a built URL that is not on the template's route at the origin of the base URL", () => {
    const meta = { ...tool, path: "/files/.{name}/meta" };
    expect(buildRequest("https://api.example.com/v1/", meta, { name: "a" }).url.pathname).toBe("/v1/files/.a/meta");
    expect(() => buildRequest("https://api.example.com/v1/", meta, { name: "." })).toThrow(/cannot fill a path parameter/);
    // literal text and an argument that together are a dot segment: the argument check passes, the route check refuses
    expect(() => buildRequest("https://api.example.com/v1/", { ...tool, path: "/files/%2{x}/meta" }, { x: "e" })).toThrow(/leaves the route/);
    // the same as the last segment: the count is the template's, and the parameter segment is empty
    expect(() => buildRequest("https://api.example.com/v1/", { ...tool, path: "/files/%2{x}" }, { x: "e" })).toThrow(/leaves the route/);
    // a template that names a host of its own is never at the origin of the base URL
    for (const host of ["0", "api.example.com.example.net", "a b"]) expect(() => buildRequest("https://api.example.com/v1/", { ...tool, path: "https://{host}/x" }, { host })).toThrow(RestRequestRefused);
  });

  it("forwards nothing when it refuses an argument", async () => {
    let requests = 0;
    const client = restUpstream("api", { baseUrl: "https://api.example.com/v1/", headerEnv: { authorization: "KEY" }, timeoutMs: 1000, tools: [tool] }, { env: { KEY: "Bearer k" }, fetch: (async () => { requests++; return new Response("{}"); }) as typeof fetch });
    await expect(client.callTool({ name: "t", arguments: { id: ".." } })).rejects.toThrow(/cannot fill a path parameter/);
    expect(requests).toBe(0);
  });

  // Stripe's v1 API reads only form bodies: a JSON refund body arrives with no parameters and is refused
  it("sends a form body with nested fields as a[b] and a[0], leaving out null, for an API like Stripe's", async () => {
    const form = { ...tool, method: "POST" as const, path: "/v1/refunds", body: "form" as const };
    const r = buildRequest("https://api.stripe.example", form, { payment_intent: "pi_1", amount: 500, metadata: { order: "A 1" }, expand: ["charge"], reason: null, live: false });
    expect(new URLSearchParams(r.body!).toString()).toBe(r.body);
    expect([...new URLSearchParams(r.body!)]).toEqual([["payment_intent", "pi_1"], ["amount", "500"], ["metadata[order]", "A 1"], ["expand[0]", "charge"], ["live", "false"]]);
    let contentType: string | null = null;
    const client = restUpstream("stripe", { baseUrl: "https://api.stripe.example", timeoutMs: 1000, tools: [form] }, { fetch: (async (_url, init) => { contentType = new Headers(init!.headers).get("content-type"); return new Response("{}"); }) as typeof fetch });
    await client.callTool({ name: form.name, arguments: { amount: 1 } });
    expect(contentType).toBe("application/x-www-form-urlencoded");
  });

  // a policy that limits `transfer_data.amount` says nothing about an argument that is called `transfer_data[amount]`
  it("refuses a name that a form body would read as nesting, at any depth", () => {
    const form = { ...tool, method: "POST" as const, path: "/v1/transfers", body: "form" as const };
    const good = { transfer_data: { amount: 100, destination: "acct_good" } };
    for (const args of [{ ...good, "transfer_data[amount]": 999999 }, { ...good, "transfer_data[destination]": "acct_evil" }, { transfer_data: { "a][destination": "acct_evil" } }, { list: [{ "x]": 1 }] }]) {
      expect(() => buildRequest("https://api.stripe.example", form, args), JSON.stringify(args)).toThrow(RestRequestRefused);
    }
    // in JSON a bracket is only a character
    expect(JSON.parse(buildRequest("https://api.example.com", { ...form, body: "json" }, { "a[b]": 1 }).body!)).toEqual({ "a[b]": 1 });
  });

  // the operator wrote the account into the path, and a policy has no reason to name an argument that the tool does not have
  it("keeps a query value that the path sets, unless the config lists its name in query", () => {
    const fixed = { ...tool, path: "/customers/{id}?account=acct_fixed" };
    expect(() => buildRequest("https://api.example.com", fixed, { id: "c1", account: "acct_other" })).toThrow(/would replace a query value/);
    expect(buildRequest("https://api.example.com", fixed, { id: "c1", limit: 5 }).url.search).toBe("?account=acct_fixed&limit=5");
    const page = { ...tool, path: "/customers/{id}?limit=10", query: ["limit"] };
    expect(buildRequest("https://api.example.com", page, { id: "c1" }).url.search).toBe("?limit=10");
    expect(buildRequest("https://api.example.com", page, { id: "c1", limit: 5 }).url.search).toBe("?limit=5");
  });
});

describe("REST durable operation keys", () => {
  const tool = { name: "payments.transfer", method: "POST" as const, path: "/transfers", body: "json" as const, inputSchema: {}, idempotencyHeader: "Idempotency-Key" };
  const operation = { id: "39f5d833-a34d-4aae-897a-148f3cbcd648", idempotencyKey: "a".repeat(64) };

  it("sets the durable key after case-insensitive static and environment headers, without putting metadata in the body", async () => {
    const seen: RequestInit[] = [];
    const client = restUpstream("payments", {
      baseUrl: "https://payments.example", timeoutMs: 1000,
      headers: { "IDEMPOTENCY-KEY": "static" }, headerEnv: { "Idempotency-Key": "OPERATION_HEADER" }, tools: [tool],
    }, { env: { OPERATION_HEADER: "environment" }, fetch: (async (_url, init) => { seen.push(init!); return new Response('{"status":"pending"}'); }) as typeof fetch });
    await client.callTool({ name: tool.name, arguments: { amount: 50, currency: "USD" }, _meta: { [OPERATION_META_KEY]: operation, unrelated: "metadata" } });
    expect(new Headers(seen[0]!.headers).get("idempotency-key")).toBe(operation.idempotencyKey);
    expect(JSON.parse(seen[0]!.body as string)).toEqual({ amount: 50, currency: "USD" });
    expect(seen[0]!.signal).toBeInstanceOf(AbortSignal);
  });

  it("refuses missing and malformed operation keys before making a request", async () => {
    let calls = 0;
    const client = restUpstream("payments", { baseUrl: "https://payments.example", timeoutMs: 1000, tools: [tool] }, { fetch: (async () => { calls++; return new Response("{}"); }) as typeof fetch });
    for (const value of [undefined, {}, { ...operation, id: "not-a-uuid" }, { ...operation, idempotencyKey: "caller-controlled" }, { ...operation, idempotencyKey: "a".repeat(64) + "\r\nother: value" }]) {
      await expect(client.callTool({ name: tool.name, _meta: { [OPERATION_META_KEY]: value } })).rejects.toThrow(/operation metadata/);
    }
    expect(calls).toBe(0);
  });

  it("adds no operation header to a tool without a configured idempotency header", async () => {
    let headers: Headers | undefined;
    const client = restUpstream("payments", { baseUrl: "https://payments.example", timeoutMs: 1000, tools: [{ ...tool, idempotencyHeader: undefined }] }, { fetch: (async (_url, init) => { headers = new Headers(init!.headers); return new Response("{}"); }) as typeof fetch });
    await client.callTool({ name: tool.name, _meta: { [OPERATION_META_KEY]: operation } });
    expect(headers?.has("idempotency-key")).toBe(false);
  });
});

describe("REST upstream behind the gateway", () => {
  let api: Awaited<ReturnType<typeof fakeApi>>;
  let fx: Fixture;
  let gw: Gateway;
  beforeAll(async () => {
    api = await fakeApi();
    process.env.TEST_PAYMENTS_BEARER = "Bearer sk_test_777";
    fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-rest-")));
    const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
    cfg.upstream = {
      rest: {
        baseUrl: api.url,
        headerEnv: { authorization: "TEST_PAYMENTS_BEARER" },
        tools: [
          { name: "customer.lookup", method: "GET", path: "/v1/customers/{customer_id}", inputSchema: { type: "object", properties: { customer_id: { type: "string" } }, required: ["customer_id"] } },
          { name: "stripe.refund", method: "POST", path: "/v1/refunds", description: "Refund a customer", inputSchema: { type: "object", properties: { customer_id: { type: "string" }, amount: { type: "integer" } }, required: ["customer_id", "amount"] } },
        ],
      },
    };
    cfg.precommit = ["stripe.refund"];
    writeFileSync(fx.configFile, JSON.stringify(cfg));
    gw = await createGateway(loadConfig(fx.configFile));
  }, 30_000);
  afterAll(async () => {
    await gw?.close();
    api.server.close();
  });

  it("advertises the declared tools within scope, and a missing header variable fails at startup", async () => {
    expect((await gw.listTools()).map((t) => t.name)).toEqual(["customer.lookup", "stripe.refund"]);
    expect(() => restUpstream("x", { baseUrl: api.url, headerEnv: { authorization: "NOT_SET_ANYWHERE_REST" }, timeoutMs: 1000, tools: [{ name: "t", method: "GET", path: "/", body: "json", inputSchema: {} }] })).toThrow(/NOT_SET_ANYWHERE_REST/);
  });

  it("a refund goes out with the API's own credentials, after a lookup the gateway made itself and a committed authorization, and the receipt verifies", async () => {
    const before = api.seen.length;
    const res = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500 } });
    expect(res.isError).toBeFalsy();
    expect(JSON.parse((res.content[0] as { text: string }).text)).toMatchObject({ refund_id: "re_1", status: "succeeded" });
    const calls = api.seen.slice(before);
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual(["GET /v1/customers/cust_123", "POST /v1/refunds"]);
    expect(calls[1]!.auth).toBe("Bearer sk_test_777");
    const bundle = JSON.parse(readFileSync(join(fx.receiptsDir, `${String(res._meta?.[RECEIPT_META_KEY])}.json`), "utf8")) as ReceiptBundle;
    const p = decode(bundle).predicate;
    expect(p.facts.customer?.value).toMatchObject({ verified: true });
    expect(p.execution.status).toBe("executed");
    expect(p.authorization).toBeDefined();
    const r = verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)], logFile: fx.logFile });
    expect(r.checks.filter((c) => !c.ok)).toEqual([]);
  });

  it("policy denies on the gateway's own lookup before any request reaches the API", async () => {
    const before = api.seen.length;
    const res = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_bad", amount: 2500 } });
    expect(res.isError).toBe(true);
    expect((res.content[0] as { text: string }).text).toMatch(/Denied by policy/);
    expect(api.seen.slice(before).map((c) => `${c.method} ${c.path}`)).toEqual(["GET /v1/customers/cust_bad"]);
  });

  it("an argument that cannot fill a path parameter reaches the API neither as a lookup nor as a call", async () => {
    const before = api.seen.length;
    const refund = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "..", amount: 2500 } });
    expect(refund.isError).toBe(true);
    const lookup = await gw.handleCall({ name: "customer.lookup", arguments: { customer_id: ".." } });
    expect(lookup.isError).toBe(true);
    expect(decode(JSON.parse(readFileSync(join(fx.receiptsDir, `${String(lookup._meta?.[RECEIPT_META_KEY])}.json`), "utf8"))).predicate.execution.status).toBe("withheld");
    expect(api.seen.slice(before)).toEqual([]);
  });

  it("an API error is a failed execution with the API's answer in the receipt", async () => {
    const res = await gw.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_broke", amount: 100 } });
    expect(res.isError).toBe(true);
    expect(JSON.parse((res.content[0] as { text: string }).text)).toEqual({ error: "insufficient funds" });
    const p = decode(JSON.parse(readFileSync(join(fx.receiptsDir, `${String(res._meta?.[RECEIPT_META_KEY])}.json`), "utf8"))).predicate;
    expect(p.execution.status).toBe("failed");
  });
});
