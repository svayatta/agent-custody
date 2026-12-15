// A stand-in AuthZEN service: what PingOne Authorize, or any decision service behind the OpenID AuthZEN Authorization
// API, is to the gateway. It answers access evaluation requests with the fixture's rules (customer lookups are allowed;
// a refund of at most 100000 pence for a customer the gateway verified), and, given a key, signs each answer for the
// receipt named in X-Request-ID. `mode` makes it misbehave for the tests: `slow` answers after `slowMs`, `error`
// answers 500, `redirect` answers 307, `accepted` sends its answer with status 202, `malformed` answers a decision that
// is not a boolean, `large` pads its answer past 64 KiB, `notjson` answers HTML, `deep` nests its context 40 levels
// deep, and `replay` answers every request with the first answer it gave. `refuse` denies an agent, or answers 500
// for it, whatever the rules say.
//
// Run: node scripts/fake-authzen.ts [--key <service.key>] [--port 8791]
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { signAuthzenAnswer, type AuthzenAnswer, type AuthzenRequest } from "../src/authzen.ts";
import { loadPrivateKey, sha256Hex, type KeyPair } from "../src/crypto.ts";

export interface AuthzenStub {
  /** the access evaluation endpoint */
  url: string;
  /** every request the service was asked, with its headers and the sha256 of its body as received */
  seen: { body: AuthzenRequest; headers: IncomingHttpHeaders; digest: string }[];
  mode: "answer" | "slow" | "error" | "redirect" | "accepted" | "malformed" | "large" | "notjson" | "deep" | "replay";
  /** by subject id: deny that agent, or answer 500 for it */
  refuse: Record<string, "deny" | "error">;
  close(): Promise<void>;
}

/** The fixture's rules, as the service decides them. A refusal names the customer, as a service explaining itself may. */
export function judge(r: AuthzenRequest): AuthzenAnswer {
  const args = (r.context.args ?? {}) as { amount?: unknown; customer_id?: unknown };
  const customer = (r.context.facts as { customer?: { verified?: unknown } } | undefined)?.customer;
  if (r.action.name === "customer.lookup") return { decision: true };
  if (r.action.name === "stripe.refund" && typeof args.amount === "number" && args.amount <= 100000 && customer?.verified === true) return { decision: true };
  return { decision: false, context: { reason_admin: { en: `${r.action.name} for ${String(args.customer_id)} is not permitted` } } };
}

export async function startAuthzen(opts: { key?: KeyPair; port?: number; slowMs?: number } = {}): Promise<AuthzenStub> {
  const seen: AuthzenStub["seen"] = [];
  let first: unknown;
  const stub: AuthzenStub = { url: "", seen, mode: "answer", refuse: {}, close: async () => {} };
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks);
      let body: AuthzenRequest;
      try {
        body = JSON.parse(raw.toString("utf8")) as AuthzenRequest;
      } catch {
        res.writeHead(400).end();
        return;
      }
      const digest = sha256Hex(raw);
      seen.push({ body, headers: req.headers, digest });
      const refusal = stub.refuse[body.subject?.id];
      if (stub.mode === "error" || refusal === "error") return void res.writeHead(500).end();
      if (stub.mode === "redirect") return void res.writeHead(307, { location: "http://127.0.0.1:9/elsewhere" }).end();
      const answer: AuthzenAnswer = refusal === "deny" ? { decision: false, context: { reason_admin: { en: `${body.subject.id} may not call ${body.action.name}` } } } : judge(body);
      const receiptId = String(req.headers["x-request-id"] ?? "");
      const signed = opts.key ? { ...answer, signature: signAuthzenAnswer(answer, opts.key, receiptId, body.action.name, digest) } : answer;
      let deep: unknown = {};
      for (let i = 0; i < 40; i++) deep = { deeper: deep };
      const sent = stub.mode === "malformed" ? { ...signed, decision: "yes" }
        : stub.mode === "large" ? { ...signed, padding: "x".repeat(70_000) }
        : stub.mode === "deep" ? { ...signed, context: { deep } }
        : stub.mode === "replay" && first ? first : signed;
      first ??= sent;
      const send = () => {
        res.writeHead(stub.mode === "accepted" ? 202 : 200, { "content-type": "application/json", "x-request-id": receiptId });
        res.end(stub.mode === "notjson" ? "<html><body>Service unavailable</body></html>" : JSON.stringify(sent));
      };
      if (stub.mode === "slow") setTimeout(send, opts.slowMs ?? 5_000).unref();
      else send();
    });
  });
  await new Promise<void>((r) => server.listen(opts.port ?? 0, "127.0.0.1", r));
  stub.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/access/v1/evaluation`;
  stub.close = () => {
    server.closeAllConnections();
    return new Promise<void>((r) => server.close(() => r()));
  };
  return stub;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const arg = (name: string) => {
    const i = process.argv.indexOf(name);
    return i >= 0 ? process.argv[i + 1] : undefined;
  };
  const keyFile = arg("--key");
  const stub = await startAuthzen({ port: Number(arg("--port") ?? 8791), ...(keyFile ? { key: loadPrivateKey(keyFile) } : {}) });
  console.error(`fake AuthZEN service: ${stub.url}${keyFile ? " (signs its answers)" : ""}`);
}
