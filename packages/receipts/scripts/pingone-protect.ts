// The door's partner engine adapter for PingOne Protect. The door asks it about an arrival, naming the receipt it is
// writing; the adapter asks Protect's risk evaluation about the arrival's address, user agent, and route, and signs
// Protect's level and score for that receipt and route with the engine key. Anything short of a level and a score from
// Protect is no verdict, and the door follows partner.onFailure. The worker application's secret comes from the
// environment, and no redirect is followed, so the secret and the access token go to Ping's hosts only.
//
// Run: PINGONE_CLIENT_ID=<id> PINGONE_CLIENT_SECRET=<secret> node scripts/pingone-protect.ts --key <engine.key> --environment <id> [--region com] [--port 8790] [--engine pingone-protect]
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { loadPrivateKey, type KeyPair } from "../src/crypto.ts";
import { signVerdict, type PartnerAnswer, type PartnerQuestion, type PartnerVerdict } from "../src/door-partner.ts";

/** The top-level domains of Ping's regions: `api.pingone.<region>` and `auth.pingone.<region>`. */
export const REGIONS = ["com", "ca", "eu", "com.au", "sg", "asia"];

export function protectHosts(region: string): { api: string; auth: string } {
  if (!REGIONS.includes(region)) throw new Error(`unknown PingOne region ${region}: one of ${REGIONS.join(", ")}`);
  return { api: `https://api.pingone.${region}`, auth: `https://auth.pingone.${region}` };
}

/**
 * What Protect is told about an arrival: its address, its route, and its user agent. Protect requires a user, and the
 * door names none, so the address is also the user, an external one.
 */
export function riskEvent(q: PartnerQuestion): { event: Record<string, unknown> } {
  const userAgent = q.headers["user-agent"];
  return {
    event: {
      ip: q.remote,
      user: { id: q.remote, name: q.remote, type: "EXTERNAL" },
      targetResource: { name: q.route },
      flow: { type: "ACCESS" },
      ...(userAgent ? { browser: { userAgent } } : {}),
    },
  };
}

const LEVELS = ["LOW", "MEDIUM", "HIGH"];
/** Ping's risk policies reference puts a score-based policy's thresholds between 0 and 1000. */
const MAX_SCORE = 1000;
/** Far more than the door's question needs: four headers, the path, and some ids. */
const MAX_QUESTION_BYTES = 65_536;
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/**
 * Protect's evaluation as the door's verdict, or why it is not one: `result.level` as Ping writes it, and `result.score`
 * rounded up to a whole number, since Cedar has no floats and a higher score is the riskier.
 */
export function verdictOf(engine: string, evaluation: unknown): PartnerVerdict | string {
  const result = isObject(evaluation) ? evaluation.result : undefined;
  if (!isObject(result)) return "the evaluation has no result";
  if (typeof result.level !== "string" || !LEVELS.includes(result.level)) return "the result's level is not LOW, MEDIUM, or HIGH";
  const score = result.score;
  if (typeof score !== "number" || !(score >= 0 && score <= MAX_SCORE)) return `the result's score is not a number from 0 to ${MAX_SCORE}`;
  return { engine, verdict: result.level, score: Math.ceil(score) };
}

export interface ProtectAdapterOptions {
  environmentId: string;
  clientId: string;
  clientSecret: string;
  /** `protectHosts(region)`, or a stand-in's */
  hosts: { api: string; auth: string };
  engine?: string;
  port?: number;
  /** for each call to Ping, the token and the evaluation */
  timeoutMs?: number;
}

export interface ProtectAdapter {
  url: string;
  close(): Promise<void>;
}

export async function startProtectAdapter(key: KeyPair, opts: ProtectAdapterOptions): Promise<ProtectAdapter> {
  const engine = opts.engine ?? "pingone-protect";
  const environment = encodeURIComponent(opts.environmentId);
  const basic = `Basic ${Buffer.from(`${opts.clientId}:${opts.clientSecret}`).toString("base64")}`;
  const ping = (url: string, init: RequestInit) => fetch(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(opts.timeoutMs ?? 1_500) });

  let token: { value: string; renewAt: number } | undefined;
  let pending: Promise<string> | undefined;
  async function newToken(): Promise<string> {
    const res = await ping(`${opts.hosts.auth}/${environment}/as/token`, { method: "POST", headers: { authorization: basic, "content-type": "application/x-www-form-urlencoded" }, body: "grant_type=client_credentials" });
    if (!res.ok) throw new Error(`the token endpoint answered ${res.status}`);
    const t = (await res.json()) as { access_token?: unknown; expires_in?: unknown };
    if (typeof t.access_token !== "string" || typeof t.expires_in !== "number") throw new Error("the token endpoint gave no access token");
    // renewed a minute early, so a token never runs out on its way to Ping
    token = { value: t.access_token, renewAt: Date.now() + (t.expires_in - 60) * 1000 };
    return t.access_token;
  }
  const accessToken = (): Promise<string> => {
    if (token && Date.now() < token.renewAt) return Promise.resolve(token.value);
    pending ??= newToken().finally(() => { pending = undefined; });
    return pending;
  };

  async function evaluate(q: PartnerQuestion): Promise<PartnerVerdict | string> {
    try {
      const res = await ping(`${opts.hosts.api}/v1/environments/${environment}/riskEvaluations`, { method: "POST", headers: { authorization: `Bearer ${await accessToken()}`, "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(riskEvent(q)) });
      if (res.status === 401) token = undefined;
      if (!res.ok) return `Protect answered ${res.status}`;
      return verdictOf(engine, await res.json());
    } catch (e) {
      return `no evaluation from Protect: ${e instanceof Error ? e.message : String(e)}`;
    }
  }

  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size <= MAX_QUESTION_BYTES) chunks.push(c);
    });
    req.on("end", () => {
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(body));
      };
      if (size > MAX_QUESTION_BYTES) return send(413, { error: `the question is larger than ${MAX_QUESTION_BYTES} bytes` });
      let q: PartnerQuestion;
      try {
        q = JSON.parse(Buffer.concat(chunks).toString("utf8")) as PartnerQuestion;
      } catch {
        return send(400, { error: "the question is not JSON" });
      }
      if (!isObject(q) || typeof q.receiptId !== "string" || typeof q.route !== "string" || typeof q.remote !== "string" || !isObject(q.headers)) return send(400, { error: "the question is not the door's" });
      void evaluate(q).then((verdict) => {
        if (typeof verdict === "string") return send(502, { error: verdict });
        const answer: PartnerAnswer = { verdict, signature: signVerdict(verdict, key, q.receiptId, q.route) };
        send(200, answer);
      });
    });
  });
  await new Promise<void>((r) => server.listen(opts.port ?? 0, "127.0.0.1", r));
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/verdict`,
    close: () => {
      server.closeAllConnections();
      return new Promise<void>((r) => server.close(() => r()));
    },
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const arg = (name: string) => {
    const i = process.argv.indexOf(name);
    return i >= 0 ? process.argv[i + 1] : undefined;
  };
  const keyFile = arg("--key");
  const environmentId = arg("--environment");
  const { PINGONE_CLIENT_ID: clientId, PINGONE_CLIENT_SECRET: clientSecret } = process.env;
  if (!keyFile || !environmentId || !clientId || !clientSecret) {
    console.error(`usage: PINGONE_CLIENT_ID=<id> PINGONE_CLIENT_SECRET=<secret> node scripts/pingone-protect.ts --key <engine.key> --environment <id> [--region ${REGIONS.join("|")}] [--port 8790] [--engine pingone-protect]`);
    process.exit(2);
  }
  const port = Number(arg("--port") ?? 8790);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    console.error(`--port must be a whole number from 1 to 65535, not ${arg("--port")}`);
    process.exit(2);
  }
  const adapter = await startProtectAdapter(loadPrivateKey(keyFile), { environmentId, clientId, clientSecret, hosts: protectHosts(arg("--region") ?? "com"), port, ...(arg("--engine") ? { engine: arg("--engine")! } : {}) });
  console.error(`PingOne Protect adapter: ${adapter.url}`);
}
