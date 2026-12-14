// AWS over fetch, without the AWS SDK: requests signed with Signature Version 4, an S3 bucket as the object issuer's
// store, and one read of a Secrets Manager secret. The credentials are the ones Lambda gives a function in its
// environment.
import { createHash, createHmac } from "node:crypto";
import type { ObjectStore } from "./object-issuer.ts";

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  /** set for temporary credentials, which are what Lambda gives a function */
  sessionToken?: string | undefined;
}

export interface AwsTarget {
  region: string;
  credentials: AwsCredentials;
  fetch?: typeof fetch | undefined;
  /** milliseconds one request may take; default 10000 */
  timeoutMs?: number | undefined;
}

/** The region and credentials that Lambda sets for a function. Throws, naming the variable, when one is missing. */
export function awsFromEnv(env: Record<string, string | undefined>): { region: string; credentials: AwsCredentials } {
  const need = (name: string) => {
    const v = env[name];
    if (!v) throw new Error(`${name} is not set`);
    return v;
  };
  return { region: need("AWS_REGION"), credentials: { accessKeyId: need("AWS_ACCESS_KEY_ID"), secretAccessKey: need("AWS_SECRET_ACCESS_KEY"), ...(env.AWS_SESSION_TOKEN ? { sessionToken: env.AWS_SESSION_TOKEN } : {}) } };
}

const sha256 = (data: string) => createHash("sha256").update(data).digest("hex");
const hmac = (key: string | Buffer, data: string) => createHmac("sha256", key).update(data).digest();

/** Percent-encoding as Signature Version 4 wants it: every byte but A-Z, a-z, 0-9, `-`, `_`, `.`, and `~`. */
export const awsEncode = (s: string): string => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

/** The query string as signed and as sent: names and values encoded, sorted by encoded name, then by value. */
export const awsQuery = (query: Record<string, string>): string =>
  Object.entries(query)
    .map(([k, v]) => [awsEncode(k), awsEncode(v)] as const)
    .sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");

export interface SignRequest {
  method: string;
  host: string;
  /** the path as it is sent, each segment already encoded */
  path: string;
  query?: Record<string, string> | undefined;
  /** names in lower case; every header given is signed */
  headers: Record<string, string>;
  /** hex SHA-256 of the body */
  payloadHash: string;
  service: string;
  region: string;
  credentials: AwsCredentials;
  at: Date;
}

/**
 * Signs a request with AWS Signature Version 4. Returns the headers to send: the given ones, `host`, `x-amz-date`,
 * `x-amz-content-sha256` for S3, `x-amz-security-token` for temporary credentials, and `authorization`.
 */
export function signV4(r: SignRequest): Record<string, string> {
  const amzDate = r.at.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const scope = `${amzDate.slice(0, 8)}/${r.region}/${r.service}/aws4_request`;
  const headers: Record<string, string> = { ...r.headers, host: r.host, "x-amz-date": amzDate, ...(r.service === "s3" ? { "x-amz-content-sha256": r.payloadHash } : {}), ...(r.credentials.sessionToken ? { "x-amz-security-token": r.credentials.sessionToken } : {}) };
  const names = Object.keys(headers).sort();
  const signed = names.join(";");
  const canonical = [r.method, r.path, awsQuery(r.query ?? {}), names.map((n) => `${n}:${headers[n]!.trim().replace(/ +/g, " ")}\n`).join(""), signed, r.payloadHash].join("\n");
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(canonical)].join("\n");
  let key = hmac(`AWS4${r.credentials.secretAccessKey}`, amzDate.slice(0, 8));
  for (const part of [r.region, r.service, "aws4_request"]) key = hmac(key, part);
  return { ...headers, authorization: `AWS4-HMAC-SHA256 Credential=${r.credentials.accessKeyId}/${scope}, SignedHeaders=${signed}, Signature=${hmac(key, toSign).toString("hex")}` };
}

/** Sends one signed request to `origin` (scheme, host, and any port). `host` is left to fetch, which sets it from the URL. */
async function send(t: AwsTarget, service: string, method: string, origin: string, path: string, opts: { query?: Record<string, string>; headers?: Record<string, string>; body?: string } = {}): Promise<Response> {
  const body = opts.body ?? "";
  const headers = signV4({ method, host: new URL(origin).host, path, query: opts.query, headers: opts.headers ?? {}, payloadHash: sha256(body), service, region: t.region, credentials: t.credentials, at: new Date() });
  delete headers.host;
  const qs = awsQuery(opts.query ?? {});
  return (t.fetch ?? fetch)(`${origin}${path}${qs ? `?${qs}` : ""}`, { method, headers, ...(method === "PUT" || method === "POST" ? { body } : {}), signal: AbortSignal.timeout(t.timeoutMs ?? 10_000) });
}

/** "HTTP 403 AccessDenied": the status, and the code of S3's XML error */
const s3Problem = async (res: Response) => {
  const code = /<Code>([^<]{1,100})<\/Code>/.exec(await res.text().catch(() => ""))?.[1];
  return `HTTP ${res.status}${code ? ` ${code}` : ""}`;
};

const xmlText = (s: string) => s.replace(/&(amp|lt|gt|quot|apos);/g, (_, e: string) => ({ amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" })[e]!);

export interface S3Store extends ObjectStore {
  /** Stores the text only if no object is at the key (S3's conditional write): true when it was stored, false when one was there. */
  create(key: string, text: string): Promise<boolean>;
}

/**
 * An S3 bucket as an object store. A put is whole or absent, and a read after a write sees it. The function's role needs
 * s3:PutObject, s3:GetObject, s3:DeleteObject, and s3:ListBucket: without ListBucket, S3 answers 403, not 404, for a
 * key that is not there, and the store throws. Any answer but success throws, except a 404 on a read, which is null.
 * The bucket is reached at `<bucket>.s3.<region>.amazonaws.com`; with `endpoint`, the origin of an S3-compatible
 * server, it is reached by path there instead.
 */
export function s3Store(bucket: string, t: AwsTarget, opts: { endpoint?: string | undefined } = {}): S3Store {
  const origin = opts.endpoint ? new URL(opts.endpoint).origin : `https://${bucket}.s3.${t.region}.amazonaws.com`;
  const root = opts.endpoint ? `/${awsEncode(bucket)}` : "";
  const path = (key: string) => `${root}/${key.split("/").map(awsEncode).join("/")}`;
  const put = (key: string, text: string, headers: Record<string, string> = {}) => send(t, "s3", "PUT", origin, path(key), { body: text, headers: { "content-type": "application/json", ...headers } });
  return {
    async put(key, text) {
      const res = await put(key, text);
      if (!res.ok) throw new Error(`S3 put ${key}: ${await s3Problem(res)}`);
    },
    async create(key, text) {
      const res = await put(key, text, { "if-none-match": "*" });
      // 412: an object is there; 409: another conditional write to the key is under way
      if (res.status === 412 || res.status === 409) return false;
      if (!res.ok) throw new Error(`S3 put ${key}: ${await s3Problem(res)}`);
      return true;
    },
    async get(key) {
      const res = await send(t, "s3", "GET", origin, path(key));
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`S3 get ${key}: ${await s3Problem(res)}`);
      return res.text();
    },
    async list(prefix) {
      const keys: string[] = [];
      let token: string | undefined;
      do {
        const res = await send(t, "s3", "GET", origin, root || "/", { query: { "list-type": "2", prefix, ...(token ? { "continuation-token": token } : {}) } });
        if (!res.ok) throw new Error(`S3 list ${prefix}: ${await s3Problem(res)}`);
        const xml = await res.text();
        for (const m of xml.matchAll(/<Key>([^<]*)<\/Key>/g)) keys.push(xmlText(m[1]!));
        const truncated = /<IsTruncated>true<\/IsTruncated>/.test(xml);
        token = truncated ? xmlText(/<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(xml)?.[1] ?? "") : undefined;
        if (truncated && !token) throw new Error(`S3 list ${prefix}: a truncated listing with no continuation token`);
      } while (token);
      return keys;
    },
    async delete(key) {
      const res = await send(t, "s3", "DELETE", origin, path(key));
      if (!res.ok) throw new Error(`S3 delete ${key}: ${await s3Problem(res)}`);
    },
  };
}

/** The text of one Secrets Manager secret, its `SecretString`, read with GetSecretValue. Throws when it cannot be read. */
export async function readSecret(id: string, t: AwsTarget): Promise<string> {
  const res = await send(t, "secretsmanager", "POST", `https://secretsmanager.${t.region}.amazonaws.com`, "/", { headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "secretsmanager.GetSecretValue" }, body: JSON.stringify({ SecretId: id }) });
  let answer: { SecretString?: unknown; __type?: unknown } = {};
  try {
    answer = (await res.json()) as typeof answer;
  } catch {
    // reported below by what is missing
  }
  if (!res.ok) throw new Error(`Secrets Manager: secret ${id}: HTTP ${res.status}${typeof answer.__type === "string" ? ` ${answer.__type.slice(0, 100)}` : ""}`);
  if (typeof answer.SecretString !== "string" || !answer.SecretString) throw new Error(`Secrets Manager: secret ${id} has no SecretString`);
  return answer.SecretString;
}
