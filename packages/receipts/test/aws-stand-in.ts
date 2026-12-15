// A stand-in for the two AWS services the AgentCore interceptor calls, answered in process through the fetch it is
// given: S3 (put, conditional put, get, list in pages, delete) and Secrets Manager (GetSecretValue). It checks each
// request's Signature Version 4 signature by signing the request it received again, and refuses one that does not
// match, as AWS would. Any other URL goes to the real fetch, which the tests use for loopback servers only.
import { createHash } from "node:crypto";
import { signV4, type AwsCredentials } from "../src/aws.ts";

export const REGION = "eu-west-2";
export const BUCKET = "receipts-test";
export const CREDENTIALS: AwsCredentials = { accessKeyId: "AKIDSTANDIN", secretAccessKey: "stand-in-secret-key", sessionToken: "stand-in-session-token" };
/** the variables Lambda sets for a function, with the stand-in's credentials */
export const LAMBDA_ENV = { AWS_REGION: REGION, AWS_ACCESS_KEY_ID: CREDENTIALS.accessKeyId, AWS_SECRET_ACCESS_KEY: CREDENTIALS.secretAccessKey, AWS_SESSION_TOKEN: CREDENTIALS.sessionToken! };

export interface AwsStandIn {
  fetch: typeof fetch;
  objects: Map<string, string>;
  secrets: Map<string, string>;
  /** every request, as "METHOD service path?query" */
  requests: string[];
  /** S3 answers 503 while this is set */
  s3Down: boolean;
  /** S3 answers 503 to a write while this is set, and reads as usual */
  s3WritesFail: boolean;
  /** S3 does not answer while this is set: only the caller's timeout ends the request */
  s3Hangs: boolean;
  /** keys in one page of a listing */
  pageSize: number;
}

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const s3Error = (status: number, code: string) => new Response(`<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>${code}</Code><Message>${code}</Message></Error>`, { status, headers: { "content-type": "application/xml" } });
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/x-amz-json-1.1" } });
const escape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export function awsStandIn(): AwsStandIn {
  const s3Host = `${BUCKET}.s3.${REGION}.amazonaws.com`;
  const smHost = `secretsmanager.${REGION}.amazonaws.com`;
  const signedRight = (method: string, url: URL, headers: Headers, body: string, service: string) => {
    const auth = headers.get("authorization") ?? "";
    const m = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/\d{8}\/([^/]+)\/([^/]+)\/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=[0-9a-f]{64}$/.exec(auth);
    if (!m || m[1] !== CREDENTIALS.accessKeyId || m[2] !== REGION || m[3] !== service) return false;
    if (headers.get("x-amz-security-token") !== CREDENTIALS.sessionToken) return false;
    if (service === "s3" && headers.get("x-amz-content-sha256") !== sha256(body)) return false;
    const d = headers.get("x-amz-date") ?? "";
    const at = new Date(`${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}T${d.slice(9, 11)}:${d.slice(11, 13)}:${d.slice(13, 15)}Z`);
    const added = new Set(["host", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token"]);
    const given = Object.fromEntries(m[4]!.split(";").filter((n) => !added.has(n)).map((n) => [n, headers.get(n) ?? ""]));
    return signV4({ method, host: url.host, path: url.pathname, query: Object.fromEntries(url.searchParams), headers: given, payloadHash: sha256(body), service, region: REGION, credentials: CREDENTIALS, at }).authorization === auth;
  };
  const s: AwsStandIn = {
    objects: new Map(),
    secrets: new Map(),
    requests: [],
    s3Down: false,
    s3WritesFail: false,
    s3Hangs: false,
    pageSize: 1000,
    fetch: async (input, init) => {
      const url = new URL(String(input));
      if (url.host !== s3Host && url.host !== smHost) return fetch(input, init);
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      const body = typeof init?.body === "string" ? init.body : "";
      s.requests.push(`${method} ${url.host === s3Host ? "s3" : "secretsmanager"} ${url.pathname}${url.search}`);
      if (url.host === smHost) {
        if (!signedRight(method, url, headers, body, "secretsmanager")) return json(400, { __type: "InvalidSignatureException" });
        if (headers.get("x-amz-target") !== "secretsmanager.GetSecretValue") return json(400, { __type: "UnknownOperationException" });
        const id = (JSON.parse(body) as { SecretId: string }).SecretId;
        const v = s.secrets.get(id);
        return v === undefined ? json(400, { __type: "ResourceNotFoundException", message: "Secrets Manager can't find the specified secret." }) : json(200, { ARN: `arn:aws:secretsmanager:${REGION}:111122223333:secret:${id}`, Name: id, SecretString: v, VersionId: "v1", VersionStages: ["AWSCURRENT"] });
      }
      if (s.s3Hangs) return new Promise<Response>((_, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
      if (s.s3Down || (s.s3WritesFail && method === "PUT")) return s3Error(503, "ServiceUnavailable");
      if (!signedRight(method, url, headers, body, "s3")) return s3Error(403, "SignatureDoesNotMatch");
      if (method === "GET" && url.pathname === "/") {
        if (url.searchParams.get("list-type") !== "2") return s3Error(400, "InvalidArgument");
        const prefix = url.searchParams.get("prefix") ?? "";
        const all = [...s.objects.keys()].filter((k) => k.startsWith(prefix)).sort();
        const start = Number(url.searchParams.get("continuation-token") ?? "0");
        const page = all.slice(start, start + s.pageSize);
        const more = start + s.pageSize < all.length;
        return new Response(`<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>${BUCKET}</Name><Prefix>${escape(prefix)}</Prefix><KeyCount>${page.length}</KeyCount><MaxKeys>${s.pageSize}</MaxKeys><IsTruncated>${more}</IsTruncated>${page.map((k) => `<Contents><Key>${escape(k)}</Key><Size>${s.objects.get(k)!.length}</Size><StorageClass>STANDARD</StorageClass></Contents>`).join("")}${more ? `<NextContinuationToken>${start + s.pageSize}</NextContinuationToken>` : ""}</ListBucketResult>`, { headers: { "content-type": "application/xml" } });
      }
      const key = decodeURIComponent(url.pathname.slice(1));
      if (method === "PUT") {
        if (headers.get("if-none-match") === "*" && s.objects.has(key)) return s3Error(412, "PreconditionFailed");
        s.objects.set(key, body);
        return new Response(null, { status: 200 });
      }
      if (method === "GET") {
        const v = s.objects.get(key);
        return v === undefined ? s3Error(404, "NoSuchKey") : new Response(v, { headers: { "content-type": "application/json" } });
      }
      if (method === "DELETE") {
        s.objects.delete(key);
        return new Response(null, { status: 204 });
      }
      return s3Error(405, "MethodNotAllowed");
    },
  };
  return s;
}
