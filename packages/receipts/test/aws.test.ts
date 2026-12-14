// AWS without the AWS SDK, and without an AWS call: the signer against the signatures AWS publishes for its own S3
// examples, and the S3 store and the Secrets Manager read against a stand-in that checks every request's signature.
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { awsEncode, awsQuery, readSecret, s3Store, signV4 } from "../src/aws.ts";
import { awsStandIn, BUCKET, CREDENTIALS, REGION } from "./aws-stand-in.ts";

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

describe("Signature Version 4", () => {
  // AWS's worked examples for S3, "Signature Calculations for the Authorization Header: Transferring Payload in a Single
  // Chunk" (https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html): the example credentials,
  // 24 May 2013, us-east-1, bucket examplebucket, and the signature AWS gives for each request.
  const example = { region: "us-east-1", service: "s3", host: "examplebucket.s3.amazonaws.com", at: new Date("2013-05-24T00:00:00Z"), credentials: { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" } };
  const signature = (h: Record<string, string>) => /Signature=([0-9a-f]{64})$/.exec(h.authorization!)?.[1];

  it("signs AWS's GET Object, PUT Object, and list examples to the signatures AWS publishes", () => {
    const get = signV4({ ...example, method: "GET", path: "/test.txt", headers: { range: "bytes=0-9" }, payloadHash: sha256("") });
    expect(get.authorization).toContain("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,");
    expect(signature(get)).toBe("f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
    const put = signV4({ ...example, method: "PUT", path: `/${awsEncode("test$file.text")}`, headers: { date: "Fri, 24 May 2013 00:00:00 GMT", "x-amz-storage-class": "REDUCED_REDUNDANCY" }, payloadHash: sha256("Welcome to Amazon S3.") });
    expect(signature(put)).toBe("98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd");
    const list = signV4({ ...example, method: "GET", path: "/", query: { prefix: "J", "max-keys": "2" }, headers: {}, payloadHash: sha256("") });
    expect(signature(list)).toBe("34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");
  });

  it("orders the query by encoded name, then by value, as the canonical request wants", () => {
    // sorting the joined pairs would put "a-b=1" first, since "-" sorts before "="
    expect(awsQuery({ "a-b": "1", a: "2" })).toBe("a=2&a-b=1");
    expect(awsQuery({ prefix: "dir/a b", "list-type": "2", "continuation-token": "1+2/3=" })).toBe("continuation-token=1%2B2%2F3%3D&list-type=2&prefix=dir%2Fa%20b");
  });

  it("signs the session token of temporary credentials, which Lambda's are", () => {
    const h = signV4({ ...example, credentials: { ...example.credentials, sessionToken: "token" }, method: "GET", path: "/test.txt", headers: {}, payloadHash: sha256("") });
    expect(h["x-amz-security-token"]).toBe("token");
    expect(h.authorization).toContain("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,");
  });
});

describe("the S3 store", () => {
  const target = (aws: ReturnType<typeof awsStandIn>, timeoutMs?: number) => ({ region: REGION, credentials: CREDENTIALS, fetch: aws.fetch, ...(timeoutMs ? { timeoutMs } : {}) });

  it("reaches an S3-compatible server by path at its endpoint, its port in the signed host", async () => {
    const sent: { url: string; headers: Record<string, string> }[] = [];
    const store = s3Store("receipts", { region: "us-east-1", credentials: CREDENTIALS, fetch: async (input, init) => (sent.push({ url: String(input), headers: init!.headers as Record<string, string> }), new Response(null, { status: 200 })) }, { endpoint: "http://127.0.0.1:9000/" });
    await store.put("dir/a b+c~d%.json", "{}");
    await store.list("dir/");
    expect(sent.map((s) => s.url)).toEqual(["http://127.0.0.1:9000/receipts/dir/a%20b%2Bc~d%25.json", "http://127.0.0.1:9000/receipts?list-type=2&prefix=dir%2F"]);
    const [put] = sent;
    const again = signV4({ method: "PUT", host: "127.0.0.1:9000", path: "/receipts/dir/a%20b%2Bc~d%25.json", headers: { "content-type": "application/json" }, payloadHash: sha256("{}"), service: "s3", region: "us-east-1", credentials: CREDENTIALS, at: new Date(`${put!.headers["x-amz-date"]!.replace(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/, "$1-$2-$3T$4:$5:$6Z")}`) });
    expect(put!.headers.authorization).toBe(again.authorization);
  });

  it("puts, reads, lists page by page, and deletes, every request signed as S3 checks it", async () => {
    const aws = awsStandIn();
    aws.pageSize = 2;
    const store = s3Store(BUCKET, target(aws));
    for (const id of ["a", "b", "c", "d", "e"]) await store.put(`r/outbox/${id}.json`, `{"id":"${id}"}`);
    await store.put("r/other.json", "{}");
    expect(await store.get("r/outbox/c.json")).toBe('{"id":"c"}');
    expect(await store.list("r/outbox/")).toEqual(["a", "b", "c", "d", "e"].map((id) => `r/outbox/${id}.json`));
    // five keys at two a page: three listings, the later two with the token S3 gave
    expect(aws.requests.filter((r) => r.startsWith("GET s3 /?"))).toHaveLength(3);
    await store.delete("r/outbox/c.json");
    expect(await store.get("r/outbox/c.json")).toBeNull();
    expect(aws.objects.has("r/other.json")).toBe(true);
  });

  it("writes a key only when nothing is there, with S3's conditional write", async () => {
    const aws = awsStandIn();
    const store = s3Store(BUCKET, target(aws));
    expect(await store.create("pending/k.json", "first")).toBe(true);
    expect(await store.create("pending/k.json", "second")).toBe(false);
    expect(aws.objects.get("pending/k.json")).toBe("first");
  });

  it("throws on every answer but success, and reads a missing key as null", async () => {
    const aws = awsStandIn();
    const store = s3Store(BUCKET, target(aws));
    expect(await store.get("absent.json")).toBeNull();
    aws.s3Down = true;
    await expect(store.put("k.json", "{}")).rejects.toThrow("S3 put k.json: HTTP 503 ServiceUnavailable");
    await expect(store.create("k.json", "{}")).rejects.toThrow("HTTP 503");
    await expect(store.get("k.json")).rejects.toThrow("HTTP 503");
    await expect(store.list("")).rejects.toThrow("HTTP 503");
    await expect(store.delete("k.json")).rejects.toThrow("HTTP 503");
    // credentials the bucket does not accept
    aws.s3Down = false;
    const stranger = s3Store(BUCKET, { ...target(aws), credentials: { ...CREDENTIALS, secretAccessKey: "wrong" } });
    await expect(stranger.get("k.json")).rejects.toThrow("HTTP 403 SignatureDoesNotMatch");
  });

  it("gives up on a request that does not answer in time", async () => {
    const aws = awsStandIn();
    aws.s3Hangs = true;
    await expect(s3Store(BUCKET, target(aws, 50)).get("k.json")).rejects.toThrow(/timeout|aborted/i);
  });
});

describe("Secrets Manager", () => {
  it("reads a secret's string, and throws for one it cannot read", async () => {
    const aws = awsStandIn();
    aws.secrets.set("agentcore/key", "-----BEGIN PRIVATE KEY-----\n...");
    const t = { region: REGION, credentials: CREDENTIALS, fetch: aws.fetch };
    expect(await readSecret("agentcore/key", t)).toBe("-----BEGIN PRIVATE KEY-----\n...");
    expect(aws.requests).toEqual(["POST secretsmanager /"]);
    await expect(readSecret("agentcore/missing", t)).rejects.toThrow("Secrets Manager: secret agentcore/missing: HTTP 400 ResourceNotFoundException");
    await expect(readSecret("agentcore/key", { ...t, credentials: { ...CREDENTIALS, secretAccessKey: "wrong" } })).rejects.toThrow("InvalidSignatureException");
  });
});
