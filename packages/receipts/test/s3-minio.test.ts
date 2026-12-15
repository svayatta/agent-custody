// The S3 store against a real S3-compatible server, which checks every signature itself: the stand-in in
// aws-stand-in.ts re-signs with the same signer, so it cannot find a fault in it. The `minio` job in
// .github/workflows/test.yml runs MinIO and sets TEST_S3_ENDPOINT, TEST_S3_ACCESS_KEY, and TEST_S3_SECRET_KEY; without
// them this file skips. MinIO answers a write with `If-None-Match: *` to a key that is there with 412, as S3 does.
import { createHash, randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { s3Store, signV4 } from "../src/aws.ts";

const endpoint = process.env.TEST_S3_ENDPOINT;
const credentials = { accessKeyId: process.env.TEST_S3_ACCESS_KEY ?? "", secretAccessKey: process.env.TEST_S3_SECRET_KEY ?? "" };
const REGION = "us-east-1";
const BUCKET = "agent-custody-test";

describe.skipIf(!endpoint)("the S3 store against MinIO", () => {
  const seen: string[] = [];
  const target = { region: REGION, credentials, fetch: (async (input, init) => {
    const res = await fetch(input, init);
    seen.push(`${init?.method ?? "GET"} ${new URL(String(input)).search.includes("list-type=2") ? "list" : "object"} ${res.status}`);
    return res;
  }) as typeof fetch };
  const store = s3Store(BUCKET, target, { endpoint });

  it("makes its bucket", async () => {
    const at = new Date();
    const origin = new URL(endpoint!);
    const headers = signV4({ method: "PUT", host: origin.host, path: `/${BUCKET}`, headers: {}, payloadHash: createHash("sha256").update("").digest("hex"), service: "s3", region: REGION, credentials, at });
    delete headers.host;
    const res = await fetch(`${origin.origin}/${BUCKET}`, { method: "PUT", headers, signal: AbortSignal.timeout(10_000) });
    // 409 BucketAlreadyOwnedByYou: a run before this one made it
    expect([200, 409], await res.text()).toContain(res.status);
  });

  it("writes, reads, lists, and deletes keys with a space, unicode, +, ~, and %", async () => {
    const run = `keys-${randomUUID()}/`;
    const names = ["a b.json", "ünïcödé-€.json", "a+b.json", "a~b.json", "100%.json"].map((n) => `${run}${n}`);
    for (const k of names) await store.put(k, JSON.stringify({ k }));
    for (const k of names) expect(await store.get(k)).toBe(JSON.stringify({ k }));
    expect((await store.list(run)).sort()).toEqual([...names].sort());
    for (const k of names) await store.delete(k);
    for (const k of names) expect(await store.get(k)).toBeNull();
    expect(await store.list(run)).toEqual([]);
  });

  it("writes a key only when nothing is there, and gets 412 the second time", async () => {
    const k = `create-${randomUUID()}/decision.json`;
    seen.length = 0;
    expect(await store.create(k, "first")).toBe(true);
    expect(await store.create(k, "second")).toBe(false);
    expect(seen).toEqual(["PUT object 200", "PUT object 412"]);
    expect(await store.get(k)).toBe("first");
    await store.delete(k);
  });

  it("lists past one page of 1000 keys", async () => {
    const run = `page-${randomUUID()}/`;
    const keys = Array.from({ length: 1001 }, (_, i) => `${run}${String(i).padStart(4, "0")}.json`);
    for (let i = 0; i < keys.length; i += 50) await Promise.all(keys.slice(i, i + 50).map((k) => store.put(k, "{}")));
    seen.length = 0;
    expect((await store.list(run)).sort()).toEqual(keys);
    expect(seen).toEqual(["GET list 200", "GET list 200"]);
    for (let i = 0; i < keys.length; i += 50) await Promise.all(keys.slice(i, i + 50).map((k) => store.delete(k)));
  }, 60_000);

  it("is refused when the signature is wrong", async () => {
    const wrong = s3Store(BUCKET, { ...target, credentials: { ...credentials, secretAccessKey: `${credentials.secretAccessKey}x` } }, { endpoint });
    await expect(wrong.put(`refused-${randomUUID()}.json`, "{}")).rejects.toThrow("HTTP 403 SignatureDoesNotMatch");
  });
});
