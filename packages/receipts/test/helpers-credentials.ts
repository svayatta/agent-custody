// Helpers shared by the tests of a credential per user: a gateway config on the fixture, receipts read back, and both verifiers.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect } from "vitest";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { publicKeyFromPem as webKey, verifyBundle as webVerify } from "../../../site/verifier/verify-web.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { loadConfig } from "../src/config.ts";
import { RECEIPT_META_KEY } from "../src/gateway.ts";
import type { ReceiptBundle, ReceiptPredicate, ReceiptStatement } from "../src/receipt.ts";
import { verifyBundle } from "../src/verify.ts";
import { buildFixture, type Fixture } from "../scripts/fixture.ts";
import type { FixtureIssuer } from "../scripts/oauth-issuer.ts";

export const GATEWAY_AUDIENCE = "https://tools.example/mcp";
export const statementOf = (bundle: ReceiptBundle) => JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString()) as ReceiptStatement;
export const readBundle = (dir: string, id: string) => JSON.parse(readFileSync(join(dir, `${id}.json`), "utf8")) as ReceiptBundle;
export const textOf = (r: CallToolResult) => (r.content[0] as { text: string }).text;

export const edit = (file: string, change: (c: Record<string, any>) => void) => {
  const c = JSON.parse(readFileSync(file, "utf8")) as Record<string, any>;
  change(c);
  writeFileSync(file, JSON.stringify(c, null, 2));
};

export const freePort = () => new Promise<number>((resolve) => {
  const s = createServer().listen(0, "127.0.0.1", () => {
    const p = (s.address() as AddressInfo).port;
    s.close(() => resolve(p));
  });
});

/** a new fixture, and a gateway config on it with these upstreams, `oauth`, and a policy that permits every call */
export function gatewayConfig(as: FixtureIssuer, upstreams: Record<string, unknown>[], change: (c: Record<string, any>) => void = () => {}) {
  const fx = buildFixture(mkdtempSync(join(tmpdir(), "agent-custody-user-credentials-")));
  edit(fx.configFile, (c) => {
    delete c.upstream;
    c.upstreams = upstreams;
    c.facts = [];
    c.oauth = { issuer: as.issuer, audience: GATEWAY_AUDIENCE, clockSkewSeconds: 0 };
    change(c);
  });
  writeFileSync(join(fx.dir, "policy.cedar"), "permit(principal, action, resource);\n");
  return { fx, cfg: loadConfig(fx.configFile) };
}

export const receiptOf = (fx: Fixture, r: CallToolResult) => readBundle(fx.receiptsDir, String(r._meta?.[RECEIPT_META_KEY]));
export const predicateOf = (fx: Fixture, r: CallToolResult): ReceiptPredicate => statementOf(receiptOf(fx, r)).predicate;

/** the receipt verifies in the TypeScript verifier and in the browser verifier */
export async function expectVerifies(fx: Fixture, bundle: ReceiptBundle) {
  const ts = verifyBundle(bundle, { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)] });
  expect(ts.checks.filter((c) => !c.ok)).toEqual([]);
  const logLeaves = readFileSync(fx.logFile, "utf8").trim().split("\n").map((l) => JSON.parse(l) as string);
  const web = await webVerify(bundle, { issuerKeys: [await webKey(readFileSync(fx.gatewayPub, "utf8"))], principalKeys: [await webKey(readFileSync(fx.principalPub, "utf8"))], logLeaves });
  expect(web.checks.filter((c: { ok: boolean }) => !c.ok)).toEqual([]);
}
