// Aspect: approvals through the enterprise IdP, by OpenID CIBA. Source: src/approval-idp.ts, src/gateway.ts, src/verify.ts
// Run:    node examples/68-ciba-approvals.ts
//
// A refund needs a person's approval, and the person answers through the company's identity provider, not with a key
// of their own. The gateway holds the call and asks the IdP to authenticate the approver named in the config, with the
// digest of the exact refund. The IdP's signed ID token is the approval: the gateway checks it against the IdP's keys
// and forwards the call once. A verifier that trusts the IdP, by its issuer and key set, accepts the approval and labels
// it as attested by the IdP's key. A refusal at the IdP is a denial receipt. The IdP here is a fixture on loopback that approves the first
// request and refuses the second.
import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer } from "node:http";
import { readFileSync, writeFileSync } from "node:fs";
import type { IdpKey } from "../src/approval-idp.ts";
import { loadConfig } from "../src/config.ts";
import { loadPublicKey } from "../src/crypto.ts";
import { createGateway, RECEIPT_META_KEY } from "../src/gateway.ts";
import type { ReceiptBundle } from "../src/receipt.ts";
import { formatReport, verifyBundle } from "../src/verify.ts";
import { buildFixture } from "../scripts/fixture.ts";
import { out, step } from "./_out.ts";

step(1, "a fixture IdP: a CIBA backchannel endpoint, a token endpoint, and its key set");
const idpKey = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...(idpKey.publicKey.export({ format: "jwk" }) as Record<string, string>), kid: "example-1", use: "sig", alg: "RS256" } as IdpKey;
const mint = (claims: object) => {
  const part = (v: object) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const signed = `${part({ alg: "RS256", kid: "example-1" })}.${part(claims)}`;
  return `${signed}.${sign("sha256", Buffer.from(signed), idpKey.privateKey).toString("base64url")}`;
};
const asked = new Map<string, URLSearchParams>();
let answered = 0;
const idp = createServer((req, res) => {
  let body = "";
  req.on("data", (chunk) => body += chunk);
  req.on("end", () => {
    const json = (status: number, value: unknown) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(value)); };
    if (req.url === "/jwks") return json(200, { keys: [jwk] });
    const form = new URLSearchParams(body);
    if (req.url === "/bc-authorize") {
      const id = randomUUID();
      asked.set(id, form);
      console.log(`   the IdP is asked to reach ${form.get("login_hint")} about ${JSON.parse(form.get("authorization_details")!)[0].amount} ${JSON.parse(form.get("authorization_details")!)[0].currency}`);
      return json(200, { auth_req_id: id, expires_in: 60, interval: 1 });
    }
    const request = asked.get(form.get("auth_req_id") ?? "");
    if (!request) return json(400, { error: "invalid_grant" });
    if (++answered > 1) return json(400, { error: "access_denied" });
    const details = JSON.parse(request.get("authorization_details")!);
    const now = Math.floor(Date.now() / 1000);
    json(200, { access_token: "never-kept", token_type: "Bearer", authorization_details: details, id_token: mint({ iss: "https://login.example.com", sub: "alice", aud: "gateway", iat: now, exp: now + 300, authorization_details: details }) });
  });
});
await new Promise<void>((resolve) => idp.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${(idp.address() as { port: number }).port}`;

const fx = buildFixture(out("68-ciba-approvals"));
const cfg = JSON.parse(readFileSync(fx.configFile, "utf8"));
process.env.EXAMPLE_CIBA_SECRET = "example-client-secret";
cfg.approvals = {
  usedDir: "approvals-used",
  idp: { issuer: "https://login.example.com", backchannelEndpoint: `${base}/bc-authorize`, tokenEndpoint: `${base}/token`, jwksUri: `${base}/jwks`, clientId: "gateway", clientSecretEnv: "EXAMPLE_CIBA_SECRET", binding: "authorization_details" },
  tools: [{ tool: "stripe.refund", idp: { approver: "alice@example.com" } }],
};
writeFileSync(fx.configFile, JSON.stringify(cfg, null, 2));
const gateway = await createGateway(loadConfig(fx.configFile));
const refund = () => gateway.handleCall({ name: "stripe.refund", arguments: { customer_id: "cust_123", amount: 2500, currency: "GBP" } });
const bundleOf = (r: { _meta?: Record<string, unknown> }) => JSON.parse(readFileSync(`${fx.receiptsDir}/${String(r._meta?.[RECEIPT_META_KEY])}.json`, "utf8")) as ReceiptBundle;
const keys = { issuerKeys: [loadPublicKey(fx.gatewayPub)], principalKeys: [loadPublicKey(fx.principalPub)] };

try {
  step(2, "the agent sends a refund; the gateway holds it until the approver answers at the IdP");
  const approved = await refund();
  assert.equal(approved.isError, undefined);
  console.log(`   forwarded: ${JSON.stringify(approved.content)}`);

  step(3, "a verifier that trusts the IdP, by its issuer and key set, accepts the approval, attested by the IdP's key");
  const trusted = { issuer: "https://login.example.com", keys: [jwk], clientId: "gateway" };
  const report = verifyBundle(bundleOf(approved), { ...keys, idp: trusted });
  assert.equal(report.ok, true);
  const signature = report.checks.find((c) => c.name === "approval signature (IdP key)")!;
  console.log(`   ${signature.name}: ${signature.detail}`);
  assert.match(signature.detail!, /attested by the IdP's key example-1 .*not by the approver's own key/);
  assert.match(formatReport(report), /through the IdP https:\/\/login\.example\.com, attested by the IdP's key/);
  assert.doesNotMatch(JSON.stringify(bundleOf(approved)), /never-kept/);
  // without the IdP's keys, nothing stands in for them; and the same keys trusted for another issuer, as with an IdP that
  // shares its keys across tenants, do not approve
  assert.equal(verifyBundle(bundleOf(approved), keys).ok, false);
  assert.equal(verifyBundle(bundleOf(approved), { ...keys, idp: { ...trusted, issuer: "https://login.example.com/another-tenant" } }).ok, false);

  step(4, "the same refund again: the approver refuses at the IdP, and the call is denied");
  const refused = await refund();
  console.log(`   ${(refused.content as { text: string }[])[0]!.text}`);
  assert.equal(refused.isError, true);
  assert.match((refused.content as { text: string }[])[0]!.text, /approval rejected: the approver refused the request at the IdP/);
  // a denial receipt is an authentic record, and verifies without the IdP's keys
  assert.equal(verifyBundle(bundleOf(refused), keys).ok, true);
} finally {
  await gateway.close();
  idp.close();
}
console.log("\nOK");
