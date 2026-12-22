// The pack is the artefact counsel gets. It must verify as a whole, and fail as a whole when any receipt in it is
// touched or any cited receipt is absent.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createDelegation, createGateway, createIssuer, digestOf, generateKeyPair, loadPublicKey, RECEIPT_META_KEY, writeKeyPair, loadConfig, type KeyPair, type PublicKeyRef, type ReceiptBundle, type ReceiptPredicate } from "@agent-custody/receipts";
import { Ledger } from "../src/ledger.ts";
import { buildPack, signPack, verifyPack } from "../src/pack.ts";
import { serveMemoryHttp } from "../src/http.ts";
import type { Store } from "../src/stores.ts";

const value = (r: any) => JSON.parse(r.content[0].text);

describe("custody pack", () => {
  it("packs a fact's whole life behind the gateway, verifies, and fails when a receipt inside is touched", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pack-"));
    writeKeyPair(generateKeyPair(), join(dir, "keys"), "gateway");
    const principalKp = generateKeyPair();
    writeKeyPair(principalKp, join(dir, "keys"), "principal");
    const packKey = writeKeyPair(generateKeyPair(), join(dir, "keys"), "pack");
    const now = Date.now();
    writeFileSync(join(dir, "grant.json"), JSON.stringify(createDelegation(principalKp, { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["memory.write", "memory.read", "memory.hold", "memory.release", "memory.forget"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() })));
    writeFileSync(join(dir, "policy.cedar"), `permit(principal, action, resource);\n`);
    const ledgerFile = join(dir, "ledger.jsonl");
    writeFileSync(join(dir, "gateway.json"), JSON.stringify({ identity: { keyFile: "keys/gateway.key" }, upstream: { command: process.execPath, args: [join(import.meta.dirname, "..", "src", "cli.ts"), "serve", "--ledger", ledgerFile] }, grantFile: "grant.json", trustedPrincipalKeys: ["keys/principal.pub"], policyFile: "policy.cedar", receiptsDir: "receipts", logFile: "log.jsonl" }));
    const gw = await createGateway(loadConfig(join(dir, "gateway.json")));
    const w = await gw.handleCall({ name: "memory.write", arguments: { subject: "person:1", predicate: "email", value: "dana@example.com", space: "team:support" } });
    const factId = value(w).fact.factId;
    await gw.handleCall({ name: "memory.read", arguments: { subject: "person:1" } });
    await gw.handleCall({ name: "memory.write", arguments: { subject: "person:1", predicate: "tier", value: "gold", space: "team:support" } });
    await gw.handleCall({ name: "memory.hold", arguments: { factId, reason: "matter 12" } });
    await gw.handleCall({ name: "memory.release", arguments: { factId, reason: "matter closed" } });
    const f = await gw.handleCall({ name: "memory.forget", arguments: { factId, reason: "deletion request 4471" } });
    await gw.close();

    const pack = await buildPack(new Ledger(ledgerFile), join(dir, "receipts"), factId);
    expect(pack.history.map((e) => e.kind)).toEqual(["assert", "hold", "release", "forget"]);
    expect(pack.missingReceipts).toEqual([]);
    expect(pack.forget?.receiptId).toBe(String(f._meta?.[RECEIPT_META_KEY]));
    expect(pack.forget?.verification).toEqual({});
    expect(pack.blast.derivedFacts.map((x) => x.predicate)).toEqual(["tier"]);
    expect(Object.keys(pack.receipts).length).toBeGreaterThanOrEqual(5);
    // the fact itself is erased in the pack; the receipts inside still carry what was said at the time, as documented
    expect(pack.fact?.value).toBeNull();
    // the server has no forget key, so the forget keeps no digest
    expect(pack.fact?.forgotten?.digestKind).toBe("none");

    const gatewayPub = loadPublicKey(join(dir, "keys", "gateway.pub"));
    const keys = { issuerKeys: [], gatewayKeys: [gatewayPub], principalKeys: [loadPublicKey(join(dir, "keys", "principal.pub"))] };
    const env = signPack(pack, generateKeyPairFrom(packKey.keyFile));
    const ok = verifyPack(env, [loadPublicKey(packKey.pubFile)], keys);
    expect(ok.checks.filter((c) => !c.ok)).toEqual([]);
    expect(ok.ok).toBe(true);

    // The same key given only as an issuer key checks the receipts, but certifies no forget.
    expect(verifyPack(env, [loadPublicKey(packKey.pubFile)], { ...keys, issuerKeys: [gatewayPub], gatewayKeys: [] }).checks.filter((c) => !c.ok)).toEqual([{ name: "forget receipt names this fact and records the erasure", ok: false, detail: "no gateway key given; pass --gateway-key to certify a forget" }]);
    // A pack that shows the fact as erased with no forget event and no forget fails the forget.
    const unexplained = structuredClone(pack);
    unexplained.history = unexplained.history.filter((e) => e.kind !== "forget");
    unexplained.forget = null;
    expect(verifyPack(signPack(unexplained, generateKeyPairFrom(packKey.keyFile)), [loadPublicKey(packKey.pubFile)], keys).checks.filter((c) => !c.ok)).toEqual([{ name: "forget receipt names this fact and records the erasure", ok: false, detail: "forget receipt not in the pack" }]);
    // Store outcomes in the pack that differ from the signed result fail the forget.
    const edited = structuredClone(pack);
    edited.forget!.removedFrom = ["vec"];
    edited.forget!.verification = { vec: "verified" };
    expect(verifyPack(signPack(edited, generateKeyPairFrom(packKey.keyFile)), [loadPublicKey(packKey.pubFile)], keys).checks.filter((c) => !c.ok)).toEqual([{ name: "forget receipt names this fact and records the erasure", ok: false, detail: "the pack's store outcomes differ from the receipt's" }]);

    // without issuer keys the pack signature passes but the receipts are reported unchecked
    expect(verifyPack(env, [loadPublicKey(packKey.pubFile)]).ok).toBe(false);
    // a touched receipt inside the pack fails the whole pack, even though the pack's own signature is re-made
    const touched = structuredClone(pack);
    const someId = Object.keys(touched.receipts)[0]!;
    touched.receipts[someId]!.envelope.payload = touched.receipts[someId]!.envelope.payload.replace(/^(.)/, (c) => (c === "A" ? "B" : "A"));
    const bad = verifyPack(signPack(touched, generateKeyPairFrom(packKey.keyFile)), [loadPublicKey(packKey.pubFile)], keys);
    expect(bad.ok).toBe(false);
    expect(bad.checks.find((c) => c.name === `receipt ${someId.slice(0, 8)} verifies`)?.ok).toBe(false);
    // a wrong pack key fails at the first check
    expect(verifyPack(env, [loadPublicKey(join(dir, "keys", "gateway.pub"))], keys).checks[0]?.ok).toBe(false);

    // the CLI round trip
    const made = spawnSync(process.execPath, [join(import.meta.dirname, "..", "src", "cli.ts"), "pack", "--ledger", ledgerFile, "--receipts", join(dir, "receipts"), "--fact", factId, "--out", join(dir, "pack.json"), "--sign", packKey.keyFile], { encoding: "utf8", timeout: 60_000 });
    expect(made.status, made.stderr).toBe(0);
    expect(made.stdout).toMatch(/forgotten at/);
    const checked = spawnSync(process.execPath, [join(import.meta.dirname, "..", "src", "cli.ts"), "pack", "--verify", join(dir, "pack.json"), "--key", packKey.pubFile, "--gateway-key", join(dir, "keys", "gateway.pub"), "--principal-key", join(dir, "keys", "principal.pub")], { encoding: "utf8", timeout: 60_000 });
    expect(checked.status, checked.stdout + checked.stderr).toBe(0);
    expect(checked.stdout).toMatch(/RESULT: VERIFIED/);
  });

  it("reads the forget certificate from an error result: a forget that left a value in a store's search names the fact and what each store answered, and is not certified", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pack-lag-"));
    writeKeyPair(generateKeyPair(), join(dir, "keys"), "gateway");
    const principalKp = generateKeyPair();
    writeKeyPair(principalKp, join(dir, "keys"), "principal");
    const packKp = generateKeyPair();
    const now = Date.now();
    writeFileSync(join(dir, "grant.json"), JSON.stringify(createDelegation(principalKp, { version: "0.1", principal: "user_456", agent: "support-agent", scopes: ["memory.write", "memory.forget"], issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() })));
    writeFileSync(join(dir, "policy.cedar"), `permit(principal, action, resource);\n`);
    const ledgerFile = join(dir, "ledger.jsonl");
    // A store whose search always serves the entry, so a removal is stillIndexed.
    const lagging: Store = { name: "vec", put: async (fact) => fact.factId, delete: async () => {}, verifyDeleted: async () => false };
    const memory = await serveMemoryHttp(new Ledger(ledgerFile), { port: 0, tokens: ["pack-lag-token"], stores: [lagging], requireGateway: true, verify: { attempts: 1 } });
    process.env.PACK_LAG_TOKEN = "pack-lag-token";
    writeFileSync(join(dir, "gateway.json"), JSON.stringify({ identity: { keyFile: "keys/gateway.key" }, upstream: { url: memory.url, tokenEnv: "PACK_LAG_TOKEN" }, grantFile: "grant.json", trustedPrincipalKeys: ["keys/principal.pub"], policyFile: "policy.cedar", receiptsDir: "receipts", logFile: "log.jsonl" }));
    const gw = await createGateway(loadConfig(join(dir, "gateway.json")));
    try {
      const factId = value(await gw.handleCall({ name: "memory.write", arguments: { subject: "person:2", predicate: "email", value: "lee@example.com", space: "team:support" } })).fact.factId;
      const f = await gw.handleCall({ name: "memory.forget", arguments: { factId, reason: "deletion request 4472" } });
      expect(f.isError).toBe(true);

      const pack = await buildPack(new Ledger(ledgerFile), join(dir, "receipts"), factId);
      expect(pack.forget).toMatchObject({ receiptId: String(f._meta?.[RECEIPT_META_KEY]), verification: { vec: "stillIndexed" }, removedFrom: [] });
      const checked = verifyPack(signPack(pack, packKp), [packKp], { issuerKeys: [], gatewayKeys: [loadPublicKey(join(dir, "keys", "gateway.pub"))], principalKeys: [loadPublicKey(join(dir, "keys", "principal.pub"))] });
      expect(checked.checks.filter((c) => !c.ok)).toEqual([{ name: "forget receipt names this fact and records the erasure", ok: false, detail: "the receipt records that the value is still held" }]);
    } finally {
      await gw.close();
      await memory.close();
      delete process.env.PACK_LAG_TOKEN;
    }
  });

  it("certifies each fact that one memory.sweep forgot from its own entry, and never takes an <id>.authorization.json for the receipt", async () => {
    const { gw, gatewayKp, receipts, ledgerFile, keys } = await memoryGateway(["memory.write", "memory.sweep"]);
    const w = await gw.handleCall({ name: "memory.write", arguments: { subject: "person:3", predicate: "email", value: "kim@example.com", space: "team:support" } });
    const factId = value(w).fact.factId;
    const other = value(await gw.handleCall({ name: "memory.write", arguments: { subject: "person:5", predicate: "email", value: "sam@example.com", space: "team:support" } })).fact.factId;
    const swept = await gw.handleCall({ name: "memory.sweep", arguments: { reason: "90-day retention", before: new Date(Date.now() + 1000).toISOString() } });
    await gw.close();
    expect(value(swept).forgotten.map((f: { factId: string }) => f.factId).sort()).toEqual([factId, other].sort());
    const packKp = generateKeyPair();
    for (const id of [factId, other]) {
      const pack = await buildPack(new Ledger(ledgerFile), receipts, id);
      expect(pack.forget).toMatchObject({ receiptId: String(swept._meta?.[RECEIPT_META_KEY]), verification: {}, removedFrom: [] });
      expect(pack.history.find((e) => e.kind === "forget")).toMatchObject({ valueDigest: null, digestKind: "none" });
      expect(verifyPack(signPack(pack, packKp), [packKp], keys).checks.filter((c) => !c.ok)).toEqual([]);
    }

    // A gateway that stops after it forwards a call leaves <id>.authorization.json and no <id>.json. The receipt is missing, and the pack says so.
    const writeId = String(w._meta?.[RECEIPT_META_KEY]);
    const { execution: _execution, ...authorized } = predicateOf(join(receipts, `${writeId}.json`));
    await createIssuer(gatewayKp, receipts, join(receipts, "..", "other-log.jsonl")).authorize(authorized);
    rmSync(join(receipts, `${writeId}.json`));
    const without = await buildPack(new Ledger(ledgerFile), receipts, factId);
    expect(without.receipts[writeId]).toBeUndefined();
    expect(without.missingReceipts).toContain(writeId);
  });

  it("does not take a forget as certified from another tool's receipt, whatever the shape of its result", async () => {
    const { gw, gatewayKp, receipts, ledgerFile, keys } = await memoryGateway(["memory.write", "crm.note"]);
    const w = await gw.handleCall({ name: "memory.write", arguments: { subject: "person:4", predicate: "email", value: "ash@example.com", space: "team:support" } });
    await gw.close();
    const factId = value(w).fact.factId;
    // A signed receipt of another tool whose result has the shape of a forget's.
    const p = predicateOf(join(receipts, `${String(w._meta?.[RECEIPT_META_KEY])}.json`));
    const result = { content: [{ type: "text", text: JSON.stringify({ factId, erasedFromLedger: true }) }] };
    p.receiptId = "00000000-0000-4000-8000-000000000001";
    p.tool.name = "crm.note";
    p.execution = { ...p.execution, result, resultDigest: digestOf(result) } as ReceiptPredicate["execution"];
    await createIssuer(gatewayKp, receipts, join(receipts, "..", "other-log.jsonl")).issue(p);
    const ledger = new Ledger(ledgerFile);
    await ledger.forget({ factId, actor: "dpo", reason: "request", source: { receiptId: p.receiptId } });
    const pack = await buildPack(ledger, receipts, factId);
    const packKp = generateKeyPair();
    const checks = verifyPack(signPack(pack, packKp), [packKp], keys).checks;
    expect(checks.filter((c) => !c.ok)).toEqual([{ name: "forget receipt names this fact and records the erasure", ok: false, detail: "the receipt is not a memory.forget or memory.sweep result for this fact" }]);
  });

  it("certifies a forget only from the gateway's observed record of the call, signed by a given gateway key, never from another issuer's", async () => {
    const { gw, gatewayKp, receipts, ledgerFile, keys } = await memoryGateway(["memory.write", "memory.forget"]);
    const write = (subject: string) => gw.handleCall({ name: "memory.write", arguments: { subject, predicate: "email", value: `${subject}@example.com`, space: "team:support" } });
    const writes = [await write("person:6"), await write("person:7")];
    await gw.close();
    const ledger = new Ledger(ledgerFile);
    const packKp = generateKeyPair();
    // A memory.forget receipt with a result of the right shape, signed by this key, as the ledger's forget of the fact.
    const forged = async (w: (typeof writes)[number], receiptId: string, signer: KeyPair, change: (p: ReceiptPredicate) => void) => {
      const factId = value(w).fact.factId;
      const p = predicateOf(join(receipts, `${String(w._meta?.[RECEIPT_META_KEY])}.json`));
      const result = { content: [{ type: "text", text: JSON.stringify({ factId, valueDigest: null, digestKind: "none", erasedFromLedger: true, removedFrom: [], stillHeld: [], verification: {} }) }] };
      p.receiptId = receiptId;
      p.tool.name = "memory.forget";
      p.execution = { ...p.execution, result, resultDigest: digestOf(result) } as ReceiptPredicate["execution"];
      change(p);
      await createIssuer(signer, receipts, join(receipts, "..", `${receiptId}-log.jsonl`)).issue(p);
      await ledger.forget({ factId, actor: "dpo", reason: "request", source: { receiptId } });
      const env = signPack(await buildPack(ledger, receipts, factId), packKp);
      return (k: Parameters<typeof verifyPack>[2]) => verifyPack(env, [packKp], k).checks.filter((c) => !c.ok);
    };
    const failed = (detail: string) => [{ name: "forget receipt names this fact and records the erasure", ok: false, detail }];

    // An SDK's key checks its own receipt, and certifies nothing, given as an issuer key or as a gateway key.
    const sdkKp = generateKeyPair();
    const bySdk = await forged(writes[0]!, "00000000-0000-4000-8000-000000000002", sdkKp, (p) => {
      p.issuer = { kind: "sdk", keyid: sdkKp.keyid, version: "0" };
      p.principal = { id: p.principal.id, provenance: "claimed" };
      for (const part of [p.agent, p.tool, p.execution, p.policy!]) part.provenance = "claimed";
      p.facts = {};
      delete p.delegation;
      delete p.consumed;
    });
    expect(bySdk({ ...keys, issuerKeys: [sdkKp] })).toEqual(failed("the forget receipt is not signed by a given gateway key as the gateway"));
    expect(bySdk({ ...keys, gatewayKeys: [gatewayKp, sdkKp] })).toEqual(failed("the forget receipt is not signed by a given gateway key as the gateway"));
    // The gateway's key on a receipt that records the tool as claimed, not observed, certifies nothing either.
    const claimed = await forged(writes[1]!, "00000000-0000-4000-8000-000000000003", gatewayKp, (p) => (p.tool.provenance = "claimed"));
    expect(claimed(keys)).toEqual(failed("the forget receipt is not the gateway's observed record of the call"));
  });
});

/** A gateway in front of the memory server over stdio, with a grant for these tools. */
async function memoryGateway(scopes: string[]) {
  const dir = mkdtempSync(join(tmpdir(), "pack-gw-"));
  const gatewayKp = generateKeyPair();
  const principalKp = generateKeyPair();
  writeKeyPair(gatewayKp, join(dir, "keys"), "gateway");
  writeKeyPair(principalKp, join(dir, "keys"), "principal");
  const now = Date.now();
  writeFileSync(join(dir, "grant.json"), JSON.stringify(createDelegation(principalKp, { version: "0.1", principal: "user_456", agent: "support-agent", scopes, issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 3600_000).toISOString() })));
  writeFileSync(join(dir, "policy.cedar"), `permit(principal, action, resource);\n`);
  const ledgerFile = join(dir, "ledger.jsonl");
  writeFileSync(join(dir, "gateway.json"), JSON.stringify({ identity: { keyFile: "keys/gateway.key" }, upstream: { command: process.execPath, args: [join(import.meta.dirname, "..", "src", "cli.ts"), "serve", "--ledger", ledgerFile] }, grantFile: "grant.json", trustedPrincipalKeys: ["keys/principal.pub"], policyFile: "policy.cedar", receiptsDir: "receipts", logFile: "log.jsonl" }));
  const gw = await createGateway(loadConfig(join(dir, "gateway.json")));
  return { gw, gatewayKp, ledgerFile, receipts: join(dir, "receipts"), keys: { issuerKeys: [] as PublicKeyRef[], gatewayKeys: [gatewayKp], principalKeys: [principalKp] } };
}

const predicateOf = (file: string): ReceiptPredicate => JSON.parse(Buffer.from((JSON.parse(readFileSync(file, "utf8")) as ReceiptBundle).envelope.payload, "base64").toString()).predicate;

import { loadPrivateKey } from "@agent-custody/receipts";
function generateKeyPairFrom(keyFile: string) {
  return loadPrivateKey(keyFile);
}
