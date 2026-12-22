import { spawnSync } from "node:child_process";
import { createHash, webcrypto } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
import { afterEach, describe, expect, it } from "vitest";
import { createIssuer, generateKeyPair, publicKeyFromPem, type ReceiptBundle } from "@agent-custody/receipts";
import { buildCaseFile, parseCaseHtml, renderCaseFile, verifyCaseFile, verifyCaseHtml, type CaseFile } from "../src/case-file.ts";
import { decodeStatement, formatExplain } from "../src/explain.ts";
import { Ledger } from "../src/ledger.ts";

const vectors = JSON.parse(readFileSync(join(import.meta.dirname, "../../receipts/vectors/receipts.json"), "utf8"));
const cli = join(import.meta.dirname, "..", "src", "cli.ts");
const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

async function fixture(name = "gateway-precommit-executed", withLedger = false) {
  const vector = vectors.cases.find((c: any) => c.name === name);
  const bundle = structuredClone(vector.bundle) as ReceiptBundle;
  const id = decodeStatement(bundle).predicate.receiptId;
  const dir = mkdtempSync(join(tmpdir(), "custody-case-"));
  dirs.push(dir);
  writeFileSync(join(dir, `${id}.json`), JSON.stringify(bundle));
  const key = (name: string) => publicKeyFromPem(vectors.keys[name].publicKeyPem);
  const keys = { issuerKeys: vector.issuerKeys.map(key), principalKeys: vector.principalKeys.map(key), approvalKeys: (vector.approvalKeys ?? []).map(key), logKeys: vector.logKeys.map(key), upstreamKeys: (vector.upstreamKeys ?? []).map(key), ...(vector.logId ? { logId: vector.logId } : {}) };
  const ledger = withLedger ? new Ledger(join(dir, "ledger.jsonl")) : undefined;
  const file = await buildCaseFile({ receiptsDir: dir, keys, ...(ledger ? { ledger } : {}) }, id);
  return { file, keys, dir, id, ledger };
}

function scriptFrom(html: string): string {
  const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  expect(script).toBeTruthy();
  return script!;
}

async function runBrowser(html: string, dataOverride?: unknown): Promise<{ report: string; again: () => Promise<string> }> {
  const data = html.match(/<script id="case-data" type="application\/json">([\s\S]*?)<\/script>/)![1]!;
  let callback: (() => Promise<void>) | undefined;
  let resolve!: (value: string) => void;
  let pending = new Promise<string>((r) => { resolve = r; });
  const output = {
    set textContent(value: string) { if (value.includes("RESULT:")) resolve(value); },
  };
  const elements: Record<string, unknown> = {
    "case-data": { textContent: dataOverride === undefined ? data : JSON.stringify(dataOverride) },
    "fresh-report": output,
    verify: { addEventListener(_event: string, listener: () => Promise<void>) { callback = listener; } },
  };
  runInNewContext(scriptFrom(html), {
    crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, atob, btoa,
    document: { getElementById(id: string) { return elements[id]; } },
    // Network and DOM markup APIs are deliberately absent. The complete real script must run offline.
  }, { timeout: 2000 });
  const report = await pending;
  return { report, again: async () => { pending = new Promise<string>((r) => { resolve = r; }); await callback!(); return pending; } };
}

describe("offline case files", () => {
  it("bundles public keys, receipts, signed authorizations/proofs and ten answers without opening private capture", async () => {
    const { file, keys, dir, id } = await fixture();
    expect(file.verification.ok).toBe(true);
    expect(file.verification.trust).toBe("bundled");
    expect(file.verification.complete).toBe(false);
    expect(file.explanation).toMatch(/WHAT EVIDENCE\s+receipt/);
    expect(file.explanation).toContain("authorization committed as leaf");
    expect(file.explanation).toMatch(/WHAT NEEDS REVERSAL\s+unknown without a ledger/);
    expect(verifyCaseFile(file, keys).trust).toBe("independent");
    expect(verifyCaseFile(file, { issuerKeys: [generateKeyPair()], principalKeys: [] }).ok).toBe(false);
    // An issuer's adjacent private material and unsupported option properties are never read or serialized.
    mkdirSync(join(dir, "salts"));
    writeFileSync(join(dir, "salts", `${id}.json`), "LOCAL_SECRET_SALT");
    const another = await buildCaseFile({ receiptsDir: dir, keys: { ...keys, captureKey: Buffer.from("LOCAL_CAPTURE_KEY"), providerSecrets: { stripe: "LOCAL_PROVIDER_SECRET" } } as any }, id);
    expect(JSON.stringify(another)).not.toMatch(/LOCAL_SECRET_SALT|LOCAL_CAPTURE_KEY|LOCAL_PROVIDER_SECRET|PRIVATE KEY/);
    const captured = (await fixture("gateway-executed-private")).file;
    expect(decodeStatement(captured.pack.receipt).predicate.capture?.withheld.length).toBeGreaterThan(0);
    expect(captured.verification.receipts[captured.receiptId]!.checks.some((c) => c.detail?.includes("withheld"))).toBe(true);
    expect(captured.verification.complete).toBe(false);
  });

  it("bundles approval keys, so a receipt for a human-approved call verifies from the case file", async () => {
    const { file, keys, dir, id } = await fixture("gateway-approved-two-humans");
    expect(file.keys.approvalKeys).toHaveLength(2);
    expect(file.verification.ok).toBe(true);
    expect(verifyCaseFile(JSON.parse(JSON.stringify(file))).ok).toBe(true);
    expect(verifyCaseFile(file, keys).ok).toBe(true);
    // Independent keys replace the bundled set: without the approval keys, the approved receipt does not verify.
    expect(verifyCaseFile(file, { ...keys, approvalKeys: [] }).ok).toBe(false);
    const html = renderCaseFile(file);
    expect(verifyCaseHtml(html).ok).toBe(true);
    expect(verifyCaseHtml(html, keys).ok).toBe(true);
    expect((await runBrowser(html)).report).toContain("RESULT: VERIFIED");
    // The command line takes the keys as files, for the exported .json and for the exported .case.html.
    const keyFile = (name: string) => { const path = join(dir, `${name}.pub`); writeFileSync(path, vectors.keys[name].publicKeyPem); return path; };
    const keyArgs = ["--issuer-key", keyFile("approval-gateway"), "--principal-key", keyFile("approval-principal")];
    const approvalArgs = ["--approval-key", keyFile("human"), "--approval-key", keyFile("second-human")];
    for (const extension of ["json", "html"]) {
      const destination = join(dir, `approved.case.${extension}`);
      const made = spawnSync(process.execPath, [cli, "review", "--receipts", dir, "--case", id, "--out", destination, ...keyArgs, ...approvalArgs], { encoding: "utf8", timeout: 60_000 });
      expect(made.status, made.stderr).toBe(0);
      const checked = spawnSync(process.execPath, [cli, "review", "--verify-case", destination, ...keyArgs, ...approvalArgs], { encoding: "utf8", timeout: 60_000 });
      expect(checked.status, checked.stdout + checked.stderr).toBe(0);
      expect(checked.stdout).toContain("RESULT: VERIFIED");
      const without = spawnSync(process.execPath, [cli, "review", "--verify-case", destination, ...keyArgs], { encoding: "utf8", timeout: 60_000 });
      expect(without.status).toBe(1);
      expect(without.stdout).toContain("RESULT: NOT VERIFIED");
    }
  });

  it("treats missing keys as not checked and never trusts a saved successful report", async () => {
    const { file, dir, id } = await fixture();
    const bare = await buildCaseFile({ receiptsDir: dir }, id);
    expect(bare.verification.ok).toBe(false);
    expect(bare.verification.trust).toBe("none");
    expect(bare.verification.checks.find((c) => c.name === "issuer public keys supplied")?.detail).toContain("NOT CHECKED");
    file.pack.receipt.envelope.payload = "e30=";
    expect(file.verification.ok).toBe(true);
    expect(verifyCaseFile(file).ok).toBe(false);
    expect(renderCaseFile(file)).toContain("&quot;ok&quot;: false");
  });

  it.each(["receipt", "authorization", "proof", "authorization proof", "head", "authorization head"])("fails fresh verification after %s tampering", async (part) => {
    const { file, dir } = await fixture();
    const bundle = file.pack.receipt;
    if (part.startsWith("authorization")) {
      const statement = decodeStatement(bundle);
      const issuerKey = generateKeyPair();
      const issuer = createIssuer(issuerKey, dir, join(dir, "log.jsonl"));
      statement.predicate.issuer.keyid = issuerKey.keyid;
      const { execution: _execution, authorization: _authorization, ...authorizationPredicate } = statement.predicate;
      const auth = await issuer.authorize(authorizationPredicate);
      statement.predicate.authorization = auth;
      file.keys.issuerKeys = [{ keyid: issuerKey.keyid, pem: issuerKey.publicKey.export({ type: "spki", format: "pem" }).toString() }];
      file.pack.receipt = await issuer.issue(statement.predicate);
      // The saved answers belong to the old receipt. Rebuild them for the new one.
      file.explanation = formatExplain(file.pack, verifyCaseFile(file).receipts[file.receiptId] ?? null, file.withLedger);
      expect(verifyCaseFile(file).ok).toBe(true);
      if (part === "authorization") auth.envelope.signatures[0]!.sig = "AAAA";
      if (part === "authorization proof") auth.inclusion.leafIndex = 999;
      if (part === "authorization head") auth.treeHead.signatures[0]!.sig = "AAAA";
      file.pack.receipt = await issuer.issue(statement.predicate);
      const result = verifyCaseFile(file);
      const receiptResult = result.receipts[file.receiptId]!;
      // Re-sign and re-log the receipt after mutation: only the embedded authorization should fail.
      expect(receiptResult.checks.find((c) => c.name === "receipt signature (issuer key)")?.ok).toBe(true);
      expect(receiptResult.checks.some((c) => c.name.startsWith("authorization") && !c.ok)).toBe(true);
    } else if (part === "receipt") bundle.envelope.signatures[0]!.sig = "AAAA";
    else if (part === "proof") bundle.inclusion.leafIndex = 999;
    else bundle.treeHead.signatures[0]!.sig = "AAAA";
    expect(verifyCaseFile(file).ok).toBe(false);
    expect((await runBrowser(renderCaseFile(file))).report).toContain("RESULT: NOT VERIFIED");
  });

  it("fails when a saved answer is edited, in JSON and in HTML, and names the check", async () => {
    const { file, keys } = await fixture();
    const answers = (result: ReturnType<typeof verifyCaseFile>) => result.checks.find((c) => c.name.startsWith("ten answers match the signed receipt"))!;
    expect(answers(verifyCaseFile(file)).ok).toBe(true);
    expect(answers(verifyCaseFile(file, keys)).ok).toBe(true);
    // Each edit keeps the receipts and the keys intact. Only the exporter's text changes.
    const edits: [RegExp, string][] = [[/^(WHO AUTHORIZED IT\s+).*$/m, "$1cfo_alice (manual sign-off)"], [/^(WHAT IT DID\s+\S+ ).*$/m, "$1{\"amount\":500} -> executed"], [/^(WHY\s+).*$/m, "$1the policy permitted it after human review"]];
    for (const [pattern, replacement] of edits) {
      const forged = structuredClone(file);
      forged.explanation = forged.explanation.replace(pattern, replacement);
      expect(forged.explanation).not.toBe(file.explanation);
      for (const result of [verifyCaseFile(forged), verifyCaseFile(forged, keys), verifyCaseFile(parseCaseHtml(renderCaseFile(forged)))]) {
        expect(result.ok).toBe(false);
        expect(answers(result).ok).toBe(false);
        expect(result.receipts[file.receiptId]!.ok).toBe(true);
      }
    }
  });

  it("takes the verdict in the rebuilt answers only from the keys the reader gives, never from the keys in the file", async () => {
    const { file, keys } = await fixture();
    const verdict = (answers: string | undefined) => /^CAN I VERIFY IT\s+(.*)$/m.exec(answers ?? "")?.[1];
    expect(verdict(verifyCaseFile(file, keys).answers)).toMatch(/^VERIFIED/);
    // The file's own keys verify its receipts. The reader's issuer key does not.
    const other = verifyCaseFile(file, { ...keys, issuerKeys: [generateKeyPair()] });
    expect(other.ok).toBe(false);
    expect(verdict(other.answers)).toMatch(/^NOT VERIFIED/);
    expect(verdict(verifyCaseFile(file).answers)).toMatch(/^not checked here/);
  });

  it("reads a rendered HTML case through the same checks, and tells a reader that the page does not check itself", async () => {
    const { file, keys } = await fixture();
    const html = renderCaseFile(file);
    expect(parseCaseHtml(html)).toEqual(file);
    expect(verifyCaseFile(parseCaseHtml(html), keys).ok).toBe(true);
    expect(() => parseCaseHtml("<!doctype html><p>nothing here</p>")).toThrow("no case-data script");
    expect(html).toContain("This page does not check itself independently");
    expect(html).toContain('<html lang="en">');
    expect(html).toContain('id="themeToggle"');
    expect(html).toMatch(/Content-Security-Policy" content="default-src 'none'/);
    expect(html).toContain("--verify-case &lt;this file&gt;");
    expect((await runBrowser(html)).report).toContain("NOT CHECKED here: the ten answers");
    // A forged page that edits its data and its script together still fails the command.
    const forged = structuredClone(file);
    forged.explanation = forged.explanation.replace(/^(WHO AUTHORIZED IT\s+).*$/m, "$1cfo_alice");
    expect(forged.explanation).not.toBe(file.explanation);
    expect(verifyCaseFile(parseCaseHtml(renderCaseFile(forged)), keys).ok).toBe(false);
  });

  it("fails a page whose visible text or number of data copies differs from its data, and prints the rebuilt answers", async () => {
    const { file, keys } = await fixture();
    const html = renderCaseFile(file);
    const genuine = verifyCaseHtml(html, keys);
    expect(genuine.ok).toBe(true);
    expect(genuine.checks[0]).toMatchObject({ name: "page is exactly what its case data renders", ok: true });
    expect(genuine.answers).toBe(file.explanation);
    // Only the visible answer changes. The data, the script, and the CSP hash stay as they were.
    const visible = html.replace(/(WHO AUTHORIZED IT\s+)[^\n<]*/, "$1cfo_alice (manual sign-off)");
    expect(visible).not.toBe(html);
    const forged = verifyCaseHtml(visible, keys);
    expect(forged.ok).toBe(false);
    expect(forged.checks[0]!.ok).toBe(false);
    expect(forged.answers).toBe(file.explanation);
    // The genuine data hides in a comment, and a forged copy is the element that a browser uses.
    const lie = structuredClone(file);
    lie.explanation = lie.explanation.replace(/^(WHO AUTHORIZED IT\s+).*$/m, "$1cfo_alice (manual sign-off)");
    const data = html.match(/<script id="case-data" type="application\/json">[\s\S]*?<\/script>/)![0];
    const smuggled = renderCaseFile(lie).replace("<body>", `<body><!--${data}-->`);
    expect(parseCaseHtml(smuggled)).toEqual(file);
    expect(verifyCaseHtml(smuggled, keys).ok).toBe(false);
  });

  it("names what the answers check covers: the unsigned ledger snapshot is not attested", async () => {
    const { file, keys } = await fixture("gateway-precommit-executed", true);
    const name = "ten answers match the signed receipt and the unsigned ledger snapshot";
    // An exporter that invents a belief, and rebuilds the answers to match, passes. The check says what it does not cover.
    file.pack.written.push({ factId: "f".repeat(36), subject: "refund", predicate: "refund_approved_by", value: "cfo_alice", space: "org", actor: "x", provenance: "attested", source: { receiptId: file.receiptId }, validFrom: "2026-01-01T00:00:00.000Z", validTo: null } as never);
    file.pack.status["f".repeat(36)] = "believed";
    file.explanation = formatExplain(file.pack, verifyCaseFile(file).receipts[file.receiptId] ?? null, file.withLedger);
    const result = verifyCaseFile(file, keys);
    const check = result.checks.find((c) => c.name === name)!;
    expect(check.ok).toBe(true);
    expect(check.detail).toContain("unsigned ledger snapshot");
    expect(check.detail).toContain("not attested");
    expect(result.answers).toContain("refund_approved_by");
  });

  it("checks every included receipt's signature and id, and marks absent cited evidence incomplete", async () => {
    const { file, ledger } = await fixture("gateway-precommit-executed", true);
    expect(file.verification.complete).toBe(true);
    const other = await fixture("sdk-executed");
    file.keys.issuerKeys.push(...other.file.keys.issuerKeys);
    file.pack.receipts[other.id] = other.file.pack.receipt;
    expect(verifyCaseFile(file).ok).toBe(true);
    file.pack.receipts[other.id]!.envelope.signatures[0]!.sig = "AAAA";
    expect(verifyCaseFile(file).ok).toBe(false);
    file.pack.receipts[other.id] = file.pack.receipt;
    expect(verifyCaseFile(file).checks.find((c) => c.name === `receipt ${other.id} matches its id`)?.ok).toBe(false);
    delete file.pack.receipts[other.id];
    file.pack.downstream.receipts.push({ receiptId: other.id, timestamp: "2026-01-01", status: "executed", tool: "test", consumed: [], consumedWithheld: false });
    const missing = verifyCaseFile(file);
    expect(missing.ok).toBe(false);
    expect(missing.complete).toBe(false);
    expect(missing.checks.find((c) => c.name === "all cited receipts included")?.ok).toBe(false);
    await ledger!.close();
  });

  it("includes consumed beliefs' source receipts and preserves unknown/missing evidence caveats", async () => {
    const { file, dir, ledger } = await fixture("sdk-executed", true);
    const source = await fixture("gateway-executed");
    writeFileSync(join(dir, `${source.id}.json`), JSON.stringify(source.file.pack.receipt));
    const { fact } = await ledger!.assert({ subject: "acct:42", predicate: "plan", value: "enterprise", space: "org", actor: "test", provenance: "attested", source: { receiptId: source.id } });
    const issuerKey = generateKeyPair();
    const issuer = createIssuer(issuerKey, dir, join(dir, "log.jsonl"));
    // a gateway's receipt: only a gateway records what the session had been shown
    const predicate = { ...decodeStatement(source.file.pack.receipt).predicate, receiptId: file.receiptId };
    predicate.issuer.keyid = issuerKey.keyid;
    predicate.consumed = { factIds: [fact.factId], provenance: "observed" };
    await issuer.issue(predicate);
    const keys = { issuerKeys: [issuerKey, ...source.keys.issuerKeys], principalKeys: source.keys.principalKeys };
    const built = await buildCaseFile({ receiptsDir: dir, ledger, keys }, file.receiptId);
    expect(Object.keys(built.pack.receipts)).toContain(source.id);
    expect(built.verification.ok).toBe(true);
    expect(built.verification.complete).toBe(true);
    built.pack.consumed.unknown.push("unknown-fact");
    expect(verifyCaseFile(built).complete).toBe(false);
    expect((await runBrowser(renderCaseFile(built))).report).toContain("INCOMPLETE");
    rmSync(join(dir, `${source.id}.json`));
    const missing = await buildCaseFile({ receiptsDir: dir, ledger, keys }, file.receiptId);
    expect(missing.pack.missingReceipts).toContain(source.id);
    expect(missing.verification.complete).toBe(false);
    expect(missing.verification.ok).toBe(false);
    expect((await runBrowser(renderCaseFile(missing))).report).toContain("RESULT: NOT VERIFIED");
    await ledger!.close();
  });

  it("rejects malformed artifacts, path-like ids, and mislabeled public keys", async () => {
    const { file, dir } = await fixture();
    for (const value of [null, {}, { ...file, pack: null }, { ...file, keys: { issuerKeys: [] } }, { ...file, receiptId: "../private-key" }]) {
      expect(verifyCaseFile(value as CaseFile).ok).toBe(false);
    }
    await expect(buildCaseFile({ receiptsDir: dir }, "../private-key")).rejects.toThrow("invalid receipt id");
    file.keys.issuerKeys[0]!.keyid = "0".repeat(64);
    expect(verifyCaseFile(file).ok).toBe(false);
    expect((await runBrowser(renderCaseFile(file))).report).toContain("fingerprint mismatch");
  });

  describe("negative verification cases for the case file (#284)", () => {
    const structure = (result: ReturnType<typeof verifyCaseFile>) => result.checks.find((c) => c.name === "case file structure")!;
    const named = (result: ReturnType<typeof verifyCaseFile>, name: string) => result.checks.find((c) => c.name === name)!;

    it("rejects a malformed consumed fact", async () => {
      const { file } = await fixture();
      const forged = structuredClone(file);
      forged.pack.consumed.facts.push({ factId: "bad", source: { receiptId: "not-a-uuid" } } as never);
      const result = verifyCaseFile(forged);
      expect(result.ok).toBe(false);
      expect(structure(result).ok).toBe(false);
      expect(structure(result).detail).toBe("malformed belief snapshot");
    });

    it("rejects a malformed downstream receipt summary", async () => {
      const { file } = await fixture();
      const forged = structuredClone(file);
      forged.pack.downstream.receipts.push({ receiptId: "not-a-uuid" } as never);
      const result = verifyCaseFile(forged);
      expect(result.ok).toBe(false);
      expect(structure(result).ok).toBe(false);
      expect(structure(result).detail).toBe("malformed downstream snapshot");
    });

    it("rejects a malformed downstream derived fact", async () => {
      const { file } = await fixture();
      const forged = structuredClone(file);
      forged.pack.downstream.derivedFacts.push({ factId: "bad", source: { receiptId: "not-a-uuid" } } as never);
      const result = verifyCaseFile(forged);
      expect(result.ok).toBe(false);
      expect(structure(result).ok).toBe(false);
      expect(structure(result).detail).toBe("malformed downstream snapshot");
    });

    it("rejects a non-string log id", async () => {
      const { file } = await fixture();
      const forged = structuredClone(file);
      forged.keys.logId = 42 as never;
      const result = verifyCaseFile(forged);
      expect(result.ok).toBe(false);
      expect(structure(result).ok).toBe(false);
      expect(structure(result).detail).toBe("malformed log id");
    });

    it("rejects a malformed receipt-map key", async () => {
      const { file } = await fixture();
      const forged = structuredClone(file);
      forged.pack.receipts["not-a-uuid"] = forged.pack.receipt;
      const result = verifyCaseFile(forged);
      expect(result.ok).toBe(false);
      expect(structure(result).ok).toBe(false);
      expect(structure(result).detail).toBe("malformed receipt map");
    });

    it("rejects a pack that names another receipt", async () => {
      const { file } = await fixture();
      const forged = structuredClone(file);
      forged.pack.receiptId = "f".repeat(36);
      const result = verifyCaseFile(forged);
      expect(result.ok).toBe(false);
      expect(structure(result).ok).toBe(false);
      expect(structure(result).detail).toBe("case file and action pack must name the same receipt");
    });

    it("rejects a public key that is not a PEM", async () => {
      const { file } = await fixture();
      const forged = structuredClone(file);
      forged.keys.issuerKeys[0]!.pem = "not a pem";
      const result = verifyCaseFile(forged);
      expect(result.ok).toBe(false);
      expect(structure(result).ok).toBe(false);
      expect(structure(result).detail).toBe("malformed public keys (only public SPKI PEM is accepted)");
    });

    it("fails verification when the own receipt cannot be decoded, and says the answers cannot be read", async () => {
      const { file } = await fixture();
      const forged = structuredClone(file);
      // A signature entry whose keyid is not a string: the envelope is malformed, so the receipt fails its signature
      // check and nothing in it can be read.
      forged.pack.receipt = { envelope: { payloadType: "application/vnd.in-toto+json", payload: "e30=", signatures: [{ keyid: 42, sig: "AAAA" }] } } as never;
      const result = verifyCaseFile(forged);
      expect(result.ok).toBe(false);
      expect(named(result, `receipt ${file.receiptId} verifies`).ok).toBe(false);
      expect(named(result, `receipt ${file.receiptId} verifies`).detail).toContain("receipt signature (issuer key)");
      const answers = named(result, "ten answers match the signed receipt and the unsigned ledger snapshot");
      expect(answers.ok).toBe(false);
      expect(answers.detail).toBe("the receipt cannot be read");
    });

    it("buildCaseFile rejects a mismatched public-key fingerprint", async () => {
      const { file, keys, dir, id } = await fixture();
      expect(keys.principalKeys.length).toBeGreaterThan(0);
      const bad = { ...keys, principalKeys: [{ ...keys.principalKeys[0], keyid: "0".repeat(64) }] };
      await expect(buildCaseFile({ receiptsDir: dir, keys: bad }, id)).rejects.toThrow("invalid principalKeys public key or fingerprint");
      expect(file.verification.ok).toBe(true);
    });

    it("buildCaseFile rejects a cited receipt id that is not a UUID", async () => {
      const { file, dir, ledger } = await fixture("sdk-executed", true);
      const source = await fixture("gateway-executed");
      writeFileSync(join(dir, `${source.id}.json`), JSON.stringify(source.file.pack.receipt));
      const { fact } = await ledger!.assert({ subject: "acct:42", predicate: "plan", value: "enterprise", space: "org", actor: "test", provenance: "attested", source: { receiptId: "not-a-uuid" } });
      const issuerKey = generateKeyPair();
      const issuer = createIssuer(issuerKey, dir, join(dir, "log.jsonl"));
      const predicate = decodeStatement(file.pack.receipt).predicate;
      predicate.issuer.keyid = issuerKey.keyid;
      predicate.consumed = { factIds: [fact.factId], provenance: "observed" };
      await issuer.issue(predicate);
      const keys = { issuerKeys: [issuerKey, ...source.keys.issuerKeys], principalKeys: source.keys.principalKeys };
      await expect(buildCaseFile({ receiptsDir: dir, ledger, keys }, file.receiptId)).rejects.toThrow("invalid cited receipt id");
      await ledger!.close();
    });
  });

  it("runs its exact embedded WebCrypto verifier offline, automatically and by button, under a matching CSP hash", async () => {
    const { file } = await fixture();
    file.explanation += '\n</script><img src="https://attacker.invalid" onerror="evil()">';
    const html = renderCaseFile(file);
    expect(html).toContain("default-src 'none'");
    expect(html).toContain(`script-src 'sha256-${createHash("sha256").update(scriptFrom(html)).digest("base64")}'`);
    expect(html).not.toMatch(/<img|<script[^>]+src=|<link[^>]+href=/);
    expect(html).toContain("\\u003c/script>");
    expect(html).toContain("&lt;img");
    expect(html).toContain("not independently attested");
    const browser = await runBrowser(html);
    expect(browser.report).toContain("RESULT: VERIFIED AGAINST BUNDLED KEYS");
    expect(browser.report).toContain("authorization signature (issuer key)");
    expect(browser.report).toContain("INCOMPLETE");
    expect(await browser.again()).toContain("RESULT: VERIFIED AGAINST BUNDLED KEYS");
    const changed = structuredClone(file);
    changed.receiptId = "f".repeat(36);
    expect((await runBrowser(html, changed)).report).toContain("RESULT: NOT VERIFIED");
  });
});
