// The ledger exists so a wrong belief can be found, dated, and undone without losing what the agent believed at the time.
// Every test here is a question a platform owner asks after a memory incident.
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { testDb, type TestDb } from "../../receipts/test/pg.ts";
import { Ledger, forgetDigest, type AssertEvent, type Fact } from "../src/ledger.ts";
import { PostgresStore, openStore, type EventStore } from "../src/storage.ts";

/** A clock the tests advance by hand, so transaction time is exact. */
function clock(start = "2026-09-01T00:00:00.000Z") {
  let t = new Date(start);
  return { now: () => t, set: (iso: string) => (t = new Date(iso)) };
}

/**
 * Postgres runs in-process through PGlite, the real engine compiled to WebAssembly, or on the server that
 * TEST_DATABASE_URL names (receipts/test/pg.ts), one table per test; the same SQL a pg Pool would run.
 */
let pg: TestDb;
let tables = 0;
beforeAll(async () => {
  pg = await testDb();
});
afterAll(async () => {
  await pg.close();
});

const backends: [string, () => string | EventStore][] = [
  ["jsonl", () => join(mkdtempSync(join(tmpdir(), "state-ledger-")), "ledger.jsonl")],
  ["sqlite", () => join(mkdtempSync(join(tmpdir(), "state-ledger-")), "ledger.sqlite")],
  ["postgres", () => new PostgresStore(pg, { table: `ledger_${++tables}` })],
];

/** An assert event as a store holds it, for the tests that put events in a store without the ledger's checks. */
function stored(factId: string, txTime: string, fact: Partial<Fact> = {}, supersedes: string | null = null): AssertEvent {
  return { eventId: `event-${factId}`, kind: "assert", txTime, fact: { factId, subject: "s", predicate: "p", value: factId, space: "org", actor: "x", source: { receiptId: null }, provenance: "attested", validFrom: txTime, validTo: null, confidence: null, ...fact }, supersedes };
}

describe.each(backends)("fact ledger on %s", (name, file) => {
  const store = (): EventStore => {
    const f = file();
    return typeof f === "string" ? openStore(f) : f;
  };

  it("answers what is believed now, filtered by space, subject and predicate", async () => {
    const l = new Ledger(file(), clock());
    await l.assert({ subject: "acct:42", predicate: "plan", value: "pro", space: "org", actor: "agent:support" });
    await l.assert({ subject: "acct:42", predicate: "owner", value: "dana", space: "org", actor: "agent:support" });
    await l.assert({ subject: "acct:42", predicate: "plan", value: "trial", space: "user:me", actor: "user:me" });
    expect((await l.asOf({ space: "org" })).map((f) => f.value)).toEqual(["pro", "dana"]);
    expect((await l.asOf({ subject: "acct:42", predicate: "plan" })).map((f) => f.space)).toEqual(["org", "user:me"]);
  });

  it("records the repair of a store entry the ledger has no fact for, under that entry's fact id, and refuses one it has", async () => {
    const l = new Ledger(file(), clock());
    const kept = await l.assert({ subject: "acct:42", predicate: "plan", value: "pro", space: "org", actor: "agent:support" });
    const ev = await l.repair({ factId: "orphan-1", store: "vec", externalId: "row-1", actor: "ops", reason: "append failed" });
    expect(await l.history("orphan-1")).toEqual([ev]);
    expect(await l.get("orphan-1")).toBeUndefined();
    expect((await l.asOf()).map((f) => f.factId)).toEqual([kept.fact.factId]);
    await expect(l.repair({ factId: kept.fact.factId, store: "vec", externalId: "row-2", actor: "ops", reason: "x" })).rejects.toThrow(/is in the ledger/);
  });

  it("lets the first record of a fact id win: a repair then blocks a late assert, and a repair of the same entry adds no second event", async () => {
    const l = new Ledger(file(), clock());
    const first = await l.repair({ factId: "orphan-2", store: "vec", externalId: "row-1", actor: "ops", reason: "append failed" });
    expect(await l.repair({ factId: "orphan-2", store: "vec", externalId: "row-1", actor: "ops", reason: "again" })).toEqual(first);
    await expect(l.assert({ factId: "orphan-2", subject: "acct:42", predicate: "plan", value: "pro", space: "org", actor: "agent:support" })).rejects.toThrow(/claimed by a repair/);
    expect(await l.history("orphan-2")).toEqual([first]);
    expect(await l.get("orphan-2")).toBeUndefined();
  });

  it("keeps one outcome when an assert and a repair of the same fact id start together", async () => {
    const l = new Ledger(file(), clock());
    const input = { factId: "race-1", subject: "acct:42", predicate: "plan", value: "pro", space: "org", actor: "agent:support" };
    const results = await Promise.allSettled([l.assert(input), l.repair({ factId: "race-1", store: "vec", externalId: "row-1", actor: "ops", reason: "x" })]);
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(await l.history("race-1")).toHaveLength(1);
  });

  it("superseding a fact ends its validity where the replacement begins, so the old value is still true for its own interval", async () => {
    const c = clock();
    const l = new Ledger(file(), c);
    const a = await l.assert({ subject: "acct:42", predicate: "plan", value: "pro", space: "org", actor: "agent:support", validFrom: "2026-08-01T00:00:00.000Z" });
    c.set("2026-09-10T00:00:00.000Z");
    await l.assert({ subject: "acct:42", predicate: "plan", value: "enterprise", space: "org", actor: "agent:sales", supersedes: a.fact.factId, validFrom: "2026-09-10T00:00:00.000Z" });
    expect((await l.asOf({ validAt: "2026-08-15T00:00:00.000Z" })).map((f) => f.value)).toEqual(["pro"]);
    expect((await l.asOf({ validAt: "2026-09-10T00:00:00.000Z" })).map((f) => f.value)).toEqual(["enterprise"]);
    expect((await l.asOf({ validAt: "2026-09-10T00:00:00.000Z" }))[0]!.actor).toBe("agent:sales");
  });

  it("distinguishes when a fact was true from when the ledger learned it", async () => {
    const c = clock("2026-09-05T00:00:00.000Z");
    const l = new Ledger(file(), c);
    // Learned on the 5th that the contract had been signed on the 1st.
    await l.assert({ subject: "deal:7", predicate: "status", value: "signed", space: "org", actor: "agent:ops", validFrom: "2026-09-01T00:00:00.000Z" });
    // On the 3rd the deal was signed, but nobody knew yet.
    expect(await l.asOf({ validAt: "2026-09-03T00:00:00.000Z", txAt: "2026-09-03T00:00:00.000Z" })).toEqual([]);
    expect((await l.asOf({ validAt: "2026-09-03T00:00:00.000Z" })).map((f) => f.value)).toEqual(["signed"]);
  });

  it("retracting a wrong fact removes it from now but not from what was believed before the retraction", async () => {
    const c = clock();
    const l = new Ledger(file(), c);
    const bad = await l.assert({ subject: "acct:42", predicate: "owner", value: "mallory", space: "org", actor: "agent:intern", source: { receiptId: "r-1" } });
    c.set("2026-09-02T00:00:00.000Z");
    const r = await l.retract({ factId: bad.fact.factId, actor: "user:admin", reason: "poisoned by a tool result" });
    expect(await l.asOf()).toEqual([]);
    expect((await l.asOf({ validAt: "2026-09-01T12:00:00.000Z", txAt: "2026-09-01T12:00:00.000Z" })).map((f) => f.value)).toEqual(["mallory"]);
    expect((await l.history(bad.fact.factId)).map((e) => e.kind)).toEqual(["assert", "retract"]);
    expect(r.reason).toBe("poisoned by a tool result");
  });

  it("retracting the replacement restores the fact it superseded", async () => {
    const c = clock();
    const l = new Ledger(file(), c);
    const good = await l.assert({ subject: "acct:42", predicate: "plan", value: "pro", space: "org", actor: "agent:support" });
    c.set("2026-09-02T00:00:00.000Z");
    const bad = await l.assert({ subject: "acct:42", predicate: "plan", value: "free", space: "org", actor: "agent:intern", supersedes: good.fact.factId });
    expect((await l.asOf()).map((f) => f.value)).toEqual(["free"]);
    c.set("2026-09-03T00:00:00.000Z");
    await l.retract({ factId: bad.fact.factId, actor: "user:admin", reason: "wrong" });
    expect((await l.asOf()).map((f) => f.value)).toEqual(["pro"]);
    // and the restored fact can be superseded again, by a better write this time
    c.set("2026-09-04T00:00:00.000Z");
    await l.assert({ subject: "acct:42", predicate: "plan", value: "enterprise", space: "org", actor: "agent:sales", supersedes: good.fact.factId });
    expect((await l.asOf()).map((f) => f.value)).toEqual(["enterprise"]);
  });

  it("refuses to supersede a fact that is unknown, already superseded, or retracted, and refuses a replacement that starts earlier", async () => {
    const c = clock();
    const l = new Ledger(file(), c);
    const a = await l.assert({ subject: "s", predicate: "p", value: 1, space: "org", actor: "x", validFrom: "2026-09-01T00:00:00.000Z" });
    await expect(l.assert({ subject: "s", predicate: "p", value: 2, space: "org", actor: "x", supersedes: "nope" })).rejects.toThrow(/unknown fact/);
    await expect(l.assert({ subject: "s", predicate: "p", value: 2, space: "org", actor: "x", supersedes: a.fact.factId, validFrom: "2026-08-01T00:00:00.000Z" })).rejects.toThrow(/cannot start before/);
    c.set("2026-09-02T00:00:00.000Z");
    const b = await l.assert({ subject: "s", predicate: "p", value: 2, space: "org", actor: "x", supersedes: a.fact.factId });
    await expect(l.assert({ subject: "s", predicate: "p", value: 3, space: "org", actor: "x", supersedes: a.fact.factId })).rejects.toThrow(/already superseded/);
    await l.retract({ factId: b.fact.factId, actor: "x", reason: "wrong" });
    await expect(l.assert({ subject: "s", predicate: "p", value: 3, space: "org", actor: "x", supersedes: b.fact.factId })).rejects.toThrow(/is retracted/);
    await expect(l.retract({ factId: b.fact.factId, actor: "x", reason: "again" })).rejects.toThrow(/already retracted/);
  });

  it("persists every event as one JSON line and reopens to the same beliefs", async () => {
    const c = clock();
    const f = file();
    const l = new Ledger(f, c);
    const a = await l.assert({ subject: "s", predicate: "p", value: 1, space: "org", actor: "x", source: { receiptId: "r-9" } });
    c.set("2026-09-02T00:00:00.000Z");
    await l.assert({ subject: "s", predicate: "p", value: 2, space: "org", actor: "y", supersedes: a.fact.factId });
    if (name === "jsonl") {
      const lines = readFileSync(f as string, "utf8").trim().split("\n");
      expect(lines).toHaveLength(2);
      expect(JSON.parse(lines[0]!).fact.source).toEqual({ receiptId: "r-9" });
    }
    const reopened = new Ledger(f, c);
    expect(await reopened.count()).toBe(2);
    expect(await reopened.asOf()).toEqual(await l.asOf());
    expect((await reopened.asOf({ validAt: "2026-09-01T12:00:00.000Z" })).map((x) => x.value)).toEqual([1]);
  });

  it("a claimed fact is quarantined until an attested party confirms it, and the confirmation has its own transaction time", async () => {
    const c = clock();
    const f = file();
    const l = new Ledger(f, c);
    const claimed = await l.assert({ subject: "acct:42", predicate: "owner", value: "dana", space: "org", actor: "sdk-bot" });
    const attested = await l.assert({ subject: "acct:42", predicate: "plan", value: "pro", space: "org", actor: "support-agent", provenance: "attested", source: { receiptId: "r-1" } });
    expect((await l.asOf({ include: "attested" })).map((f) => f.factId)).toEqual([attested.fact.factId]);
    expect((await l.asOf()).map((f) => f.provenance)).toEqual(["claimed", "attested"]);
    c.set("2026-09-02T00:00:00.000Z");
    const ok = await l.confirm({ factId: claimed.fact.factId, actor: "support-agent", source: { receiptId: "r-2" } });
    expect(ok.kind).toBe("confirm");
    expect((await l.asOf({ include: "attested" })).map((f) => f.factId).sort()).toEqual([claimed.fact.factId, attested.fact.factId].sort());
    // before the confirmation was recorded, the fact was still in quarantine
    expect((await l.asOf({ include: "attested", validAt: "2026-09-01T12:00:00.000Z", txAt: "2026-09-01T12:00:00.000Z" })).map((f) => f.factId)).toEqual([attested.fact.factId]);
    expect((await l.history(claimed.fact.factId)).map((e) => e.kind)).toEqual(["assert", "confirm"]);
    await expect(l.confirm({ factId: claimed.fact.factId, actor: "x" })).rejects.toThrow(/already attested/);
    await expect(l.confirm({ factId: attested.fact.factId, actor: "x" })).rejects.toThrow(/already attested/);
    await expect(l.confirm({ factId: "nope", actor: "x" })).rejects.toThrow(/unknown fact/);
    // a retraction that is for a claimed fact only is refused once the fact has left quarantine, however it left
    for (const fact of [claimed, attested]) await expect(l.retract({ factId: fact.fact.factId, actor: "sdk-bot", reason: "wrong", claimedOnly: true })).rejects.toThrow(/attested or confirmed/);
    await l.retract({ factId: claimed.fact.factId, actor: "x", reason: "wrong" });
    await expect(l.confirm({ factId: claimed.fact.factId, actor: "x" })).rejects.toThrow(/is retracted/);
    const draft = await l.assert({ subject: "acct:42", predicate: "note", value: "call back", space: "org", actor: "sdk-bot" });
    expect((await l.retract({ factId: draft.fact.factId, actor: "sdk-bot", reason: "wrong", claimedOnly: true })).kind).toBe("retract");
    const reopened = new Ledger(f, c);
    expect(await reopened.count()).toBe(6);
  });

  it("forgetting erases the value from the file, keeps its digest, stops believing it, and survives reopening", async () => {
    const c = clock();
    const f = file();
    const l = new Ledger(f, c);
    const secret = await l.assert({ subject: "person:1", predicate: "ssn", value: "123-45-6789", space: "org", actor: "intake", provenance: "attested", source: { receiptId: "r-1" } });
    await l.assert({ subject: "person:1", predicate: "plan", value: "pro", space: "org", actor: "intake" });
    c.set("2026-09-03T00:00:00.000Z");
    const ev = await l.forget({ factId: secret.fact.factId, actor: "user:dpo", reason: "deletion request 4471", source: { receiptId: "r-9" }, keepDigest: true });
    expect(ev.kind).toBe("forget");
    expect(ev.valueDigest).toMatch(/^[0-9a-f]{64}$/);
    if (typeof f === "string") {
      const raw = readFileSync(f, "latin1");
      expect(raw).not.toContain("123-45-6789");
      expect(raw).toContain(ev.valueDigest);
    }
    expect((await l.asOf({ subject: "person:1" })).map((x) => x.predicate)).toEqual(["plan"]);
    expect((await l.history(secret.fact.factId)).map((e) => e.kind)).toEqual(["assert", "forget"]);
    expect((await l.facts()).find((x) => x.factId === secret.fact.factId)).toMatchObject({ value: null, forgotten: { valueDigest: ev.valueDigest, at: "2026-09-03T00:00:00.000Z" } });
    // what was believed before the erasure still answers, without the value
    expect((await l.asOf({ subject: "person:1", validAt: "2026-09-02T00:00:00.000Z", txAt: "2026-09-02T00:00:00.000Z" })).map((x) => [x.predicate, x.value])).toEqual([["ssn", null], ["plan", "pro"]]);
    const reopened = new Ledger(f, c);
    expect(await reopened.count()).toBe(3);
    expect(await reopened.asOf({ subject: "person:1" })).toHaveLength(1);
    await expect(l.forget({ factId: secret.fact.factId, actor: "x", reason: "again" })).rejects.toThrow(/already forgotten/);
    await expect(l.forget({ factId: "nope", actor: "x", reason: "x" })).rejects.toThrow(/unknown fact/);
  });

  it("provenance is ranked: include verified leaves out attested, include attested leaves out claimed", async () => {
    const l = new Ledger(file(), clock());
    await l.assert({ subject: "s", predicate: "a", value: 1, space: "org", actor: "x" });
    await l.assert({ subject: "s", predicate: "b", value: 2, space: "org", actor: "x", provenance: "attested" });
    await l.assert({ subject: "s", predicate: "c", value: 3, space: "org", actor: "x", provenance: "verified" });
    expect((await l.asOf({ include: "verified" })).map((f) => f.predicate)).toEqual(["c"]);
    expect((await l.asOf({ include: "attested" })).map((f) => f.predicate)).toEqual(["b", "c"]);
    expect((await l.asOf()).map((f) => f.predicate)).toEqual(["a", "b", "c"]);
    const v = (await l.asOf({ include: "verified" }))[0]!;
    await expect(l.confirm({ factId: v.factId, actor: "x" })).rejects.toThrow(/already attested/);
  });

  it("a legal hold refuses forget and sweep until released; a sweep forgets what was learned before the cutoff", async () => {
    const c = clock("2026-09-01T00:00:00.000Z");
    const l = new Ledger(file(), c);
    const old = await l.assert({ subject: "p:1", predicate: "email", value: "a@x", space: "org", actor: "x" });
    const kept = await l.assert({ subject: "p:2", predicate: "email", value: "b@x", space: "org", actor: "x" });
    const other = await l.assert({ subject: "p:3", predicate: "email", value: "c@x", space: "team", actor: "x" });
    c.set("2026-09-10T00:00:00.000Z");
    const recent = await l.assert({ subject: "p:4", predicate: "email", value: "d@x", space: "org", actor: "x" });
    await l.hold({ factId: kept.fact.factId, actor: "legal", reason: "litigation 12" });
    expect(await l.held(kept.fact.factId)).toBe(true);
    await expect(l.forget({ factId: kept.fact.factId, actor: "x", reason: "request" })).rejects.toThrow(/legal hold/);
    await expect(l.hold({ factId: kept.fact.factId, actor: "legal", reason: "again" })).rejects.toThrow(/already on hold/);
    const r = await l.sweep({ before: "2026-09-05T00:00:00.000Z", space: "org", actor: "retention", reason: "90 days" });
    expect(r.forgotten.map((e) => e.factId)).toEqual([old.fact.factId]);
    expect(r.held).toEqual([kept.fact.factId]);
    expect((await l.facts()).find((f) => f.factId === other.fact.factId)?.forgotten).toBeUndefined();
    expect((await l.facts()).find((f) => f.factId === recent.fact.factId)?.forgotten).toBeUndefined();
    await l.release({ factId: kept.fact.factId, actor: "legal", reason: "matter closed" });
    expect(await l.held(kept.fact.factId)).toBe(false);
    await expect(l.release({ factId: kept.fact.factId, actor: "legal", reason: "twice" })).rejects.toThrow(/not on hold/);
    expect((await l.forget({ factId: kept.fact.factId, actor: "x", reason: "request" })).kind).toBe("forget");
    expect((await l.history(kept.fact.factId)).map((e) => e.kind)).toEqual(["assert", "hold", "release", "forget"]);
  });

  it("a forget key turns the kept digest into an HMAC, without a key a forget keeps a plain digest only on request, and keepDigest false keeps nothing", async () => {
    const f1 = file();
    const a = new Ledger(f1, { ...clock(), forgetKey: "secret-one" });
    const b = new Ledger(file(), { ...clock(), forgetKey: "secret-two" });
    const plain = new Ledger(file(), clock());
    const write = async (l: Ledger) => (await l.assert({ subject: "p:1", predicate: "email", value: "dana@example.com", space: "org", actor: "x" })).fact.factId;
    const ea = await a.forget({ factId: await write(a), actor: "dpo", reason: "request" });
    const eb = await b.forget({ factId: await write(b), actor: "dpo", reason: "request" });
    const ep = await plain.forget({ factId: await write(plain), actor: "dpo", reason: "request", keepDigest: true });
    // Anyone can test a guess of a short value against a plain hash: without a key, the default keeps none.
    expect(await plain.forget({ factId: await write(plain), actor: "dpo", reason: "request" })).toMatchObject({ digestKind: "none", valueDigest: null });
    expect(ea.digestKind).toBe("hmac-sha256");
    expect(eb.digestKind).toBe("hmac-sha256");
    expect(ep.digestKind).toBe("sha256");
    expect(ea.valueDigest).not.toBe(eb.valueDigest);
    expect(ea.valueDigest).not.toBe(ep.valueDigest);
    if (typeof f1 === "string") expect(readFileSync(f1, "utf8")).not.toContain("dana@example.com");
    // the same secret reproduces the digest, which is how the ledger proves what it erased to someone shown the key
    const again = new Ledger(file(), { ...clock(), forgetKey: "secret-one" });
    await again.assert({ factId: ea.factId, subject: "p:1", predicate: "email", value: "dana@example.com", space: "org", actor: "x" });
    expect((await again.forget({ factId: ea.factId, actor: "dpo", reason: "request" })).valueDigest).toBe(ea.valueDigest);
    const none = new Ledger(file(), { ...clock(), forgetKey: "secret-one" });
    const en = await none.forget({ factId: await write(none), actor: "dpo", reason: "request", keepDigest: false });
    expect(en).toMatchObject({ digestKind: "none", valueDigest: null });
    expect((await none.facts())[0]?.forgotten).toMatchObject({ digestKind: "none", valueDigest: null });
    expect((await none.sweep({ before: new Date(Date.now() + 1000).toISOString(), actor: "r", reason: "r", keepDigest: false })).forgotten).toEqual([]);
  });

  it("refuses a supersession when the replacement has another space, subject, or predicate", async () => {
    const l = new Ledger(file(), clock());
    const kept = await l.assert({ subject: "acct:7", predicate: "credit_limit", value: 1000, space: "org", actor: "finance", provenance: "verified" });
    const other = { subject: "acct:7", predicate: "credit_limit", value: 1, space: "org", actor: "intern", supersedes: kept.fact.factId };
    await expect(l.assert({ ...other, space: "team:intern" })).rejects.toThrow(/same space, subject, and predicate/);
    await expect(l.assert({ ...other, subject: "acct:8" })).rejects.toThrow(/same space, subject, and predicate/);
    await expect(l.assert({ ...other, predicate: "note" })).rejects.toThrow(/same space, subject, and predicate/);
    expect((await l.asOf({ space: "org", include: "verified" })).map((f) => f.factId)).toEqual([kept.fact.factId]);
    expect(await l.count()).toBe(1);
  });

  it("does not apply a stored supersession from another space, subject, or predicate", async () => {
    // The facts have one provenance, so only the scope rule decides.
    const s = store();
    await s.append(stored("kept", "2026-08-01T00:00:00.000Z"));
    await s.append(stored("other-space", "2026-08-02T00:00:00.000Z", { space: "team:intern" }, "kept"));
    await s.append(stored("other-subject", "2026-08-03T00:00:00.000Z", { subject: "t" }, "kept"));
    await s.append(stored("other-predicate", "2026-08-04T00:00:00.000Z", { predicate: "q" }, "kept"));
    const l = new Ledger(s, clock());
    expect((await l.asOf({ space: "org", subject: "s", predicate: "p" })).map((f) => f.factId)).toEqual(["kept"]);
    expect((await l.asOf()).map((f) => f.factId)).toEqual(["kept", "other-space", "other-subject", "other-predicate"]);
    expect((await l.get("kept"))?.validTo).toBeNull();
    expect((await l.facts()).map((f) => f.validTo)).toEqual([null, null, null, null]);
  });

  it("a replacement of lower provenance than its target does not apply, in any read, until a confirmation lifts it", async () => {
    const c = clock();
    const l = new Ledger(file(), c);
    const kept = await l.assert({ subject: "acct:7", predicate: "credit_limit", value: 1000, space: "org", actor: "finance", provenance: "attested" });
    c.set("2026-09-02T00:00:00.000Z");
    const claim = await l.assert({ subject: "acct:7", predicate: "credit_limit", value: 1000000, space: "org", actor: "sdk-bot", supersedes: kept.fact.factId });
    const values = async (include: "all" | "attested" | "verified") => (await l.asOf({ space: "org", include })).map((f) => f.value);
    expect(await values("attested")).toEqual([1000]);
    expect(await values("all")).toEqual([1000, 1000000]);
    expect((await l.get(kept.fact.factId))?.validTo).toBeNull();
    expect((await l.facts()).map((f) => f.validTo)).toEqual([null, null]);
    // a confirmation moves the replacement out of quarantine, and every read then applies it
    c.set("2026-09-03T00:00:00.000Z");
    await l.confirm({ factId: claim.fact.factId, actor: "support-agent" });
    expect(await values("attested")).toEqual([1000000]);
    expect(await values("all")).toEqual([1000000]);
    expect((await l.get(kept.fact.factId))?.validTo).toBe("2026-09-02T00:00:00.000Z");
    expect((await l.asOf({ include: "attested", txAt: "2026-09-02T12:00:00.000Z" })).map((f) => f.value)).toEqual([1000]);
  });

  it("a fact stays current and replaceable while a write of lower provenance names it, and after that write is forgotten", async () => {
    // an attested fact and a claimed write
    const c = clock();
    const l = new Ledger(file(), c);
    const write = async (value: number, provenance: "claimed" | "attested" | "verified", supersedes?: string) => (await l.assert({ subject: "acct:7", predicate: "credit_limit", value, space: "org", actor: "x", provenance, ...(supersedes ? { supersedes } : {}) })).fact.factId;
    const first = await write(1, "attested");
    const claim = await write(2, "claimed", first);
    expect((await l.get(first))?.validTo).toBeNull();
    await l.forget({ factId: claim, actor: "x", reason: "request" });
    expect((await l.get(first))?.validTo).toBeNull();
    expect((await l.asOf({ include: "attested" })).map((f) => f.value)).toEqual([1]);
    c.set("2026-09-03T00:00:00.000Z");
    await write(3, "attested", first);
    expect((await l.asOf()).map((f) => f.value)).toEqual([3]);

    // a verified fact, in a store that holds writes of lower provenance from an earlier version
    const s = store();
    await s.append(stored("kept", "2026-08-01T00:00:00.000Z", { provenance: "verified" }));
    await s.append(stored("claim", "2026-08-02T00:00:00.000Z", { provenance: "claimed" }, "kept"));
    await s.append({ eventId: "confirm-claim", kind: "confirm", txTime: "2026-08-03T00:00:00.000Z", factId: "claim", actor: "x", source: { receiptId: null } });
    await s.append(stored("note", "2026-08-04T00:00:00.000Z", { provenance: "attested" }, "kept"));
    const old = new Ledger(s, c);
    for (const include of ["verified", "attested", "all"] as const) expect((await old.asOf({ include })).map((f) => f.factId)).toContain("kept");
    expect((await old.get("kept"))?.validTo).toBeNull();
    expect((await old.facts()).find((f) => f.factId === "kept")?.validTo).toBeNull();
    await old.forget({ factId: "note", actor: "x", reason: "request" });
    await old.assert({ factId: "next", subject: "s", predicate: "p", value: "next", space: "org", actor: "x", provenance: "verified", supersedes: "kept" });
    expect((await old.asOf({ include: "verified" })).map((f) => f.factId)).toEqual(["next"]);
    expect((await old.get("kept"))?.validTo).toBe("2026-09-03T00:00:00.000Z");
  });

  it("refuses a supersession that can never be in force: only a verified fact supersedes a verified fact", async () => {
    const l = new Ledger(file(), clock());
    const fact = { subject: "acct:7", predicate: "credit_limit", space: "org", actor: "x" };
    const kept = await l.assert({ ...fact, value: 1, provenance: "verified" });
    await expect(l.assert({ ...fact, value: 2, provenance: "attested", supersedes: kept.fact.factId })).rejects.toThrow(/only a verified fact supersedes it/);
    await expect(l.assert({ ...fact, value: 2, supersedes: kept.fact.factId })).rejects.toThrow(/only a verified fact supersedes it/);
    await expect(l.validateAssert({ ...fact, value: 2, provenance: "attested", supersedes: kept.fact.factId })).rejects.toThrow(/only a verified fact supersedes it/);
    expect(await l.count()).toBe(1);
    await l.assert({ ...fact, value: 3, provenance: "verified", supersedes: kept.fact.factId });
    expect((await l.asOf()).map((f) => f.value)).toEqual([3]);
  });

  it("refuses the confirmation of a fact that a replacement in force has ended", async () => {
    const c = clock();
    const l = new Ledger(file(), c);
    const first = await l.assert({ subject: "s", predicate: "p", value: 1, space: "org", actor: "x" });
    c.set("2026-09-02T00:00:00.000Z");
    const second = await l.assert({ subject: "s", predicate: "p", value: 2, space: "org", actor: "x", supersedes: first.fact.factId });
    await expect(l.confirm({ factId: first.fact.factId, actor: "support-agent" })).rejects.toThrow(/is superseded/);
    expect((await l.asOf()).map((f) => f.value)).toEqual([2]);
    expect((await l.get(first.fact.factId))?.validTo).toBe("2026-09-02T00:00:00.000Z");
    // the replacement can be confirmed, and a retraction of it makes the first fact confirmable again
    await l.confirm({ factId: second.fact.factId, actor: "support-agent" });
    expect((await l.asOf({ include: "attested" })).map((f) => f.value)).toEqual([2]);
    await l.retract({ factId: second.fact.factId, actor: "x", reason: "wrong" });
    await l.confirm({ factId: first.fact.factId, actor: "support-agent" });
    expect((await l.asOf({ include: "attested" })).map((f) => f.value)).toEqual([1]);
  });

  it("keeps one replacement in force when a confirmation and a supersession of one fact start together", async () => {
    const l = new Ledger(file(), clock());
    const fact = { subject: "s", predicate: "p", space: "org", actor: "x" };
    const first = (await l.assert({ ...fact, value: 1, provenance: "attested" })).fact.factId;
    const claim = (await l.assert({ ...fact, value: 2, supersedes: first })).fact.factId;
    const both = await Promise.allSettled([l.confirm({ factId: claim, actor: "support-agent" }), l.assert({ ...fact, value: 3, provenance: "attested", supersedes: first })]);
    expect(both.map((r) => r.status).sort()).toEqual(["fulfilled", "rejected"]);
    expect(await l.asOf({ include: "attested" })).toHaveLength(1);
    // and when two supersessions of one fact start together
    const other = (await l.assert({ ...fact, subject: "t", value: 1, provenance: "attested" })).fact.factId;
    const two = await Promise.allSettled([2, 3].map((value) => l.assert({ ...fact, subject: "t", value, provenance: "attested", supersedes: other })));
    expect(two.map((r) => r.status).sort()).toEqual(["fulfilled", "rejected"]);
    expect(await l.asOf({ subject: "t" })).toHaveLength(1);
  });

  it("refuses the confirmation of a replacement when its target already has another replacement", async () => {
    const c = clock();
    const l = new Ledger(file(), c);
    const write = async (value: number, provenance: "claimed" | "attested", supersedes?: string) => (await l.assert({ subject: "acct:7", predicate: "credit_limit", value, space: "org", actor: "x", provenance, ...(supersedes ? { supersedes } : {}) })).fact.factId;
    const first = await write(1, "attested");
    const claim = await write(2, "claimed", first);
    const second = await write(3, "attested", first);
    await expect(l.confirm({ factId: claim, actor: "support-agent" })).rejects.toThrow(/already has a replacement/);
    expect((await l.asOf({ include: "attested" })).map((f) => f.value)).toEqual([3]);
    // a claimed write cannot name a fact that already has a replacement in force
    await expect(write(4, "claimed", first)).rejects.toThrow(/already superseded/);
    // when the other replacement is retracted, the confirmation is accepted
    await l.retract({ factId: second, actor: "x", reason: "wrong" });
    await l.confirm({ factId: claim, actor: "support-agent" });
    expect((await l.asOf({ include: "attested" })).map((f) => f.value)).toEqual([2]);
  });

  it("keeps one replacement in force when a confirmation starts before the assert of the fact that it confirms is recorded", async () => {
    const l = new Ledger(file(), clock());
    const fact = { subject: "s", predicate: "p", space: "org", actor: "x" };
    await l.assert({ ...fact, factId: "a", value: 1, provenance: "attested" });
    await Promise.allSettled([l.assert({ ...fact, factId: "b", value: 2, supersedes: "a" }), l.confirm({ factId: "b", actor: "support-agent" }), l.assert({ ...fact, factId: "c", value: 3, provenance: "attested", supersedes: "a" })]);
    expect(await l.asOf({ include: "attested" })).toHaveLength(1);
  });

  it("runs a forget, a hold, a release, a retraction, and a confirmation of one fact one at a time", async () => {
    const l = new Ledger(file(), clock());
    const fact = { subject: "s", predicate: "p", space: "org", actor: "x" };
    const kinds = async (factId: string) => (await l.history(factId)).map((e) => e.kind);
    const outcomes = (r: PromiseSettledResult<unknown>[]) => r.map((x) => x.status).sort();
    const first = (await l.assert({ ...fact, value: 1 })).fact.factId;
    await Promise.allSettled([l.forget({ factId: first, actor: "x", reason: "r" }), l.confirm({ factId: first, actor: "support-agent" })]);
    expect(["assert,forget", "assert,confirm,forget"]).toContain((await kinds(first)).join());
    const second = (await l.assert({ ...fact, subject: "t", value: 1 })).fact.factId;
    expect(outcomes(await Promise.allSettled([l.hold({ factId: second, actor: "legal", reason: "r" }), l.forget({ factId: second, actor: "x", reason: "r" })]))).toEqual(["fulfilled", "rejected"]);
    const third = (await l.assert({ ...fact, subject: "u", value: 1 })).fact.factId;
    expect(outcomes(await Promise.allSettled([1, 2].map(() => l.retract({ factId: third, actor: "x", reason: "r" }))))).toEqual(["fulfilled", "rejected"]);
    expect(await kinds(third)).toEqual(["assert", "retract"]);
    const fourth = (await l.assert({ ...fact, subject: "w", value: 1 })).fact.factId;
    await l.hold({ factId: fourth, actor: "legal", reason: "r" });
    expect(outcomes(await Promise.allSettled([1, 2].map(() => l.release({ factId: fourth, actor: "legal", reason: "r" }))))).toEqual(["fulfilled", "rejected"]);
  });

  it("a sweep that fails on a later fact still reclaims for the facts that it forgot, and throws the first error", async () => {
    const events = store();
    const state = { failFor: "", compacts: 0 };
    const compact = async () => {
      state.compacts++;
      throw new Error("the store cannot reclaim");
    };
    const replaceAssert = async (e: AssertEvent) => (e.fact.factId === state.failFor ? Promise.reject(new Error("disk full")) : events.replaceAssert(e));
    const l = new Ledger(new Proxy(events, { get: (t, k) => (k === "compact" ? compact : k === "replaceAssert" ? replaceAssert : typeof Reflect.get(t, k) === "function" ? Reflect.get(t, k).bind(t) : Reflect.get(t, k)) }), clock());
    const first = (await l.assert({ subject: "s", predicate: "p", value: 1, space: "org", actor: "x" })).fact.factId;
    state.failFor = (await l.assert({ subject: "t", predicate: "p", value: 1, space: "org", actor: "x" })).fact.factId;
    await expect(l.sweep({ before: "2100-01-01T00:00:00Z", actor: "x", reason: "retention" })).rejects.toThrow(/disk full/);
    expect((await l.get(first))?.forgotten).toBeDefined();
    expect(state.compacts).toBe(1);
  });

  it("a replacement ends only the fact that it names, and not the target of a replacement that never applied", async () => {
    const l = new Ledger(file(), clock());
    const write = async (value: number, provenance: "claimed" | "attested", supersedes?: string) => (await l.assert({ subject: "s", predicate: "p", value, space: "org", actor: "x", provenance, ...(supersedes ? { supersedes } : {}) })).fact.factId;
    const first = await write(1, "attested");
    const draft = await write(2, "claimed", first);
    await write(3, "attested", draft);
    const values = async (include: "all" | "attested") => (await l.asOf({ include })).map((f) => f.value);
    expect(await values("attested")).toEqual([1, 3]);
    expect(await values("all")).toEqual([1, 3]);
    await l.retract({ factId: draft, actor: "x", reason: "wrong" });
    expect(await values("attested")).toEqual([1, 3]);
    expect(await values("all")).toEqual([1, 3]);
  });

  it("the first assert of a fact id wins when a store holds two", async () => {
    const s = store();
    await s.append(stored("dup", "2026-08-01T00:00:00.000Z", { provenance: "verified", value: "first" }));
    await s.append({ ...stored("dup", "2026-08-02T00:00:00.000Z", { space: "team:intern", provenance: "claimed", value: "second" }), eventId: "event-dup-2" });
    const l = new Ledger(s, clock());
    expect(await l.get("dup")).toMatchObject({ space: "org", provenance: "verified", value: "first" });
    expect((await l.asOf({ space: "org", include: "verified" })).map((f) => f.value)).toEqual(["first"]);
    expect(await l.asOf({ space: "team:intern" })).toEqual([]);
    expect((await l.facts()).map((f) => f.value)).toEqual(["first"]);
    expect((await l.learnedBefore("2026-09-01T00:00:00.000Z")).map((f) => f.value)).toEqual(["first"]);
  });

  it("a confirmed fact has the same provenance in asOf, get, facts, and learnedBefore", async () => {
    const c = clock();
    const l = new Ledger(file(), c);
    const claimed = await l.assert({ subject: "acct:42", predicate: "owner", value: "dana", space: "org", actor: "sdk-bot" });
    c.set("2026-09-02T00:00:00.000Z");
    await l.confirm({ factId: claimed.fact.factId, actor: "support-agent" });
    expect((await l.asOf())[0]?.provenance).toBe("attested");
    expect((await l.get(claimed.fact.factId))?.provenance).toBe("attested");
    expect((await l.facts())[0]?.provenance).toBe("attested");
    expect((await l.learnedBefore("2026-09-03T00:00:00.000Z"))[0]?.provenance).toBe("attested");
    // the stored assert keeps what the writer was: the confirmation is its own event
    expect(((await l.history(claimed.fact.factId))[0] as AssertEvent).fact.provenance).toBe("claimed");
  });

  it("forgetting a replacement erases its value and leaves the fact it superseded ended", async () => {
    const c = clock();
    const l = new Ledger(file(), c);
    const first = await l.assert({ subject: "acct:7", predicate: "credit_limit", value: 1000000, space: "org", actor: "x" });
    c.set("2026-09-02T00:00:00.000Z");
    const second = await l.assert({ subject: "acct:7", predicate: "credit_limit", value: 1000, space: "org", actor: "x", supersedes: first.fact.factId });
    c.set("2026-09-03T00:00:00.000Z");
    await l.forget({ factId: second.fact.factId, actor: "dpo", reason: "request" });
    expect(await l.asOf()).toEqual([]);
    expect((await l.get(first.fact.factId))?.validTo).toBe("2026-09-02T00:00:00.000Z");
    expect((await l.facts()).find((f) => f.factId === first.fact.factId)?.validTo).toBe("2026-09-02T00:00:00.000Z");
    // the first fact is still true for its own interval
    expect((await l.asOf({ validAt: "2026-09-01T12:00:00.000Z" })).map((f) => f.value)).toEqual([1000000]);
    await expect(l.assert({ subject: "acct:7", predicate: "credit_limit", value: 5, space: "org", actor: "x", supersedes: first.fact.factId })).rejects.toThrow(/already superseded/);
  });

  it("refuses an assert with a fact id that the ledger already holds", async () => {
    const l = new Ledger(file(), clock());
    const first = await l.assert({ factId: "dup-1", subject: "acct:7", predicate: "credit_limit", value: 1000, space: "org", actor: "finance", provenance: "verified" });
    await expect(l.assert({ factId: "dup-1", subject: "acct:7", predicate: "credit_limit", value: 1000000, space: "team:intern", actor: "intern" })).rejects.toThrow(/already in the ledger/);
    await expect(l.validateAssert({ factId: "dup-1", subject: "acct:7", predicate: "credit_limit", value: 1, space: "org", actor: "x" })).rejects.toThrow(/already in the ledger/);
    await l.repair({ factId: "orphan-9", store: "vec", externalId: "row-1", actor: "ops", reason: "append failed" });
    await expect(l.validateAssert({ factId: "orphan-9", subject: "s", predicate: "p", value: 1, space: "org", actor: "x" })).rejects.toThrow(/claimed by a repair/);
    expect(await l.get("dup-1")).toEqual(first.fact);
    expect(await l.history("dup-1")).toEqual([first]);
    const both = await Promise.allSettled([1, 2].map((value) => l.assert({ factId: "dup-2", subject: "s", predicate: "p", value, space: "org", actor: "x" })));
    expect(both.map((r) => r.status).sort()).toEqual(["fulfilled", "rejected"]);
  });

  it("a second assert of a fact id supersedes nothing, in get as in asOf and facts", async () => {
    const s = store();
    await s.append(stored("a", "2026-08-01T00:00:00.000Z"));
    await s.append(stored("x", "2026-08-02T00:00:00.000Z"));
    await s.append({ ...stored("x", "2026-08-03T00:00:00.000Z", {}, "a"), eventId: "event-x-2" });
    const l = new Ledger(s, clock());
    expect((await l.asOf()).map((f) => f.factId)).toEqual(["a", "x"]);
    expect((await l.facts()).map((f) => f.validTo)).toEqual([null, null]);
    expect((await l.get("a"))?.validTo).toBeNull();
    await l.assert({ subject: "s", predicate: "p", value: "next", space: "org", actor: "x", provenance: "attested", supersedes: "a" });
    expect((await l.asOf()).map((f) => f.value)).toEqual(["x", "next"]);
  });

  it("orders instants by time and not by text, and stores them in one form", async () => {
    const c = clock("2026-10-16T00:00:00.000Z");
    const l = new Ledger(file(), c);
    const first = await l.assert({ subject: "s", predicate: "p", value: 1, space: "org", actor: "x", validFrom: "2026-10-15T09:00:00Z" });
    expect(first.fact.validFrom).toBe("2026-10-15T09:00:00.000Z");
    expect((await l.asOf({ validAt: "2026-10-15T09:00:00.150Z" })).map((f) => f.value)).toEqual([1]);
    expect((await l.asOf({ validAt: "2026-10-15T11:00:00.150+02:00" })).map((f) => f.value)).toEqual([1]);
    expect(await l.asOf({ validAt: "2026-10-15T08:59:59.999Z" })).toEqual([]);
    await l.assert({ subject: "s", predicate: "p", value: 2, space: "org", actor: "x", supersedes: first.fact.factId, validFrom: "2026-10-15T09:00:00.200Z" });
    expect((await l.asOf({ validAt: "2026-10-15T09:00:00.150Z" })).map((f) => f.value)).toEqual([1]);
    expect((await l.asOf({ validAt: "2026-10-15T09:00:00.2Z" })).map((f) => f.value)).toEqual([2]);
    expect((await l.asOf({ txAt: "2026-10-16T00:00:00Z" })).map((f) => f.value)).toEqual([2]);
    expect(await l.learnedBefore("2026-10-16T00:00:00Z")).toEqual([]);
    expect(await l.learnedBefore("2026-10-16T02:00:00.001+02:00")).toHaveLength(2);
  });

  it("refuses a time that is not an ISO 8601 date-time with Z or an offset", async () => {
    const l = new Ledger(file(), clock());
    const fact = { subject: "s", predicate: "p", value: 1, space: "org", actor: "x" };
    for (const bad of ["yesterday", "", "2026-10-15", "2026-10-15T09:00:00", "2026-13-45T09:00:00Z", "2026-02-30T09:00:00Z", "2026-10-15T24:00:00Z", "9999-12-31T23:59:59-05:00", "0000-01-01T00:00:00+05:00", "2026-10-15T09:00:00.1234Z"]) {
      await expect(l.assert({ ...fact, validFrom: bad })).rejects.toThrow(/ISO 8601/);
      await expect(l.validateAssert({ ...fact, validFrom: bad })).rejects.toThrow(/ISO 8601/);
      await expect(l.asOf({ validAt: bad })).rejects.toThrow(/ISO 8601/);
      await expect(l.asOf({ txAt: bad })).rejects.toThrow(/ISO 8601/);
      await expect(l.learnedBefore(bad)).rejects.toThrow(/ISO 8601/);
      await expect(l.sweep({ before: bad, actor: "r", reason: "r" })).rejects.toThrow(/ISO 8601/);
    }
    expect(await l.count()).toBe(0);
  });

  it("reads a fact that an earlier version stored with a validFrom in another ISO form", async () => {
    const s = store();
    await s.append(stored("old", "2026-10-15T09:00:00.000Z", { validFrom: "2026-10-15T09:00:00Z" }));
    const c = clock("2026-10-16T00:00:00.000Z");
    const l = new Ledger(s, c);
    expect((await l.asOf({ validAt: "2026-10-15T09:00:00.150Z" })).map((f) => f.validFrom)).toEqual(["2026-10-15T09:00:00.000Z"]);
    expect((await l.get("old"))?.validFrom).toBe("2026-10-15T09:00:00.000Z");
    await l.assert({ subject: "s", predicate: "p", value: 2, space: "org", actor: "x", provenance: "attested", supersedes: "old", validFrom: "2026-10-15T09:00:00.200Z" });
    expect((await l.asOf()).map((f) => f.value)).toEqual([2]);
    // A stored time with digits past the millisecond is cut on read. A new write of such a time is refused.
    await s.append(stored("micro", "2026-10-15T09:00:00.000Z", { subject: "t", validFrom: "2026-10-15T11:00:00.123456+02:00" }));
    expect((await l.asOf({ subject: "t", validAt: "2026-10-15T09:00:01Z" })).map((f) => f.validFrom)).toEqual(["2026-10-15T09:00:00.123Z"]);
    await expect(l.assert({ subject: "u", predicate: "p", value: 1, space: "org", actor: "x", validFrom: "2026-10-15T11:00:00.123456+02:00" })).rejects.toThrow(/at most three decimals/);
  });

  it("eventsAbout returns the matched facts and the asserts that supersede them, and no further asserts", async () => {
    const s = store();
    await s.append(stored("a", "2026-09-01T00:00:00.000Z"));
    await s.append(stored("b", "2026-09-02T00:00:00.000Z", {}, "a"));
    await s.append(stored("c", "2026-09-03T00:00:00.000Z", {}, "b"));
    const ids = (await s.eventsAbout({ txBefore: "2026-09-01T12:00:00.000Z" })).map((e) => (e as AssertEvent).fact.factId);
    expect(ids).toEqual(["a", "b"]);
    expect((await new Ledger(s, clock("2026-09-04T00:00:00.000Z")).asOf()).map((f) => f.factId)).toEqual(["c"]);
  });

  it("the forget digest covers the fact id, so equal values in two facts give different digests that anyone with the key can compute again", async () => {
    for (const forgetKey of ["secret-one", undefined]) {
      const l = new Ledger(file(), { ...clock(), ...(forgetKey ? { forgetKey } : {}) });
      const alice = await l.assert({ subject: "user:alice", predicate: "opted_in", value: true, space: "org", actor: "x" });
      const bob = await l.assert({ subject: "user:bob", predicate: "opted_in", value: true, space: "org", actor: "x" });
      const ea = await l.forget({ factId: alice.fact.factId, actor: "dpo", reason: "request", keepDigest: true });
      const eb = await l.forget({ factId: bob.fact.factId, actor: "dpo", reason: "request", keepDigest: true });
      expect(ea.valueDigest).not.toBe(eb.valueDigest);
      expect(ea.digestInput).toBe("factId+value");
      expect((await l.get(alice.fact.factId))?.forgotten).toEqual({ valueDigest: ea.valueDigest, digestKind: ea.digestKind, digestInput: "factId+value", at: ea.txTime });
      expect(ea.valueDigest).toBe(forgetDigest(alice.fact.factId, true, forgetKey));
      expect(eb.valueDigest).toBe(forgetDigest(bob.fact.factId, true, forgetKey));
      expect(ea.valueDigest).not.toBe(forgetDigest(alice.fact.factId, false, forgetKey));
      // every key of the value is in the digest, a key named __proto__ too
      const value = JSON.parse('{"a":1,"__proto__":{"b":2}}');
      const keyed = await l.assert({ subject: "user:carol", predicate: "profile", value, space: "org", actor: "x" });
      const ec = await l.forget({ factId: keyed.fact.factId, actor: "dpo", reason: "request", keepDigest: true });
      expect(ec.valueDigest).toBe(forgetDigest(keyed.fact.factId, value, forgetKey));
      expect(ec.valueDigest).not.toBe(forgetDigest(keyed.fact.factId, { a: 1 }, forgetKey));
    }
  });
});
