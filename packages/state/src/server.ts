// The memory server: the ledger as MCP tools, meant to run as an upstream of the receipts gateway.
// Behind the gateway every write and read is policy-checked and receipted, and the gateway tells this server, in the
// call's _meta, which receipt it is and who the attested grant says is calling. Those become the fact's source and
// actor; a caller cannot supply them. Run it directly and the source is null and the actor is whatever the caller
// claims, which is recorded as such. A gateway session opened with an OAuth access token says so in
// `agent-custody/authority`: no principal key signed for it, so its calls have a direct caller's reach and are recorded
// as claimed, with the gateway's actor (`oauth:<client_id>`) and receipt.
//
// The principal signs only the first grant of a delegation chain. For a delegated grant the actor is therefore the
// first agent of the chain, and the source holds the whole chain, root first. The agent that made the call is the
// last id: the agent before it gave it that id, and the gateway verified each signature of the chain.
import { randomUUID } from "node:crypto";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult, type Tool } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { canonicalize, MAX_DELEGATION_DEPTH, signResult, type KeyPair } from "@agent-custody/receipts";
import type { AssertEvent, Fact, ForgetEvent, Ledger, RetractEvent, Source } from "./ledger.ts";
import { entryOf, type RemovalOutcome, type Store, type StoreEntry } from "./stores.ts";

export const SERVER_VERSION = "0.1.0";
/** The same keys the receipts gateway sets on the upstream call. Duplicated here so this package needs no runtime import from receipts. */
export const RECEIPT_META_KEY = "agent-custody/receipt";
export const AGENT_META_KEY = "agent-custody/agent";
/** Set by the gateway on the forwarded call: the agent ids of the verified delegation chain, root first; the last id is the value of `agent-custody/agent`. */
export const CHAIN_META_KEY = "agent-custody/chain";
/** Set on read results: the ids of the facts served, so the gateway can record what the agent was shown. */
export const FACTS_META_KEY = "agent-custody/facts";
/** Set by the gateway on the forwarded call: the values it fetched itself for this call, by fact name. */
export const OBSERVED_META_KEY = "agent-custody/observed";
/** Set by the gateway on a call of a session opened with an OAuth access token: "token". No principal key signed for such a call. */
export const AUTHORITY_META_KEY = "agent-custody/authority";

const Chain = z.array(z.string().min(1)).min(1).max(MAX_DELEGATION_DEPTH);
const iso = z.string().datetime({ offset: true });
const Write = z.object({
  subject: z.string().min(1),
  predicate: z.string().min(1),
  value: z.unknown(),
  space: z.string().min(1),
  /** ignored behind the gateway, which supplies the attested agent instead */
  actor: z.string().min(1).optional(),
  validFrom: iso.optional(),
  confidence: z.number().min(0).max(1).optional(),
  supersedes: z.string().min(1).optional(),
  /** names a fact the gateway fetched for this call, and optionally a dot path into it, that the value must equal; the write is then verified, or refused */
  evidence: z.object({ fact: z.string().min(1), path: z.string().optional() }).optional(),
});
const Read = z.object({ subject: z.string().min(1).optional(), predicate: z.string().min(1).optional(), space: z.string().min(1).optional(), validAt: iso.optional(), txAt: iso.optional(), includeClaimed: z.boolean().optional(), requireVerified: z.boolean().optional() });
const Confirm = z.object({ factId: z.string().min(1) });
const Retract = z.object({ factId: z.string().min(1), reason: z.string().min(1), actor: z.string().min(1).optional() });
const History = z.object({ factId: z.string().min(1) });
const Get = z.object({ factId: z.string().min(1) });
const Forget = z.object({ factId: z.string().min(1), reason: z.string().min(1), keepDigest: z.boolean().optional() });
const Hold = z.object({ factId: z.string().min(1), reason: z.string().min(1) });
const Sweep = z.object({ before: iso.optional(), space: z.string().min(1).optional(), reason: z.string().min(1), keepDigest: z.boolean().optional() });
const Repair = z.object({ reason: z.string().min(1), before: iso.optional() });

const str = { type: "string" as const };
const isoStr = { type: "string" as const, description: "an ISO 8601 date-time with a UTC offset, for example 2026-10-15T09:00:00Z" };
const actorStr = { type: "string" as const, description: "who acts; ignored behind the gateway, which records the agent that the principal's signed grant names" };
export const TOOLS: Tool[] = [
  {
    name: "memory.write",
    description: "Record a belief: subject, predicate, value, in a space. Optionally supersede an earlier fact. With evidence naming a fact the gateway fetched for this call, the value must equal it (or the field at path) and the write is verified; otherwise it is refused. Returns the new fact with its id, transaction time, actor, provenance, and source receipt.",
    inputSchema: { type: "object", properties: { subject: str, predicate: str, value: {}, space: str, actor: actorStr, validFrom: isoStr, confidence: { type: "number", minimum: 0, maximum: 1 }, supersedes: str, evidence: { type: "object", properties: { fact: str, path: str }, required: ["fact"] } }, required: ["subject", "predicate", "value", "space"] },
  },
  {
    name: "memory.read",
    description: "The facts believed at a moment. validAt asks whether a fact was true then; txAt asks whether the ledger knew it then. Both default to now. Filter by space, subject, predicate. Quarantined (claimed, unconfirmed) facts are left out unless includeClaimed is true; requireVerified returns only facts whose value the gateway checked against its source.",
    inputSchema: { type: "object", properties: { subject: str, predicate: str, space: str, validAt: isoStr, txAt: isoStr, includeClaimed: { type: "boolean" }, requireVerified: { type: "boolean" } } },
  },
  {
    name: "memory.confirm",
    description: "Lift a quarantined (claimed) fact to attested. Only accepted through the gateway, so the confirming actor is the one named in the signed grant.",
    inputSchema: { type: "object", properties: { factId: str }, required: ["factId"] },
  },
  {
    name: "memory.retract",
    description: "Undo a belief: the fact leaves the present, stays visible to questions about the past, and whatever it superseded is believed again. The result is an error while a store still holds the value; a second retract of that fact asks the stores again and adds no second event.",
    inputSchema: { type: "object", properties: { factId: str, reason: str, actor: actorStr }, required: ["factId", "reason"] },
  },
  {
    name: "memory.forget",
    description: "Erase a fact's value: from the ledger file, keeping only its digest (keyed when the server has a forget key, none without one, and none when keepDigest is false; without a forget key, keepDigest true is refused unless the operator started the server with --allow-plain-digest, and then keeps the plain SHA-256), and from every store behind the server. The fact stops being believed. The receipt for this call, with the result the gateway observed, is the certificate that the erasure happened. The result is an error while a store still holds the value, or while the ledger's own store could not reclaim it (erasedFromLedger is then false); a second forget of that fact asks the stores again, runs the reclaim again, and adds no second event.",
    inputSchema: { type: "object", properties: { factId: str, reason: str, keepDigest: { type: "boolean" } }, required: ["factId", "reason"] },
  },
  {
    name: "memory.hold",
    description: "Place a legal hold on a fact. While the hold stands, memory.forget refuses the fact and memory.sweep skips it. The reason is recorded with the hold event. Fails when the fact does not exist, is already forgotten, or is already on hold. Returns the hold event. Lift it with memory.release.",
    inputSchema: { type: "object", properties: { factId: str, reason: str }, required: ["factId", "reason"] },
  },
  {
    name: "memory.release",
    description: "Lift the legal hold on a fact, so that memory.forget and retention sweeps can reach it again. The reason is recorded with the release event. Fails when the fact is not on hold. Returns the release event.",
    inputSchema: { type: "object", properties: { factId: str, reason: str }, required: ["factId", "reason"] },
  },
  {
    name: "memory.sweep",
    description: "Retention: forget every fact the ledger learned of before an instant, in one space or all, skipping held facts, and remove each from every store. Each forget keeps a digest as memory.forget does: without a forget key, keepDigest true is refused unless the operator started the server with --allow-plain-digest. Without `before`, the server's configured retention windows decide per space. The receipt is the record of the sweep. The result is an error when the ledger's own store could not reclaim the erased values (erasedFromLedger is then false); the next sweep runs the reclaim again.",
    inputSchema: { type: "object", properties: { before: isoStr, space: str, reason: str, keepDigest: { type: "boolean" } }, required: ["reason"] },
  },
  {
    name: "memory.repair",
    description: "Find and remove store entries that the ledger has no fact for. A write reaches the stores before the ledger, so a failed ledger append leaves such an entry. For each store that can list its entries: every entry with custody metadata, stored more than ten minutes ago, whose fact id the ledger does not know is removed, a repair event is recorded under that fact id first, and then the removal is made and verified. A write that is still in progress then fails at its ledger append. A repair of an entry that has a repair event adds no second event. `before` can only move the cutoff earlier. Returns { before, repaired, unlisted, stillHeld, unrecorded }: the cutoff, what was removed with the store's answer, the stores that cannot list, the removals and listings that failed, and the entries that stay because the ledger did not take the repair event.",
    inputSchema: { type: "object", properties: { reason: str, before: isoStr }, required: ["reason"] },
  },
  {
    name: "memory.get",
    description: "One fact by id, whatever its state: its space, actor, provenance, source receipt, validity. Meant for the gateway's fact lookups, so policy can decide on the fact a write supersedes or a retraction targets.",
    inputSchema: { type: "object", properties: { factId: str }, required: ["factId"] },
  },
  {
    name: "memory.history",
    description: "Every ledger event for one fact, oldest first: its assert, the assert that superseded it, and its confirm, retract, hold, release, and forget events. Returns { events }. Use it to see how a belief changed; use memory.read for what is believed now, and memory.get for one fact's current state.",
    inputSchema: { type: "object", properties: { factId: str }, required: ["factId"] },
  },
];

/**
 * The least caller each tool accepts. A gateway's call carries a receipt and the agent of a signed grant, and the
 * gateway's policy has allowed it. A direct caller has neither: it may add claimed facts, read, and take back a fact
 * that is still claimed. A tool that is not listed here needs the gateway, so a tool added later is closed to direct
 * callers until it is listed.
 */
export const MIN_CALLER: ReadonlyMap<string, "direct" | "gateway"> = new Map<string, "direct" | "gateway">([
  ["memory.write", "direct"],
  ["memory.read", "direct"],
  ["memory.get", "direct"],
  ["memory.history", "direct"],
  ["memory.retract", "direct"],
  ["memory.confirm", "gateway"],
  ["memory.forget", "gateway"],
  ["memory.hold", "gateway"],
  ["memory.release", "gateway"],
  ["memory.sweep", "gateway"],
  ["memory.repair", "gateway"],
]);

export interface MemoryServerOptions {
  /** Refuse calls that did not come through the gateway, i.e. carry no receipt id. On by default when served from the CLI. */
  requireGateway?: boolean;
  /**
   * Believe the `_meta` the call carries: the receipt id, the agent, the delegation chain, the principal, and the facts the gateway observed.
   * Only the gateway may be believed, because those keys are what make a write attested or verified. Default: true
   * only when `requireGateway` is true, i.e. when the one caller is the gateway. A server with no options believes no
   * caller. A server that accepts direct writers must run with it false for them (the HTTP server does this per
   * request, by which token the caller presented), so a direct writer's `_meta` is dropped and its write is claimed,
   * whatever it says about itself.
   */
  trustMeta?: boolean;
  /** Retrieval stores every write goes through to and every retraction reaches. A store that refuses a write fails the write; nothing is recorded. */
  stores?: Store[];
  /** With a key, every result to a gateway call is signed for that receipt, so a verifier holding the public key sees the execution as attested by this server. */
  identity?: KeyPair;
  /** Retention windows by space pattern, ISO 8601 durations: { "org": "P365D", "team:*": "P90D" }. memory.sweep without `before` uses them. */
  retention?: Record<string, string>;
  /** Accept keepDigest true on memory.forget and memory.sweep when the ledger has no forget key. It then keeps a plain SHA-256, which anyone can test a guess against, so only the operator turns it on. Default false: without a forget key the call is refused. With a forget key the call is accepted and keeps an HMAC. */
  allowPlainDigest?: boolean;
  /** After a removal, how many times to ask a store's search whether the value is gone, and the first wait between asks (doubling). Default 3 and 200 ms. */
  verify?: { attempts?: number; delayMs?: number };
}

/** Parses the ISO 8601 duration subset retention needs: P<n>W, P<n>D, PT<n>H, and combinations of D and H. */
export function durationMs(iso: string): number {
  const m = /^P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$/.exec(iso);
  if (!m || iso === "P" || iso === "PT") throw new Error(`retention: cannot parse duration ${iso}; use forms like P90D, P2W, PT12H`);
  const [, w = "0", d = "0", h = "0", min = "0"] = m;
  return ((Number(w) * 7 + Number(d)) * 24 + Number(h)) * 3_600_000 + Number(min) * 60_000;
}

/** The retention cutoff for a space, from the first pattern that matches it; null when none does. */
export function retentionCutoff(retention: Record<string, string>, space: string, now: Date): string | null {
  for (const [pattern, duration] of Object.entries(retention)) {
    const matches = pattern.endsWith("*") ? space.startsWith(pattern.slice(0, -1)) : space === pattern;
    if (matches) return new Date(now.getTime() - durationMs(duration)).toISOString();
  }
  return null;
}

/**
 * How old a store entry must be before repair may remove it. A write whose stores take more than half of it fails
 * before its ledger append, so the entry of a write in progress is never this old.
 */
export const REPAIR_MIN_AGE_MS = 10 * 60_000;

/**
 * How far a write's `validFrom` can be later than now and the stores still take the fact: the clock of the caller can
 * run ahead. It must stay below REPAIR_MIN_AGE_MS: then the fact is valid before its entry is old enough for
 * memory.repair, and the sweep does not remove the entry of a fact that only the skew kept out of `asOf`.
 */
const VALID_FROM_SKEW_MS = 60_000;

/**
 * The tail of the repair sweeps queued in this process, by ledger. The turn is not in the server instance, because the
 * HTTP server makes one instance for each request.
 */
const repairTurns = new WeakMap<Ledger, Promise<void>>();
/**
 * By ledger: `pending` is true while the ledger's store can still hold a value that a forget of this process erased.
 * Each such forget and each compact that did not complete sets it and adds one to `gen`. A compact that completes
 * clears `pending` only when `gen` is the value at its start, and `gen` never goes back, so a compact that started
 * before a forget cannot clear it. A ledger with no record is one that this process has not yet reclaimed, and an
 * earlier process can have left a value there, so it starts as pending. The record is at module level for the same
 * reason as the repair turns.
 */
const unreclaimed = new WeakMap<Ledger, { gen: number; pending: boolean }>();

/** True after this process printed that a gateway call had no delegation chain. At module level, for the same reason as the repair turns. */
let warnedNoChain = false;

const json = (v: unknown): CallToolResult => ({ content: [{ type: "text", text: JSON.stringify(v) }] });
const STORE_LEVELS = ["attested", "verified", "all"] as const;
/** The level of a store: the least provenance of a fact that it holds. */
const levelOf = (store: Store) => store.include ?? "attested";
/** Whether a fact of this provenance is at or above the store's level. */
const atLevel = (store: Store, provenance: Fact["provenance"]) => levelOf(store) === "all" || provenance === "verified" || provenance === levelOf(store);
const fail = (msg: string): CallToolResult => ({ isError: true, content: [{ type: "text", text: msg }] });
const PLAIN_DIGEST_REFUSED = "keepDigest true is refused: this server has no forget key, and it does not allow a caller to ask for a plain digest. Leave keepDigest out, or ask the operator to set a forget key (--forget-key-env) or to start the server with --allow-plain-digest";

export function createMemoryServer(ledger: Ledger, opts: MemoryServerOptions = {}): Server {
  const server = new Server({ name: "agent-custody-memory", version: SERVER_VERSION }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));
  const trustMeta = opts.trustMeta ?? opts.requireGateway === true;
  // A store written for remove(externalId, fact) and verifyRemoved would get an entry where it expects an id, and its
  // check could then report an entry as gone that is still there: a false erasure certificate. Refuse it.
  for (const store of opts.stores ?? []) if (typeof store.delete !== "function") throw new Error(`store ${store.name} has no delete(entry); remove(externalId, fact) and verifyRemoved are now delete(entry) and verifyDeleted(entry)`);
  // An unknown level would make no fact believed in the store, and memory.repair would then remove every entry.
  for (const store of opts.stores ?? []) if (store.include !== undefined && !(STORE_LEVELS as readonly unknown[]).includes(store.include)) throw new Error(`store ${store.name} has include ${JSON.stringify(store.include)}; use one of ${STORE_LEVELS.join(", ")}`);
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    // A caller that is not the gateway gets no say in who it is or what was observed: its _meta is dropped whole.
    const meta = trustMeta ? ((req.params._meta ?? {}) as Record<string, unknown>) : {};
    const receiptId = typeof meta[RECEIPT_META_KEY] === "string" ? (meta[RECEIPT_META_KEY] as string) : null;
    const result = await handle(req.params.name, req.params.arguments ?? {}, meta, receiptId);
    return opts.identity && receiptId ? signResult(result, opts.identity, receiptId, req.params.name) : result;
  });
  /**
   * Removes one entry from a store, then asks the store's search whether it is really gone. The outcome is what the
   * receipt records: verified, stillIndexed, unverified (the store cannot say), or failed, with the store's error.
   */
  async function removeEntry(store: Store, entry: StoreEntry): Promise<{ outcome: RemovalOutcome; error?: string }> {
    try {
      await store.delete(entry);
    } catch (e) {
      return { outcome: "failed", error: `${store.name}: ${e instanceof Error ? e.message : String(e)}` };
    }
    return { outcome: await verifyEntry(store, entry) };
  }

  /** Asks the store's search whether a deleted entry is gone. A store without a check cannot say. */
  async function verifyEntry(store: Store, entry: StoreEntry): Promise<RemovalOutcome> {
    if (!store.verifyDeleted) return "unverified";
    const attempts = Math.max(1, opts.verify?.attempts ?? 3);
    const delayMs = opts.verify?.delayMs ?? 200;
    for (let i = 0; i < attempts; i++) {
      if (i > 0) await new Promise((r) => setTimeout(r, delayMs * 2 ** (i - 1)));
      try {
        const gone = await store.verifyDeleted(entry);
        if (gone === "unverified") return "unverified";
        if (gone) return "verified";
      } catch {
        // The store could not be asked; that is not the same as the value being gone.
        return "unverified";
      }
    }
    return "stillIndexed";
  }

  /** Whether a configured store has an entry for the fact. A second forget or retract of such a fact asks the stores again. */
  const inStores = (fact: Fact | undefined) => (opts.stores ?? []).some((s) => fact?.external?.[s.name]);

  /**
   * Removes a fact from every store it was written to. A store whose search still serves the value still holds it.
   * On a retry the listing of the store gives the entry, because the ledger no longer has a forgotten value. A store
   * can fail the delete of an entry that the first call removed: when its listing does not hold the entry, the delete
   * is done, and the usual check decides the outcome. For a forgotten fact that the listing does not give, the check
   * cannot say verified.
   */
  async function removeFromStores(fact: Fact | undefined, retry = false): Promise<{ removedFrom: string[]; stillHeld: string[]; verification: Record<string, RemovalOutcome> }> {
    const removedFrom: string[] = [];
    const stillHeld: string[] = [];
    const verification: Record<string, RemovalOutcome> = {};
    for (const store of opts.stores ?? []) {
      const id = fact?.external?.[store.name];
      if (!id) continue;
      const listed = retry ? await store.list?.().catch(() => undefined) : undefined;
      const found = listed?.find((e) => e.externalId === id);
      const entry = found ?? entryOf(fact!, id);
      let { outcome, error } = await removeEntry(store, entry);
      // Without the listing, the text of a forgotten fact has no value, and a search for that text can miss the entry.
      const blind = retry && !!fact!.forgotten && !found;
      // A store can fail the delete of an entry that is gone, for example one that the supersession of the fact removed.
      // The listing decides, by the id and by the fact: an id can name several entries (Letta's passages). Without a
      // listing, only a check that proves the value gone clears the error, and a blind check proves nothing.
      if (error) {
        const after = retry ? listed : await store.list?.().catch(() => undefined);
        if (!after?.some((e) => e.externalId === id || e.factId === fact!.factId)) {
          const checked = await verifyEntry(store, entry);
          if (after || (checked === "verified" && !blind)) ({ outcome, error } = { outcome: checked, error: undefined });
        }
      }
      if (blind && outcome === "verified") outcome = "unverified";
      verification[store.name] = outcome;
      if (outcome === "stillIndexed") error = `${store.name}: the search of the store still serves the value`;
      if (error) stillHeld.push(error);
      else removedFrom.push(store.name);
    }
    return { removedFrom, stillHeld, verification };
  }

  /**
   * A fact that a replacement in force has ended leaves every store, also when the replacement becomes valid later. A
   * write and a confirmation put a supersession in force. Returns what to report when a store still holds the fact.
   */
  async function dropSuperseded(prior: Fact | undefined, done: string, out: unknown): Promise<CallToolResult> {
    const { stillHeld, removedFrom } = await removeFromStores(prior?.validTo ? prior : undefined);
    const held = (opts.stores ?? []).filter((s) => prior?.external?.[s.name] && !removedFrom.includes(s.name));
    const [listed, unlisted] = [held.filter((s) => s.list).map((s) => s.name), held.filter((s) => !s.list).map((s) => s.name)];
    const cannot = `cannot remove it from ${unlisted.join(", ")}, which cannot list its entries`;
    const next = unlisted.length === 0 ? "memory.repair removes it" : listed.length === 0 ? `memory.repair ${cannot}` : `memory.repair removes it from ${listed.join(", ")}, and ${cannot}`;
    if (stillHeld.length > 0) return { isError: true, content: [{ type: "text", text: `${done}, but the fact that it supersedes is still held by ${stillHeld.join("; ")}; ${next}` }, { type: "text", text: JSON.stringify(out) }] };
    return json(out);
  }

  const reclaim = unreclaimed.get(ledger) ?? { gen: 0, pending: true };
  unreclaimed.set(ledger, reclaim);
  const markUnreclaimed = () => {
    reclaim.gen++;
    reclaim.pending = true;
  };
  /**
   * Tells the ledger's store to reclaim what it can still hold of erased values. Returns null, or what to report when
   * the store could not. A second memory.forget of a forgotten fact, or the next memory.sweep, then runs the compact again.
   */
  async function compactLedger(): Promise<string | null> {
    const atStart = reclaim.gen;
    try {
      await ledger.compact();
      if (reclaim.gen === atStart) reclaim.pending = false;
      return null;
    } catch (e) {
      markUnreclaimed();
      return `ledger: ${e instanceof Error ? e.message : String(e)}`;
    }
  }

  async function forgetOne(factId: string, reason: string, who: { actor: string; source: Source }, keepDigest?: boolean, compact = true) {
    const fact = await ledger.get(factId);
    // A forget can leave the value in a store, or in what the ledger's store did not reclaim. A second forget of that fact asks again, and the ledger keeps its one event.
    const prior = fact?.forgotten && (inStores(fact) || reclaim.pending) ? (await ledger.history(factId)).find((e): e is ForgetEvent => e.kind === "forget" && e.factId === factId) : undefined;
    // The compact comes last: when it does not complete, the event is recorded and the stores are already asked.
    const ev = prior ?? (await ledger.forget({ factId, actor: who.actor, reason, source: who.source, ...(keepDigest === undefined ? {} : { keepDigest }), compact: false }));
    if (!prior) markUnreclaimed();
    const { removedFrom, stillHeld, verification } = await removeFromStores(fact, prior !== undefined);
    const ledgerHolds = compact ? await compactLedger() : null;
    if (ledgerHolds) stillHeld.push(ledgerHolds);
    return { factId: ev.factId, valueDigest: ev.valueDigest, digestKind: ev.digestKind, ...(ev.digestInput ? { digestInput: ev.digestInput } : {}), txTime: ev.txTime, actor: ev.actor, reason: ev.reason, source: ev.source, erasedFromLedger: ledgerHolds === null, removedFrom, stillHeld, verification };
  }
  async function repairSweep(a: z.infer<typeof Repair>, who: { actor: string; source: Source }): Promise<CallToolResult> {
    // `before` can only move the cutoff earlier: a later one would reach the entries of a write in progress.
    const cutoff = Math.min(a.before ? Date.parse(a.before) : Infinity, Date.now() - REPAIR_MIN_AGE_MS);
    const repaired: { store: string; externalId: string; factId: string; outcome: RemovalOutcome; eventId: string | null }[] = [];
    const unrecorded: { store: string; externalId: string; factId: string; error: string }[] = [];
    const unlisted: string[] = [];
    const stillHeld: string[] = [];
    for (const store of opts.stores ?? []) {
      if (!store.list) {
        unlisted.push(store.name);
        continue;
      }
      let entries: StoreEntry[];
      let believed: Set<string>;
      try {
        entries = await store.list();
        // An entry of a fact that the ledger does not believe now, at the level of the store, does not belong in it.
        believed = new Set((await ledger.asOf({ include: levelOf(store) })).map((f) => f.factId));
      } catch (e) {
        stillHeld.push(`${store.name}: cannot list: ${e instanceof Error ? e.message : String(e)}`);
        continue;
      }
      const seen = new Set<string>();
      for (const entry of entries) {
        if (seen.has(entry.externalId)) continue;
        seen.add(entry.externalId);
        // A young entry may be a write in progress. So is one whose time is missing or does not parse.
        if (!(Date.parse(entry.storedAt ?? "") < cutoff)) continue;
        if (believed.has(entry.factId)) continue;
        // The ledger records the repair first, as a retraction does. A write that is still in progress then fails at
        // its own append, and a write that has appended makes this refuse. Either way the first record wins. A fact
        // that the ledger knows gets no repair event: its own events say why the store must not hold it.
        let ev;
        try {
          ev = (await ledger.get(entry.factId)) ? null : await ledger.repair({ factId: entry.factId, store: store.name, externalId: entry.externalId, actor: who.actor, reason: a.reason, source: who.source });
        } catch (e) {
          // The ledger now knows the fact: the write won, and its entry stays. Otherwise nothing was removed. A ledger
          // that cannot answer does not stop the sweep: the entries that it already removed keep their outcomes.
          if (!(await ledger.get(entry.factId).catch(() => undefined))) unrecorded.push({ store: store.name, externalId: entry.externalId, factId: entry.factId, error: e instanceof Error ? e.message : String(e) });
          continue;
        }
        let { outcome, error } = await removeEntry(store, entry);
        // Another server may have removed the entry already, and the store may then fail the delete. When the listing of
        // the store no longer holds the entry, the delete is done, and the usual check decides the outcome.
        if (error && (await store.list().then((now) => !now.some((e) => e.externalId === entry.externalId), () => false))) ({ outcome, error } = { outcome: await verifyEntry(store, entry), error: undefined });
        if (error) stillHeld.push(error);
        repaired.push({ store: store.name, externalId: entry.externalId, factId: entry.factId, outcome, eventId: ev?.eventId ?? null });
      }
    }
    const out = { before: new Date(cutoff).toISOString(), repaired, unlisted, stillHeld, unrecorded };
    if (stillHeld.length > 0 || unrecorded.length > 0) return { isError: true, content: [{ type: "text", text: `repair incomplete: ${[...stillHeld, ...unrecorded.map((u) => `${u.store} ${u.externalId}: not removed, because the ledger did not record the repair: ${u.error}`)].join("; ")}` }, { type: "text", text: JSON.stringify(out) }] };
    return json(out);
  }
  /** Whether a gateway under a grant stands behind the fact: it was written attested or verified, or confirmed since. */
  async function standsAttested(factId: string): Promise<boolean> {
    const fact = await ledger.get(factId);
    return !!fact && (fact.provenance !== "claimed" || (await ledger.history(factId)).some((e) => e.kind === "confirm" && e.factId === factId));
  }
  async function handle(name: string, args: Record<string, unknown>, meta: Record<string, unknown>, receiptId: string | null): Promise<CallToolResult> {
    const gatewayAgent = typeof meta[AGENT_META_KEY] === "string" ? (meta[AGENT_META_KEY] as string) : null;
    if (opts.requireGateway && !receiptId) return fail("memory server accepts calls only through the receipts gateway; no receipt id on this call");
    // The chain decides who the actor is, so a chain that is not well formed refuses the call. A gateway of an earlier
    // version sends no chain, and its agent is the actor as before.
    const chain = Object.hasOwn(meta, CHAIN_META_KEY) ? Chain.safeParse(meta[CHAIN_META_KEY]).data : undefined;
    if (Object.hasOwn(meta, CHAIN_META_KEY) && (!chain || chain.at(-1) !== gatewayAgent)) return fail(`the gateway's delegation chain is malformed: it must be 1 to ${MAX_DELEGATION_DEPTH} agent ids, and the last id must be the gateway's agent; call refused`);
    // A gateway of this version sends a chain on each call. One line, one time, lets an operator see an earlier gateway.
    if (receiptId && gatewayAgent && !chain && !warnedNoChain) {
      warnedNoChain = true;
      console.error("agent-custody-memory: a gateway call carries no delegation chain, so it comes from a gateway of an earlier version. Under a delegated grant, the actor that this server records for such a call is an id that no principal attested. Update the gateway with the memory server. This line is printed one time.");
    }
    // The principal's signature attests only the first agent of a chain. That agent is the actor.
    const gatewayActor = chain ? chain[0]! : gatewayAgent;
    const actorFor = (claimed: string | undefined) => gatewayActor ?? claimed ?? "anonymous";
    const source: Source = { receiptId, ...(chain && chain.length > 1 ? { actorChain: chain } : {}) };
    // A write is attested when it came through the gateway under a grant: the actor is from a signed grant and the
    // receipt exists. Under an access token the gateway checked the token, and no principal key signed anything, so the
    // session has a direct caller's reach, with its actor and its receipt recorded.
    const viaToken = !!receiptId && !!gatewayAgent && meta[AUTHORITY_META_KEY] === "token";
    const provenance: "attested" | "claimed" = receiptId && gatewayAgent && !viaToken ? "attested" : "claimed";
    const tokenRefusal = (what: string) => fail(`${what} is not accepted from a gateway session opened with an OAuth access token: no principal key signed for it. Such a session can write claimed facts, read, and retract a fact that is still claimed`);
    if (provenance !== "attested" && MIN_CALLER.get(name) !== "direct") return viaToken ? tokenRefusal(name) : fail(`${name} is accepted only through the receipts gateway: a direct caller can write claimed facts, read, and retract a fact that is still claimed`);
    const seen = meta[OBSERVED_META_KEY];
    const observed = (seen && typeof seen === "object" ? seen : {}) as Record<string, unknown>;
    // Who this call is, carried as a value through the awaits below; never shared between concurrent calls.
    const who = { actor: actorFor(undefined), source };
    try {
      switch (name) {
        case "memory.write": {
          const a = Write.parse(args);
          let writeProvenance: "claimed" | "attested" | "verified" = provenance;
          if (a.evidence) {
            // Value-level quarantine: the agent may say where the value came from, and the gateway's own observation decides.
            if (viaToken) return tokenRefusal("a write with evidence");
            if (provenance !== "attested") return fail("evidence needs the gateway: only a fact the gateway fetched itself can verify a value");
            // Own properties only, and of an array only its items: an inherited member or a length is not a value that the gateway observed.
            if (!Object.hasOwn(observed, a.evidence.fact)) return fail(`no fact named "${a.evidence.fact}" was fetched by the gateway for this call; configure a fact lookup for memory.write`);
            const expected = a.evidence.path ? a.evidence.path.split(".").reduce<unknown>((v, k) => (v && typeof v === "object" && Object.hasOwn(v, k) && (!Array.isArray(v) || /^(0|[1-9]\d*)$/.test(k)) ? (v as Record<string, unknown>)[k] : undefined), observed[a.evidence.fact]) : observed[a.evidence.fact];
            if (canonicalize(expected) !== canonicalize(a.value ?? null)) return fail(`value differs from what the gateway observed in "${a.evidence.fact}${a.evidence.path ? "." + a.evidence.path : ""}"; write refused`);
            writeProvenance = "verified";
          }
          if (viaToken && a.supersedes && await standsAttested(a.supersedes)) return tokenRefusal("a write that supersedes an attested or verified fact");
          const input = { subject: a.subject, predicate: a.predicate, value: a.value ?? null, space: a.space, actor: actorFor(a.actor), source, provenance: writeProvenance, ...(a.validFrom ? { validFrom: a.validFrom } : {}), ...(a.confidence !== undefined ? { confidence: a.confidence } : {}), ...(a.supersedes ? { supersedes: a.supersedes } : {}) } as const;
          // The stores are written first, so their ids can be recorded on the fact; the ledger's checks run beforehand
          // so a write the ledger would refuse never reaches a store. The fact id is chosen here, before the stores
          // see the fact, so the metadata they keep names the real id and a store may key its row by it.
          await ledger.validateAssert(input);
          const external: Record<string, string> = {};
          const factId = randomUUID();
          const preview: Fact = { ...input, factId, validFrom: input.validFrom ?? new Date().toISOString(), validTo: null, confidence: input.confidence ?? null };
          // A failed append leaves the stores holding a fact the ledger lacks; memory.repair finds and removes it.
          const started = Date.now();
          // A store holds only what the ledger believes now at the store's level: not a fact below it, and not one valid
          // only later, beyond the clock skew. The result names each store that the write skipped, and why.
          const skipped: Record<string, string> = {};
          for (const store of opts.stores ?? []) {
            if (!atLevel(store, writeProvenance)) skipped[store.name] = `the store holds ${levelOf(store)} facts, and this fact is ${writeProvenance}`;
            else if (Date.parse(preview.validFrom) > started + VALID_FROM_SKEW_MS) skipped[store.name] = "validFrom is more than a minute later than now, and the store does not take a fact when it becomes valid";
            else external[store.name] = await store.put(preview);
          }
          if (Date.now() - started > REPAIR_MIN_AGE_MS / 2) return fail(`the stores took more than ${REPAIR_MIN_AGE_MS / 120_000} minutes; the write is refused, and memory.repair removes what the stores took`);
          const ev = await ledger.assert({ ...input, factId, external });
          return await dropSuperseded(ev.supersedes ? await ledger.get(ev.supersedes) : undefined, "written to the ledger", { fact: ev.fact, eventId: ev.eventId, txTime: ev.txTime, supersedes: ev.supersedes, ...(Object.keys(skipped).length > 0 ? { skipped } : {}) });
        }
        case "memory.read": {
          const { includeClaimed, requireVerified, ...q } = Read.parse(args);
          const facts = await ledger.asOf({ ...q, include: requireVerified ? "verified" : includeClaimed ? "all" : "attested" });
          return { ...json({ facts }), _meta: { [FACTS_META_KEY]: facts.map((f) => f.factId) } };
        }
        case "memory.retract": {
          const a = Retract.parse(args);
          const fact = await ledger.get(a.factId);
          // A direct caller's reach ends at quarantine: once a gateway stands behind a fact, undoing it needs one too.
          if (provenance !== "attested" && fact && await standsAttested(a.factId)) return viaToken ? tokenRefusal("memory.retract of an attested or verified fact") : fail(`memory.retract of an attested or verified fact is accepted only through the receipts gateway`);
          // A retract can leave the value in a store. A second retract of that fact asks the stores again, and the ledger keeps its one event.
          const prior = inStores(fact) ? (await ledger.history(a.factId)).find((e): e is RetractEvent => e.kind === "retract" && e.factId === a.factId) : undefined;
          // A confirmation can be recorded after the check above, so for a direct caller the ledger checks again as it appends.
          const ev = prior ?? (await ledger.retract({ factId: a.factId, actor: actorFor(a.actor), reason: a.reason, source, claimedOnly: provenance !== "attested" }));
          // The ledger is retracted first: custody must not depend on a store being up. A store that fails to remove
          // is reported, so the caller knows recall may still serve the value.
          const { removedFrom, stillHeld, verification } = await removeFromStores(fact, prior !== undefined);
          const out = { eventId: ev.eventId, factId: ev.factId, txTime: ev.txTime, actor: ev.actor, reason: ev.reason, source: ev.source, removedFrom, verification };
          if (stillHeld.length > 0) return { isError: true, content: [{ type: "text", text: `retracted in the ledger, but still held by ${stillHeld.join("; ")}` }, { type: "text", text: JSON.stringify(out) }] };
          return json(out);
        }
        case "memory.confirm": {
          const a = Confirm.parse(args);
          const ev = await ledger.confirm({ factId: a.factId, actor: actorFor(undefined), source });
          const supersedes = (await ledger.history(a.factId)).find((e): e is AssertEvent => e.kind === "assert" && e.fact.factId === a.factId)?.supersedes;
          const prior = supersedes ? await ledger.get(supersedes) : undefined;
          // The write of this fact already ended a claimed fact, so a confirmation puts in force only the supersession of an attested one.
          return await dropSuperseded(prior?.provenance === "claimed" ? undefined : prior, "confirmed in the ledger", { eventId: ev.eventId, factId: ev.factId, txTime: ev.txTime, actor: ev.actor, source: ev.source });
        }
        case "memory.forget": {
          const a = Forget.parse(args);
          if (a.keepDigest === true && !opts.allowPlainDigest && !ledger.hasForgetKey) return fail(PLAIN_DIGEST_REFUSED);
          const out = await forgetOne(a.factId, a.reason, who, a.keepDigest);
          if (out.stillHeld.length > 0) return { isError: true, content: [{ type: "text", text: `${out.erasedFromLedger ? "erased from the ledger, but" : "the forget is recorded, but the value is"} still held by ${out.stillHeld.join("; ")}` }, { type: "text", text: JSON.stringify(out) }] };
          return json(out);
        }
        case "memory.hold": {
          const a = Hold.parse(args);
          return json(await ledger.hold({ factId: a.factId, actor: actorFor(undefined), reason: a.reason, source }));
        }
        case "memory.release": {
          const a = Hold.parse(args);
          return json(await ledger.release({ factId: a.factId, actor: actorFor(undefined), reason: a.reason, source }));
        }
        case "memory.sweep": {
          const a = Sweep.parse(args);
          if (a.keepDigest === true && !opts.allowPlainDigest && !ledger.hasForgetKey) return fail(PLAIN_DIGEST_REFUSED);
          if (!a.before && !opts.retention) return fail("sweep needs `before`, or a server started with retention windows");
          // One query per space, each answered by the store's index: the facts learned before that space's cutoff.
          const now = new Date();
          const spaces = a.space !== undefined ? [a.space] : a.before ? [undefined] : await ledger.spaces();
          const targets: Fact[] = [];
          for (const space of spaces) {
            const cutoff = a.before ?? (space === undefined ? null : retentionCutoff(opts.retention ?? {}, space, now));
            if (cutoff !== null) targets.push(...(await ledger.learnedBefore(cutoff, space)));
          }
          const forgotten: Awaited<ReturnType<typeof forgetOne>>[] = [];
          const held: string[] = [];
          let stopped: string | null = null;
          for (const f of targets) {
            if (await ledger.held(f.factId)) {
              held.push(f.factId);
              continue;
            }
            try {
              forgotten.push(await forgetOne(f.factId, a.reason, who, a.keepDigest, false));
            } catch (e) {
              // The facts before this one are forgotten, so the sweep still reclaims and reports them.
              stopped = `ledger: the sweep stopped at fact ${f.factId}: ${e instanceof Error ? e.message : String(e)}`;
              break;
            }
          }
          const ledgerHolds = forgotten.length > 0 || stopped || reclaim.pending ? await compactLedger() : null;
          const stillHeld = [...(stopped ? [stopped] : []), ...(ledgerHolds ? [ledgerHolds] : []), ...forgotten.flatMap((o) => o.stillHeld)];
          const out = { before: a.before ?? null, retention: a.before ? null : (opts.retention ?? null), space: a.space ?? null, forgotten: forgotten.map((o) => ({ factId: o.factId, valueDigest: o.valueDigest, digestKind: o.digestKind, ...(o.digestInput ? { digestInput: o.digestInput } : {}), removedFrom: o.removedFrom, verification: o.verification })), held, stillHeld, erasedFromLedger: ledgerHolds === null && stopped === null };
          if (stillHeld.length > 0) return { isError: true, content: [{ type: "text", text: `swept the ledger, but some values are still held${ledgerHolds || stopped ? "" : " by stores"}: ${stillHeld.join("; ")}` }, { type: "text", text: JSON.stringify(out) }] };
          return json(out);
        }
        case "memory.repair": {
          const a = Repair.parse(args);
          // One sweep at a time over one ledger in this process: a second sweep then lists after the first has removed its entries.
          const turn = (repairTurns.get(ledger) ?? Promise.resolve()).then(() => repairSweep(a, who));
          repairTurns.set(ledger, turn.then(() => {}, () => {}));
          return await turn;
        }
        case "memory.get": {
          const a = Get.parse(args);
          const f = await ledger.get(a.factId);
          if (!f) return fail(`unknown fact ${a.factId}`);
          const retracted = (await ledger.history(a.factId)).some((e) => e.kind === "retract");
          // Cedar has no null: absent fields stay absent, so a policy tests them with `has`.
          const clean = Object.fromEntries(Object.entries({ ...f, source: f.source.receiptId ?? undefined, actorChain: f.source.actorChain, retracted }).filter(([, v]) => v !== null && v !== undefined));
          return { ...json(clean), _meta: { [FACTS_META_KEY]: f.forgotten ? [] : [f.factId] } };
        }
        case "memory.history": {
          const events = await ledger.history(History.parse(args).factId);
          // An assert event carries its fact's value: the fact asked for, and the fact that superseded it. A forgotten fact has no value.
          return { ...json({ events }), _meta: { [FACTS_META_KEY]: [...new Set(events.flatMap((e) => (e.kind === "assert" && !e.fact.forgotten ? [e.fact.factId] : [])))] } };
        }
        default:
          return fail(`unknown tool ${name}`);
      }
    } catch (e) {
      return fail(e instanceof z.ZodError ? `invalid arguments: ${e.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ")}` : String(e instanceof Error ? e.message : e));
    }
  }
  return server;
}

/** Serves over stdio, the way the gateway spawns it. Diagnostics must go to stderr. */
export async function serveStdio(server: Server): Promise<void> {
  await server.connect(new StdioServerTransport());
  await new Promise<void>((resolve) => {
    server.onclose = resolve;
  });
}

