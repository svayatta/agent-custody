// The probe: what an outside monitor runs against a hosted log every few minutes. It does not trust the log's
// answers; it verifies them the way an auditor would, with the log's published keys, and it fails loudly when the
// log is down, its head does not verify, its checkpoints have fallen behind its head, or its witness has stopped
// countersigning. Run it from cron on a machine that is not the log's, or from a scheduled workflow; the exit code
// is the alert.
import { checkAnchorRecord, type AnchorRecord } from "./anchor.ts";
import type { CheckpointStore } from "./checkpoints.ts";
import { dsseVerify, dsseVerifiers, type Envelope, type PublicKeyRef } from "./crypto.ts";
import { verifyConsistency } from "./log.ts";
import type { LogBackend } from "./log-store.ts";
import { TREEHEAD_TYPE, type TreeHead } from "./receipt.ts";
import { fetchLogKeys } from "./signer.ts";
import { fetchWitnessKeys, tenantFolder } from "./witness.ts";
import { treeHeadOf } from "./receipt.ts";
import { oneLine } from "./one-line.ts";

export interface LogCheckOptions {
  logUrl: string;
  /**
   * the log's public keys, pinned from a source other than the log's host: heads and checkpoints verify only under
   * them, and the key document must list each of them. Without them, the key document of this run is trusted.
   */
  logKeys?: PublicKeyRef[];
  checkpointsUrl?: string;
  witnessUrl?: string;
  /** which logs to probe: "default" for the root paths, else tenant names */
  tenants?: string[];
  /** how far a checkpoint may trail the head, in milliseconds, before that is a failure; default fifteen minutes */
  maxLagMs?: number;
  /**
   * how old the witness's last countersigned head may be while the log has a later checkpoint, by the time the log
   * signed in it; default a day. A witness signs nothing for a log that does not grow, so its head may be older then.
   */
  maxWitnessLagMs?: number;
  /** how old a checkpoint may be while the head has not moved; default a day, since an idle log is not a broken one */
  maxIdleMs?: number;
  /** where the anchor publishes its records; with it, `anchorAddress` and `anchorRpcUrls` are required */
  anchorUrl?: string;
  /** the anchor's address, pinned from a source other than the anchor's host */
  anchorAddress?: string;
  /** JSON-RPC endpoints of the anchor's chain; with more than one, they must agree */
  anchorRpcUrls?: string[];
  /** the anchor's chain id; default 1, Ethereum mainnet (`resolveAnchorChain` maps a name to its id) */
  anchorChainId?: number;
  /**
   * each anchored log's id, pinned by the verifier: tenant logs share the log's keys and the anchor's address, so only
   * the id tells one log's anchored checkpoint from another's
   */
  anchorLogIds?: Record<string, string>;
  /** how long the log may stay ahead of its newest anchor, counted from that anchor's block time; default thirteen hours */
  maxAnchorLagMs?: number;
  fetch?: typeof fetch;
  now?: () => number;
}

export interface LogCheck {
  tenant: string | null;
  name: string;
  ok: boolean;
  detail?: string;
}

export interface LogCheckResult {
  ok: boolean;
  checks: LogCheck[];
}

const short = (s: string) => s.slice(0, 12);
/** How far a signed time may be ahead of this machine's clock. A time further ahead is no time that a lag is measured from. */
const MAX_SKEW_MS = 5 * 60_000;

export async function checkLog(o: LogCheckOptions): Promise<LogCheckResult> {
  const f = o.fetch ?? fetch;
  const now = o.now ?? Date.now;
  const maxLag = o.maxLagMs ?? 15 * 60_000;
  const maxIdle = o.maxIdleMs ?? 24 * 3_600_000;
  const checks: LogCheck[] = [];
  const add = (tenant: string | null, name: string, ok: boolean, detail?: string) => {
    checks.push(detail === undefined ? { tenant, name, ok } : { tenant, name, ok, detail });
    return ok;
  };
  const base = o.logUrl.endsWith("/") ? o.logUrl : `${o.logUrl}/`;
  const get = async (url: URL): Promise<unknown> => {
    const res = await f(url, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`${res.status} from ${url.pathname}`);
    return res.json();
  };

  const anchorChecks = async (tenant: string, head: TreeHead) => {
    const aBase = o.anchorUrl!.endsWith("/") ? o.anchorUrl! : `${o.anchorUrl!}/`;
    // The anchor writes an alarm for a log when it refuses a checkpoint of that log, and sends nothing for it. Only
    // "no such file" shows that there is no alarm: any other answer, or none, is a failure.
    try {
      const alarm = await f(new URL(`${tenantFolder(tenant)}/ALARM.json`, aBase), { signal: AbortSignal.timeout(10_000) });
      add(tenant, "anchor has raised no alarm", alarm.status === 404, alarm.status === 404 ? undefined : alarm.ok ? "ALARM.json is present: the anchor refused a checkpoint of this log" : `ALARM.json answers ${alarm.status}`);
    } catch (e) {
      add(tenant, "anchor has raised no alarm", false, e instanceof Error ? e.message : String(e));
    }
    if (!o.anchorAddress || !o.anchorRpcUrls?.length) {
      add(tenant, "anchor verifies on chain", false, "an anchor URL needs the pinned anchor address and at least one JSON-RPC endpoint");
      return;
    }
    const logId = o.anchorLogIds && Object.hasOwn(o.anchorLogIds, tenant) ? o.anchorLogIds[tenant] : undefined;
    if (logId === undefined) {
      add(tenant, "anchor verifies on chain", false, `checking an anchor needs the log id of ${tenant} pinned (--anchor-log-id ${tenant}=<id>)`);
      return;
    }
    let record: AnchorRecord;
    try {
      record = (await get(new URL(`${tenantFolder(tenant)}/latest.json`, aBase))) as AnchorRecord;
    } catch (e) {
      add(tenant, "anchor verifies on chain", false, e instanceof Error ? e.message : String(e));
      return;
    }
    const r = await checkAnchorRecord(record, { rpcUrls: o.anchorRpcUrls, address: o.anchorAddress, chainId: o.anchorChainId ?? 1, logKeys: keys, fetch: f });
    if (!add(tenant, "anchor verifies on chain", r.ok, r.ok ? `size ${record.treeSize} in block ${r.blockNumber} at ${r.blockTime}${r.finalized ? ", finalized" : ", not yet finalized"}` : r.error)) return;
    if (!r.ok) return;
    // the record's id is its signed checkpoint's (checked above); both it and the head must be the pinned log's
    if (!add(tenant, "anchor and head name the pinned log", record.logId === logId && head.log === logId, `pinned ${logId}, anchored ${record.logId ?? "none"}, head ${head.log ?? "none"}`)) return;
    add(tenant, "anchor is the newest from its address", r.newer === 0, r.newer === 0 ? undefined : `the address has sent ${r.newer} transaction(s) since this one: the record is not the current anchor`);
    if (record.treeSize > head.treeSize) {
      add(tenant, "head extends the anchored checkpoint", false, `the head at ${head.treeSize} is behind the anchored size ${record.treeSize}: the log was rolled back`);
    } else if (record.treeSize === head.treeSize) {
      add(tenant, "head extends the anchored checkpoint", record.rootHash === head.rootHash, record.rootHash === head.rootHash ? `at the anchored size ${head.treeSize}` : `a different root at the anchored size ${head.treeSize}: history was rewritten`);
    } else {
      try {
        const proof = (await get(new URL(tenant === "default" ? `consistency?old=${record.treeSize}&new=${head.treeSize}` : `t/${tenant}/consistency?old=${record.treeSize}&new=${head.treeSize}`, base))) as { hashes: string[] };
        const ok = verifyConsistency(record.treeSize, record.rootHash, head.treeSize, head.rootHash, proof.hashes);
        add(tenant, "head extends the anchored checkpoint", ok, ok ? `${record.treeSize} -> ${head.treeSize}` : `the head at ${head.treeSize} does not extend the anchored ${record.treeSize}: history was rewritten`);
      } catch (e) {
        add(tenant, "head extends the anchored checkpoint", false, e instanceof Error ? e.message : String(e));
      }
    }
    // the block's time is the chain's, so a host that stopped anchoring cannot make a log look covered
    const age = now() - Date.parse(r.blockTime);
    const ahead = head.treeSize > record.treeSize;
    add(tenant, "anchor keeps up with the log", age >= -MAX_SKEW_MS && (!ahead || age <= (o.maxAnchorLagMs ?? 13 * 3_600_000)), age < -MAX_SKEW_MS ? `the block time ${r.blockTime} is in the future` : ahead ? `the head at ${head.treeSize} is ahead of an anchor ${Math.round(age / 60_000)} min old` : `the anchor covers the head; anchored ${Math.round(age / 60_000)} min ago`);
  };

  let keys: PublicKeyRef[] = [];
  try {
    keys = (await fetchLogKeys(base, f)).keys;
    add(null, "key document served", true, `${keys.length} key(s), current ${short(keys[0]!.keyid)}`);
  } catch (e) {
    add(null, "key document served", false, e instanceof Error ? e.message : String(e));
    return { ok: false, checks };
  }
  if (o.logKeys?.length) {
    const missing = o.logKeys.filter((p) => !keys.some((k) => k.keyid === p.keyid)).map((p) => short(p.keyid));
    add(null, "key document lists the pinned keys", missing.length === 0, missing.length ? `the key document does not list ${missing.join(", ")}` : undefined);
    keys = o.logKeys;
  }
  let witnessKeys: PublicKeyRef[] = [];
  if (o.witnessUrl) {
    try {
      witnessKeys = await fetchWitnessKeys(o.witnessUrl, f);
      add(null, "witness key document served", true, `witness ${short(witnessKeys[0]!.keyid)}`);
    } catch (e) {
      add(null, "witness key document served", false, e instanceof Error ? e.message : String(e));
    }
  }

  for (const tenant of o.tenants ?? ["default"]) {
    const path = (op: string) => new URL(tenant === "default" ? op : `t/${tenant}/${op}`, base);
    let head: TreeHead | null = null;
    try {
      const { treeHead } = (await get(path("head"))) as { treeHead: Envelope };
      const v = dsseVerify(treeHead, keys);
      head = v.ok && treeHead.payloadType === TREEHEAD_TYPE ? treeHeadOf(v.payload) : null;
      add(tenant, "head verifies against the trusted keys", head !== null, head ? `size ${head.treeSize}, signed by ${short(v.ok ? v.keyid : "?")}` : v.ok ? "not a tree head" : v.error);
    } catch (e) {
      add(tenant, "head verifies against the trusted keys", false, e instanceof Error ? e.message : String(e));
      continue;
    }
    if (!head) continue;
    // the folder of a log on the checkpoints host, the witness's host, and the anchor's host, as their writers name it
    let folder: string;
    try {
      folder = tenantFolder(tenant);
    } catch (e) {
      add(tenant, "latest checkpoint verifies", false, e instanceof Error ? e.message : String(e));
      continue;
    }
    if (o.anchorUrl) await anchorChecks(tenant, head);
    if (!o.checkpointsUrl) continue;
    const cpBase = o.checkpointsUrl.endsWith("/") ? o.checkpointsUrl : `${o.checkpointsUrl}/`;
    // A checkpoint is what the log signed: its size, its root, and the time of the signature. The fields beside the
    // envelope are not signed, and whoever serves the file can set them, so no check reads them.
    let cp: TreeHead | null = null;
    try {
      const fetched = (await get(new URL(`${folder}/latest.json`, cpBase))) as { envelope: Envelope };
      const v = dsseVerify(fetched.envelope, keys);
      const signed = v.ok && fetched.envelope.payloadType === TREEHEAD_TYPE ? treeHeadOf(v.payload) : null;
      // logs under one key differ only by the id in the signed head, so a checkpoint of another log is not this log's
      cp = signed && signed.log === head.log ? signed : null;
      add(tenant, "latest checkpoint verifies", cp !== null, cp ? `size ${cp.treeSize} signed ${cp.timestamp}` : signed ? `the checkpoint names log ${signed.log ?? "none"}, the head names ${head.log ?? "none"}` : v.ok ? "not a tree head" : v.error);
    } catch (e) {
      add(tenant, "latest checkpoint verifies", false, e instanceof Error ? e.message : String(e));
    }
    if (!cp) continue;
    // A signed time that is not a time gives NaN, and a time far ahead of this clock gives a negative age. Neither is
    // an age within a limit: a checkpoint dated in the future would otherwise pass each check below for ever.
    const age = now() - Date.parse(cp.timestamp);
    const within = (limit: number) => age >= -MAX_SKEW_MS && age <= limit;
    const future = age < -MAX_SKEW_MS ? `; the signed time ${cp.timestamp} is in the future` : "";
    if (cp.treeSize < head.treeSize) {
      // The head moved on, and the publisher must follow within maxLag of the last checkpoint it signed. The head's own
      // time measures nothing: the log signs a head anew for each GET /head, so that time is always the present.
      add(tenant, "checkpoint keeps up with the head", within(maxLag), `checkpoint at ${cp.treeSize} signed ${Math.round(age / 1000)}s ago, head at ${head.treeSize}${future}`);
    } else {
      add(tenant, "checkpoint keeps up with the head", cp.treeSize === head.treeSize && within(maxIdle), cp.treeSize > head.treeSize ? `checkpoint at ${cp.treeSize} is AHEAD of the head at ${head.treeSize}` : `at the head, checkpoint signed ${Math.round(age / 60_000)} min ago${future}`);
    }
    if (cp.treeSize <= head.treeSize) {
      try {
        const proof = (await get(path(`consistency?old=${cp.treeSize}&new=${head.treeSize}`))) as { hashes: string[] };
        add(tenant, "head extends the checkpoint", verifyConsistency(cp.treeSize, cp.rootHash, head.treeSize, head.rootHash, proof.hashes), `${cp.treeSize} -> ${head.treeSize}`);
      } catch (e) {
        add(tenant, "head extends the checkpoint", false, e instanceof Error ? e.message : String(e));
      }
    }
    if (o.witnessUrl && witnessKeys.length > 0) {
      const wBase = o.witnessUrl.endsWith("/") ? o.witnessUrl : `${o.witnessUrl}/`;
      try {
        const w = (await get(new URL(`${folder}/latest.json`, wBase))) as { envelope: Envelope };
        const by = dsseVerifiers(w.envelope, witnessKeys);
        // the size the witness is at is the size in the head that the log signed and the witness countersigned
        const wv = dsseVerify(w.envelope, keys);
        const wHead = wv.ok && w.envelope.payloadType === TREEHEAD_TYPE ? treeHeadOf(wv.payload) : null;
        // The witness's host is not trusted to serve this log's file here. A head of another log under the same keys,
        // a head beyond the log's own head, or another root at the checkpoint's size is not a countersignature of this log.
        const wrong = !wHead
          ? `the witnessed checkpoint is not a tree head under the log's keys${wv.ok ? "" : `: ${wv.error}`}`
          : wHead.log !== head.log
            ? `the witnessed checkpoint names log ${wHead.log ?? "none"}, the head names ${head.log ?? "none"}`
            : wHead.treeSize > head.treeSize
              ? `the witnessed checkpoint at ${wHead.treeSize} is AHEAD of the head at ${head.treeSize}`
              : wHead.treeSize === cp.treeSize && wHead.rootHash !== cp.rootHash
                ? `the witnessed checkpoint and the log's checkpoint have different roots at size ${cp.treeSize}`
                : by.length === 0
                  ? "latest witnessed checkpoint carries no witness signature"
                  : null;
        add(tenant, "witness has countersigned", wrong === null, wrong ?? `at size ${wHead!.treeSize}`);
        // Behind, the witness must sign the new checkpoint within maxLag. On a log that always grows the newest checkpoint
        // is always new, so the head that the witness did sign must not be old either. As for the checkpoint above, a
        // signed time that is not a time, or is far ahead of this clock, is late.
        const wAge = wHead ? now() - Date.parse(wHead.timestamp) : NaN;
        const late = wHead !== null && !(wAge >= -MAX_SKEW_MS && wAge <= (o.maxWitnessLagMs ?? 24 * 3_600_000));
        add(tenant, "witness keeps up with the checkpoints", wrong === null && (wHead!.treeSize >= cp.treeSize || (within(maxLag) && !late)), `witness at ${wHead?.treeSize ?? "no signed size"}, checkpoint at ${cp.treeSize}${late ? `; the witness's head was signed ${wHead!.timestamp}` : ""}${future}`);
        // The witness keeps the evidence of a rewrite only if somebody compares: the log must prove that its head extends
        // the head the witness signed, also when the witness has not run since.
        if (wrong === null) {
          try {
            const proof = (await get(path(`consistency?old=${wHead!.treeSize}&new=${head.treeSize}`))) as { hashes: string[] };
            const extends_ = verifyConsistency(wHead!.treeSize, wHead!.rootHash, head.treeSize, head.rootHash, proof.hashes);
            add(tenant, "head extends the witnessed checkpoint", extends_, extends_ ? `${wHead!.treeSize} -> ${head.treeSize}` : `the head at ${head.treeSize} does not extend the witnessed ${wHead!.treeSize}: history was rewritten`);
          } catch (e) {
            add(tenant, "head extends the witnessed checkpoint", false, e instanceof Error ? e.message : String(e));
          }
        }
        const alarm = await f(new URL(`${folder}/ALARM.json`, wBase), { signal: AbortSignal.timeout(10_000) });
        add(tenant, "witness has raised no alarm", alarm.status === 404, alarm.status === 404 ? undefined : `ALARM.json is present (${alarm.status})`);
      } catch (e) {
        add(tenant, "witness has countersigned", false, e instanceof Error ? e.message : String(e));
      }
    }
  }
  return { ok: checks.every((c) => c.ok), checks };
}

/**
 * The operator's check of the past, run beside the log's own storage and not from outside: every head the log signed
 * and kept names the root its leaves have at that size. `stores` are wherever heads were kept, by name: the rows the
 * API lists from, the directory the checkpoints host serves, a copy of the witness's directory. A head that fails is
 * one the log's history does not contain, and whoever holds it can show that. A head counts only when one of
 * `logKeys` signed it as a tree head: what a holder can show is a signature.
 */
export async function checkStoredHeads(logOf: (tenant: string) => Promise<Pick<LogBackend, "size" | "root">>, tenants: string[], stores: Record<string, CheckpointStore>, logKeys: PublicKeyRef[]): Promise<LogCheckResult> {
  const checks: LogCheck[] = [];
  for (const tenant of tenants) {
    const log = await logOf(tenant);
    const size = await log.size();
    for (const [source, store] of Object.entries(stores)) {
      const heads = await store.list(tenant);
      let good = 0;
      for (const c of heads) {
        let problem: string | null;
        try {
          // what was signed is what a holder has: the fields stored beside the envelope only index it
          const v = dsseVerify(c.envelope, logKeys);
          const signed = v.ok && c.envelope.payloadType === TREEHEAD_TYPE ? treeHeadOf(v.payload) : null;
          if (!v.ok) problem = "it is not signed by a key of the log";
          else if (!signed) problem = "what is signed is not a tree head";
          else if (signed.treeSize !== c.treeSize || signed.rootHash !== c.rootHash) problem = `it is signed as size ${signed.treeSize} with root ${short(String(signed.rootHash))}, and stored as size ${c.treeSize} with root ${short(String(c.rootHash))}`;
          else if (c.treeSize > size) problem = `the log holds ${size} leaves`;
          else {
            const root = await log.root(c.treeSize);
            problem = root === c.rootHash ? null : `the log's root at that size is ${short(root)}, the head names ${short(c.rootHash)}`;
          }
        } catch (e) {
          problem = e instanceof Error ? e.message : String(e);
        }
        if (problem === null) good++;
        else checks.push({ tenant, name: `${source}: the head at size ${c.treeSize} names the log's root at that size`, ok: false, detail: problem });
      }
      checks.push({ tenant, name: `${source}: ${good} of ${heads.length} stored heads name the log's root at their size`, ok: good === heads.length });
    }
  }
  return { ok: checks.every((c) => c.ok), checks };
}

export function formatLogCheck(r: LogCheckResult, verdict: [ok: string, failed: string] = ["LOG HEALTHY", "LOG NEEDS ATTENTION"]): string {
  const lines = r.checks.map((c) => `${c.ok ? "PASS" : "FAIL"}  ${c.tenant ? `${c.tenant.padEnd(16)} ` : "".padEnd(17)}${c.name}${c.detail ? `  (${c.detail})` : ""}`);
  lines.push("", `RESULT: ${verdict[r.ok ? 0 : 1]}`);
  return lines.map(oneLine).join("\n");
}
