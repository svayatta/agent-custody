// Stops: an operator's order that the gateway refuse every call of one agent, or of every agent, until it is lifted.
// They live in receiptsDir/stopped-agents.jsonl, one line for each stop and each resume, so the file is the state and its
// history, and a stop needs nothing in the config. The gateway reads the file again whenever it changed, on every call.
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { locked, replaceFile } from "./revocation.ts";

export interface StopRecord {
  at: string;
  /** where the order came from: the user and host of the command, or the address that the console saw */
  by: string;
  action: "stop" | "resume";
  /** names the stop in the receipts of the calls it refused; a resume has the id of the stop it lifts */
  id: string;
  /** the agent's id, exactly as its receipts show it; null for every agent */
  agent: string | null;
  reason: string;
}

export const stopsFile = (receiptsDir: string) => join(receiptsDir, "stopped-agents.jsonl");

function parse(path: string): StopRecord[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8").split("\n").filter(Boolean).map((line, i) => {
    const bad = new Error(`${path}: line ${i + 1} is not a stop or a resume`);
    let r: StopRecord | null;
    try {
      r = JSON.parse(line) as StopRecord | null;
    } catch {
      throw bad;
    }
    if (!r || (r.action !== "stop" && r.action !== "resume") || typeof r.id !== "string" || !(r.agent === null || typeof r.agent === "string")) throw bad;
    return r;
  });
}

const inForce = (records: StopRecord[]): Map<string | null, StopRecord> => {
  const now = new Map<string | null, StopRecord>();
  for (const r of records) {
    if (r.action === "stop") now.set(r.agent, r);
    else now.delete(r.agent);
  }
  return now;
};

/** The stops in force, oldest first. Throws when the file is damaged. */
export const readStops = (path: string): StopRecord[] => [...inForce(parse(path)).values()];

function append(path: string, action: StopRecord["action"], order: { agent: string | null; reason: string; by: string }): { record: StopRecord; already: boolean } {
  if (order.agent !== null && !order.agent.trim()) throw new Error("name an agent");
  if (!order.reason.trim()) throw new Error("give a reason: it is what the record will say");
  mkdirSync(dirname(path), { recursive: true });
  return locked(path, () => {
    const records = parse(path);
    const standing = inForce(records).get(order.agent);
    if (action === "stop" && standing) return { record: standing, already: true };
    if (action === "resume" && !standing) throw new Error(order.agent === null ? "there is no stop of every agent to lift" : `there is no stop of agent ${JSON.stringify(order.agent)} to lift`);
    const record: StopRecord = { at: new Date().toISOString(), by: order.by, action, id: standing?.id ?? randomUUID(), agent: order.agent, reason: order.reason };
    replaceFile(path, [...records, record].map((r) => `${JSON.stringify(r)}\n`).join(""));
    return { record, already: false };
  });
}

/** Stops an agent, or every agent with `agent: null`. When it returns, the gateway's next call reads it. */
export const stopAgent = (path: string, order: { agent: string | null; reason: string; by: string }) => append(path, "stop", order);

/** Lifts one stop. Lifting the stop of every agent leaves the stops of single agents in force, and the reverse. */
export const resumeAgent = (path: string, order: { agent: string | null; reason: string; by: string }) => append(path, "resume", order).record;

export interface Stops {
  /**
   * Why an agent may make no call now, or null. `chain` is the agents of its grant, root first: a stop of any of them
   * counts, so a stopped agent cannot go on through one that it delegated to. The text goes to the agent and the
   * receipt: it names the stop and leaves the operator's reason in the file.
   */
  problem(chain: string[]): string | null;
}

export function createStops(path: string): Stops {
  let seen = "absent";
  let stops = new Map<string | null, StopRecord>();
  return {
    problem(chain) {
      try {
        // the inode as well as the time: the file is replaced by rename, so two writes in one tick are both seen
        const st = statSync(path, { throwIfNoEntry: false });
        const now = st ? `${st.ino}:${st.mtimeMs}:${st.size}` : "absent";
        if (now !== seen) {
          stops = inForce(parse(path));
          seen = now;
        }
      } catch (e) {
        // fail closed: a stop that cannot be read may be a stop of this agent
        console.error(`agent-custody gateway: every call is refused: ${e instanceof Error ? e.message : String(e)}`);
        return "gateway cannot read its stop file";
      }
      const all = stops.get(null);
      if (all) return `gateway was stopped by an operator (stop ${all.id})`;
      const agent = chain.find((id) => stops.has(id));
      return agent === undefined ? null : `agent ${JSON.stringify(agent)} was stopped by an operator (stop ${stops.get(agent)!.id})`;
    },
  };
}
