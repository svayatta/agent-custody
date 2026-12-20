// What a request body may be before anything validates it. The MCP SDK checks a message with schemas that allocate
// in proportion to the number of values in it, and a few megabytes of small values can take gigabytes of memory.
// So a body is bounded in bytes while it is read, in values and depth by a scan of its text before it is parsed, and
// again in values and depth once it is parsed, and a schema sees only what is within all of them. A body that holds
// nothing but tool calls may hold many values; any other message is small.
// packages/receipts/src/request-body.ts holds the original, and this file is a copy of it; keep the two the same.
import type { IncomingMessage } from "node:http";

/** the most bytes of a request body that are read */
export const MAX_BODY_BYTES = 4_194_304;
/** the most JSON values (objects, arrays, strings, numbers, booleans, null) in a body whose messages are all `tools/call` requests */
export const MAX_CALL_VALUES = 100_000;
/** the most JSON values in any other body: initialize, tools/list, a notification, a response, or a batch that mixes them */
export const MAX_MESSAGE_VALUES = 1_000;
/** the deepest nesting of objects and arrays that a body may have, the message itself being level 1 */
export const MAX_BODY_DEPTH = 128;

/** a body that is refused: `status` is the answer to send */
export class BodyRefused extends Error {
  readonly status: 400 | 413;
  constructor(status: 400 | 413, message: string) {
    super(message);
    this.status = status;
  }
}

/**
 * What is wrong with the shape of `value`, or null when it holds at most `values` JSON values, itself included, and
 * nests at most `depth` levels. It walks with a stack of containers and counts a container's children when it takes
 * the container off, before it reads any of them: an array is never copied, and one whose length alone is over the
 * limit is refused without a read of its elements.
 */
export function shapeProblem(value: unknown, values: number = MAX_CALL_VALUES, depth: number = MAX_BODY_DEPTH): "values" | "depth" | null {
  let seen = 1;
  if (seen > values) return "values";
  const stack: unknown[] = [value];
  const levels: number[] = [1];
  while (stack.length > 0) {
    const v = stack.pop();
    const level = levels.pop()!;
    if (v === null || typeof v !== "object") continue;
    if (level > depth) return "depth";
    const children = Array.isArray(v) ? v : Object.values(v);
    if ((seen += children.length) > values) return "values";
    for (const c of children) if (c !== null && typeof c === "object") {
      stack.push(c);
      levels.push(level + 1);
    }
  }
  return null;
}

/**
 * The same count over the text of a JSON document, before it is parsed: nothing is built. A key is not a value. The
 * text is not checked to be JSON; a document that does not parse is refused later, and a count that is wrong for one
 * is of no use.
 */
export function scanProblem(text: string, values: number = MAX_CALL_VALUES, depth: number = MAX_BODY_DEPTH): "values" | "depth" | null {
  let seen = 0;
  let level = 0;
  const objects: boolean[] = [];
  let key = false;
  const n = text.length;
  for (let i = 0; i < n; ) {
    const c = text.charCodeAt(i);
    if (c === 0x22) {
      let j = i + 1;
      while (j < n) {
        const d = text.charCodeAt(j);
        if (d === 0x5c) j += 2;
        else if (d === 0x22) break;
        else j++;
      }
      i = j + 1;
      if (key) key = false;
      else seen++;
    } else if (c === 0x7b || c === 0x5b) {
      seen++;
      if (++level > depth) return "depth";
      objects.push(c === 0x7b);
      key = c === 0x7b;
      i++;
    } else if (c === 0x7d || c === 0x5d) {
      objects.pop();
      level--;
      key = false;
      i++;
    } else if (c === 0x2c) {
      key = objects[objects.length - 1] === true;
      i++;
    } else if (c === 0x3a || c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09) {
      i++;
    } else {
      while (i < n) {
        const d = text.charCodeAt(i);
        if (d === 0x2c || d === 0x7d || d === 0x5d || d === 0x20 || d === 0x0a || d === 0x0d || d === 0x09) break;
        i++;
      }
      seen++;
    }
    if (seen > values) return "values";
  }
  return null;
}

/** the members of a JSON-RPC message, the only ones the SDK's schemas accept at the top level */
const MEMBERS = new Set(["jsonrpc", "id", "method", "params", "result", "error"]);

/** whether every message in a parsed body has only members that JSON-RPC defines: the SDK refuses any other with 400, but only after its schema has built an error several times the size of the body */
export function onlyKnownMembers(body: unknown): boolean {
  const plain = (m: unknown) => m === null || typeof m !== "object" || Array.isArray(m) || Object.keys(m).every((k) => MEMBERS.has(k));
  return Array.isArray(body) ? body.every(plain) : plain(body);
}

/** whether every message in a parsed body is a `tools/call` request: a single one, or a batch of only those */
export function onlyToolCalls(body: unknown): boolean {
  const call = (m: unknown) => m !== null && typeof m === "object" && !Array.isArray(m) && (m as { method?: unknown }).method === "tools/call";
  return Array.isArray(body) ? body.length > 0 && body.every(call) : call(body);
}

const refuse = (problem: "values" | "depth", values: number) =>
  new BodyRefused(413, problem === "values" ? `body holds more than ${values} values` : `body nests deeper than ${MAX_BODY_DEPTH} levels`);

/** Reads a request body as JSON: no body is `undefined`. Throws BodyRefused for a body that is too long, not JSON, or over a limit. */
export async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const declared = Number(req.headers["content-length"]);
  if (declared > MAX_BODY_BYTES) throw new BodyRefused(413, "body larger than 4 MiB");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > MAX_BODY_BYTES) throw new BodyRefused(413, "body larger than 4 MiB");
    chunks.push(buffer);
  }
  if (size === 0) return undefined;
  const text = Buffer.concat(chunks).toString("utf8");
  const scanned = scanProblem(text, MAX_CALL_VALUES);
  if (scanned) throw refuse(scanned, MAX_CALL_VALUES);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch (e) {
    throw new BodyRefused(400, e instanceof Error ? e.message : "the body is not JSON");
  }
  if (!onlyKnownMembers(body)) throw new BodyRefused(400, "a message has a member that JSON-RPC does not define");
  const limit = onlyToolCalls(body) ? MAX_CALL_VALUES : MAX_MESSAGE_VALUES;
  const problem = shapeProblem(body, limit);
  if (problem) throw refuse(problem, limit);
  return body;
}
