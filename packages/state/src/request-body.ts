// What a request body may be before anything validates it. The MCP SDK checks a message with schemas that allocate
// in proportion to the number of values in it, and a few megabytes of small values can take gigabytes of memory.
// So the size is bounded here, in characters while it is read and in values and depth once it is parsed, and a schema sees only
// what is within all three. packages/receipts/src/request-body.ts holds the original, and this file is a copy of it; keep the two the same.
import type { IncomingMessage } from "node:http";

/** the most characters of a request body that are read */
export const MAX_BODY_CHARS = 4_194_304;
/** the most JSON values (objects, arrays, strings, numbers, booleans, null) that a parsed body may hold */
export const MAX_BODY_VALUES = 100_000;
/** the deepest nesting of objects and arrays that a parsed body may have, the message itself being level 1 */
export const MAX_BODY_DEPTH = 128;

/** a body that is refused: `status` is the answer to send */
export class BodyRefused extends Error {
  readonly status: 400 | 413;
  constructor(status: 400 | 413, message: string) {
    super(message);
    this.status = status;
  }
}

/** What is wrong with the shape of `value`, or null when it holds at most `values` JSON values, itself included, and nests at most `depth` levels. It walks with a stack, so depth costs no recursion. */
export function shapeProblem(value: unknown, values: number = MAX_BODY_VALUES, depth: number = MAX_BODY_DEPTH): "values" | "depth" | null {
  let seen = 0;
  const pending: [unknown, number][] = [[value, 1]];
  while (pending.length > 0) {
    const [v, level] = pending.pop()!;
    if (++seen > values) return "values";
    if (v !== null && typeof v === "object") {
      if (level > depth) return "depth";
      for (const child of Object.values(v)) pending.push([child, level + 1]);
    }
  }
  return null;
}

/** Reads a request body as JSON: no body is `undefined`. Throws BodyRefused for a body that is too long, not JSON, or over the value limit. */
export async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  req.setEncoding("utf8");
  let text = "";
  for await (const chunk of req) {
    text += chunk;
    if (text.length > MAX_BODY_CHARS) throw new BodyRefused(413, "body larger than 4 MB");
  }
  if (!text) return undefined;
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch (e) {
    throw new BodyRefused(400, e instanceof Error ? e.message : "the body is not JSON");
  }
  const problem = shapeProblem(body);
  if (problem === "values") throw new BodyRefused(413, `body holds more than ${MAX_BODY_VALUES} values`);
  if (problem === "depth") throw new BodyRefused(413, `body nests deeper than ${MAX_BODY_DEPTH} levels`);
  return body;
}
