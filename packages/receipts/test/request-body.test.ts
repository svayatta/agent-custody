// The bounds on a request body, before an MCP schema reads it: the walk that counts values and levels, the scan that
// counts them in the text before it is parsed, the lower limit for a message that is not a tool call, and the copy that
// the memory server keeps.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { MAX_BODY_DEPTH, MAX_CALL_VALUES, MAX_MESSAGE_VALUES, onlyKnownMembers, onlyToolCalls, scanProblem, shapeProblem } from "../src/request-body.ts";

const nested = (levels: number) => {
  let v: unknown = [];
  for (let i = 1; i < levels; i++) v = [v];
  return v;
};

describe("shapeProblem", () => {
  it("counts every kind of value, and the body itself", () => {
    expect(shapeProblem({ a: [1, "x", true, null, { b: 2 }] }, 8)).toBeNull();
    expect(shapeProblem({ a: [1, "x", true, null, { b: 2 }] }, 7)).toBe("values");
    expect(shapeProblem(5, 1)).toBeNull();
    expect(shapeProblem(5, 0)).toBe("values");
  });

  it("holds at the limit and refuses one value more", () => {
    expect(shapeProblem(new Array(MAX_CALL_VALUES - 1).fill(0))).toBeNull();
    expect(shapeProblem(new Array(MAX_CALL_VALUES).fill(0))).toBe("values");
  });

  it("holds at the depth limit and refuses one level more, and a depth that would overflow a recursive walk is only refused", () => {
    expect(shapeProblem(nested(MAX_BODY_DEPTH))).toBeNull();
    expect(shapeProblem(nested(MAX_BODY_DEPTH + 1))).toBe("depth");
    expect(shapeProblem(nested(MAX_CALL_VALUES - 1), MAX_CALL_VALUES, Infinity)).toBeNull();
    expect(shapeProblem(nested(MAX_CALL_VALUES - 1))).toBe("depth");
  });

  it("does not copy an array to look at its elements, whatever its length: no Object.values on one", () => {
    const long = new Array(1_000_000).fill(0);
    const spy = vi.spyOn(Object, "values");
    try {
      expect(shapeProblem({ a: long }, 100)).toBe("values");
      expect(shapeProblem({ a: long }, 2_000_000)).toBeNull();
      expect(spy.mock.calls.filter(([v]) => Array.isArray(v))).toEqual([]);
    } finally {
      spy.mockRestore();
    }
  });
});

/** a random JSON value with keys that are all different, strings with escapes and non-ASCII text, and every kind of scalar */
const random = (rng: () => number, depth: number): unknown => {
  const kind = Math.floor(rng() * (depth > 0 ? 8 : 5));
  const strings = ['plain', 'with "quotes"', 'back\\slash', 'ü é 日本語 😀', '{[,:]}', '', 'line\nbreak'];
  const pick = () => strings[Math.floor(rng() * strings.length)]!;
  if (kind === 0) return Math.floor(rng() * 1000) - 500;
  if (kind === 1) return rng() * 1e6;
  if (kind === 2) return pick();
  if (kind === 3) return rng() < 0.5;
  if (kind === 4) return null;
  if (kind <= 5) return Array.from({ length: Math.floor(rng() * 6) }, () => random(rng, depth - 1));
  const o: Record<string, unknown> = {};
  const n = Math.floor(rng() * 6);
  for (let i = 0; i < n; i++) o[`${pick()}#${i}`] = random(rng, depth - 1);
  return o;
};

describe("scanProblem", () => {
  it("agrees with the walk on random documents, at and around the number of values each holds", () => {
    let seed = 12345;
    const rng = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 2 ** 32);
    let checked = 0;
    for (let i = 0; i < 400; i++) {
      const doc = random(rng, 5);
      for (const text of [JSON.stringify(doc), JSON.stringify(doc, null, 2)]) {
        let values = 1;
        while (shapeProblem(doc, values, 1000) !== null) values++;
        // the document holds exactly `values` values: the limit at that count passes, one below refuses
        expect(scanProblem(text, values, 1000), text).toBeNull();
        if (values > 1) expect(scanProblem(text, values - 1, 1000), text).toBe("values");
        checked++;
      }
    }
    expect(checked).toBe(800);
  });

  it("agrees with the walk on depth, and a key is not a value", () => {
    for (const levels of [1, 2, 10, MAX_BODY_DEPTH, MAX_BODY_DEPTH + 1, 3_000]) {
      const text = "[".repeat(levels) + "]".repeat(levels);
      expect(scanProblem(text), String(levels)).toBe(shapeProblem(JSON.parse(text)));
    }
    expect(scanProblem('{"a":1,"b":2}', 3)).toBeNull();
    expect(scanProblem('{"a":1,"b":2}', 2)).toBe("values");
    expect(scanProblem('{"a":{"a":{"a":1}}}', 9, 2)).toBe("depth");
  });

  it("refuses 4 MB of tiny values on the text, before anything is built", () => {
    const text = `[${"0,".repeat(2_000_000)}0]`;
    expect(scanProblem(text)).toBe("values");
  });
});

describe("shapeProblem, and the elements of a long array", () => {
  it("refuses an array whose length alone is over the limit without a read of one element", () => {
    let reads = 0;
    const long = new Proxy(new Array(1_000_000).fill(0), {
      get(target, key, receiver) {
        // index gets only: the length is read
        if (typeof key === "string" && /^\d+$/.test(key)) reads++;
        return Reflect.get(target, key, receiver);
      },
    });
    expect(shapeProblem({ a: long })).toBe("values");
    expect(reads).toBe(0);
  });
});

describe("onlyKnownMembers", () => {
  it("accepts every member that JSON-RPC defines, in a message and in a batch, and refuses any other", () => {
    const all = { jsonrpc: "2.0", id: 1, method: "m", params: {}, result: {}, error: {} };
    expect(onlyKnownMembers(all)).toBe(true);
    expect(onlyKnownMembers([all, all])).toBe(true);
    expect(onlyKnownMembers({ ...all, extra: 1 })).toBe(false);
    expect(onlyKnownMembers([all, { ...all, extra: 1 }])).toBe(false);
    // not a message: left for the SDK's schema to refuse
    expect(onlyKnownMembers("x")).toBe(true);
    expect(onlyKnownMembers(null)).toBe(true);
  });
});

describe("onlyToolCalls", () => {
  it("is true for a tool call and for a batch of only tool calls, and false for anything else", () => {
    const call = { jsonrpc: "2.0", id: 1, method: "tools/call", params: {} };
    expect(onlyToolCalls(call)).toBe(true);
    expect(onlyToolCalls([call, call])).toBe(true);
    for (const other of [{ ...call, method: "tools/list" }, { ...call, method: "initialize" }, { jsonrpc: "2.0", method: "notifications/initialized" }, { jsonrpc: "2.0", id: 1, result: {} }, [call, { ...call, method: "ping" }], [], "tools/call", null, 5]) {
      expect(onlyToolCalls(other), JSON.stringify(other)).toBe(false);
    }
    expect(MAX_MESSAGE_VALUES).toBeLessThan(MAX_CALL_VALUES);
  });
});

describe("the memory server's copy of the bounds", () => {
  it("is the same code as the gateway's, whatever the comments say", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const code = (file: string) => readFileSync(join(here, file), "utf8").split("\n").filter((l) => !l.trimStart().startsWith("//")).join("\n");
    expect(code("../../state/src/request-body.ts")).toBe(code("../src/request-body.ts"));
  });
});
