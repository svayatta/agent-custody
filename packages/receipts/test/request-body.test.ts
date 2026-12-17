// The bounds on a request body, before an MCP schema reads it: the walk that counts values and levels, and the
// copy of it that the memory server keeps.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { MAX_BODY_DEPTH, MAX_BODY_VALUES, shapeProblem } from "../src/request-body.ts";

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
    expect(shapeProblem(new Array(MAX_BODY_VALUES - 1).fill(0))).toBeNull();
    expect(shapeProblem(new Array(MAX_BODY_VALUES).fill(0))).toBe("values");
  });

  it("holds at the depth limit and refuses one level more, and a depth that would overflow a recursive walk is only refused", () => {
    expect(shapeProblem(nested(MAX_BODY_DEPTH))).toBeNull();
    expect(shapeProblem(nested(MAX_BODY_DEPTH + 1))).toBe("depth");
    expect(shapeProblem(nested(MAX_BODY_VALUES - 1), MAX_BODY_VALUES, Infinity)).toBeNull();
    expect(shapeProblem(nested(MAX_BODY_VALUES - 1))).toBe("depth");
  });
});

describe("the memory server's copy of the bounds", () => {
  it("is the same code as the gateway's, whatever the comments say", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const code = (file: string) => readFileSync(join(here, file), "utf8").split("\n").filter((l) => !l.trimStart().startsWith("//")).join("\n");
    expect(code("../../state/src/request-body.ts")).toBe(code("../src/request-body.ts"));
  });
});
