// The signature base of a request, and the structured fields it is read from. Why it matters: the door builds it for
// any sender before it looks up a key, on the one thread that answers every visitor. So its cost must follow the size of
// the request, and never how many times the sender names a field, or how many parameters one member has.
import { describe, expect, it } from "vitest";
import { parseDictionary, signatureBase, type SfInnerList } from "../src/web-bot-auth.ts";

const listOf = (input: string) => parseDictionary(input).get("sig1") as SfInnerList;

describe("the signature base", () => {
  it("reads each field once, however many of its members a signature covers", () => {
    const names = Array.from({ length: 200 }, (_, i) => `k${i}`);
    const reads: string[] = [];
    let trims = 0;
    const header = (name: string) => {
      reads.push(name);
      const text = name === "x" ? names.map((k, i) => `${k}=${i}`).join(", ") : "whole";
      return [Object.assign(Object(text) as string, { trim: () => (trims++, text) })];
    };
    const base = signatureBase({ method: "GET", target: "/", authority: "shop.example", header }, listOf(`sig1=("@authority" "y" "x" ${names.map((k) => `"x";key="${k}"`).join(" ")});created=1`));
    expect(reads).toEqual(["y", "x"]);
    expect(trims).toBe(2);
    const lines = base.split("\n");
    expect(lines[1]).toBe('"y": whole');
    expect(lines[3]).toBe('"x";key="k0": 0');
    expect(lines[202]).toBe('"x";key="k199": 199');
  });

  it("takes little time for a member with many parameters that a signature covers many times", () => {
    // as much as fits in the 16 KB of headers that Node takes; one parse for each component takes seconds
    const params = Array.from({ length: 1800 }, (_, i) => `;${(i + 36).toString(36).replace(/^[0-9]/, "a$&")}`).join("");
    const keys = Array.from({ length: 330 }, (_, i) => `k${i}`);
    const x = `a=1${params}, ${keys.join(", ")}`;
    const input = listOf(`sig1=("@authority" ${keys.map((k) => `"x";key="${k}"`).join(" ")});created=1`);
    const started = performance.now();
    signatureBase({ method: "GET", target: "/", authority: "shop.example", header: () => [x] }, input);
    expect(performance.now() - started).toBeLessThan(500);
  });

  it("keeps the place of a parameter that is given twice, with its last value, as RFC 8941 says", () => {
    const base = signatureBase({ method: "GET", target: "/", authority: "shop.example", header: () => ["m=1;a=1;b;a=2"] }, listOf('sig1=("x";key="m");z=1;created=1;z=3'));
    expect(base).toBe('"x";key="m": 1;a=2;b\n"@signature-params": ("x";key="m");z=3;created=1');
  });
});
