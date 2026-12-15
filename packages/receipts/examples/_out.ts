// Shared by the examples: a clean output directory, examples-out/<name>/ (gitignored) or $EXAMPLES_OUT/<name>/.
import { mkdirSync, rmSync } from "node:fs";
import { resolve } from "node:path";

const root = process.env.EXAMPLES_OUT || resolve(import.meta.dirname, "..", "examples-out");

export function out(name: string): string {
  const dir = resolve(root, name);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  return dir;
}

export const step = (n: number, text: string) => console.log(`\n${n}. ${text}`);
