// One ledger write in a process of its own, for ledger-processes.test.ts. The write stops before its first change to
// the store, when the ledger has made its checks, and says so on stdout. It goes on when a line arrives on stdin.
// The last line of stdout is "recorded", or "refused: " and the ledger's message.
import { readSync, writeSync } from "node:fs";
import { Ledger, type AssertEvent, type LedgerEvent } from "../src/ledger.ts";
import { openStore } from "../src/storage.ts";

const [location, method, input] = process.argv.slice(2) as [string, "assert" | "confirm" | "forget" | "repair", string];
let stopped = false;
const stop = () => {
  if (stopped) return;
  stopped = true;
  writeSync(1, "stopped\n");
  // The process must not run on here, so the wait is a read that blocks. Where stdin does not block, the read is tried again.
  for (;;) {
    try {
      readSync(0, Buffer.alloc(1));
      return;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EAGAIN") throw e;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    }
  }
};
const ledger = new Ledger(
  new Proxy(openStore(location), {
    get: (t, k) => (k === "append" ? (e: LedgerEvent) => (stop(), t.append(e)) : k === "replaceAssert" ? (e: AssertEvent) => (stop(), t.replaceAssert(e)) : Reflect.get(t, k)),
  }),
);
try {
  await (ledger[method] as (i: unknown) => Promise<unknown>)(JSON.parse(input));
  writeSync(1, "recorded\n");
} catch (e) {
  writeSync(1, `refused: ${(e as Error).message}\n`);
}
await ledger.close();
