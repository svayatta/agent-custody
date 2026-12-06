// What an issuer reports when a receipt's log append is pending, apart from the file issuer so that any issuer (a
// Worker's included) and the door core can share it.

/**
 * What one `flushOutbox` did. `foreign` entries are signed by another key and stay in the outbox. `refused` lists the
 * receipts the log refused in this flush (`LogRefused`), each with the log's answer: they are set aside as
 * `outbox/<id>.json.refused` and not sent again.
 */
export interface FlushResult {
  sent: number;
  pending: number;
  setAside: number;
  foreign: number;
  refused?: { receiptId: string; error: string }[];
  error?: string;
}

/** What a host prints, once, for each receipt a flush set aside because the log refused it. */
export const refusedLines = (r: FlushResult): string[] => (r.refused ?? []).map(({ receiptId, error }) =>
  `receipt ${receiptId} is not in the log: ${error}. It is kept as outbox/${receiptId}.json.refused and not sent again; remove the cause, then rename it to ${receiptId}.json to send it`);

/**
 * Thrown by `issue` with `deferLog` when the log did not take the receipt. The signed receipt is kept in the outbox and
 * no bundle is written yet: `flushOutbox` appends it later and then writes the bundle.
 */
export class ReceiptPending extends Error {
  readonly receiptId: string;
  constructor(receiptId: string, cause: unknown) {
    super(`receipt ${receiptId} is kept in the outbox; its log append is pending: ${cause instanceof Error ? cause.message : String(cause)}`, { cause });
    this.name = "ReceiptPending";
    this.receiptId = receiptId;
  }
}
