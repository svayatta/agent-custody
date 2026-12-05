// The anchor's chain on Ethereum or any other EVM chain: one zero-value transaction from the anchor's address to
// itself, the root in its calldata. Signing needs viem, an optional dependency loaded here only, so the verifier side
// never needs it.
import type { AnchorChain } from "./anchor.ts";

export interface EvmChainOptions {
  /** a JSON-RPC endpoint; read from the environment by the CLI, since a provider's URL often carries its key */
  rpcUrl: string;
  /** the anchor key, 0x-prefixed hex; from the environment, never a flag */
  privateKey: string;
  /** 1, Ethereum mainnet, by default; `resolveAnchorChain` turns a name such as "base" into its id */
  chainId?: number;
  /** a run whose fees would exceed this many gwei per gas is skipped, not sent */
  maxFeeGwei: number;
  /** an EIP-1193 provider in place of `rpcUrl`, for tests */
  provider?: { request(args: { method: string; params?: unknown }): Promise<unknown> };
}

export async function evmChain(o: EvmChainOptions): Promise<AnchorChain> {
  let viem: typeof import("viem");
  let accounts: typeof import("viem/accounts");
  let known: typeof import("viem/chains");
  try {
    viem = await import("viem");
    accounts = await import("viem/accounts");
    known = await import("viem/chains");
  } catch (cause) {
    throw new Error("anchoring needs the optional package viem; install it beside @agent-custody/receipts", { cause });
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(o.privateKey)) throw new Error("the anchor key must be 32 bytes of 0x-prefixed hex");
  if (!(o.maxFeeGwei > 0)) throw new Error("the fee cap must be a positive number of gwei");
  const account = accounts.privateKeyToAccount(o.privateKey as `0x${string}`);
  const chainId = o.chainId ?? 1;
  // viem's own definition where it has one, for a chain's formatters (the OP Stack's, say); a bare one otherwise
  const chain = (Object.values(known) as unknown[]).find((c): c is import("viem").Chain => typeof c === "object" && c !== null && (c as { id?: unknown }).id === chainId) ?? viem.defineChain({ id: chainId, name: `chain ${chainId}`, nativeCurrency: { name: "native", symbol: "NATIVE", decimals: 18 }, rpcUrls: { default: { http: [o.rpcUrl] } } });
  const transport = o.provider ? viem.custom(o.provider) : viem.http(o.rpcUrl, { timeout: 30_000, retryCount: 2 });
  const client = viem.createWalletClient({ account, chain, transport }).extend(viem.publicActions);
  const remote = await client.getChainId();
  if (remote !== chainId) throw new Error(`the endpoint is chain ${remote}, expected ${chainId}`);
  const cap = viem.parseGwei(String(o.maxFeeGwei));
  return {
    chainId,
    address: account.address.toLowerCase(),
    async send(data, replaces) {
      const fees = await client.estimateFeesPerGas();
      let { maxFeePerGas, maxPriorityFeePerGas } = fees;
      if (replaces) {
        const earlier = await client.getTransaction({ hash: replaces.txHash as `0x${string}` }).catch((e: unknown) => {
          if (e instanceof viem.TransactionNotFoundError) return null;
          throw e;
        });
        // it landed after all: it is the transaction that carries the data
        if (earlier && earlier.blockNumber !== null) return replaces;
        // A node that holds the earlier transaction takes another at its nonce only for a higher fee, a tenth more as a
        // rule, so the new one pays an eighth more. The fees come from the record of the earlier send: an endpoint
        // that does not show a waiting transaction is no sign that no node holds it.
        const wei = (text: string | undefined) => (text !== undefined && /^[0-9]+$/.test(text) ? BigInt(text) : undefined);
        const raised = (fee: bigint | undefined, now: bigint) => (fee === undefined || now > fee + fee / 8n ? now : fee + fee / 8n + 1n);
        maxFeePerGas = raised(wei(replaces.fees?.maxFeePerGas) ?? earlier?.maxFeePerGas, maxFeePerGas);
        maxPriorityFeePerGas = raised(wei(replaces.fees?.maxPriorityFeePerGas) ?? earlier?.maxPriorityFeePerGas, maxPriorityFeePerGas);
      }
      // The market is under the cap, and only the rule for a replacement is above it: say which fee, and the way out
      if (replaces && maxFeePerGas > cap && fees.maxFeePerGas <= cap)
        throw new Error(`a replacement must pay ${viem.formatGwei(maxFeePerGas)} gwei per gas, an eighth more than the transaction it replaces, above the cap of ${o.maxFeeGwei}: raise --max-fee-gwei to at least that, or wait for the earlier transaction`);
      if (maxFeePerGas > cap) throw new Error(`fees are ${viem.formatGwei(maxFeePerGas)} gwei per gas, above the cap of ${o.maxFeeGwei}`);
      // The count of the address's transactions in blocks is the first nonce that is free. The anchor has one
      // transaction in flight at most, so this is the nonce of the one it replaces. A nonce that also counted the
      // transactions that wait would put this one behind a transaction that never lands.
      const nonce = await client.getTransactionCount({ address: account.address, blockTag: "latest" });
      const txHash = await client.sendTransaction({ to: account.address, value: 0n, data: data as `0x${string}`, maxFeePerGas, maxPriorityFeePerGas, nonce });
      return { txHash, fees: { maxFeePerGas: String(maxFeePerGas), maxPriorityFeePerGas: String(maxPriorityFeePerGas) } };
    },
    async included(txHash) {
      try {
        const r = await client.getTransactionReceipt({ hash: txHash as `0x${string}` });
        const finalized = await client.getBlock({ blockTag: "finalized" });
        return { blockNumber: Number(r.blockNumber), ok: r.status === "success", finalized: finalized.number >= r.blockNumber };
      } catch (e) {
        if (e instanceof viem.TransactionReceiptNotFoundError) return null;
        throw e;
      }
    },
  };
}
