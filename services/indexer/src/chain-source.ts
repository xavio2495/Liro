// Reads logs and block hashes from the RPC endpoints, one after another until one answers. The answer is not trusted:
// the folded head is checked against the contract's own state afterwards, and a changed block hash stops ingestion.
import { createPublicClient, http, type PublicClient, type Transport } from "viem";
import type { ChainLog, LogSource } from "./ingest.js";

export class ViemLogSource implements LogSource {
  private readonly clients: PublicClient[];
  private readonly ids: string[];
  constructor(
    private readonly address: `0x${string}`,
    o: { rpcUrls?: string[]; transports?: Transport[] },
  ) {
    const transports =
      o.transports ?? (o.rpcUrls ?? []).map((u) => http(u, { timeout: 15_000, retryCount: 1 }));
    if (transports.length === 0) throw new Error("no endpoint configured");
    this.ids = o.transports ? transports.map((_, i) => `transport-${i}`) : (o.rpcUrls ?? []);
    this.clients = transports.map((t) => createPublicClient({ transport: t }));
  }

  /** The endpoint every call goes to until it fails or is penalised: one pass reads from one node, not a mix of several. */
  private preferred = 0;

  /** Starts at the preferred endpoint and moves on (staying there) when one fails; the last error when none answers. */
  private async first<T>(fn: (c: PublicClient) => Promise<T>): Promise<T> {
    let last: unknown;
    for (let k = 0; k < this.clients.length; k++) {
      const i = (this.preferred + k) % this.clients.length;
      try {
        const out = await fn(this.clients[i] as PublicClient);
        this.preferred = i;
        return out;
      } catch (e) {
        last = e;
      }
    }
    throw last;
  }

  /** The endpoint the next call goes to (for comparing two sources: never shown or logged). */
  endpointId(): string {
    return this.ids[this.preferred] as string;
  }

  /** What this source returned was disproved by the contract: prefer the next endpoint from now on. */
  penalize(): void {
    this.preferred = (this.preferred + 1) % this.clients.length;
  }

  async latestBlock(): Promise<number> {
    return Number(await this.first((c) => c.getBlockNumber()));
  }

  async blockHash(block: number): Promise<string> {
    const b = await this.first((c) => c.getBlock({ blockNumber: BigInt(block) }));
    return b.hash as string;
  }

  async getLogs(from: number, to: number): Promise<ChainLog[]> {
    const logs = await this.first(async (c) => {
      // a node that has not reached the range yet answers with the logs it has, without an error: refuse it here
      if ((await c.getBlockNumber()) < BigInt(to))
        throw new Error("the endpoint has not reached this block");
      return c.getLogs({ address: this.address, fromBlock: BigInt(from), toBlock: BigInt(to) });
    });
    return logs.map((l) => {
      if (l.blockNumber === null || l.logIndex === null || !l.blockHash || !l.transactionHash) {
        throw new Error("a pending log in a finished range");
      }
      return {
        block: Number(l.blockNumber),
        blockHash: l.blockHash,
        logIndex: l.logIndex,
        txHash: l.transactionHash,
        topics: l.topics as `0x${string}`[],
        data: l.data,
      };
    });
  }
}
