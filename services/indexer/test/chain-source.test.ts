import { custom } from "viem";
import { describe, expect, it } from "vitest";
import { ViemLogSource } from "../src/chain-source.js";

const ADDR = "0x1111111111111111111111111111111111111111";
const log = (block: number, index: number) => ({
  address: ADDR,
  blockNumber: `0x${block.toString(16)}`,
  blockHash: `0x${block.toString(16).padStart(64, "0")}`,
  logIndex: `0x${index.toString(16)}`,
  transactionHash: `0x${"cd".repeat(32)}`,
  transactionIndex: "0x0",
  topics: [`0x${"ab".repeat(32)}`],
  data: "0x",
  removed: false,
});

function node(o: { height: number; down?: boolean; logs?: ReturnType<typeof log>[] }) {
  const seen: string[] = [];
  return {
    seen,
    transport: custom({
      async request({ method }: { method: string }) {
        seen.push(method);
        if (o.down) throw new Error("rpc down");
        if (method === "eth_blockNumber") return `0x${o.height.toString(16)}`;
        if (method === "eth_getLogs") return o.logs ?? [];
        if (method === "eth_getBlockByNumber")
          return {
            number: `0x${o.height.toString(16)}`,
            hash: `0x${"ee".repeat(32)}`,
            transactions: [],
          };
        throw new Error(`unexpected ${method}`);
      },
    }),
  };
}

describe("ViemLogSource", () => {
  it("maps logs and reads the height and block hash from one endpoint", async () => {
    const n = node({ height: 200, logs: [log(150, 2)] });
    const s = new ViemLogSource(ADDR, { transports: [n.transport] });
    expect(await s.latestBlock()).toBe(200);
    expect(await s.getLogs(100, 200)).toEqual([
      {
        block: 150,
        blockHash: `0x${"96".padStart(64, "0")}`,
        logIndex: 2,
        txHash: `0x${"cd".repeat(32)}`,
        topics: [`0x${"ab".repeat(32)}`],
        data: "0x",
      },
    ]);
    expect(await s.blockHash(200)).toBe(`0x${"ee".repeat(32)}`);
  });

  it("an endpoint that has not reached the range is skipped, and the next one is used and kept", async () => {
    const lagging = node({ height: 120, logs: [log(110, 0)] });
    const healthy = node({ height: 200, logs: [log(110, 0), log(150, 0)] });
    const s = new ViemLogSource(ADDR, { transports: [lagging.transport, healthy.transport] });
    expect((await s.getLogs(100, 200)).length).toBe(2);
    // later calls stay on the endpoint that worked, not on the one that lags
    expect(await s.latestBlock()).toBe(200);
  });

  it("falls over a dead endpoint, and rotates when penalised", async () => {
    const dead = node({ height: 1, down: true });
    const a = node({ height: 200 });
    const b = node({ height: 300 });
    const s = new ViemLogSource(ADDR, { transports: [dead.transport, a.transport, b.transport] });
    expect(await s.latestBlock()).toBe(200);
    s.penalize();
    expect(await s.latestBlock()).toBe(300);
  });

  it("fails when every endpoint fails, and needs at least one endpoint", async () => {
    const s = new ViemLogSource(ADDR, { transports: [node({ height: 1, down: true }).transport] });
    await expect(s.latestBlock()).rejects.toBeTruthy();
    expect(() => new ViemLogSource(ADDR, { transports: [] })).toThrow(/no endpoint/);
  });
});
