import { liroRoomsAbi } from "@liro/abi";
import { custom, decodeFunctionData, encodeFunctionResult, type Hex, keccak256 } from "viem";
import { describe, expect, it } from "vitest";
import { docState, UNKNOWN_DOCUMENT } from "../src/chain.js";
import { ChainIdentityError, ViemChainReader } from "../src/chain-viem.js";

const ADDR = "0x1111111111111111111111111111111111111111";
const ROOM = "a".repeat(64);
const DOC = "d".repeat(64);
const HASH = `0x${"7".repeat(64)}` as Hex;
const ACCT = "0x2222222222222222222222222222222222222222";
const CODE = "0x60806040" as Hex;
const CODE_HASH = keccak256(CODE);

/** A node that answers eth_call by decoding the call with the real ABI and encoding a scripted result. */
function node(
  script: Record<string, (args: readonly unknown[]) => unknown>,
  o: { chainId?: number; code?: Hex | null; block?: number } = {},
) {
  const calls: { fn: string; args: readonly unknown[]; to: string }[] = [];
  const transport = custom({
    async request({ method, params }: { method: string; params?: unknown }) {
      if (method === "eth_blockNumber") return `0x${(o.block ?? 42).toString(16)}`;
      if (method === "eth_chainId") return `0x${(o.chainId ?? 9800).toString(16)}`;
      if (method === "eth_getCode") return o.code === undefined ? CODE : (o.code ?? "0x");
      if (method !== "eth_call") throw new Error(`unexpected ${method}`);
      const [{ to, data }] = params as [{ to: string; data: Hex }];
      const { functionName, args } = decodeFunctionData({ abi: liroRoomsAbi, data });
      calls.push({ fn: functionName, args: args ?? [], to });
      const fn = script[functionName];
      if (!fn) throw new Error(`no script for ${functionName}`);
      return encodeFunctionResult({
        abi: liroRoomsAbi,
        functionName,
        result: fn(args ?? []),
      } as never);
    },
  });
  return { transport, calls };
}

describe("ViemChainReader over the generated ABI", () => {
  it("reads a document: ids go in with 0x, the hash comes out bare, all eight fields mapped", async () => {
    const n = node({ getDocument: () => [HASH, 3n, 2, 1, 1000n, 50n, 900n, 40n] });
    const r = new ViemChainReader({ address: ADDR, transports: [n.transport] });
    const d = await r.getDocument(ROOM, DOC);
    expect(d).toEqual({
      manifestHash: "7".repeat(64),
      epoch: 3n,
      formatVersion: 2,
      status: 1,
      anchoredAt: 1000n,
      anchoredBlock: 50n,
      registeredAt: 900n,
      registeredBlock: 40n,
    });
    expect(n.calls[0]).toMatchObject({ fn: "getDocument", to: ADDR });
    expect(n.calls[0]?.args).toEqual([`0x${ROOM}`, `0x${DOC}`]);
  });

  it("returns the zero document for an unknown one (status 0), not an error", async () => {
    const n = node({ getDocument: () => [`0x${"0".repeat(64)}`, 0n, 0, 0, 0n, 0n, 0n, 0n] });
    const r = new ViemChainReader({ address: ADDR, transports: [n.transport] });
    expect(await r.getDocument(ROOM, DOC)).toEqual(UNKNOWN_DOCUMENT);
  });

  it("reads an older epoch's hash through anchorAt, and null when the epoch is not anchored", async () => {
    const n = node({
      anchorAt: (a) => (a[2] === 1n ? [HASH, 10n, 5n, 1] : [`0x${"0".repeat(64)}`, 0n, 0n, 0]),
    });
    const r = new ViemChainReader({ address: ADDR, transports: [n.transport] });
    expect(await r.getAnchoredHash(ROOM, DOC, 1)).toBe("7".repeat(64));
    expect(await r.getAnchoredHash(ROOM, DOC, 9)).toBeNull();
    expect(n.calls[0]?.args).toEqual([`0x${ROOM}`, `0x${DOC}`, 1n]);
  });

  it("reads revocation timestamps, roles, room flags and the block number", async () => {
    const n = node({
      isRevoked: (a) => (a[2] as Hex[]).map((_, i) => BigInt(i)),
      roleOf: () => 9,
      getRoom: () => [ACCT, 3600n, 8 | 16, ACCT, `0x${"0".repeat(64)}`],
    });
    const r = new ViemChainReader({ address: ADDR, transports: [n.transport] });
    expect(await r.isRevoked(ROOM, DOC, ["1".repeat(64), "2".repeat(64)])).toEqual([0n, 1n]);
    expect(n.calls[0]?.args[2]).toEqual([`0x${"1".repeat(64)}`, `0x${"2".repeat(64)}`]);
    expect(await r.roleOf(ROOM, ACCT)).toBe(9);
    expect(await r.getRoomFlags(ROOM)).toBe(24);
    expect(await r.latestBlock()).toBe(42n);
  });

  it("fails loudly (never a silent default) when the node errors, so callers treat the chain as unavailable", async () => {
    const r = new ViemChainReader({ address: ADDR, transports: [node({}).transport] });
    await expect(r.getDocument(ROOM, DOC)).rejects.toBeTruthy();
  });
});

describe("what the reader refuses to take on trust", () => {
  const good = { version: () => [2, 0] };
  const reader = (n: ReturnType<typeof node>[], over: Record<string, unknown> = {}) =>
    new ViemChainReader({
      address: ADDR,
      transports: n.map((x) => x.transport),
      expectedChainId: 9800,
      codeHashes: [CODE_HASH],
      ...over,
    });

  it("accepts the right chain, the pinned code and version 2.x", async () => {
    await expect(reader([node(good)]).verifyIdentity()).resolves.toBeUndefined();
    await expect(
      reader([node(good)], {
        codeHashes: [`0x${"1".repeat(64)}`, CODE_HASH.toUpperCase().replace("0X", "0x")],
      }).verifyIdentity(),
    ).resolves.toBeUndefined();
  });

  it("refuses a wrong network, no contract, an unpinned code hash and another major version", async () => {
    await expect(reader([node(good, { chainId: 9801 })]).verifyIdentity()).rejects.toThrow(
      /chain 9801/,
    );
    await expect(reader([node(good, { code: null })]).verifyIdentity()).rejects.toThrow(
      /no contract/,
    );
    await expect(
      reader([node(good)], { codeHashes: [`0x${"1".repeat(64)}`] }).verifyIdentity(),
    ).rejects.toThrow(/pinned deployments/);
    await expect(reader([node({ version: () => [1, 4] })]).verifyIdentity()).rejects.toThrow(
      /version 1\.4/,
    );
    await expect(
      reader([node(good), node(good, { chainId: 9801 })]).verifyIdentity(),
    ).rejects.toThrow(/endpoint 2/); // every endpoint is checked
  });

  it("needs at least one endpoint", () => {
    expect(() => new ViemChainReader({ address: ADDR, transports: [] })).toThrow(
      ChainIdentityError,
    );
  });

  it("with two endpoints, reads the same block on both and fails when they disagree", async () => {
    const doc = (revoked: boolean) => ({ isRevoked: () => [revoked ? 5n : 0n] });
    const agree = reader([node(doc(false), { block: 50 }), node(doc(false), { block: 47 })]);
    expect(await agree.isRevoked(ROOM, DOC, ["1".repeat(64)])).toEqual([0n]);
    const liar = reader([node(doc(false)), node(doc(true))]);
    await expect(liar.isRevoked(ROOM, DOC, ["1".repeat(64)])).rejects.toThrow(/disagree/);
    // a lying FIRST endpoint is no longer simply believed
    const liarFirst = reader([node(doc(false)), node(doc(true))]);
    await expect(liarFirst.getAnchoredHash(ROOM, DOC, 0)).rejects.toBeTruthy();
  });

  it("masks the flag bits of a document status", () => {
    expect(docState(0)).toBe("unknown");
    expect(docState(1)).toBe("active");
    expect(docState(1 | 0x10)).toBe("active"); // RELAYED in a policy room
    expect(docState(2 | 0x10)).toBe("retired");
    expect(docState(7)).toBe("other");
  });
});
