import { liroKeyStatusAbi, liroRoomsAbi } from "@liro/abi";
import {
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionResult,
  type Hex,
  keccak256,
} from "viem";
import { describe, expect, it } from "vitest";
import {
  ChainIdentityError,
  docState,
  UNKNOWN_DOCUMENT,
  ViemChainReader,
  ViemKeyStatusReader,
} from "../src/index.js";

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

describe("the V2 views beyond the access checks", () => {
  const ZERO_ADDR = "0x0000000000000000000000000000000000000000";
  it("reads a room, and null for a room that does not exist", async () => {
    const n = node({
      getRoom: (a) =>
        a[0] === `0x${ROOM}`
          ? [ACCT, 3600n, 8 | 16, ZERO_ADDR, `0x${"0".repeat(64)}`]
          : [ZERO_ADDR, 0n, 0, ZERO_ADDR, `0x${"0".repeat(64)}`],
    });
    const r = new ViemChainReader({ address: ADDR, transports: [n.transport] });
    expect(await r.getRoom(ROOM)).toEqual({
      admin: ACCT,
      delay: 3600n,
      flags: 24,
      migratedTo: null,
      migratedRoomId: null,
    });
    expect(await r.getRoom("c".repeat(64))).toBeNull();
  });

  it("reads the whole anchor of an epoch, null when it is not anchored", async () => {
    const n = node({
      anchorAt: (a) => (a[2] === 2n ? [HASH, 1000n, 50n, 1] : [`0x${"0".repeat(64)}`, 0n, 0n, 0]),
    });
    const r = new ViemChainReader({ address: ADDR, transports: [n.transport] });
    expect(await r.anchorAt(ROOM, DOC, 2)).toEqual({
      manifestHash: "7".repeat(64),
      anchoredAt: 1000n,
      anchoredBlock: 50n,
      status: 1,
    });
    expect(await r.anchorAt(ROOM, DOC, 3n)).toBeNull();
  });

  it("reads a room's log head and sequence, optionally pinned to a block", async () => {
    const seen: unknown[] = [];
    const n = node({ logHeadOf: () => [HASH, 9n] });
    const spy = {
      transport: custom({
        async request(req: { method: string; params?: unknown }) {
          if (req.method === "eth_call") seen.push((req.params as unknown[])[1]);
          return n.transport({ chain: undefined }).request(req as never);
        },
      }),
    };
    const r = new ViemChainReader({ address: ADDR, transports: [spy.transport] });
    expect(await r.logHeadOf(ROOM)).toEqual({ head: "7".repeat(64), seq: 9n });
    expect(await r.logHeadOf(ROOM, 77n)).toEqual({ head: "7".repeat(64), seq: 9n });
    expect(seen[1]).toBe("0x4d"); // the second call named block 77
  });

  it("reads a role interval", async () => {
    const n = node({ roleIntervalOf: () => [1, 100n, 0n, 0n, true] });
    const r = new ViemChainReader({ address: ADDR, transports: [n.transport] });
    expect(await r.roleIntervalOf(ROOM, ACCT)).toEqual({
      mask: 1,
      grantedAt: 100n,
      revokedAt: 0n,
      compromisedSince: 0n,
      regranted: true,
    });
    expect(n.calls[0]?.args).toEqual([`0x${ROOM}`, ACCT]);
  });

  it("the key-status reader returns an account's card watermark, and disagreement between endpoints fails", async () => {
    const mk = (value: bigint) =>
      custom({
        async request({ method, params }: { method: string; params?: unknown }) {
          if (method === "eth_blockNumber") return "0x2a";
          if (method !== "eth_call") throw new Error(`unexpected ${method}`);
          const [{ data }] = params as [{ data: Hex }];
          const { functionName } = decodeFunctionData({ abi: liroKeyStatusAbi, data });
          expect(functionName).toBe("cardsNotBefore");
          return encodeFunctionResult({
            abi: liroKeyStatusAbi,
            functionName: "cardsNotBefore",
            result: value,
          } as never);
        },
      });
    const one = new ViemKeyStatusReader({ address: ADDR, transports: [mk(1234n)] });
    expect(await one.cardsNotBefore(ACCT)).toBe(1234n);
    const split = new ViemKeyStatusReader({ address: ADDR, transports: [mk(1n), mk(2n)] });
    await expect(split.cardsNotBefore(ACCT)).rejects.toThrow(/disagree/);
    // pinned to a block: every endpoint is asked for that block, and the answers still have to agree
    expect(await one.cardsNotBefore(ACCT, 77n)).toBe(1234n);
    await expect(split.cardsNotBefore(ACCT, 77n)).rejects.toThrow(/disagree/);
    expect(() => new ViemKeyStatusReader({ address: ADDR, transports: [] })).toThrow(
      ChainIdentityError,
    );
  });

  it("the key-status reader answers several accounts in order, pinned to a block", async () => {
    const t = custom({
      async request({ method, params }: { method: string; params?: unknown }) {
        if (method !== "eth_call") throw new Error(`unexpected ${method}`);
        const [{ data }, block] = params as [{ data: Hex }, string];
        expect(block).toBe("0x4d");
        const { functionName } = decodeFunctionData({ abi: liroKeyStatusAbi, data });
        expect(functionName).toBe("cardsNotBeforeMany");
        return encodeFunctionResult({
          abi: liroKeyStatusAbi,
          functionName: "cardsNotBeforeMany",
          result: [5n, 0n, 9n],
        } as never);
      },
    });
    const r = new ViemKeyStatusReader({ address: ADDR, transports: [t] });
    expect(await r.cardsNotBeforeMany([ACCT, ACCT, ACCT], 77n)).toEqual([5n, 0n, 9n]);
  });

  it("the key-status reader pins chain, code and version like the rooms reader", async () => {
    const mk = (o: { chainId?: number; code?: Hex; major?: number } = {}) =>
      custom({
        async request({ method, params }: { method: string; params?: unknown }) {
          if (method === "eth_chainId") return `0x${(o.chainId ?? 9800).toString(16)}`;
          if (method === "eth_getCode") return o.code ?? CODE;
          if (method !== "eth_call") throw new Error(`unexpected ${method}`);
          const [{ data }] = params as [{ data: Hex }];
          const { functionName } = decodeFunctionData({ abi: liroKeyStatusAbi, data });
          expect(functionName).toBe("version");
          return encodeFunctionResult({
            abi: liroKeyStatusAbi,
            functionName: "version",
            result: [o.major ?? 2, 0],
          } as never);
        },
      });
    const reader = (t: ReturnType<typeof mk>, over = {}) =>
      new ViemKeyStatusReader({
        address: ADDR,
        transports: [t],
        expectedChainId: 9800,
        codeHashes: [CODE_HASH],
        ...over,
      });
    await expect(reader(mk()).verifyIdentity()).resolves.toBeUndefined();
    await expect(reader(mk({ chainId: 1 })).verifyIdentity()).rejects.toThrow(/chain 1/);
    await expect(reader(mk({ code: "0x" })).verifyIdentity()).rejects.toThrow(/no contract/);
    await expect(reader(mk({ code: "0x6001" })).verifyIdentity()).rejects.toThrow(/pinned/);
    await expect(reader(mk({ major: 1 })).verifyIdentity()).rejects.toThrow(/version 1/);
    // with no hashes given, the release this package was built against is the pin (a stand-in code is refused)
    await expect(reader(mk(), { codeHashes: undefined }).verifyIdentity()).rejects.toThrow(
      /pinned/,
    );
  });
});

describe("finding a receipts anchor on chain", () => {
  const root = `0x${"9".repeat(64)}` as Hex;
  const log = (o: { root?: Hex; count?: number; from?: bigint } = {}) => ({
    address: ADDR,
    topics: encodeEventTopics({
      abi: liroRoomsAbi,
      eventName: "ReceiptsAnchored",
      args: { roomId: `0x${ROOM}` },
    }),
    data: encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint32" }, { type: "uint64" }, { type: "uint64" }],
      [o.root ?? root, o.count ?? 3, o.from ?? 100n, 200n],
    ),
    blockNumber: "0x2a",
    blockHash: `0x${"b".repeat(64)}`,
    transactionHash: `0x${"c".repeat(64)}`,
    transactionIndex: "0x0",
    logIndex: "0x0",
    removed: false,
  });
  const mk = (logs: ReturnType<typeof log>[], head = 100) =>
    custom({
      async request({ method }: { method: string }) {
        if (method === "eth_blockNumber") return `0x${head.toString(16)}`;
        if (method === "eth_getLogs") return logs;
        throw new Error(`unexpected ${method}`);
      },
    });
  const want = { root: root.slice(2), count: 3, fromTs: 100n, toTs: 200n };

  it("finds the exact batch, and not one with another root, count or window", async () => {
    const r = new ViemChainReader({ address: ADDR, transports: [mk([log()])] });
    expect(await r.findReceiptsAnchored(ROOM, 0n, want)).toEqual({
      txHash: `0x${"c".repeat(64)}`,
      block: 42,
    });
    expect(await r.findReceiptsAnchored(ROOM, 0n, { ...want, count: 4 })).toBeNull();
    expect(await r.findReceiptsAnchored(ROOM, 0n, { ...want, fromTs: 101n })).toBeNull();
    expect(await r.findReceiptsAnchored(ROOM, 0n, { ...want, root: "8".repeat(64) })).toBeNull();
  });

  it("refuses an answer the endpoints do not agree on", async () => {
    const r = new ViemChainReader({
      address: ADDR,
      transports: [mk([log()]), mk([])],
    });
    await expect(r.findReceiptsAnchored(ROOM, 0n, want)).rejects.toThrow(/disagree/);
  });

  it("reads long ranges in pieces", async () => {
    let calls = 0;
    const t = custom({
      async request({ method }: { method: string }) {
        if (method === "eth_blockNumber") return "0x7530"; // 30000
        calls++;
        return [];
      },
    });
    const r = new ViemChainReader({ address: ADDR, transports: [t] });
    expect(await r.findReceiptsAnchored(ROOM, 0n, want)).toBeNull();
    expect(calls).toBe(4);
  });
});
