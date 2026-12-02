import { randomBytes } from "node:crypto";
import { ChainTrustError, rooms, TxProofError } from "@liro/lightproof";
import { mldsa87 } from "@qorechain/pqc";
import { hexToBech32 } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { lightChainContext } from "../src/light-reader.js";
import { fakeLightClient, SlotTable } from "./helpers/light-fake.js";

const rnd = (n: number) => new Uint8Array(randomBytes(n));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const ROOMS = `0x${"ad".repeat(20)}`;
const PIN = `0x${"6d".repeat(32)}`;
const pinBytes = Uint8Array.from(Buffer.from(PIN.slice(2), "hex"));
const expected = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  appId: "liro",
  purpose: "dataroom/doc",
};
const roomId = rnd(32);
const docId = rnd(32);
const manifestHash = rnd(32);
const acct = rnd(20);
const evm = (a: Uint8Array) => `0x${hex(a)}`;

function make(
  extra: Partial<Parameters<typeof fakeLightClient>[0]> = {},
  o: Partial<Parameters<typeof lightChainContext>[0]> = {},
  tweak: (t: SlotTable) => void = () => {},
) {
  const table = new SlotTable()
    .room(`0x${hex(roomId)}`, { admin: 0x11n, flags: 5n })
    .document(`0x${hex(roomId)}`, `0x${hex(docId)}`, {
      epoch: 0n,
      manifestHash: `0x${hex(manifestHash)}`,
      anchoredAt: 1_800_000_000n,
      anchoredBlock: 450n,
    })
    .role(`0x${hex(roomId)}`, evm(acct), { mask: 1n, grantedAt: 7n });
  tweak(table);
  const client = fakeLightClient({ table, codeHash: pinBytes, ...extra });
  return lightChainContext({
    client,
    height: 1000,
    roomsAddress: ROOMS,
    pinnedCodeHashes: [PIN],
    expected,
    ...o,
  });
}

describe("the light chain reader gives the envelope the same facts a gateway would, from proven state", () => {
  it("room, document, anchor and uploader interval, as the envelope's own types", async () => {
    const { ctx } = await make();
    expect(await ctx.reader.room(roomId)).toEqual({ flags: 5 });
    expect(await ctx.reader.room(rnd(32))).toBeNull(); // an unknown room
    const d = await ctx.reader.getDocument(roomId, docId);
    expect(d).toMatchObject({
      epoch: 0n,
      formatVersion: 2,
      status: 1,
      anchoredAt: 1_800_000_000n,
      anchoredBlock: 450n,
    });
    expect(hex(d?.manifestHash ?? new Uint8Array())).toBe(hex(manifestHash));
    expect(typeof d?.epoch).toBe("bigint");
    expect(await ctx.reader.getDocument(roomId, rnd(32))).toBeNull(); // an unknown document is all zeros: null
    const a = await ctx.reader.anchorAt?.(roomId, docId, 0n);
    expect(a).toMatchObject({ anchoredAt: 1_800_000_000n, anchoredBlock: 450n, status: 1 });
    expect(await ctx.reader.anchorAt?.(roomId, docId, 3n)).toBeNull(); // a future epoch
    expect(await ctx.reader.uploaderInterval?.(roomId, acct)).toEqual({
      grantedAt: 7n,
      revokedAt: 0n,
      compromisedSince: 0n,
      regranted: false,
    });
    expect(await ctx.reader.uploaderInterval?.(roomId, rnd(20))).toBeNull(); // never held a role
  });

  it("the contract is the one whose code hash was proven; the pin travels with it", async () => {
    const { ctx } = await make();
    expect(ctx.contract.codeHash).toBe(PIN);
    expect(ctx.contract.pinnedCodeHashes).toEqual([PIN]);
    expect(hex(ctx.contract.address)).toBe("ad".repeat(20));
    const none = await make({ codeHash: null });
    expect(none.ctx.contract.codeHash).toBeNull();
  });

  it("keys: the ML-DSA key and the KEM key come from the registry, with the height; an unprovable height fails closed", async () => {
    const kp = mldsa87.keygen();
    const kem = rnd(1568);
    const { ctx } = await make({
      accounts: { [evm(acct)]: { publicKey: kp.publicKey, registeredHeight: 10 } },
      kems: { [evm(acct)]: { publicKey: kem, registeredHeight: 12 } },
    });
    expect(await ctx.reader.kemKeyOf?.(acct)).toEqual({ publicKey: kem, registeredHeight: 12n });
    expect(await ctx.reader.kemKeyOf?.(rnd(20))).toBeNull();
    expect(hex(ctx.keys.account20(hexToBech32(hex(acct))))).toBe(hex(acct));
    expect(await ctx.keys.resolve({ kind: 3, publicKey: kp.publicKey } as never)).toBe(
      kp.publicKey,
    );
    expect(
      await ctx.keys.resolve({ kind: 2, account: "x", deviceCardHash: rnd(32) } as never),
    ).toBeNull();
    const noHeight = await make({
      kems: { [evm(acct)]: { publicKey: kem, registeredHeight: null } },
    });
    await expect(noHeight.ctx.reader.kemKeyOf?.(acct)).rejects.toMatchObject({
      code: "LIGHT_UNPROVABLE",
    });
  });

  it("the ledger says where every fact came from: proven, from the gateway, or not checked; the weakest source wins", async () => {
    const a = await make();
    await a.ctx.reader.room(roomId);
    await a.ctx.reader.getDocument(roomId, docId);
    const byName = (l: ReturnType<typeof a.provenance.list>) =>
      Object.fromEntries(l.map((f) => [f.name, f.source]));
    expect(byName(a.provenance.list())).toMatchObject({
      "contract code hash": "proven",
      room: "proven",
      "document record": "proven",
      "card watermark": "not-checked", // nothing provides it
      "key rotation transaction": "not-checked",
    });
    // with gateway fallbacks the facts are used AND labelled
    const b = await make(
      {},
      {
        gateway: {
          cardsNotBefore: async () => 5n,
          rotationConfirmed: async () => "confirmed" as const,
        },
      },
    );
    expect(await b.ctx.reader.cardsNotBefore?.(acct)).toBe(5n);
    expect(
      await b.ctx.reader.rotationConfirmed?.({
        account: "x",
        rotationTxHash: rnd(32),
        rotationHeight: 1n,
      }),
    ).toBe("confirmed");
    expect(byName(b.provenance.list())).toMatchObject({
      "card watermark": "gateway",
      "key rotation transaction": "gateway",
    });
    // a proven watermark, when lightproof can read it, is labelled proven
    const c = await make({}, { keyStatusAddress: "0x" + "cc".repeat(20) }, (t) =>
      t.set(rooms.watermarkSlot(evm(acct)), 9n),
    );
    expect(await c.ctx.reader.cardsNotBefore?.(acct)).toBe(9n);
    expect(byName(c.provenance.list())["card watermark"]).toBe("proven");
  });

  it("the header the reads were checked against is reported (height, time, warnings)", async () => {
    const { header } = await make({
      stateHeight: 1234,
      blockTime: "2026-12-02T10:00:00Z",
      warnings: [{ kind: "invalid-signatures", count: 1, height: 1235 }],
    });
    expect(header).toMatchObject({ stateHeight: 1234, blockTime: "2026-12-02T10:00:00Z" });
    expect(header.warnings).toHaveLength(1);
  });

  it("revocations are read from proven state", async () => {
    const { ctx } = await make();
    expect(await ctx.revokedAt?.(roomId, docId, [rnd(32), rnd(32)])).toEqual([0n, 0n]);
  });
});

describe("each fact is read once, and the ones the caller knows it needs are started together", () => {
  it("asking again for a fact shares the first answer; a prefetched fact is already read when the verifier asks", async () => {
    let reads = 0;
    const count = (t: SlotTable) => {
      const r = t.read;
      t.read = async (slot) => {
        reads += 1;
        return r(slot);
      };
    };
    const m = await make(
      {},
      { prefetch: { roomId, docId, signerAccount: hexToBech32(hex(acct)) } },
      count,
    );
    expect(reads).toBeGreaterThan(0); // the reads were started by the prefetch, before anyone asked
    await m.ctx.reader.room(roomId);
    await m.ctx.reader.getDocument(roomId, docId);
    await m.ctx.reader.uploaderInterval?.(roomId, acct);
    const afterFirstAsks = reads;
    await m.ctx.reader.room(roomId);
    await m.ctx.reader.getDocument(roomId, docId);
    await m.ctx.reader.uploaderInterval?.(roomId, acct);
    expect(reads).toBe(afterFirstAsks); // the second asks read nothing new
  });

  it("a prefetched read that fails is reported to the verifier when it asks, never swallowed", async () => {
    const m = await make({}, { prefetch: { roomId, docId } }, (t) => {
      t.read = async () => {
        throw new Error("the node would not answer");
      };
    });
    await expect(m.ctx.reader.room(roomId)).rejects.toThrow(/would not answer/);
  });
});

describe("the key-rotation transaction is proven from headers, or honestly reported as out of reach", () => {
  const newKey = rnd(2592);
  const cert = { account: "qor1x", rotationTxHash: rnd(32), rotationHeight: 5n, newKey } as never;
  const source = (r: ReturnType<typeof make>) =>
    r.then((x) => x.provenance.list().find((f) => f.name === "key rotation transaction")?.source);

  it("a confirmed rotation whose message carries the certificate's new key is confirmed, and proven", async () => {
    const m = await make(
      {},
      { rotation: async () => ({ fields: [rnd(2592), newKey, rnd(4627), rnd(4627)] }) },
    );
    expect(await m.ctx.reader.rotationConfirmed?.(cert)).toBe("confirmed");
    expect(m.provenance.list().find((f) => f.name === "key rotation transaction")?.source).toBe(
      "proven",
    );
  });

  it("a transaction that is a rotation of ANOTHER key, a failed one, or one with no new key on the certificate is not confirmed", async () => {
    const other = await make(
      {},
      { rotation: async () => ({ fields: [rnd(2592), rnd(2592), rnd(4627), rnd(4627)] }) },
    );
    expect(await other.ctx.reader.rotationConfirmed?.(cert)).toBe("not-confirmed");
    const noKey = await make({}, { rotation: async () => ({ fields: [newKey, rnd(2592)] }) });
    expect(
      await noKey.ctx.reader.rotationConfirmed?.({
        ...(cert as object),
        newKey: undefined,
      } as never),
    ).toBe("not-confirmed");
    for (const code of [
      "FAILED_TX",
      "NOT_A_ROTATION",
      "WRONG_ACCOUNT",
      "NOT_IN_BLOCK",
      "DATA_HASH",
      "RESULTS_HASH",
    ] as const) {
      const m = await make(
        {},
        {
          rotation: async () => {
            throw new TxProofError(code, "no");
          },
        },
      );
      expect(await m.ctx.reader.rotationConfirmed?.(cert), code).toBe("not-confirmed");
      expect(await source(Promise.resolve(m)), code).toBe("proven"); // the chain itself says it is not that rotation
    }
  });

  it("a rotation too far back is UNVERIFIABLE (a different answer from not-confirmed): never confirmed, and the report says why", async () => {
    for (const err of [
      new ChainTrustError("TOO_OLD", "below the checkpoint"),
      new ChainTrustError("LIMIT", "too many blocks"),
      new TxProofError("SOURCE", "the node would not say"),
    ]) {
      const m = await make(
        {},
        {
          rotation: async () => {
            throw err;
          },
        },
      );
      expect(await m.ctx.reader.rotationConfirmed?.(cert), String(err)).toBe("unverifiable");
      expect(await source(Promise.resolve(m)), String(err)).toBe("unverifiable");
    }
  });
});
