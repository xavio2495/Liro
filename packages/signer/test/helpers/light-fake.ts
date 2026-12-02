import { bytesToHex, rooms } from "@liro/lightproof";

/** Storage words of a LiroRooms contract, written with the layout's own slot functions. */
export class SlotTable {
  private readonly words = new Map<string, bigint>();
  set(slot: Uint8Array, word: bigint): this {
    this.words.set(bytesToHex(slot), word);
    return this;
  }
  read = async (slot: Uint8Array): Promise<bigint> => this.words.get(bytesToHex(slot)) ?? 0n;

  room(
    roomId: string,
    o: { admin: bigint; flags?: bigint; docCount?: bigint; logSeq?: bigint },
  ): this {
    return this.set(
      rooms.roomWordSlot(roomId),
      o.admin |
        ((o.flags ?? 0n) << 160n) |
        ((o.docCount ?? 0n) << 176n) |
        ((o.logSeq ?? 0n) << 208n),
    );
  }
  /** the current epoch of a document (its meta word) and the hash anchored for it */
  document(
    roomId: string,
    docId: string,
    o: {
      epoch: bigint;
      manifestHash: string;
      anchoredAt: bigint;
      anchoredBlock: bigint;
      formatVersion?: bigint;
      status?: bigint;
    },
  ): this {
    this.set(
      rooms.docMetaSlot(roomId, docId),
      o.epoch |
        (o.anchoredAt << 64n) |
        (o.anchoredBlock << 128n) |
        ((o.formatVersion ?? 2n) << 192n) |
        ((o.status ?? 1n) << 200n),
    );
    return this.set(rooms.histSlot(roomId, docId, o.epoch), BigInt(o.manifestHash));
  }
  role(
    roomId: string,
    account: string,
    o: {
      mask: bigint;
      grantedAt: bigint;
      revokedAt?: bigint;
      compromisedSince?: bigint;
      regranted?: boolean;
    },
  ): this {
    return this.set(
      rooms.roleSlot(roomId, account),
      o.mask |
        (o.grantedAt << 8n) |
        ((o.revokedAt ?? 0n) << 72n) |
        ((o.compromisedSince ?? 0n) << 136n) |
        ((o.regranted ? 1n : 0n) << 200n),
    );
  }
}

export interface FakeClientOptions {
  table: SlotTable;
  codeHash: Uint8Array | null;
  stateHeight?: number;
  blockTime?: string;
  warnings?: Array<{ kind: string; count: number; height: number }>;
  /** account (0x, lowercase) -> registry entry, for the ML-DSA key and the KEM key */
  accounts?: Record<string, { publicKey: Uint8Array; registeredHeight: number | null }>;
  kems?: Record<string, { publicKey: Uint8Array; registeredHeight: number | null }>;
  witnessCount?: number;
  /** a read that fails the way lightproof fails */
  failWith?: Error;
}

/** Enough of `LightClient` for the adapter: no network, every value is whatever the test wrote. */
export function fakeLightClient(o: FakeClientOptions) {
  const h = o.stateHeight ?? 1000;
  const verified = <T>(value: T) => ({
    value,
    warnings: o.warnings ?? [],
    ...(o.blockTime ? { blockTime: o.blockTime } : {}),
    stateHeight: h,
    appHash: new Uint8Array(32),
  });
  const entry = (m: FakeClientOptions["accounts"], a: string) => {
    const e = m?.[a.toLowerCase()];
    return e
      ? {
          address: a,
          algorithmId: 1,
          publicKey: e.publicKey,
          registeredHeight: e.registeredHeight,
          raw: {},
        }
      : null;
  };
  return {
    witnessCount: o.witnessCount ?? 0,
    latestStateHeight: async () => {
      if (o.failWith) throw o.failWith;
      return h;
    },
    reader: {
      slotReader: () => o.table.read,
      codeHash: async () => {
        if (o.failWith) throw o.failWith;
        return verified(o.codeHash);
      },
      pqcAccount: async (a: string) => verified(entry(o.accounts, a)),
      pqcKem: async (a: string) => verified(entry(o.kems, a)),
    },
  } as never;
}
