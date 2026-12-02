import type { v2 } from "@liro/envelope";
import {
  ChainTrustError,
  type HeaderWarning,
  type LightClient,
  rooms,
  TxProofError,
} from "@liro/lightproof";
import { bech32ToHex } from "@qorechain/sdk";
import type { ChainContext } from "./bridge/routes.js";
import { SignerError } from "./config.js";

/**
 * The envelope's chain reader (`ChainReaderV2`) built over the light client: each fact it asks for is read from the chain's
 * state and checked against an app hash from a verified block header (`@liro/lightproof`), never taken from a gateway.
 * A `Provenance` ledger records, for every fact the verification actually used, whether it was PROVEN against headers or came
 * from the GATEWAY, or was NOT CHECKED; the report prints that list. Reads that lightproof cannot prove yet go through the
 * `gateway` fallbacks and are labelled so: the answer never claims more than was done.
 */
export type Source = "proven" | "gateway" | "unverifiable" | "not-checked";

export interface Fact {
  name: string;
  source: Source;
}

/** Which source answered each fact. The weakest source wins: one gateway answer makes the fact "gateway". */
export class Provenance {
  private readonly facts = new Map<string, Source>();
  note(name: string, source: Source): void {
    const had = this.facts.get(name);
    const rank: Record<Source, number> = {
      proven: 0,
      gateway: 1,
      unverifiable: 2,
      "not-checked": 3,
    };
    if (had === undefined || rank[source] > rank[had]) this.facts.set(name, source);
  }
  list(): Fact[] {
    return [...this.facts].map(([name, source]) => ({ name, source }));
  }
}

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const bytes32 = (h: string): Uint8Array =>
  Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const evm = (account20: Uint8Array): string => `0x${hex(account20)}`;
const unprovable = (what: string): SignerError =>
  new SignerError("LIGHT_UNPROVABLE", `the light client cannot prove ${what}`);

/** One call per distinct argument list: a second ask for the same fact shares the first one's answer (and its failure). */
function memo<A extends unknown[], R>(
  fn: (...a: A) => Promise<R>,
  key: (...a: A) => string,
): (...a: A) => Promise<R> {
  const seen = new Map<string, Promise<R>>();
  return (...a: A) => {
    const k = key(...a);
    let hit = seen.get(k);
    if (!hit) {
      hit = fn(...a);
      seen.set(k, hit);
    }
    return hit;
  };
}

/** What the caller already knows it is going to ask: the reads are started together, not one after another. */
export interface Prefetch {
  roomId: Uint8Array;
  docId: Uint8Array;
  /** the signer's account when it is a named one (not an anonymous sender) */
  signerAccount?: string;
}

export interface LightContextOptions {
  /** facts the verification will certainly read: asked together (concurrent storage reads share one proof request) */
  prefetch?: Prefetch;
  client: Pick<LightClient, "reader">;
  /** the state height every read is made at (`client.latestStateHeight()`) */
  height: number;
  /** the LiroRooms address (0x) and the code hashes this network pins for it */
  roomsAddress: string;
  pinnedCodeHashes: readonly string[];
  expected: ChainContext["expected"];
  /**
   * What lightproof cannot prove yet. Each present function is used and labelled "gateway"; an absent one is reported as
   * NOT CHECKED (the verifier then says it skipped that check).
   */
  gateway?: {
    cardsNotBefore?: (account20: Uint8Array) => Promise<bigint | null>;
    rotationConfirmed?: v2.ChainReaderV2["rotationConfirmed"];
  };
  /** the LiroKeyStatus address: the card watermark is then read from its verified storage and labelled "proven" */
  keyStatusAddress?: string;
  /**
   * Confirms a key-rotation transaction from verified headers (lightproof's `confirmRotation`): returns the message's byte
   * fields (the old and new ML-DSA keys, then the signatures), or throws. When it is absent the rotation falls back to
   * `gateway.rotationConfirmed`, else NOT CHECKED.
   */
  rotation?: (cert: {
    account: string;
    rotationTxHash: Uint8Array;
    rotationHeight: bigint;
  }) => Promise<{ fields: Uint8Array[] }>;
}

export interface LightContext {
  ctx: ChainContext;
  provenance: Provenance;
  /** what the header the reads were checked against says (the same for every read at this height) */
  header: { stateHeight: number; blockTime?: string; warnings: readonly HeaderWarning[] };
}

export async function lightChainContext(o: LightContextOptions): Promise<LightContext> {
  const p = new Provenance();
  const h = o.height;
  const read = o.client.reader.slotReader(o.roomsAddress, h);
  const roomsAddr = o.roomsAddress.toLowerCase();

  // the contract's identity: its code hash, proven; the verifier compares it with the pin
  // (started now and awaited below, so it overlaps the prefetched reads instead of preceding them)
  const codeRead = o.client.reader.codeHash(roomsAddr, h);
  codeRead.catch(() => undefined); // its failure is raised where it is awaited

  const reader: v2.ChainReaderV2 = {
    async room(roomId) {
      p.note("room", "proven");
      const r = await rooms.getRoom(read, `0x${hex(roomId)}`);
      return r ? { flags: r.flags } : null;
    },
    async getDocument(roomId, docId) {
      p.note("document record", "proven");
      const r = await rooms.getDocument(read, `0x${hex(roomId)}`, `0x${hex(docId)}`);
      if (r.status === 0) return null;
      return {
        manifestHash: bytes32(r.manifestHash),
        epoch: BigInt(r.epoch),
        formatVersion: r.formatVersion,
        status: r.status,
        anchoredAt: BigInt(r.anchoredAt),
        anchoredBlock: BigInt(r.anchoredBlock),
        registeredAt: BigInt(r.registeredAt),
        registeredBlock: BigInt(r.registeredBlock),
      };
    },
    async anchorAt(roomId, docId, epoch) {
      p.note("anchor history", "proven");
      const r = await rooms.anchorAt(read, `0x${hex(roomId)}`, `0x${hex(docId)}`, Number(epoch));
      if (r.status === 0) return null;
      return {
        manifestHash: bytes32(r.manifestHash),
        anchoredAt: BigInt(r.anchoredAt),
        anchoredBlock: BigInt(r.anchoredBlock),
        status: r.status,
      };
    },
    async uploaderInterval(roomId, account20) {
      p.note("uploader role", "proven");
      const r = await rooms.roleInterval(read, `0x${hex(roomId)}`, evm(account20));
      // an account that never held any role here has no interval at all (the same rule as the gateway reader)
      if (r.mask === 0 && r.grantedAt === 0 && r.revokedAt === 0 && r.compromisedSince === 0)
        return null;
      return {
        grantedAt: BigInt(r.grantedAt),
        revokedAt: BigInt(r.revokedAt),
        compromisedSince: BigInt(r.compromisedSince),
        regranted: r.regranted,
      };
    },
    async kemKeyOf(account20) {
      p.note("KEM key", "proven");
      const r = await o.client.reader.pqcKem(evm(account20), h);
      if (!r.value) return null;
      if (r.value.registeredHeight === null)
        throw unprovable("the height the KEM key was registered at");
      return { publicKey: r.value.publicKey, registeredHeight: BigInt(r.value.registeredHeight) };
    },
  };

  // the card watermark: proven from LiroKeyStatus's verified storage when its address is known, else the gateway's answer
  // (labelled), else not checked
  const gw = o.gateway?.cardsNotBefore;
  if (o.keyStatusAddress) {
    const statusRead = o.client.reader.slotReader(o.keyStatusAddress, h);
    reader.cardsNotBefore = async (a) => {
      p.note("card watermark", "proven");
      return BigInt(await rooms.cardsNotBefore(statusRead, evm(a)));
    };
  } else if (gw) {
    reader.cardsNotBefore = async (a) => {
      p.note("card watermark", "gateway");
      return gw(a);
    };
  } else {
    p.note("card watermark", "not-checked");
  }

  // the key-rotation transaction: proven from headers when it is within the light client's reach; a rotation that is too far
  // back is UNVERIFIABLE (never "confirmed"), so the certificate's claim stays a claim and the verifier cannot rest on it
  const rotation = o.rotation;
  const rot = o.gateway?.rotationConfirmed;
  if (rotation) {
    reader.rotationConfirmed = async (cert) => {
      const wanted = (cert as { newKey?: Uint8Array }).newKey;
      try {
        const facts = await rotation(cert);
        // the confirmed message must carry the certificate's new key, or it confirms some other rotation
        const carries =
          !!wanted &&
          facts.fields
            .slice(0, 2)
            .some((f) => Buffer.compare(Buffer.from(f), Buffer.from(wanted)) === 0);
        p.note("key rotation transaction", "proven");
        return carries ? "confirmed" : "not-confirmed";
      } catch (err) {
        if (err instanceof ChainTrustError && (err.code === "TOO_OLD" || err.code === "LIMIT")) {
          p.note("key rotation transaction", "unverifiable");
          return "unverifiable";
        }
        if (err instanceof TxProofError && err.code !== "SOURCE" && err.code !== "MALFORMED") {
          p.note("key rotation transaction", "proven"); // the chain says this transaction is not that rotation
          return "not-confirmed";
        }
        p.note("key rotation transaction", "unverifiable");
        return "unverifiable";
      }
    };
  } else if (rot) {
    reader.rotationConfirmed = async (cert) => {
      p.note("key rotation transaction", "gateway");
      return rot(cert);
    };
  } else {
    p.note("key rotation transaction", "not-checked");
  }

  const raw = reader.uploaderInterval;
  reader.room = memo(reader.room.bind(reader), (r) => hex(r));
  reader.getDocument = memo(reader.getDocument.bind(reader), (r, d) => `${hex(r)}:${hex(d)}`);
  if (reader.anchorAt)
    reader.anchorAt = memo(reader.anchorAt.bind(reader), (r, d, e) => `${hex(r)}:${hex(d)}:${e}`);
  if (raw) reader.uploaderInterval = memo(raw.bind(reader), (r, a) => `${hex(r)}:${hex(a)}`);
  if (reader.kemKeyOf) reader.kemKeyOf = memo(reader.kemKeyOf.bind(reader), (a) => hex(a));

  const keys: v2.SignerKeysV2 = {
    resolve: async (ref) => {
      if (ref.kind === 3) return ref.publicKey; // an anonymous sender's key is in the document itself
      if (ref.kind === 2) return null; // a device's key comes from its card, judged by the verifier
      p.note("signing key", "proven");
      const r = await o.client.reader.pqcAccount(evm(account20Of(ref.account)), h);
      return r.value ? r.value.publicKey : null;
    },
    account20: (address) => account20Of(address),
  };

  const resolveKey = memo(keys.resolve.bind(keys), (ref) =>
    ref.kind === 1 ? `1:${ref.account}` : `${ref.kind}`,
  );
  keys.resolve = (ref) => (ref.kind === 1 ? resolveKey(ref) : resolveKey.call(undefined, ref));

  // start the reads the caller knows it will need, together with the contract's code hash that is being read anyway
  if (o.prefetch) {
    const pf = o.prefetch;
    const starts: Promise<unknown>[] = [
      reader.room(pf.roomId),
      reader.getDocument(pf.roomId, pf.docId),
    ];
    if (pf.signerAccount) {
      starts.push(
        reader.uploaderInterval?.(pf.roomId, account20Of(pf.signerAccount)) ??
          Promise.resolve(null),
      );
      starts.push(keys.resolve({ kind: 1, account: pf.signerAccount } as never));
    }
    // a failure here is surfaced when the verifier asks for the same fact (it gets the same rejected promise)
    for (const s of starts) s.catch(() => undefined);
  }

  const code = await codeRead;
  p.note("contract code hash", "proven");
  const codeHash = code.value && code.value.length > 0 ? `0x${hex(code.value)}` : null;

  const ctx: ChainContext = {
    reader,
    keys,
    contract: {
      address: Uint8Array.from(Buffer.from(roomsAddr.replace(/^0x/, ""), "hex")),
      codeHash,
      pinnedCodeHashes: o.pinnedCodeHashes,
    },
    expected: o.expected,
    revokedAt: async (room, doc, leaves) => {
      p.note("revocations", "proven");
      return Promise.all(
        leaves.map(async (l) =>
          BigInt(await rooms.revokedAt(read, `0x${hex(room)}`, `0x${hex(doc)}`, `0x${hex(l)}`)),
        ),
      );
    },
  };
  return {
    ctx,
    provenance: p,
    header: {
      stateHeight: code.stateHeight,
      ...(code.blockTime ? { blockTime: code.blockTime } : {}),
      warnings: code.warnings,
    },
  };
}

function account20Of(address: string): Uint8Array {
  return Uint8Array.from(Buffer.from(bech32ToHex(address).replace(/^0x/, ""), "hex"));
}
