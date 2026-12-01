import { mldsa87 } from "@qorechain/pqc";
import { type RecipientCard, verifyRecipientCard } from "@qorechain/qoreseal";
import {
  bodyHash,
  decodeEnvelope,
  evmToQorAddress,
  manifestHash,
  manifestSignBytes,
  memberKeyHash,
  memberSetDigest,
} from "./encoding.js";
import type { Manifest } from "./types.js";

export type Hex = `0x${string}`;

/** What a chain registry reader returns for one account. Absent fields mean "not registered". */
export interface OnChainKeys {
  /** ML-DSA-87 public key (2592 bytes), if registered. */
  mldsa?: Uint8Array;
  /** ML-KEM-1024 encapsulation key (1568 bytes), if registered. */
  kem?: Uint8Array;
}

export interface KeyReader {
  /** Resolves with whatever is registered (possibly nothing). THROWS on a transport/HTTP error: that is never "not registered". */
  get(address: string): Promise<OnChainKeys>;
}

/** What LiroDataRoom.getDocument returns. */
export interface DocRecord {
  uploader: string; // 0x
  manifestHash: Uint8Array;
  bodyHash: Uint8Array;
  uri: string;
  memberSetDigest: Uint8Array;
  epoch: bigint;
}
export interface RoomReader {
  getDocument(docId: Hex): Promise<DocRecord | null>;
}

export type CheckStatus = "pass" | "fail" | "skip";
export interface Check {
  id: string;
  title: string;
  status: CheckStatus;
  detail: string;
}
export interface VerifyReport {
  docId?: Hex;
  checks: Check[];
  /** true only when no check failed AND every authenticity check (contract, record, uploader, signature, anchor, set, epoch, members) passed. */
  ok: boolean;
  /** No check failed, but a required one could not be completed (e.g. a registry lookup kept failing): "partially verified", never "authentic". */
  partial: boolean;
  /** Optional checks that were skipped because their input was not supplied ("body", "cards"). Say so next to any AUTHENTIC verdict. */
  unchecked: string[];
}

/** Which contract the record was read from, and whether its code is the pinned LiroDataRoom. */
export interface ContractInfo {
  address: string;
  /** keccak256 of the runtime code at `address`, or null when there is no code there (or it could not be read: see `codeHashError`). */
  codeHash: string | null;
  /** Set when reading the code failed (RPC down, rate-limited). The contract check then fails, honestly, instead of the whole run aborting. */
  codeHashError?: string;
  /** The code hash of the Liro deployment this page trusts. */
  pinnedCodeHash: string;
  /** Is `address` the page's default contract? */
  isDefault: boolean;
}

export interface VerifyInput {
  envelopeBytes: Uint8Array;
  /** The ciphertext blob, if the user has it. */
  bodyBytes?: Uint8Array;
  /** Recipient cards the user holds, to check each member's key hash. */
  cards?: readonly RecipientCard[];
  reader: RoomReader;
  keys: KeyReader;
  /** The contract the reader reads. REQUIRED: without it nothing is authentic (a self-deployed contract can make any file look so). */
  contract?: ContractInfo;
  expected: { chainId: string; appId: string; purpose: string };
  nowMs: number;
  maxCardAgeMs?: number;
}

/** Public values only (hashes, keys): no timing concern. */
const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((x, i) => x === b[i]);
const hex = (b: Uint8Array): Hex =>
  `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;
const short = (h: string) => (h.length > 20 ? `${h.slice(0, 10)}…${h.slice(-6)}` : h);
const MAX_MEMBER_LOOKUPS = 64;
/** Checks that cannot run without the contract's record (reported as SKIP when it cannot be read). */
const NEEDS_RECORD = [
  ["uploader", "Uploader is the account the contract recorded"],
  ["signature", "ML-DSA-87 signature verifies under the uploader's on-chain key"],
  ["anchor", "Manifest hash is the one the contract anchors"],
  ["recordmatch", "The contract's body hash and location match the signed manifest"],
  ["set", "Member-set digest matches the contract"],
  ["epoch", "Epoch is the contract's current epoch"],
] as const;
const DEFAULT_MAX_CARD_AGE_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * The PUBLIC checks (`verifyEnvelopePublic`): everything that can be verified without a secret. No seed, no decryption.
 * Each check is reported on its own so a failure does not hide the others. It proves who signed which
 * document for which member set at which epoch; it does not prove the entries unwrap (that needs a member's key).
 */
export async function verifyEnvelopePublic(input: VerifyInput): Promise<VerifyReport> {
  const checks: Check[] = [];
  const add = (id: string, title: string, status: CheckStatus, detail: string) => {
    checks.push({ id, title, status, detail });
  };
  const finish = (docId?: Hex): VerifyReport => {
    const must = [
      "parse",
      "contract",
      "record",
      "uploader",
      "signature",
      "anchor",
      "recordmatch",
      "set",
      "epoch",
      "members",
    ];
    const noFail = checks.every((c) => c.status !== "fail");
    const ok = noFail && must.every((id) => checks.find((c) => c.id === id)?.status === "pass");
    const unchecked = ["body", "cards"].filter(
      (id) => checks.find((c) => c.id === id)?.status === "skip",
    );
    return { ...(docId ? { docId } : {}), checks, ok, partial: noFail && !ok, unchecked };
  };

  // 1. canonical parse
  let m: Manifest;
  let signature: Uint8Array;
  try {
    ({ manifest: m, signature } = decodeEnvelope(input.envelopeBytes));
  } catch (e) {
    add(
      "parse",
      "Envelope parses in its one canonical form",
      "fail",
      e instanceof Error ? e.message : "unreadable",
    );
    return finish();
  }
  const docId = hex(m.docId);
  add(
    "parse",
    "Envelope parses in its one canonical form",
    "pass",
    `manifest v${m.version}, ${m.members.length} members, epoch ${m.epoch}`,
  );

  // 2. context
  const wrong = (["chainId", "appId", "purpose"] as const).filter(
    (f) => m[f] !== input.expected[f],
  );
  add(
    "context",
    "Chain, app and purpose are the ones this room uses",
    wrong.length === 0 ? "pass" : "fail",
    wrong.length === 0
      ? `${m.chainId} / ${m.appId} / ${m.purpose}`
      : wrong.map((f) => `${f}: envelope says ${m[f]}, expected ${input.expected[f]}`).join("; "),
  );

  // 2b. which contract, and is it the one this page trusts (a different deployment can vouch for anything)
  const c = input.contract;
  if (!c) {
    add(
      "contract",
      "The room contract is the pinned LiroDataRoom",
      "fail",
      "no contract identity was supplied to check",
    );
  } else if (c.codeHashError) {
    add(
      "contract",
      "The room contract is the pinned LiroDataRoom",
      "fail",
      `could not read the code at ${c.address}: ${c.codeHashError}`,
    );
  } else if (!c.codeHash) {
    add(
      "contract",
      "The room contract is the pinned LiroDataRoom",
      "fail",
      `no contract code at ${c.address}`,
    );
  } else if (c.codeHash.toLowerCase() !== c.pinnedCodeHash.toLowerCase()) {
    add(
      "contract",
      "The room contract is the pinned LiroDataRoom",
      "fail",
      `${c.address} has code hash ${short(c.codeHash)}, not the pinned ${short(c.pinnedCodeHash)}. A different contract can make any file look authentic.`,
    );
  } else {
    add(
      "contract",
      "The room contract is the pinned LiroDataRoom",
      "pass",
      `${c.address}${c.isDefault ? "" : " (not the default room, but the same code)"}, code hash ${short(c.codeHash)}`,
    );
  }

  // 3. the contract's record: the only source of uploader, anchor and epoch
  let record: DocRecord | null;
  try {
    record = await input.reader.getDocument(docId);
  } catch (e) {
    add(
      "record",
      "The room contract has a record for this document",
      "fail",
      `could not read the contract: ${(e instanceof Error ? e.message : String(e)).replace(/\s+/g, " ").slice(0, 160)}`,
    );
    for (const [id, t] of NEEDS_RECORD) add(id, t, "skip", "needs the contract record");
    return finish(docId);
  }
  if (!record) {
    add(
      "record",
      "The room contract has a record for this document",
      "fail",
      `no record for ${short(docId)}: nothing to anchor this envelope to`,
    );
    for (const [id, t] of NEEDS_RECORD) add(id, t, "skip", "needs the contract record");
    return finish(docId);
  }
  add(
    "record",
    "The room contract has a record for this document",
    "pass",
    `uploader ${short(record.uploader)}, epoch ${record.epoch}, uri ${record.uri}`,
  );

  // 4. uploader named in the manifest = account the contract recorded (a co-recipient cannot claim authorship)
  let uploaderQor = "";
  try {
    uploaderQor = evmToQorAddress(record.uploader);
  } catch {
    uploaderQor = record.uploader;
  }
  add(
    "uploader",
    "Uploader is the account the contract recorded",
    m.uploader === uploaderQor ? "pass" : "fail",
    m.uploader === uploaderQor
      ? uploaderQor
      : `envelope names ${m.uploader}, the contract recorded ${uploaderQor}`,
  );

  // 5. signature under the uploader's ON-CHAIN ML-DSA-87 key (never a key carried in the envelope)
  try {
    const k = await input.keys.get(uploaderQor);
    if (!k.mldsa) {
      add(
        "signature",
        "ML-DSA-87 signature verifies under the uploader's on-chain key",
        "fail",
        `${uploaderQor} has no ML-DSA key registered on chain`,
      );
    } else {
      let ok = false;
      try {
        ok = mldsa87.verify(k.mldsa, manifestSignBytes(m), signature);
      } catch {
        ok = false;
      }
      add(
        "signature",
        "ML-DSA-87 signature verifies under the uploader's on-chain key",
        ok ? "pass" : "fail",
        ok
          ? `verified against the key registered for ${uploaderQor}`
          : "the signature does not verify: the manifest was altered or signed by someone else",
      );
    }
  } catch (e) {
    add(
      "signature",
      "ML-DSA-87 signature verifies under the uploader's on-chain key",
      "fail",
      `registry unreachable: ${e instanceof Error ? e.message : String(e)}`,
    );
  }

  // 6. anchor
  const mh = manifestHash(m);
  add(
    "anchor",
    "Manifest hash is the one the contract anchors",
    bytesEqual(mh, record.manifestHash) ? "pass" : "fail",
    bytesEqual(mh, record.manifestHash)
      ? `${short(hex(mh))}`
      : `envelope hashes to ${short(hex(mh))}, the contract anchors ${short(hex(record.manifestHash))}: this is not the room's current manifest`,
  );

  // 6b. the contract also records the body hash and location; they must be the ones the manifest signed,
  // with or without the body file (a record that disagrees with the signed manifest is a registration error or a lie)
  const hashOk = bytesEqual(m.body.hash, record.bodyHash);
  const uriOk = m.body.uri === record.uri;
  add(
    "recordmatch",
    "The contract's body hash and location match the signed manifest",
    hashOk && uriOk ? "pass" : "fail",
    hashOk && uriOk
      ? `body ${short(hex(m.body.hash))}, location ${m.body.uri.length > 40 ? `${m.body.uri.slice(0, 40)}…` : m.body.uri}`
      : [
          hashOk
            ? ""
            : `body hash: manifest ${short(hex(m.body.hash))}, contract ${short(hex(record.bodyHash))}`,
          uriOk
            ? ""
            : `location: manifest "${m.body.uri.slice(0, 60)}", contract "${record.uri.slice(0, 60)}"`,
        ]
          .filter(Boolean)
          .join("; "),
  );

  // 7. member set
  let recomputed: Uint8Array | undefined;
  try {
    recomputed = memberSetDigest(m.members);
  } catch {
    recomputed = undefined;
  }
  const setOk =
    !!recomputed &&
    bytesEqual(recomputed, m.memberSetDigest) &&
    bytesEqual(m.memberSetDigest, record.memberSetDigest);
  add(
    "set",
    "Member-set digest matches the contract",
    setOk ? "pass" : "fail",
    setOk
      ? `${m.members.length} members, digest ${short(hex(m.memberSetDigest))}`
      : "the member list, the manifest's digest and the contract's digest do not all agree",
  );

  // 8. epoch freshness
  add(
    "epoch",
    "Epoch is the contract's current epoch",
    m.epoch === record.epoch ? "pass" : "fail",
    m.epoch === record.epoch
      ? `epoch ${m.epoch}`
      : m.epoch < record.epoch
        ? `stale: envelope is epoch ${m.epoch}, the room is at ${record.epoch}`
        : `envelope claims epoch ${m.epoch}, the room is only at ${record.epoch}`,
  );

  // 9. body (optional)
  if (!input.bodyBytes) {
    add(
      "body",
      "Body ciphertext matches the signed hash and the contract",
      "skip",
      "drop the .body file to check it",
    );
  } else {
    const h = bodyHash(input.bodyBytes);
    const ok =
      input.bodyBytes.length === m.body.size &&
      bytesEqual(h, m.body.hash) &&
      bytesEqual(h, record.bodyHash);
    add(
      "body",
      "Body ciphertext matches the signed hash and the contract",
      ok ? "pass" : "fail",
      ok
        ? `${m.body.size} bytes, ${short(hex(h))}`
        : "size or hash differs from the signed manifest or the contract's bodyHash",
    );
  }

  // 10. members are registered on chain; cards (if provided) bind the X25519 key to the manifest's key hash
  if (m.members.length > MAX_MEMBER_LOOKUPS) {
    add(
      "members",
      "Every member has keys registered on chain",
      "skip",
      `more than ${MAX_MEMBER_LOOKUPS} members; not looked up from a browser, so this is only partially verified`,
    );
    add(
      "cards",
      "Member cards bind each X25519 key to the manifest",
      "skip",
      "needs the member lookup",
    );
  } else {
    const bad: string[] = [];
    const cardsBy = new Map<string, RecipientCard>();
    const duplicateCards: string[] = [];
    for (const card of input.cards ?? []) {
      if (cardsBy.has(card.address)) duplicateCards.push(card.address);
      else cardsBy.set(card.address, card);
    }
    const cardProblems: string[] = [];
    let cardsChecked = 0;
    for (const mem of m.members) {
      let k: Awaited<ReturnType<KeyReader["get"]>>;
      try {
        k = await input.keys.get(mem.address);
      } catch (e) {
        bad.push(
          `${short(mem.address)}: registry unreachable (${e instanceof Error ? e.message : String(e)})`,
        );
        continue;
      }
      if (!k.mldsa || !k.kem) {
        bad.push(`${short(mem.address)}: ${!k.kem ? "no ML-KEM key" : "no ML-DSA key"} on chain`);
        continue;
      }
      const card = cardsBy.get(mem.address);
      if (!card) continue;
      cardsChecked++;
      try {
        const age = input.nowMs - Date.parse(card.issuedAt);
        if (Number.isNaN(age)) throw new Error("card issuedAt is not a date");
        if (age > (input.maxCardAgeMs ?? DEFAULT_MAX_CARD_AGE_MS))
          throw new Error(`card is ${Math.floor(age / 86_400_000)} days old`);
        if (-age > 5 * 60_000) throw new Error("card is dated in the future");
        const r = verifyRecipientCard({
          card,
          chainId: input.expected.chainId,
          address: mem.address,
          pqPublicKey: k.mldsa,
          mlkemPublicKey: k.kem,
        });
        if (
          !r.x25519PublicKey ||
          !bytesEqual(memberKeyHash(r.mlkemPublicKey, r.x25519PublicKey), mem.keyHash)
        ) {
          throw new Error(
            "the card's keys hash to something other than the manifest's key hash for this member",
          );
        }
      } catch (e) {
        cardProblems.push(`${short(mem.address)}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    add(
      "members",
      "Every member has keys registered on chain",
      bad.length === 0 ? "pass" : "fail",
      bad.length === 0 ? `${m.members.length} members registered` : bad.join("; "),
    );
    if (duplicateCards.length > 0) {
      add(
        "cards",
        "Member cards bind each X25519 key to the manifest",
        "fail",
        `more than one card was supplied for ${[...new Set(duplicateCards)].map(short).join(", ")}; refusing to pick one`,
      );
    } else if (!input.cards || input.cards.length === 0) {
      add(
        "cards",
        "Member cards bind each X25519 key to the manifest",
        "skip",
        "drop recipient card files to check them",
      );
    } else if (cardsChecked === 0) {
      add(
        "cards",
        "Member cards bind each X25519 key to the manifest",
        "fail",
        "none of the dropped cards belongs to a member of this document",
      );
    } else {
      add(
        "cards",
        "Member cards bind each X25519 key to the manifest",
        cardProblems.length === 0 ? "pass" : "fail",
        cardProblems.length === 0
          ? `${cardsChecked} card(s) valid, fresh and matching the manifest`
          : cardProblems.join("; "),
      );
    }
  }
  return finish(docId);
}
