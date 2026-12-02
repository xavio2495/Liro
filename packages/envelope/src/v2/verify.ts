// The public verifier (SPEC-ENVELOPE-V2 §12): anyone, with no key, checks who signed a document, that the chain anchors that
// exact manifest, and that the signer was entitled to. Order matters: the contract's code hash gates every other chain read.
// A check that could not run is `skip` and makes the verdict partial, never authentic; a failure is never softened.
import { equalCt, toHex } from "./bytes.js";
import { chunkLeaf, merkleRoot } from "./chunkTree.js";
import { memberKeyHash } from "./entries.js";
import { decodeEnvelopeV2, TRAILER_TYPE } from "./envelope.js";
import { V2Error } from "./errors.js";
import {
  decodeHandover,
  isOwnerAt,
  ownershipTimeline,
  verifyHandoverSignature,
} from "./handover.js";
import { hashPure } from "./hash.js";
import { docIdEpoch0 } from "./ids.js";
import { cardV2Hash, decodeCardV2, judgeCardV2 } from "./keys/card.js";
import {
  CAPS,
  decodeDeviceCard,
  decodeDeviceList,
  deviceCardHash,
  deviceCardValidAt,
  deviceListCovers,
  verifyDeviceCardSignature,
  verifyDeviceListSignature,
} from "./keys/device.js";
import {
  decodeRotationCert,
  judgeKeyPeriod,
  type KeyPeriod,
  keyPeriods,
  type RotationCert,
} from "./keys/rotation.js";
import {
  decodeManifest,
  encodeSignerRef,
  FORMAT_VERSION,
  type ManifestV2,
  manifestHashOfBytes,
  type SignerRef,
} from "./manifest.js";
import { verifyManifestSignature } from "./manifestSign.js";
import { leafHash, memberCommit } from "./members.js";
import { isPaddedSize } from "./padding.js";
import { decodeRoster, type RosterRecord, rosterRoot } from "./roster.js";

export const ROOM_FLAGS = { ANON_DROP: 32, TEAM_EDIT: 64 } as const;

export interface DocRecordV2 {
  manifestHash: Uint8Array;
  epoch: bigint;
  formatVersion: number;
  status: number;
  anchoredAt: bigint;
  anchoredBlock: bigint;
  registeredAt: bigint;
  registeredBlock: bigint;
}
export interface AnchorAtV2 {
  manifestHash: Uint8Array;
  anchoredAt: bigint;
  anchoredBlock: bigint;
  /** 0 = no such anchor. */
  status: number;
}
export interface RoleIntervalV2 {
  grantedAt: bigint;
  revokedAt: bigint;
  compromisedSince: bigint;
  regranted: boolean;
}
/**
 * What the chain says about a key rotation's transaction. 'confirmed': it is there, at the claimed height, doing that.
 * 'not-confirmed': the chain answered and it is not (a different height, a failed or other transaction): the signature check
 * FAILS. 'unverifiable': this reader cannot tell (the transaction is too old for it to prove, or the network did not answer):
 * the check is PARTIAL, never a pass. A reader that throws is read as 'unverifiable'.
 */
export type RotationConfirmation = "confirmed" | "not-confirmed" | "unverifiable";
export const KEY_CHANGE_UNVERIFIABLE =
  "this key change is too old (or the network couldn't answer) to check";
export const KEY_CHANGE_NOT_ON_CHAIN =
  "the chain does not confirm the key change this signature depends on";

export interface ChainReaderV2 {
  room(roomId: Uint8Array): Promise<{ flags: number } | null>;
  getDocument(roomId: Uint8Array, docId: Uint8Array): Promise<DocRecordV2 | null>;
  /** The anchor of one epoch (contract `anchorAt`). Optional: without it lineage and older versions are `skip`. */
  anchorAt?(roomId: Uint8Array, docId: Uint8Array, epoch: bigint): Promise<AnchorAtV2 | null>;
  /** The UPLOADER interval of an account (contract `roleIntervalOf`). Optional: without it authorisation is `skip`. */
  uploaderInterval?(roomId: Uint8Array, account20: Uint8Array): Promise<RoleIntervalV2 | null>;
  /** `LiroKeyStatus.cardsNotBefore` of an account (the card watermark): raise-only, read now. Optional. */
  cardsNotBefore?(account20: Uint8Array): Promise<bigint | null>;
  /**
   * Whether the chain confirms a rotation certificate's transaction at its claimed height (the caller looks the transaction
   * up). Optional: without it the owner's claimed rotation time is used, and the verdict says it is a claim.
   */
  rotationConfirmed?(cert: {
    account: string;
    rotationTxHash: Uint8Array;
    rotationHeight: bigint;
  }): Promise<RotationConfirmation>;
  /** The ML-KEM-1024 key registered for an account and the height it was registered at (`/qorechain/pqc/v1/kem/{address}`). */
  kemKeyOf?(
    account20: Uint8Array,
  ): Promise<{ publicKey: Uint8Array; registeredHeight: bigint } | null>;
}
export interface SignerKeysV2 {
  /** The ML-DSA-87 public key for a signer reference, or null when it cannot be resolved. */
  resolve(ref: SignerRef): Promise<Uint8Array | null>;
  /** The 20-byte account of a qor1 address (kinds 1 and 2). */
  account20(address: string): Uint8Array;
}

export type CheckStatus = "pass" | "fail" | "skip";
export interface CheckV2 {
  id: string;
  title: string;
  status: CheckStatus;
  detail: string;
}

export interface VerifyInputV2 {
  envelopeBytes: Uint8Array;
  /** The document key the page was opened under (from the URL, the pack or the gateway; untrusted until check `docid`). */
  docId: Uint8Array;
  reader: ChainReaderV2;
  keys: SignerKeysV2;
  contract: {
    address: Uint8Array;
    codeHash: string | null;
    pinnedCodeHashes: readonly string[];
    codeHashError?: string;
  };
  expected: { chainId: string; evmChainId: number; appId: string; purpose: string };
  /** The epoch-0 envelope from any source (gateway, .liro file, indexer): authenticated by the docId, so untrusted is fine. */
  epoch0Envelope?: () => Promise<Uint8Array | null>;
  /** Ciphertext chunks of the body, when the caller has them: their Merkle root and sizes are checked. */
  bodyChunks?: readonly Uint8Array[];
  /** The same check for a body that was read in a stream: its chunk count, size and Merkle root (see `digestBody`). */
  bodyDigest?: { chunkCount: number; sizePadded: number; root: Uint8Array };
  /** A clear (open) roster's plain bytes, when the caller has them. */
  rosterPlain?: Uint8Array;
  /**
   * The roster records a member opened with the room's roster key (hidden roster) or read from a clear roster. Their cards are
   * checked against the chain at the anchor time, and each leaf is recomputed.
   */
  rosterRecords?: readonly RosterRecord[];
}

export interface VerifyReportV2 {
  checks: CheckV2[];
  ok: boolean;
  partial: boolean;
  unchecked: string[];
  /** False when the envelope is an older version than the chain's current one. */
  isCurrent: boolean;
  epoch?: bigint;
  anchoredAt?: bigint;
  anchoredBlock?: bigint;
  registeredAt?: bigint;
  registeredBlock?: bigint;
  notes: string[];
}

/** The checks that must all pass for "authentic"; a skipped one makes the verdict partial. */
export const REQUIRED_CHECKS = [
  "parse",
  "context",
  "contract",
  "docid",
  "record",
  "signature",
  "authorised",
  "continuity",
  "anchor",
  "recordmatch",
  "lineage",
  "set",
];

/** Owner identity: the account for kinds 1 and 2 (so a device or a rotated key is the same owner), the key hash for anonymous. */
const identity = (ref: SignerRef): Uint8Array =>
  ref.kind === 3
    ? hashPure("SIGNER", encodeSignerRef(ref))
    : hashPure("SIGNER", encodeSignerRef({ kind: 1, account: ref.account }));

export async function verifyV2(i: VerifyInputV2): Promise<VerifyReportV2> {
  const checks: CheckV2[] = [];
  const notes: string[] = [];
  const add = (id: string, title: string, status: CheckStatus, detail: string) =>
    checks.push({ id, title, status, detail });
  const report = (extra: Partial<VerifyReportV2> = {}): VerifyReportV2 => {
    const failed = checks.some((c) => c.status === "fail");
    const needed = REQUIRED_CHECKS.map((id) => checks.find((c) => c.id === id));
    const allPass = needed.every((c) => c?.status === "pass");
    const skipped = needed.some((c) => c?.status === "skip" || c === undefined);
    return {
      checks,
      ok: !failed && allPass,
      partial: !failed && !allPass && skipped,
      unchecked: [
        ...(i.bodyChunks || i.bodyDigest ? [] : ["body"]),
        ...(i.rosterPlain ? [] : ["roster"]),
      ],
      isCurrent: true,
      notes,
      ...extra,
    };
  };
  const skipRest = (from: string, why: string) => {
    for (const id of REQUIRED_CHECKS.slice(REQUIRED_CHECKS.indexOf(from))) {
      if (!checks.some((c) => c.id === id)) add(id, id, "skip", why);
    }
  };

  // 1. parse
  let manifest: ManifestV2;
  let manifestBytes: Uint8Array;
  let env: ReturnType<typeof decodeEnvelopeV2>;
  try {
    env = decodeEnvelopeV2(i.envelopeBytes);
    manifestBytes = env.manifestBytes;
    manifest = decodeManifest(manifestBytes);
    add(
      "parse",
      "The file is in its one canonical form",
      "pass",
      `manifest v${FORMAT_VERSION}, epoch ${manifest.epoch}`,
    );
  } catch (e) {
    add(
      "parse",
      "The file is in its one canonical form",
      "fail",
      e instanceof V2Error ? `${e.code}: ${e.message}` : "unreadable",
    );
    skipRest("context", "the file could not be read");
    return report();
  }
  const manifestHash = manifestHashOfBytes(manifestBytes);

  // 2. context
  const ex = i.expected;
  const ctxOk =
    manifest.chainId === ex.chainId &&
    manifest.evmChainId === BigInt(ex.evmChainId) &&
    equalCt(manifest.contract, i.contract.address) &&
    manifest.appId === ex.appId &&
    manifest.purpose === ex.purpose;
  add(
    "context",
    "Chain, contract, app and purpose are the ones expected",
    ctxOk ? "pass" : "fail",
    ctxOk
      ? `${manifest.chainId} / ${manifest.appId} / ${manifest.purpose}`
      : "the document is for another chain, contract or application",
  );
  if (!ctxOk) {
    skipRest("contract", "the context check failed");
    return report({ epoch: manifest.epoch });
  }

  // 3. contract: the pinned code hash gates every other chain read
  const pinned = i.contract.pinnedCodeHashes.map((x) => x.toLowerCase());
  if (i.contract.codeHash === null) {
    add(
      "contract",
      "The room contract is the pinned one",
      "fail",
      i.contract.codeHashError
        ? `could not read the contract code (${i.contract.codeHashError})`
        : "no contract code at that address",
    );
  } else if (!pinned.includes(i.contract.codeHash.toLowerCase())) {
    add(
      "contract",
      "The room contract is the pinned one",
      "fail",
      "its code is not a pinned Liro room: a self-deployed contract can make any file look authentic",
    );
  } else
    add(
      "contract",
      "The room contract is the pinned one",
      "pass",
      `code hash ${i.contract.codeHash}`,
    );
  if (checks.find((c) => c.id === "contract")?.status !== "pass") {
    skipRest("docid", "the contract check failed: nothing else was read from it");
    return report({ epoch: manifest.epoch });
  }
  let room: { flags: number } | null = null;
  try {
    room = await i.reader.room(manifest.roomId);
  } catch (e) {
    add(
      "room",
      "The room exists",
      "skip",
      `could not read the room (${e instanceof Error ? e.message : "error"})`,
    );
  }
  if (room === null && !checks.some((c) => c.id === "room")) {
    add("room", "The room exists", "fail", "the contract has no such room");
    skipRest("docid", "no such room");
    return report({ epoch: manifest.epoch });
  }

  // 4. docid
  if (manifest.epoch === 0n) {
    const ok = equalCt(docIdEpoch0(manifest.roomId, manifestHash), i.docId);
    add(
      "docid",
      "The document id follows from the first version",
      ok ? "pass" : "fail",
      ok ? toHex(i.docId) : "the id does not match this first version",
    );
  } else {
    let ok = equalCt(manifest.docIdField, i.docId);
    let detail = ok ? "matches the id in the manifest" : "the id does not match the manifest";
    if (ok && i.epoch0Envelope) {
      try {
        const b0 = await i.epoch0Envelope();
        if (b0) {
          const m0 = decodeManifest(decodeEnvelopeV2(b0).manifestBytes);
          const derived = docIdEpoch0(
            m0.roomId,
            manifestHashOfBytes(decodeEnvelopeV2(b0).manifestBytes),
          );
          ok = equalCt(derived, i.docId) && m0.epoch === 0n;
          detail = ok
            ? "derived from the first version"
            : "the first version does not give this id";
        }
      } catch {
        ok = false;
        detail = "the first version could not be read";
      }
    }
    add("docid", "The document id follows from the first version", ok ? "pass" : "fail", detail);
  }

  // 5. record
  let record: DocRecordV2 | null = null;
  try {
    record = await i.reader.getDocument(manifest.roomId, i.docId);
  } catch (e) {
    add(
      "record",
      "The room has a record for this document",
      "skip",
      `could not read the record (${e instanceof Error ? e.message : "error"})`,
    );
  }
  if (record === null && !checks.some((c) => c.id === "record"))
    add(
      "record",
      "The room has a record for this document",
      "fail",
      "no such document in this room",
    );
  let isCurrent = true;
  let anchored: AnchorAtV2 | null = null;
  if (record) {
    isCurrent = record.epoch === manifest.epoch;
    if (record.epoch < manifest.epoch)
      add(
        "record",
        "The room has a record for this document",
        "fail",
        `the chain is at epoch ${record.epoch}, this file claims ${manifest.epoch}`,
      );
    else {
      add(
        "record",
        "The room has a record for this document",
        "pass",
        `epoch ${record.epoch}${isCurrent ? "" : ` (this file is epoch ${manifest.epoch})`}`,
      );
      if (isCurrent)
        anchored = {
          manifestHash: record.manifestHash,
          anchoredAt: record.anchoredAt,
          anchoredBlock: record.anchoredBlock,
          status: record.status,
        };
      else if (i.reader.anchorAt) {
        try {
          anchored = await i.reader.anchorAt(manifest.roomId, i.docId, manifest.epoch);
        } catch {
          anchored = null;
        }
      }
      if (!isCurrent) notes.push(`an older version: the chain's current epoch is ${record.epoch}`);
    }
  }

  // 6. signature: under the signer's key (an old key through a rotation chain, or a device's dedicated manifest key)
  const sigTitle = "The signature is valid under the signer's key";
  const sigAt = anchored && anchored.status !== 0 ? anchored : null;
  if (manifest.signer.kind === 3) {
    const ok = verifyManifestSignature(manifest.signer.publicKey, manifestBytes, env.signature);
    add(
      "signature",
      sigTitle,
      ok ? "pass" : "fail",
      ok ? "ML-DSA-87 (a one-time sender key)" : "the signature does not verify",
    );
  } else {
    const account = manifest.signer.account;
    let currentKey: Uint8Array | null = null;
    try {
      currentKey = await i.keys.resolve({ kind: 1, account });
    } catch {
      currentKey = null;
    }
    if (!currentKey) add("signature", sigTitle, "skip", "the account's key could not be found");
    else {
      let certs: RotationCert[] = [];
      let certError: string | null = null;
      try {
        certs = env.trailer
          .filter((t) => t.type === TRAILER_TYPE.rotationCertificate)
          .map((t) => decodeRotationCert(t.bytes));
      } catch (e) {
        certError = e instanceof V2Error ? e.message : "unreadable certificate";
      }
      const chain = certError
        ? ({ ok: false, reason: certError } as const)
        : keyPeriods(account, currentKey, certs);
      if (!chain.ok) add("signature", sigTitle, "fail", chain.reason);
      else {
        // which of the account's keys signs? a manifest names no key, so try each period's key
        // what the chain says about each certificate's transaction; no hook at all means the owner's claimed time is used
        const rotation = new Map<RotationCert, RotationConfirmation>();
        const hook = i.reader.rotationConfirmed;
        if (hook) {
          for (const c of certs) {
            let r: unknown;
            try {
              r = await hook.call(i.reader, c);
            } catch {
              r = "unverifiable";
            }
            // anything but an explicit answer is not a confirmation
            rotation.set(c, r === "confirmed" || r === "not-confirmed" ? r : "unverifiable");
          }
        }
        const judge = (
          p: KeyPeriod,
          at: { anchoredAt: bigint; anchoredBlock: bigint },
        ): { status: CheckStatus; detail: string; warning?: string } => {
          const c = p.retiredBy;
          const said = c && hook ? rotation.get(c) : undefined;
          if (said === "not-confirmed") return { status: "fail", detail: KEY_CHANGE_NOT_ON_CHAIN };
          if (said === "unverifiable") return { status: "skip", detail: KEY_CHANGE_UNVERIFIABLE };
          return judgeKeyPeriod(p, at, said === "confirmed");
        };
        const judgeAt = (p: KeyPeriod) => (sigAt ? judge(p, sigAt) : null);
        if (manifest.signer.kind === 1) {
          const signing = chain.periods.find((p) =>
            verifyManifestSignature(p.key, manifestBytes, env.signature),
          );
          if (!signing)
            add(
              "signature",
              sigTitle,
              "fail",
              "the signature does not verify under any key of this account",
            );
          else {
            const j = judgeAt(signing);
            if (!j)
              add(
                "signature",
                sigTitle,
                signing.retiredBy ? "skip" : "pass",
                signing.retiredBy
                  ? "signed with an earlier key and the time it was recorded is unknown"
                  : "ML-DSA-87",
              );
            else {
              add("signature", sigTitle, j.status, j.detail);
              if (j.warning) notes.push(j.warning);
            }
          }
        } else {
          // device signer (K-1/K-2): the card, the list and the dedicated manifest key
          const wantHash = manifest.signer.deviceCardHash;
          let result: { status: CheckStatus; detail: string } = {
            status: "fail",
            detail: "no device card for this signer came with the file",
          };
          const cardItem = env.trailer.find(
            (t) => t.type === TRAILER_TYPE.deviceCard && equalCt(deviceCardHash(t.bytes), wantHash),
          );
          if (cardItem) {
            try {
              const card = decodeDeviceCard(cardItem.bytes);
              // the key that signed the card must itself have been the account's key when this version was recorded:
              // a key rotated away (possibly the leaked one) cannot vouch for a device after the rotation
              const cardSigners =
                card.account === account
                  ? chain.periods.filter((p) => verifyDeviceCardSignature(p.key, card))
                  : [];
              const cardJudged = sigAt ? cardSigners.map((p) => judge(p, sigAt)) : [];
              const cardKeyPass = cardJudged.find((j) => j.status === "pass");
              if (cardSigners.length === 0)
                result = {
                  status: "fail",
                  detail: "the device card is not signed by this account",
                };
              else if (sigAt && !cardKeyPass)
                result = cardJudged.some((j) => j.status === "skip")
                  ? { status: "skip", detail: KEY_CHANGE_UNVERIFIABLE }
                  : {
                      status: "fail",
                      detail:
                        "the device card was signed with a key the account had already replaced",
                    };
              else if ((card.caps & CAPS.signManifest) === 0)
                result = { status: "fail", detail: "this device is not allowed to sign documents" };
              else if (!sigAt)
                result = {
                  status: "skip",
                  detail:
                    "the time the version was recorded is unknown, so the device card cannot be judged",
                };
              else if (!deviceCardValidAt(card, sigAt.anchoredAt))
                result = {
                  status: "fail",
                  detail: "the device card did not cover the time this version was recorded",
                };
              else {
                const watermark = i.reader.cardsNotBefore
                  ? await i.reader.cardsNotBefore(i.keys.account20(account)).catch(() => null)
                  : null;
                const revoked =
                  watermark !== null &&
                  card.issuedAt < watermark &&
                  sigAt.anchoredAt >= watermark - 300n;
                const lists = env.trailer
                  .filter((t) => t.type === TRAILER_TYPE.deviceList)
                  .flatMap((t) => {
                    try {
                      return [decodeDeviceList(t.bytes)];
                    } catch {
                      return [];
                    }
                  });
                const list = lists.find(
                  (l) =>
                    l.account === account &&
                    deviceListCovers(l, sigAt.anchoredAt, wantHash) &&
                    chain.periods.some(
                      (p) =>
                        verifyDeviceListSignature(p.key, l) && judge(p, sigAt).status === "pass",
                    ),
                );
                const listUnverifiable =
                  !list &&
                  lists.some(
                    (l) =>
                      l.account === account &&
                      deviceListCovers(l, sigAt.anchoredAt, wantHash) &&
                      chain.periods.some(
                        (p) =>
                          verifyDeviceListSignature(p.key, l) && judge(p, sigAt).status === "skip",
                      ),
                  );
                if (revoked)
                  result = {
                    status: "fail",
                    detail: "the device card was revoked before this version was recorded",
                  };
                else if (listUnverifiable)
                  result = { status: "skip", detail: KEY_CHANGE_UNVERIFIABLE };
                else if (!list)
                  result = {
                    status: "fail",
                    detail:
                      "device list not current: no signed list covering that time names this device",
                  };
                else if (!verifyManifestSignature(card.manifestKey, manifestBytes, env.signature))
                  result = {
                    status: "fail",
                    detail: "the signature does not verify under the device's manifest key",
                  };
                else {
                  if (cardKeyPass?.warning) notes.push(cardKeyPass.warning);
                  result = {
                    status: "pass",
                    detail: "signed by a device the account's list names",
                  };
                }
              }
            } catch (e) {
              result = {
                status: "fail",
                detail: e instanceof V2Error ? e.message : "unreadable device card",
              };
            }
          }
          add("signature", sigTitle, result.status, result.detail);
        }
      }
    }
  }

  // 6b. authorised, judged at the time the version was anchored
  if (manifest.signer.kind === 3) {
    const ok = room !== null && (room.flags & ROOM_FLAGS.ANON_DROP) !== 0;
    add(
      "authorised",
      "The signer was allowed to publish here",
      ok ? "pass" : "fail",
      ok
        ? "anonymous drops are allowed in this room"
        : "this room does not allow anonymous senders",
    );
  } else if (!i.reader.uploaderInterval || !anchored) {
    add(
      "authorised",
      "The signer was allowed to publish here",
      "skip",
      "the signer's rights could not be checked",
    );
  } else {
    // a read that SUCCEEDS with null means the account never held a role here (a failure); only a read that throws is "unreadable" (a skip)
    let iv: RoleIntervalV2 | null = null;
    let unreadable = false;
    try {
      iv = await i.reader.uploaderInterval(
        manifest.roomId,
        i.keys.account20(manifest.signer.account),
      );
    } catch {
      unreadable = true;
    }
    const at = anchored.anchoredAt;
    // SPEC-CONTRACT-V2 §8.5b, in this order: never held, compromised, held at the time, before a re-grant, otherwise
    const heldThen =
      iv !== null &&
      iv.grantedAt !== 0n &&
      iv.grantedAt <= at &&
      (iv.revokedAt === 0n || at < iv.revokedAt);
    const title = "The signer was allowed to publish here";
    if (unreadable) add("authorised", title, "skip", "the signer's rights could not be read");
    else if (iv === null || iv.grantedAt === 0n)
      add("authorised", title, "fail", "this account never held upload rights in this room");
    else if (iv.compromisedSince !== 0n && at >= iv.compromisedSince)
      add(
        "authorised",
        title,
        "fail",
        "the signer's key was marked compromised before this version was recorded",
      );
    else if (heldThen) {
      add("authorised", title, "pass", "held upload rights when recorded");
      if (iv.revokedAt !== 0n) notes.push("the signer has since lost upload rights");
    } else if (iv.regranted && at < iv.grantedAt)
      add(
        "authorised",
        title,
        "skip",
        "the account's rights were granted again later, so an earlier version cannot be judged",
      );
    else
      add(
        "authorised",
        title,
        "fail",
        "the signer did not hold upload rights when this version was recorded",
      );
  }

  // 6c. continuity: only the owner at this epoch may sign it. NOTE: this is meaningful only together with `docid`, which
  // authenticates the epoch-0 file the owner is read from; a caller must never rely on `continuity` alone.
  if (manifest.epoch === 0n)
    add("continuity", "The sender is the document's owner", "pass", "the first version");
  else if (!i.epoch0Envelope)
    add(
      "continuity",
      "The sender is the document's owner",
      "skip",
      "the first version was not available to compare",
    );
  else {
    try {
      const b0 = await i.epoch0Envelope();
      if (!b0) throw new Error("none");
      const m0 = decodeManifest(decodeEnvelopeV2(b0).manifestBytes);
      const handovers = env.trailer
        .filter((t) => t.type === TRAILER_TYPE.handover)
        .map((t) => decodeHandover(t.bytes))
        .sort((a, b) =>
          a.effectiveEpoch < b.effectiveEpoch ? -1 : a.effectiveEpoch > b.effectiveEpoch ? 1 : 0,
        );
      // resolve each hand-over signer's key first, so the (synchronous) chain check can verify every signature
      const keyFor = new Map<(typeof handovers)[number], Uint8Array | null>();
      for (const h of handovers) keyFor.set(h, await i.keys.resolve(h.fromRef));
      const timeline = ownershipTimeline({
        roomId: manifest.roomId,
        docId: i.docId,
        epoch0Signer: identity(m0.signer),
        handovers,
        verifySignature: (h) => {
          const k = keyFor.get(h);
          return !!k && verifyHandoverSignature(k, h);
        },
      });
      if (!timeline.ok)
        add("continuity", "The sender is the document's owner", "fail", timeline.reason);
      else {
        const owner = isOwnerAt(timeline.owners, identity(manifest.signer), manifest.epoch);
        if (owner)
          add(
            "continuity",
            "The sender is the document's owner",
            "pass",
            handovers.length
              ? "named by a signed hand-over"
              : "the same sender as the first version",
          );
        else if (room && (room.flags & ROOM_FLAGS.TEAM_EDIT) !== 0) {
          add(
            "continuity",
            "The sender is the document's owner",
            "pass",
            "a team room: any uploader may continue",
          );
          notes.push("changed by another uploader of this team room");
        } else
          add(
            "continuity",
            "The sender is the document's owner",
            "fail",
            "sender changed: this version was not signed by the document's owner",
          );
      }
    } catch {
      add(
        "continuity",
        "The sender is the document's owner",
        "skip",
        "the first version could not be read",
      );
    }
  }

  // 7. anchor and 8. recordmatch
  if (anchored && anchored.status !== 0) {
    const ok = equalCt(anchored.manifestHash, manifestHash);
    add(
      "anchor",
      "This is the manifest the chain recorded",
      ok ? "pass" : "fail",
      ok ? toHex(manifestHash) : "the chain recorded a different manifest",
    );
  } else
    add(
      "anchor",
      "This is the manifest the chain recorded",
      record && !isCurrent ? "skip" : "fail",
      record && !isCurrent
        ? "the recorded manifest of an older version could not be read"
        : "no anchor",
    );
  if (record) {
    const fv = record.formatVersion === FORMAT_VERSION;
    add(
      "recordmatch",
      "The record agrees with the signed file",
      fv && (isCurrent ? record.epoch === manifest.epoch : true) ? "pass" : "fail",
      fv
        ? "format version and epoch agree"
        : `the chain anchored format ${record.formatVersion}, this file is ${FORMAT_VERSION}`,
    );
  } else add("recordmatch", "The record agrees with the signed file", "skip", "no record");

  // 9. lineage
  if (manifest.epoch === 0n)
    add("lineage", "The version follows from the one before", "pass", "the first version");
  else if (!i.reader.anchorAt)
    add(
      "lineage",
      "The version follows from the one before",
      "skip",
      "the chain's history of versions was not available",
    );
  else {
    let prev: AnchorAtV2 | null = null;
    try {
      prev = await i.reader.anchorAt(manifest.roomId, i.docId, manifest.epoch - 1n);
    } catch {
      prev = null;
    }
    if (!prev)
      add(
        "lineage",
        "The version follows from the one before",
        "skip",
        "the previous version could not be read",
      );
    else
      add(
        "lineage",
        "The version follows from the one before",
        prev.status !== 0 && equalCt(prev.manifestHash, manifest.prevManifestHash)
          ? "pass"
          : "fail",
        "previous manifest hash compared with the chain's record",
      );
  }

  // 10. set
  add(
    "set",
    "The member list is consistent",
    "pass",
    `${manifest.members.length} entries, ${manifest.leaves.length} commitments`,
  );

  // 11. body, 12. roster (optional inputs)
  const bodyFacts = i.bodyChunks
    ? {
        chunkCount: i.bodyChunks.length,
        sizePadded: i.bodyChunks.reduce((n, c) => n + c.length, 0),
        root: merkleRoot(i.bodyChunks.map((c, k) => chunkLeaf(k, c))),
      }
    : i.bodyDigest;
  if (bodyFacts) {
    const total = BigInt(bodyFacts.sizePadded);
    const ok =
      bodyFacts.chunkCount === manifest.body.chunkCount &&
      equalCt(bodyFacts.root, manifest.body.root) &&
      total === manifest.body.sizePadded &&
      isPaddedSize("body", Number(total));
    add(
      "body",
      "The encrypted file is the one that was signed",
      ok ? "pass" : "fail",
      ok ? `${total} bytes` : "the encrypted file does not match the signed record",
    );
  }
  if (i.rosterPlain && manifest.roster.kind === 1) {
    let ok = false;
    try {
      ok = equalCt(rosterRoot(decodeRoster(i.rosterPlain)), manifest.rosterRoot);
    } catch {
      ok = false;
    }
    add(
      "roster",
      "The member list matches the signed record",
      ok ? "pass" : "fail",
      ok ? "open roster" : "the member list does not match",
    );
  }
  const records =
    i.rosterRecords ??
    (i.rosterPlain && manifest.roster.kind === 1 ? safeDecodeRoster(i.rosterPlain) : null);
  if (records) {
    const r = await checkRosterCards(
      i,
      manifest,
      records,
      anchored && anchored.status !== 0 ? anchored : null,
    );
    add("cards", "The listed members' cards check out", r.status, r.detail);
    notes.push(...r.notes);
  }
  add(
    "members",
    "Who it was sent to",
    "skip",
    manifest.privacyMode === 1
      ? `${manifest.bucket} signed commitments (hidden roster)`
      : `${manifest.members.length} listed members`,
  );

  return report({
    epoch: manifest.epoch,
    isCurrent,
    ...(anchored ? { anchoredAt: anchored.anchoredAt, anchoredBlock: anchored.anchoredBlock } : {}),
    ...(record
      ? { registeredAt: record.registeredAt, registeredBlock: record.registeredBlock }
      : {}),
  });
}

const safeDecodeRoster = (b: Uint8Array): RosterRecord[] | null => {
  try {
    return decodeRoster(b);
  } catch {
    return null;
  }
};

/**
 * A member's check of the roster (SPEC-ENVELOPE-V2 §9): the records hash to the signed roster root; every record's card is
 * valid at the anchor time against the chain's keys; the leaf recomputed from the card, the salt and the chain's KEM key
 * equals the record's leaf and is one of the sender's signed commitments. It cannot prove the list is complete.
 */
async function checkRosterCards(
  i: VerifyInputV2,
  manifest: ManifestV2,
  records: readonly RosterRecord[],
  at: { anchoredAt: bigint } | null,
): Promise<{ status: CheckStatus; detail: string; notes: string[] }> {
  const notes: string[] = [];
  const fail = (detail: string) => ({ status: "fail" as const, detail, notes });
  if (records.length === 0) return fail("the member list is empty");
  try {
    if (!equalCt(rosterRoot(records), manifest.rosterRoot))
      return fail("the member list does not match the signed record");
  } catch {
    return fail("the member list is not in order");
  }
  if (!at || !i.reader.kemKeyOf)
    return {
      status: "skip",
      detail:
        "the cards were not checked: the time of recording or the chain's keys were not available",
      notes,
    };
  const committed = new Set(manifest.leaves.map(toHex));
  let unverifiable = 0;
  for (const rec of records) {
    let card: ReturnType<typeof decodeCardV2>;
    try {
      card = decodeCardV2(rec.cardBytes);
    } catch (e) {
      return fail(e instanceof V2Error ? e.message : "a member's card is unreadable");
    }
    if (card.chainId !== i.expected.chainId || card.evmChainId !== i.expected.evmChainId)
      return fail("a member's card is for another chain");
    let account20: Uint8Array;
    let key: Uint8Array | null;
    let kem: Awaited<ReturnType<NonNullable<ChainReaderV2["kemKeyOf"]>>>;
    try {
      account20 = i.keys.account20(card.account);
      key = await i.keys.resolve({ kind: 1, account: card.account });
      kem = await i.reader.kemKeyOf(account20);
    } catch {
      return fail("a member's keys could not be read from the chain");
    }
    if (!key || !kem) return fail("a listed member has no keys registered on the chain");
    const watermark = i.reader.cardsNotBefore
      ? await i.reader.cardsNotBefore(account20).catch(() => null)
      : null;
    const j = judgeCardV2(card, {
      accountKeys: [key],
      kem,
      anchoredAt: at.anchoredAt,
      watermark,
    });
    if (!j.ok) {
      if (j.unverifiable) {
        unverifiable++;
        continue;
      }
      return fail(j.reason);
    }
    notes.push(...j.notes);
    const leaf = leafHash(
      1,
      memberCommit(
        rec.salt,
        card.account,
        memberKeyHash(j.kemPublicKey, j.x25519PublicKey),
        cardV2Hash(rec.cardBytes),
      ),
      rec.expiresAt,
      account20,
    );
    if (!equalCt(leaf, rec.leafHash))
      return fail("a member's card does not match the commitment the sender signed");
    if (!committed.has(toHex(leaf)))
      return fail("a listed member is not among the sender's signed commitments");
  }
  const hidden = manifest.privacyMode === 1;
  const total = hidden
    ? `${manifest.bucket} signed commitments`
    : `${manifest.leaves.length} commitments`;
  if (unverifiable > 0)
    return {
      status: "skip",
      detail: `${records.length - unverifiable} of ${records.length} listed members' cards checked; ${unverifiable} replaced their encryption key since`,
      notes,
    };
  return {
    status: "pass",
    detail: `${records.length} members listed, all cards valid when recorded; the sender signed ${total}`,
    notes,
  };
}
