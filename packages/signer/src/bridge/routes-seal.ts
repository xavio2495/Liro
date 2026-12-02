import { createHash } from "node:crypto";
import { v2 } from "@liro/envelope";
import { SignerError } from "../config.js";
import { b64u } from "./crypto.js";
import {
  type ChainContext,
  type KeyRoute,
  optBytes,
  type RouteCtx,
  reqBigint,
  reqBytes,
  reqInt,
  reqString,
} from "./routes.js";

/**
 * `seal/begin` and `seal/finish` (SPEC-BRIDGE §6.4). The page encrypts the body itself, but never holds the document key:
 * `begin` makes the key inside the bridge and hands the page only the derived per-stream keys (sealed); `finish`, the
 * confirmed operation, takes what the page produced (roots and sizes), verifies every recipient's card against the chain,
 * checks the caller really is an uploader of the room and that a later version continues the anchored one, shows the
 * terminal what it derived, and signs the manifest it assembled, once, with hedged ML-DSA. The bridge recomputes the key
 * commitment from its own key: a page cannot supply one.
 */
const HEX32 = /^[0-9a-f]{64}$/;
const MAX_RECIPIENTS = 512;
const MAX_URIS = 8;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const bad = (m: string) => new SignerError("BAD_PARAMS", m);

function reqHex32(b: Record<string, unknown>, name: string): Uint8Array {
  const v = reqString(b, name, 64);
  if (!HEX32.test(v)) throw bad(`${name} must be 64 hex characters`);
  return unhex(v);
}

function reqHex16(b: Record<string, unknown>, name: string): Uint8Array {
  const v = reqString(b, name, 32);
  if (!/^[0-9a-f]{32}$/.test(v)) throw bad(`${name} must be 32 hex characters`);
  return unhex(v);
}

/** The envelope's own checks (lengths, ranges, rules) reach the page as BAD_PARAMS, not as an internal error. */
function asBadParams(err: unknown): never {
  if (err instanceof SignerError) throw err;
  if (v2.isV2Error(err) || err instanceof RangeError || err instanceof TypeError) {
    throw bad(err instanceof Error ? err.message : "invalid");
  }
  throw err;
}

function reqUris(b: Record<string, unknown>, name: string): string[] {
  const v = b[name];
  if (v === undefined) return [];
  if (
    !Array.isArray(v) ||
    v.length > MAX_URIS ||
    v.some(
      (u) =>
        typeof u !== "string" || u.length > 512 || !/^(liro\+https|ipfs):\/\/[\x21-\x7e]+$/.test(u),
    )
  ) {
    throw bad(
      `${name} must be a list of at most ${MAX_URIS} links, each liro+https:// or ipfs:// followed by printable ASCII`,
    );
  }
  return v as string[];
}

function roomContext(chain: ChainContext, room: Uint8Array): v2.RoomContext {
  return {
    chainId: chain.expected.chainId,
    evmChainId: chain.expected.evmChainId,
    contract: chain.contract.address,
    roomId: room,
    appId: chain.expected.appId,
    purpose: chain.expected.purpose,
  };
}

/** The contract this bridge talks to is the pinned one, the room exists, and the caller is an uploader of it right now. */
export async function assertRoomAndUploader(
  chain: ChainContext,
  room: Uint8Array,
  account: string,
  nowSec: bigint,
): Promise<void> {
  const { contract } = chain;
  if (
    contract.codeHash === null ||
    !contract.pinnedCodeHashes.some((h) => h.toLowerCase() === contract.codeHash?.toLowerCase())
  ) {
    throw new SignerError(
      "CODEHASH_MISMATCH",
      contract.codeHashError ??
        "the contract at the configured address is not the pinned LiroRooms",
    );
  }
  if (!(await chain.reader.room(room)))
    throw new SignerError("NOT_A_RECIPIENT", "there is no such room on this contract");
  const iv = await chain.reader.uploaderInterval?.(room, chain.keys.account20(account));
  if (!iv)
    throw new SignerError("NOT_AN_UPLOADER", "this account has no uploader role in this room");
  if (
    iv.grantedAt === 0n ||
    iv.grantedAt > nowSec ||
    (iv.revokedAt !== 0n && iv.revokedAt <= nowSec) ||
    (iv.compromisedSince !== 0n && iv.compromisedSince <= nowSec)
  ) {
    throw new SignerError(
      "NOT_AN_UPLOADER",
      "this account is not an uploader of this room right now (revoked, not yet granted or marked compromised)",
    );
  }
}

/** A later version must continue exactly the version the chain has anchored. */
export async function assertContinues(
  chain: ChainContext,
  room: Uint8Array,
  prior: NonNullable<ReturnType<typeof priorOf>>,
): Promise<void> {
  const d = await chain.reader.getDocument(room, prior.docId);
  if (!d)
    throw new SignerError(
      "WRONG_EPOCH",
      "the document this continues is not anchored in this room",
    );
  if (d.epoch + 1n !== prior.epoch)
    throw new SignerError(
      "WRONG_EPOCH",
      `the chain is at version ${d.epoch}; this would be version ${prior.epoch}`,
    );
  if (hex(d.manifestHash) !== hex(prior.prevManifestHash))
    throw new SignerError(
      "WRONG_EPOCH",
      "the previous manifest hash is not the one anchored on the chain",
    );
}

function priorOf(b: Record<string, unknown>) {
  const epoch = b.epoch === undefined ? 0n : reqBigint(b, "epoch");
  if (epoch === 0n) {
    if (b.docId !== undefined || b.prevManifestHash !== undefined || b.docNonce !== undefined) {
      throw bad("a first version takes no docId, prevManifestHash or docNonce");
    }
    return undefined;
  }
  return {
    epoch,
    docId: reqHex32(b, "docId"),
    prevManifestHash: reqHex32(b, "prevManifestHash"),
    docNonce: reqHex16(b, "docNonce"),
  };
}

export const sealBegin: KeyRoute = {
  fields: ["room", "privacy", "epoch", "docId", "prevManifestHash", "docNonce"],
  async run(ctx, b) {
    const room = reqHex32(b, "room");
    const privacy = reqInt(b, "privacy", 0, 1) as 0 | 1;
    const prior = priorOf(b);
    const chain = await ctx.chain();
    const me = ctx.ks.handle.address;
    const nowSec = BigInt(Math.floor(ctx.now().getTime() / 1000));
    await assertRoomAndUploader(chain, room, me, nowSec);
    if (prior) await assertContinues(chain, room, prior);
    let begun: ReturnType<typeof v2.beginSeal>;
    try {
      begun = v2.beginSeal({
        ctx: roomContext(chain, room),
        signerRef: { kind: 1, account: me },
        privacy,
        ...(prior ? { prior } : {}),
      });
    } catch (err) {
      return asBadParams(err);
    }
    const wire = (s: { encKey: Uint8Array; noncePrefix: Uint8Array }) => ({
      encKey: b64u(s.encKey),
      noncePrefix: b64u(s.noncePrefix),
    });
    const secret = {
      body: wire(begun.pageKeys.body),
      fileIndex: wire(begun.pageKeys.fileIndex),
      thumbs: Object.fromEntries(
        Object.entries(begun.pageKeys.thumbs).map(([i, s]) => [i, wire(s)]),
      ),
    };
    const plain = new TextEncoder().encode(JSON.stringify(secret));
    try {
      const sealId = ctx.seals.add((id) => ctx.sessionAlive(id), {
        state: begun.state,
        sessionId: ctx.sessionId,
        room,
        ...(prior ? { prior } : {}),
      });
      return {
        sealId,
        bodyCtx: b64u(begun.pageKeys.bodyCtx),
        salt: b64u(begun.pageKeys.salt),
        sealed: ctx.sealResult(plain),
      };
    } finally {
      plain.fill(0);
      v2.wipePageSealKeys(begun.pageKeys);
    }
  },
};

interface ResolvedRecipient {
  recipient: v2.Recipient;
  address: string;
}

/** Every card is judged against the chain NOW; one that fails names its owner and nothing is sealed. */
export async function resolveRecipients(
  chain: ChainContext,
  cards: Uint8Array[],
  reqs: Array<{ expiresAt: bigint }>,
  nowSec: bigint,
): Promise<ResolvedRecipient[]> {
  const seen = new Set<string>();
  const out: ResolvedRecipient[] = [];
  for (let i = 0; i < cards.length; i++) {
    const bytes = cards[i] as Uint8Array;
    let card: v2.CardV2;
    try {
      card = v2.decodeCardV2(bytes);
    } catch (e) {
      throw bad(
        `recipient ${i + 1}: the card does not decode (${e instanceof Error ? e.message : "invalid"})`,
      );
    }
    const who = card.account;
    if (seen.has(who)) throw bad(`recipient ${who} is listed twice`);
    seen.add(who);
    const fail = (why: string): never => {
      throw new SignerError("CARD_INVALID", `cannot seal to ${who}: ${why}`);
    };
    if (card.chainId !== chain.expected.chainId || card.evmChainId !== chain.expected.evmChainId)
      fail("the card is for another network");
    const account20 = chain.keys.account20(who);
    const key = await chain.keys.resolve({ kind: 1, account: who });
    if (!key) fail("the account has no ML-DSA key registered on the chain");
    const kem = await chain.reader.kemKeyOf?.(account20);
    if (!kem) fail("the account has no KEM key registered on the chain");
    const watermark = (await chain.reader.cardsNotBefore?.(account20)) ?? null;
    const verdict = v2.judgeCardV2(card, {
      accountKeys: [key as Uint8Array],
      kem: kem as { publicKey: Uint8Array; registeredHeight: bigint },
      anchoredAt: nowSec,
      watermark,
    });
    if (!verdict.ok) fail(verdict.reason);
    if (verdict.ok) {
      out.push({
        address: who,
        recipient: {
          address: who,
          recipient: {
            mlkemPublicKey: verdict.kemPublicKey,
            x25519PublicKey: verdict.x25519PublicKey,
          },
          cardHash: v2.cardV2Hash(bytes),
          cardBytes: bytes,
          expiresAt: reqs[i]?.expiresAt ?? 0n,
        },
      });
    }
  }
  return out;
}

function reqRecipients(b: Record<string, unknown>): {
  cards: Uint8Array[];
  reqs: Array<{ expiresAt: bigint }>;
} {
  const v = b.recipients;
  if (!Array.isArray(v) || v.length === 0 || v.length > MAX_RECIPIENTS)
    throw bad(`recipients must be a list of 1 to ${MAX_RECIPIENTS} cards`);
  const cards: Uint8Array[] = [];
  const reqs: Array<{ expiresAt: bigint }> = [];
  for (const r of v) {
    if (
      r === null ||
      typeof r !== "object" ||
      Array.isArray(r) ||
      Object.keys(r).some((k) => k !== "card" && k !== "expiresAt")
    ) {
      throw bad("a recipient is { card, expiresAt? }");
    }
    const o = r as Record<string, unknown>;
    cards.push(reqBytes(o, "card"));
    reqs.push({ expiresAt: o.expiresAt === undefined ? 0n : reqBigint(o, "expiresAt") });
  }
  return { cards, reqs };
}

function reqBodyRef(b: Record<string, unknown>): {
  chunkCount: number;
  sizePadded: number;
  root: Uint8Array;
  indexHash: Uint8Array;
} {
  const o = b.body;
  if (o === null || typeof o !== "object" || Array.isArray(o)) throw bad("body must be an object");
  const r = o as Record<string, unknown>;
  return {
    chunkCount: reqInt(r, "chunkCount", 1, 1_000_000),
    sizePadded: reqInt(r, "sizePadded", 1, Number.MAX_SAFE_INTEGER),
    root: reqBytes(r, "root", 32),
    indexHash: reqBytes(r, "indexHash", 32),
  };
}

function reqSidecar(o: unknown, what: string): { sizePadded: number; root: Uint8Array } {
  if (o === null || typeof o !== "object" || Array.isArray(o))
    throw bad(`${what} must be an object`);
  const r = o as Record<string, unknown>;
  return {
    sizePadded: reqInt(r, "sizePadded", 1, Number.MAX_SAFE_INTEGER),
    root: reqBytes(r, "root", 32),
  };
}

export const sealFinish: KeyRoute = {
  fields: [
    "sealId",
    "body",
    "fileCount",
    "fileIndex",
    "thumbs",
    "recipients",
    "bodyUris",
    "rosterUris",
    "sidecarUris",
  ],
  async run(ctx, b) {
    const sealId = reqString(b, "sealId", 64);
    const body = reqBodyRef(b);
    const fileCount = reqInt(b, "fileCount", 1, 1_000_000);
    const fileIndex = b.fileIndex === undefined ? undefined : reqSidecar(b.fileIndex, "fileIndex");
    const thumbsIn = b.thumbs === undefined ? [] : b.thumbs;
    if (!Array.isArray(thumbsIn) || thumbsIn.length > 63)
      throw bad("thumbs must be a list of at most 63 previews");
    const thumbs = thumbsIn.map((t) => {
      const o = reqSidecar(t, "a preview");
      return { index: reqInt(t as Record<string, unknown>, "index", 0, 62), ...o };
    });
    // the signer signs what the page says about the sizes: they must be sizes the format allows (SPEC-ENVELOPE-V2 §4)
    const CHUNK_WIRE = (1 << 20) + 16;
    if (!v2.isPaddedSize("body", body.sizePadded))
      throw bad("body.sizePadded is not a padded body size");
    if (Math.ceil(body.sizePadded / CHUNK_WIRE) !== body.chunkCount) {
      throw bad("body.chunkCount does not match body.sizePadded");
    }
    if (fileIndex && !v2.isPaddedSize("index", fileIndex.sizePadded)) {
      throw bad("fileIndex.sizePadded is not a file-index size class");
    }
    const THUMB_WIRE = [16 * 1024, 64 * 1024, 256 * 1024].map((c) => c + 16);
    if (thumbs.some((t) => !THUMB_WIRE.includes(t.sizePadded)))
      throw bad("a preview is not one of the preview size classes");
    if (new Set(thumbs.map((t) => t.index)).size !== thumbs.length)
      throw bad("a preview index is listed twice");
    const { cards, reqs } = reqRecipients(b);
    const bodyUris = reqUris(b, "bodyUris");
    const rosterUris = reqUris(b, "rosterUris");
    const sidecarUris = reqUris(b, "sidecarUris");

    const open = ctx.seals.peek(ctx.sessionId, sealId);
    const chain = await ctx.chain();
    const me = ctx.ks.handle.address;
    const nowSec = BigInt(Math.floor(ctx.now().getTime() / 1000));
    try {
      await assertRoomAndUploader(chain, open.room, me, nowSec);
      if (open.prior) await assertContinues(chain, open.room, open.prior);
      const recipients = await resolveRecipients(chain, cards, reqs, nowSec);
      const st = open.state;
      const addresses = recipients.map((r) => r.address);
      const limited = recipients.filter((r) => r.recipient.expiresAt !== 0n);
      const lines = [
        `account       ${me}  (uploader)`,
        `room          ${hex(open.room)}`,
        open.prior
          ? `document      ${hex(open.prior.docId)}  version ${open.prior.epoch}, replacing version ${open.prior.epoch - 1n}`
          : "document      a NEW document (its id is derived from what is signed)",
        // every address while the list is short enough to read; beyond 16 only the first 8 and the person types the count
        `recipients    ${addresses.length}: ${(addresses.length <= 16 ? addresses : addresses.slice(0, 8)).join(", ")}${addresses.length > 16 ? `, and ${addresses.length - 8} more` : ""}`,
        ...(addresses.includes(me)
          ? []
          : ["!! you are NOT among the recipients: you will not be able to open this yourself"]),
        ...(open.prior
          ? [
              "(who could open the previous version is not known to this bridge: the difference is not shown)",
            ]
          : []),
        `content       the page reports ${fileCount} file(s); ${body.sizePadded} bytes padded, ${body.chunkCount} chunk(s)`,
        // access can be limited per recipient, and the page chooses the date: show it, or say nobody has one
        limited.length === 0
          ? "access        no recipient's access expires"
          : `access        expires for ${limited.length} recipient(s): ${limited
              .slice(0, 16)
              .map(
                (r) =>
                  `${r.address} until ${new Date(Number(r.recipient.expiresAt) * 1000).toISOString()}`,
              )
              .join("; ")}${limited.length > 16 ? `; and ${limited.length - 16} more` : ""}`,
        `privacy       ${st.privacy === 1 ? "L1 (hidden roster)" : "L0 (open roster)"}`,
        `destination   contract 0x${hex(chain.contract.address)} on ${chain.expected.chainId}`,
        // every host the recipients' clients will be sent to: the body, the roster and the sidecars
        `body links    ${bodyUris.length > 0 ? bodyUris.join("  ") : "none"}`,
        `roster links  ${rosterUris.length > 0 ? rosterUris.join("  ") : "none"}`,
        `sidecar links ${sidecarUris.length > 0 ? sidecarUris.join("  ") : "none"}`,
        "access by link  none (this bridge does not make link access yet)",
        "signing this makes you the author of this document for everyone who can open it",
      ];
      await ctx.confirm({
        title: "seal and sign a document",
        lines,
        ...(addresses.length > 16 ? { typeCount: addresses.length } : {}),
      });
    } catch (err) {
      // a person who said no (or a bridge that locked) ends this seal: its keys are gone and the page begins again. A
      // validation failure (a bad card, a stale version) leaves it, so the page can fix the list and finish again
      if (err instanceof SignerError && (err.code === "CONFIRM_REFUSED" || err.code === "LOCKED")) {
        ctx.seals.drop(sealId);
      }
      throw err;
    }
    const taken = ctx.seals.take(ctx.sessionId, sealId);
    let finished: v2.FinishedSeal;
    let memberFetchVerifier = "";
    let contentIdBefore = new Uint8Array(0);
    try {
      // the person may have taken a while: the facts are judged again, now, before the signature
      const later = BigInt(Math.floor(ctx.now().getTime() / 1000));
      await assertRoomAndUploader(chain, taken.room, me, later);
      if (taken.prior) await assertContinues(chain, taken.room, taken.prior);
      const recipients = await resolveRecipients(chain, cards, reqs, later);
      // the gateway admits a member's download by the HASH of a fetch token only the key holders can make; the page never has
      // the document key, so the verifier is made here, before finishSeal wipes the state
      const token = v2.memberFetchToken(taken.state.dek, taken.state.contentId);
      memberFetchVerifier = createHash("sha256").update(token).digest("hex");
      token.fill(0);
      contentIdBefore = new Uint8Array(taken.state.contentId);
      finished = await v2.finishSeal(
        taken.state,
        {
          body,
          fileCount,
          ...(fileIndex ? { fileIndex } : {}),
          thumbs,
          recipients: recipients.map((r) => r.recipient),
          bodyUris,
          ...(rosterUris.length ? { rosterUris } : {}),
          ...(sidecarUris.length ? { sidecarUris } : {}),
        },
        (message) => ctx.ks.handle.mldsaSign(message), // hedged ML-DSA-87; finishSeal calls it exactly once
      );
    } catch (err) {
      v2.wipeSealState(taken.state);
      return asBadParams(err);
    }
    // compared with the SIGNED bytes: the manifest object finishSeal returns shares its content id with the state it wipes
    if (hex(v2.decodeManifest(finished.manifestBytes).body.contentId) !== hex(contentIdBefore)) {
      // never hand out a verifier for a different content than the one that was signed
      throw new SignerError(
        "INTERNAL_ERROR",
        "the signed content id differs from the one the fetch verifier was made for",
      );
    }
    ctx.signed.record({
      sessionId: ctx.sessionId,
      room: taken.room,
      docId: finished.docId,
      epoch: finished.manifest.epoch,
      manifestHash: finished.manifestHash,
      prevManifestHash: finished.manifest.prevManifestHash,
      memberRoot: finished.manifest.memberRoot,
    });
    const secrets = {
      roomTagKeys: Object.fromEntries(
        [...finished.secrets.roomTagKeys].map(([k, v]) => [k, b64u(v)]),
      ),
      linkFetchTokens: finished.secrets.linkFetchTokens.map((t) => b64u(t)),
    };
    const plain = new TextEncoder().encode(JSON.stringify(secrets));
    try {
      const rb = finished.rosterBlob;
      return {
        manifest: b64u(finished.manifestBytes),
        manifestHash: hex(finished.manifestHash),
        envelope: b64u(finished.envelopeBytes),
        docId: hex(finished.docId),
        epoch: finished.manifest.epoch.toString(),
        memberRoot: hex(finished.manifest.memberRoot),
        // SHA-256 of the member fetch token (KMAC256(DEK, contentId)): what the page registers at upload so members can fetch
        memberFetchVerifier,
        recipients: finished.manifest.members.length,
        ...(rb
          ? {
              rosterBlob:
                "chunks" in rb
                  ? { chunks: rb.chunks.map((c) => b64u(c)) }
                  : { plain: b64u(rb.plain) },
            }
          : {}),
        sealed: ctx.sealResult(plain),
      };
    } finally {
      plain.fill(0);
    }
  },
};

export const SEAL_ROUTES: Record<string, KeyRoute> = {
  "/v2/seal/begin": sealBegin,
  "/v2/seal/finish": sealFinish,
};

export type { RouteCtx };
