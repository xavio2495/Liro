// docId resolve and register (DESIGN-V2 Addendum A3, SPEC-SERVICES §2.6). The gateway's index is a HINT: the page
// re-reads the anchor from the chain. What this module guards is availability: nobody can displace the sender's
// registration, a junk registration never reaches the anchored state, and caches never keep an unchecked envelope.

import type { Clock } from "@liro/service-kit";
import {
  ApiError,
  hashToken,
  type Metrics,
  notFound,
  nullMetrics,
  safeEqual,
} from "@liro/service-kit";
import type {
  RegisterDocRequest,
  RegisterDocResponse,
  ResolveDocResponse,
  ResolvedEpoch,
} from "./api.js";
import type { ChainReader } from "./chain.js";
import type { Config } from "./config.js";
import type { BlobStorage } from "./storage/types.js";
import type { BlobRow, DocRow, GatewayStore } from "./store.js";

const DUMMY_HASH = "0".repeat(64);
/** Envelopes are small; a bigger one is never hashed in the gateway. */
const MAX_ENVELOPE_BYTES = 4 * 1024 * 1024;

export interface DocDeps {
  store: GatewayStore;
  storage: BlobStorage;
  chain: ChainReader;
  clock: Clock;
  config: Config;
  /** `manifestHashOf(envelopeBytes)` from @liro/envelope, once it exists. Without it the gateway cannot tell a real envelope from junk and never marks a response immutable. */
  manifestHashOf?: ((envelope: Uint8Array) => string) | undefined;
  log?: ((event: string, fields?: Record<string, string | number>) => void) | undefined;
  metrics?: Metrics | undefined;
}

export class DocService {
  private readonly d: DocDeps;
  constructor(d: DocDeps) {
    this.d = d;
  }

  // ---- register -----------------------------------------------------------------------------------------------

  async register(
    docId: string,
    uploadCap: string,
    req: RegisterDocRequest,
  ): Promise<{ status: 200 | 201; body: RegisterDocResponse }> {
    const { store, clock, config } = this.d;
    // Without the envelope hash function a stranger could register junk bytes under a real, public manifest hash and
    // have them served once the anchor matches. So the endpoint stays off until the hash check exists (dev may opt out).
    if (!this.d.manifestHashOf && !config.limits.allowUnverifiedDocs) {
      throw new ApiError("UNAVAILABLE", "document registration is not enabled on this gateway yet");
    }
    const h = hashToken(uploadCap);
    const env = await store.getBlob(req.envelopeBlobId);
    const up = env ? await store.getUpload(env.uploadId) : undefined;
    const ok = safeEqual(up?.capHash ?? DUMMY_HASH, h ?? "f".repeat(64));
    if (!env || !up || !ok || h === null) throw notFound();
    if (up.state !== "completed") throw new ApiError("CONFLICT", "complete the upload first");
    if (up.roomId !== null && up.roomId !== req.roomId) {
      throw new ApiError("BAD_REQUEST", "roomId differs from the one the upload was started for");
    }

    // a document the operator took down cannot be registered again (a new epoch or a second upload would bring it back)
    if ((await store.getDocRows(docId)).some((r) => r.takedown)) {
      throw new ApiError("CONFLICT", "this document cannot be registered");
    }

    const need = async (id: string, role: BlobRow["role"]): Promise<BlobRow> => {
      const b = id === env.blobId ? env : await store.getBlob(id);
      if (!b || b.uploadId !== env.uploadId) {
        throw new ApiError("FORBIDDEN", "a blob does not belong to this upload");
      }
      if (b.role !== role) throw new ApiError("BAD_REQUEST", `blob ${id} is not a ${role} blob`);
      if (b.state !== "ready") throw new ApiError("CONFLICT", "a blob is not ready yet");
      return b;
    };
    await need(req.envelopeBlobId, "envelope");
    const body = await need(req.bodyBlobId, "body");
    if (req.rosterBlobId) await need(req.rosterBlobId, "roster");
    for (const s of req.sidecars ?? []) await need(s, "sidecar");
    if (body.size !== req.sizePadded) {
      throw new ApiError("BAD_REQUEST", "sizePadded differs from the body blob's size");
    }
    if (this.d.manifestHashOf) {
      const bytes = await this.readSmall(env);
      if (!bytes || this.hashOrNull(bytes) !== req.manifestHash) {
        throw new ApiError("HASH_MISMATCH", "manifestHash does not match the envelope");
      }
    }

    const now = clock.now();
    const row: DocRow = {
      docId,
      epoch: req.epoch,
      manifestHash: req.manifestHash,
      uploadId: env.uploadId,
      roomId: req.roomId,
      envelopeBlob: req.envelopeBlobId,
      rosterBlob: req.rosterBlobId ?? null,
      bodyBlob: req.bodyBlobId,
      sidecars: req.sidecars ?? [],
      sizePadded: req.sizePadded,
      state: "unanchored",
      createdAt: now,
      expiresAt: now + config.limits.unanchoredTtl,
      checkedAt: now,
    };
    const r = await store.insertDoc(row, config.limits.maxDocCandidates);
    if (r === "full")
      throw new ApiError("CONFLICT", "too many pending registrations for this document");
    // The sponsor may have anchored it before the sender registered: look once, right away.
    if (r === "created") await this.check(row);
    const rows = await store.getDocRows(docId);
    const held = rows.find((x) => x.state === "anchored" && x.epoch === row.epoch);
    const mine =
      held !== undefined &&
      held.manifestHash === row.manifestHash &&
      held.uploadId === row.uploadId;
    return {
      status: r === "created" ? 201 : 200,
      body: {
        anchored: mine,
        ...(held && !mine ? { alreadyAnchored: true } : {}),
        expiresAt: row.expiresAt,
      },
    };
  }

  // ---- anchoring ------------------------------------------------------------------------------------------------

  /** Compares one candidate with the chain. Chain trouble leaves it pending. */
  private async check(row: DocRow): Promise<"anchored" | "dropped" | "pending"> {
    const { chain, store, clock } = this.d;
    let hash: string | null;
    try {
      const rec = await chain.getDocument(row.roomId, row.docId);
      if (rec.status === 0) hash = null;
      else if (rec.epoch === BigInt(row.epoch)) hash = rec.manifestHash;
      else hash = (await chain.getAnchoredHash?.(row.roomId, row.docId, row.epoch)) ?? null;
    } catch {
      this.d.log?.("doc_chain_error");
      return "pending";
    }
    if (hash === null) {
      await store.markDocChecked(row, clock.now());
      return "pending";
    }
    if (hash !== row.manifestHash) {
      await store.deleteDoc(row);
      this.d.log?.("register_mismatch");
      return "dropped";
    }
    if (this.d.manifestHashOf) {
      // The chain agrees with the declared hash; now make sure THESE bytes are that envelope (a stranger can declare the
      // right hash over junk blobs).
      const env = await store.getBlob(row.envelopeBlob);
      const bytes = env ? await this.readSmall(env) : null;
      if (!bytes || this.hashOrNull(bytes) !== row.manifestHash) {
        await store.deleteDoc(row);
        this.d.log?.("register_junk");
        return "dropped";
      }
    }
    const done = await store.anchorDoc(row);
    // a candidate another pass already settled, or removed, is not a new anchoring and must not be counted as one
    if (done === "gone") return "dropped";
    if (done === "superseded") return "dropped";
    (this.d.metrics ?? nullMetrics).inc("liro_gateway_docs_anchored_total");
    return "anchored";
  }

  /** One pass: re-check pending candidates on a back-off (30 s, 2 min, then 10 min), and drop expired ones. */
  async reconcile(): Promise<{ anchored: number; dropped: number; purged: number }> {
    const now = this.d.clock.now();
    let anchored = 0;
    let dropped = 0;
    for (const row of await this.d.store.liveUnanchoredDocs(now, 200)) {
      const age = now - row.createdAt;
      const every = age < 120 ? 30 : age < 600 ? 120 : 600;
      if (now - row.checkedAt < every) continue;
      const r = await this.check(row);
      if (r === "anchored") anchored++;
      else if (r === "dropped") dropped++;
    }
    return { anchored, dropped, purged: await this.d.store.purgeDocs(now) };
  }

  /** The envelope's manifest hash, or null when the bytes are not a canonical envelope (never throws). */
  private hashOrNull(bytes: Uint8Array): string | null {
    try {
      return this.d.manifestHashOf?.(bytes) ?? null;
    } catch {
      return null;
    }
  }

  private async readSmall(b: BlobRow): Promise<Uint8Array | null> {
    if (b.state !== "ready" || b.size > MAX_ENVELOPE_BYTES) return null;
    try {
      return new Uint8Array(
        await new Response(await this.d.storage.read(b.storageKey)).arrayBuffer(),
      );
    } catch {
      return null;
    }
  }

  // ---- resolve --------------------------------------------------------------------------------------------------

  /** Per epoch: the anchored candidate, else the OLDEST unanchored one (the sender registers before anchoring, so a later arrival must not shadow it). */
  private pick(rows: DocRow[], now: number): Map<number, DocRow> {
    const byEpoch = new Map<number, DocRow>();
    for (const r of rows) {
      if (r.state === "unanchored" && r.expiresAt <= now) continue;
      const cur = byEpoch.get(r.epoch);
      if (!cur) byEpoch.set(r.epoch, r);
      else if (
        cur.state !== "anchored" &&
        (r.state === "anchored" ||
          r.createdAt < cur.createdAt ||
          (r.createdAt === cur.createdAt && r.uploadId < cur.uploadId))
      ) {
        byEpoch.set(r.epoch, r);
      }
    }
    return byEpoch;
  }

  async resolve(docId: string): Promise<ResolveDocResponse> {
    const rows = await this.d.store.getDocRows(docId);
    // a document the operator took down answers like one that does not exist
    if (rows.some((r) => r.takedown)) throw notFound();
    const picked = this.pick(rows, this.d.clock.now());
    if (picked.size === 0) throw notFound();
    const epochs: ResolvedEpoch[] = [...picked.values()]
      .sort((a, b) => a.epoch - b.epoch)
      .map((r) => ({
        epoch: r.epoch,
        anchored: r.state === "anchored",
        manifestHash: r.manifestHash,
        envelopeBlobId: r.envelopeBlob,
        ...(r.rosterBlob ? { rosterBlobId: r.rosterBlob } : {}),
        sidecars: r.sidecars,
        bodyBlobId: r.bodyBlob,
        sizePadded: r.sizePadded,
      }));
    const last = epochs[epochs.length - 1] as ResolvedEpoch;
    const room = [...picked.values()].find((r) => r.epoch === last.epoch) as DocRow;
    return {
      roomId: room.roomId,
      network: this.d.config.networkId,
      anchored: last.anchored,
      current: last.epoch,
      epochs,
    };
  }

  // ---- public bytes ---------------------------------------------------------------------------------------------

  /** The envelope or roster bytes of an epoch (default: the current one). Cacheable only once anchored AND hash-checked. */
  async blobOf(
    docId: string,
    epoch: number | undefined,
    which: "envelope" | "roster",
  ): Promise<{ stream: ReadableStream<Uint8Array>; size: number; immutable: boolean }> {
    const picked = this.pick(await this.d.store.getDocRows(docId), this.d.clock.now());
    if (picked.size === 0) throw notFound();
    const row = picked.get(epoch ?? Math.max(...picked.keys()));
    const id = which === "envelope" ? row?.envelopeBlob : row?.rosterBlob;
    const blob = id ? await this.d.store.getBlob(id) : undefined;
    const now = this.d.clock.now();
    if (
      !row ||
      !blob ||
      blob.state !== "ready" ||
      (blob.expiresAt !== null && blob.expiresAt <= now)
    ) {
      throw notFound();
    }
    return {
      stream: await this.d.storage.read(blob.storageKey),
      size: blob.size,
      immutable: row.state === "anchored" && this.d.manifestHashOf !== undefined,
    };
  }
}
