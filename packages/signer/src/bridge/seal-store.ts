import { randomBytes } from "node:crypto";
import { v2 } from "@liro/envelope";
import { SignerError } from "../config.js";
import { b64u } from "./crypto.js";

/**
 * Seal states between `seal/begin` and `seal/finish` (SPEC-BRIDGE §6.4). A state holds the DEK and the room key of a
 * document that does not exist yet, so it lives only in the bridge: at most four per session, thirty minutes, wiped on
 * lock, on session end, on expiry, and the moment it is used (a state makes one document).
 */
export const SEAL_TTL_MS = 30 * 60_000;
export const MAX_SEALS_PER_SESSION = 4;

export interface OpenSeal {
  state: v2.SealState;
  sessionId: string;
  room: Uint8Array;
  expiresAt: number;
  /** what the page said it was continuing, when it was a later version (checked against the chain again at finish) */
  prior?: { epoch: bigint; docId: Uint8Array; prevManifestHash: Uint8Array; docNonce: Uint8Array };
}

export class SealStore {
  private readonly open = new Map<string, OpenSeal>();

  constructor(
    private readonly now: () => number = Date.now,
    private readonly ttlMs = SEAL_TTL_MS,
  ) {}

  /** `alive` says which session ids still exist; seals of ended sessions are wiped here (lazily) as well as by `wipeSession`. */
  add(alive: (sessionId: string) => boolean, o: Omit<OpenSeal, "expiresAt">): string {
    this.purge(alive);
    const mine = [...this.open.values()].filter((s) => s.sessionId === o.sessionId).length;
    if (mine >= MAX_SEALS_PER_SESSION) {
      v2.wipeSealState(o.state);
      throw new SignerError(
        "RATE_LIMITED",
        `at most ${MAX_SEALS_PER_SESSION} documents can be waiting to be finished on a session`,
      );
    }
    const id = b64u(randomBytes(16));
    this.open.set(id, { ...o, expiresAt: this.now() + this.ttlMs });
    return id;
  }

  /** Look at a seal without using it. */
  peek(sessionId: string, id: string): OpenSeal {
    const s = this.open.get(id);
    if (!s || s.sessionId !== sessionId)
      throw new SignerError("BAD_PARAMS", "no such seal in progress on this session");
    if (this.now() >= s.expiresAt || !s.state.alive) {
      this.drop(id);
      throw new SignerError("BAD_PARAMS", "this seal expired: start again");
    }
    return s;
  }

  /** Take a seal out of the store for its one use. */
  take(sessionId: string, id: string): OpenSeal {
    const s = this.peek(sessionId, id);
    this.open.delete(id);
    return s;
  }

  /** Wipe one (a refusal, an error): a seal that was asked about and not signed is gone. */
  drop(id: string): void {
    const s = this.open.get(id);
    if (!s) return;
    v2.wipeSealState(s.state);
    this.open.delete(id);
  }

  wipeSession(sessionId: string): void {
    for (const [id, s] of [...this.open]) if (s.sessionId === sessionId) this.drop(id);
  }

  wipeAll(): void {
    for (const id of [...this.open.keys()]) this.drop(id);
  }

  get size(): number {
    return this.open.size;
  }

  private purge(alive: (sessionId: string) => boolean): void {
    const t = this.now();
    for (const [id, s] of [...this.open])
      if (t >= s.expiresAt || !alive(s.sessionId)) this.drop(id);
  }
}

/** A manifest this bridge signed: what `anchor` is allowed to put on the chain. */
export interface SignedManifest {
  sessionId: string;
  room: Uint8Array;
  docId: Uint8Array;
  epoch: bigint;
  manifestHash: Uint8Array;
  prevManifestHash: Uint8Array;
  memberRoot: Uint8Array;
  signedAt: number;
}

/**
 * The manifests this bridge signed, kept in memory so `anchor` can only publish what was signed here, in this run: the page
 * names a manifest hash and nothing else, so it cannot make the account anchor an arbitrary hash. At most 64 per session,
 * a day, wiped on lock and session end.
 */
export const MAX_SIGNED_PER_SESSION = 64;
export const SIGNED_TTL_MS = 24 * 3_600_000;

export class SignedStore {
  private readonly items = new Map<string, SignedManifest>();

  constructor(private readonly now: () => number = Date.now) {}

  record(m: Omit<SignedManifest, "signedAt">): void {
    const mine = [...this.items.entries()].filter(([, v]) => v.sessionId === m.sessionId);
    if (mine.length >= MAX_SIGNED_PER_SESSION) {
      const oldest = mine.sort((a, b) => a[1].signedAt - b[1].signedAt)[0];
      if (oldest) this.items.delete(oldest[0]);
    }
    this.items.set(Buffer.from(m.manifestHash).toString("hex"), { ...m, signedAt: this.now() });
  }

  get(sessionId: string, manifestHash: Uint8Array): SignedManifest | undefined {
    const key = Buffer.from(manifestHash).toString("hex");
    const m = this.items.get(key);
    if (!m || m.sessionId !== sessionId) return undefined;
    if (this.now() - m.signedAt > SIGNED_TTL_MS) {
      this.items.delete(key);
      return undefined;
    }
    return m;
  }

  wipeSession(sessionId: string): void {
    for (const [k, v] of [...this.items]) if (v.sessionId === sessionId) this.items.delete(k);
  }

  wipeAll(): void {
    this.items.clear();
  }

  get size(): number {
    return this.items.size;
  }
}
