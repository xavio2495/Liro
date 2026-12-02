// Read-only view of the contract the services need. It follows the V2 contract draft (roleOf, isRevoked over a leaf
// list, getRoom flags, an 8-field getDocument that returns all zeros for an unknown document). The real reader will be
// generated from the contract's ABI package; this interface is what the services code against until then.

/** Role bits (draft): UPLOADER 1, GRANTOR 2, GUARDIAN 4, RELAYER 8. */
export const ROLE = { UPLOADER: 1, GRANTOR: 2, GUARDIAN: 4, RELAYER: 8 } as const;
/** Room flag bits (16-bit, per the contract draft). */
export const ROOM_FLAG = {
  PUBLIC_ROSTER: 1,
  PUBLIC_ATTESTATION: 2,
  CHAT_EVENTS: 4,
  RECEIPTS_REQUIRED: 8,
  ADMIN_CONFIRM: 16,
  MIGRATED: 1 << 14,
  PAUSED: 1 << 15,
} as const;

/** What a document's `status` byte means once the flag bits (RELAYED 0x10 in policy rooms) are masked away. */
export type DocState = "unknown" | "active" | "retired" | "other";
export const docState = (status: number): DocState => {
  switch (status & 0x0f) {
    case 0:
      return "unknown";
    case 1:
      return "active";
    case 2:
      return "retired";
    default:
      return "other";
  }
};

export interface DocumentRecord {
  manifestHash: string; // bytes32 as 64 lowercase hex (no 0x); all zeros for an unknown document
  epoch: bigint;
  formatVersion: number;
  /** 0 = unknown document. */
  status: number;
  anchoredAt: bigint;
  anchoredBlock: bigint;
  /** For epoch 0 the view returns registered* == anchored*. */
  registeredAt: bigint;
  registeredBlock: bigint;
}

export interface ChainReader {
  /** Never throws for an unknown document: it returns status 0. */
  getDocument(roomId: string, docId: string): Promise<DocumentRecord>;
  /** Revocation timestamps per leaf (0 = not revoked). */
  isRevoked(roomId: string, docId: string, leaves: string[]): Promise<bigint[]>;
  /**
   * The manifest hash anchored at a given epoch, or null (contract `anchorAt(roomId, docId, epoch)`: the contract keeps
   * every epoch's hash on chain, so this never depends on logs). Optional only for readers that predate it.
   */
  getAnchoredHash?(roomId: string, docId: string, epoch: number): Promise<string | null>;
  roleOf(roomId: string, account: string): Promise<number>;
  getRoomFlags(roomId: string): Promise<number>;
  /** The room's admin (0x…), or null for no such room. Optional only for readers that predate it. */
  getRoom?(roomId: string): Promise<{ admin: string } | null>;
  latestBlock(): Promise<bigint>;
}

const ZERO32 = "0".repeat(64);
export const UNKNOWN_DOCUMENT: DocumentRecord = {
  manifestHash: ZERO32,
  epoch: 0n,
  formatVersion: 0,
  status: 0,
  anchoredAt: 0n,
  anchoredBlock: 0n,
  registeredAt: 0n,
  registeredBlock: 0n,
};

/** In-memory reader for tests and for running with no chain configured. */
export class StubChainReader implements ChainReader {
  private readonly docs = new Map<string, DocumentRecord>();
  private readonly revoked = new Map<string, bigint>();
  private readonly roles = new Map<string, number>();
  private readonly flags = new Map<string, number>();
  block = 0n;

  private readonly history = new Map<string, string>();

  setDocument(roomId: string, docId: string, rec: DocumentRecord): void {
    this.docs.set(`${roomId}:${docId}`, rec);
    this.history.set(`${roomId}:${docId}:${rec.epoch}`, rec.manifestHash);
  }
  /** Records an older epoch's anchored hash (what the events would give). */
  setAnchoredHash(roomId: string, docId: string, epoch: number, manifestHash: string): void {
    this.history.set(`${roomId}:${docId}:${epoch}`, manifestHash);
  }
  async getAnchoredHash(roomId: string, docId: string, epoch: number): Promise<string | null> {
    return this.history.get(`${roomId}:${docId}:${epoch}`) ?? null;
  }
  revoke(roomId: string, docId: string, leaf: string, at = 1n): void {
    this.revoked.set(`${roomId}:${docId}:${leaf}`, at);
  }
  setRole(roomId: string, account: string, bits: number): void {
    this.roles.set(`${roomId}:${account}`, bits);
  }
  setFlags(roomId: string, flags: number): void {
    this.flags.set(roomId, flags);
  }
  async getDocument(roomId: string, docId: string): Promise<DocumentRecord> {
    return this.docs.get(`${roomId}:${docId}`) ?? UNKNOWN_DOCUMENT;
  }
  async isRevoked(roomId: string, docId: string, leaves: string[]): Promise<bigint[]> {
    return leaves.map((l) => this.revoked.get(`${roomId}:${docId}:${l}`) ?? 0n);
  }
  async roleOf(roomId: string, account: string): Promise<number> {
    return this.roles.get(`${roomId}:${account}`) ?? 0;
  }
  async getRoomFlags(roomId: string): Promise<number> {
    return this.flags.get(roomId) ?? 0;
  }
  async latestBlock(): Promise<bigint> {
    return this.block;
  }
}
