import type { ReceiptBundle, VerifierKind } from "./api.js";
import type { BlobRow } from "./store.js";

/** Decides whether a valid fetch token may mint a download right now. Throws ApiError to refuse. */
export interface AccessPolicy {
  check(ctx: {
    blob: BlobRow;
    kind: VerifierKind;
    proof?: unknown;
    receiptBundle?: ReceiptBundle;
    /** The 32-byte fetch token the request presented (already matched to a registered verifier). */
    token?: Uint8Array;
    /** True when the request re-signs inside a download session that is still alive (it opens no new download). */
    sessionLive?: boolean;
  }): Promise<void | { afterMint?: () => void }>;
}

/** The registered token hash is the only gate. A chain-gated policy (leaf, revocation, receipts) plugs in here once contract V2 exists. */
export const verifierOnly: AccessPolicy = { async check() {} };

/** Decides whether a blob may move to the long-lived `room` class (needs a verified room voucher; none exists yet). */
export interface RoomPolicy {
  allowPromotion(blob: BlobRow): Promise<boolean>;
}
