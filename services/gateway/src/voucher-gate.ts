// Room-signed vouchers at the gateway (SPEC-SERVICES §2.7): a budget a room's admin or one of its uploaders gives to uploads. A valid
// voucher means the room pays: no proof of work, no per-client quota, the long ("room") storage class. It is not free of
// limits: `maxBytes` is counted per issuer and voucherId, so a leaked voucher is not unlimited, and the issuer must be the
// room's admin or an uploader NOW (a voucher of someone who lost the role stops working). The sponsor does the same for anchors.
import { qorToEvmAddress, v2 } from "@liro/envelope";
import type { AccountKey } from "@liro/receipt-check";
import { ApiError, type Clock } from "@liro/service-kit";
import type { ChainReader } from "./chain.js";
import { ROLE } from "./chain.js";
import type { GatewayStore } from "./store.js";

const B64URL = /^[A-Za-z0-9_-]+$/;

/** What a checked voucher gives: who issued it, whether its uploads go into the long storage class, and its budget. */
export interface CheckedVoucher {
  issuer: string;
  /** The operator did not name this issuer: the service-wide ceiling for such vouchers applies. */
  unnamed: boolean;
  longClass: boolean;
  id: string;
  maxBytes: number;
  expiresAt: number;
}

export interface VoucherGateOptions {
  /** Issuers (qor1…) whose vouchers are honoured, and whose uploads may use the long class; null: any admin or uploader, short class. */
  issuers: ReadonlySet<string> | null;
  /** Bytes all the vouchers of one issuer may pay for per UTC day. */
  issuerBytesPerDay: number;
  /** Bytes all vouchers of issuers nobody named may pay for per UTC day together. */
  openBytesPerDay: number;
  /** Without a named list: take vouchers of any room admin or uploader at all. */
  open: boolean;
  accountKey: AccountKey;
  chain: ChainReader;
  store: Pick<GatewayStore, "takeVoucherBytes">;
  clock: Clock;
}

export class VoucherGate {
  constructor(private readonly o: VoucherGateOptions) {}

  /** Checks the voucher for this room (nothing is counted yet). Throws ApiError. */
  async inspect(raw: string, roomId: string): Promise<CheckedVoucher> {
    if (raw.length > 12_000 || !B64URL.test(raw))
      throw new ApiError("BAD_REQUEST", "voucher must be a base64url string within the size limit");
    const data = new Uint8Array(Buffer.from(raw, "base64url"));
    let issuer: string;
    try {
      issuer = v2.decodeVoucher(data).issuer;
    } catch {
      throw new ApiError("FORBIDDEN", "the voucher is not valid: malformed");
    }
    if (!this.o.issuers && !this.o.open)
      throw new ApiError("FORBIDDEN", "this gateway does not take vouchers");
    if (this.o.issuers && !this.o.issuers.has(issuer))
      throw new ApiError("FORBIDDEN", "this gateway does not honour that issuer's vouchers");
    let key: Uint8Array | null;
    let roles: number;
    let admin: string | null = null;
    const evm = qorToEvmAddress(issuer).toLowerCase();
    try {
      key = await this.o.accountKey(issuer);
      roles = await this.o.chain.roleOf(roomId, evm);
      admin = this.o.chain.getRoom ? ((await this.o.chain.getRoom(roomId))?.admin ?? null) : null;
    } catch {
      throw new ApiError("UNAVAILABLE", "the chain cannot be read right now", 30);
    }
    if (!key) throw new ApiError("FORBIDDEN", "the voucher's issuer has no registered key");
    const verdict = v2.verifyVoucher({
      voucher: data,
      issuerPublicKey: key,
      roomId: v2.fromHex(roomId),
      now: BigInt(this.o.clock.now()),
    });
    if (!verdict.ok) throw new ApiError("FORBIDDEN", `the voucher is not valid: ${verdict.reason}`);
    if ((roles & ROLE.UPLOADER) === 0 && admin?.toLowerCase() !== evm)
      throw new ApiError(
        "FORBIDDEN",
        "the voucher's issuer is not the admin or an uploader of this room",
      );
    const v = verdict.voucher;
    return {
      issuer,
      unnamed: this.o.issuers === null,
      // the long class costs the operator storage for a year: only for issuers the operator named
      longClass: this.o.issuers !== null,
      id: `${issuer}:${Buffer.from(v.voucherId).toString("hex")}`,
      maxBytes:
        v.maxBytes > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(v.maxBytes),
      expiresAt: Number(v.expiresAt),
    };
  }

  /** Counts `bytes` against the voucher and its issuer's day. Throws QUOTA_EXCEEDED when either is spent. */
  async charge(v: CheckedVoucher, bytes: number): Promise<void> {
    const ok = await this.o.store.takeVoucherBytes(
      v.id,
      v.maxBytes,
      v.expiresAt,
      bytes,
      this.o.clock.now(),
      { name: v.issuer, bytesPerDay: this.o.issuerBytesPerDay },
      v.unnamed ? { bytesPerDay: this.o.openBytesPerDay } : undefined,
    );
    if (!ok)
      throw new ApiError("QUOTA_EXCEEDED", "this voucher or its issuer has no bytes left today");
  }
}
