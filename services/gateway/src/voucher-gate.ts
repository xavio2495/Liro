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

export interface VoucherGateOptions {
  accountKey: AccountKey;
  chain: ChainReader;
  store: Pick<GatewayStore, "takeVoucherBytes">;
  clock: Clock;
}

export class VoucherGate {
  constructor(private readonly o: VoucherGateOptions) {}

  /** Checks the voucher for this room and counts `bytes` against it. Throws ApiError; returns nothing when it is good. */
  async admit(raw: string, roomId: string, bytes: number): Promise<void> {
    if (raw.length > 12_000 || !B64URL.test(raw))
      throw new ApiError("BAD_REQUEST", "voucher must be a base64url string within the size limit");
    const data = new Uint8Array(Buffer.from(raw, "base64url"));
    let issuer: string;
    try {
      issuer = v2.decodeVoucher(data).issuer;
    } catch {
      throw new ApiError("FORBIDDEN", "the voucher is not valid: malformed");
    }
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
    const now = this.o.clock.now();
    const verdict = v2.verifyVoucher({
      voucher: data,
      issuerPublicKey: key,
      roomId: v2.fromHex(roomId),
      now: BigInt(now),
    });
    if (!verdict.ok) throw new ApiError("FORBIDDEN", `the voucher is not valid: ${verdict.reason}`);
    if ((roles & ROLE.UPLOADER) === 0 && admin?.toLowerCase() !== evm)
      throw new ApiError(
        "FORBIDDEN",
        "the voucher's issuer is not the admin or an uploader of this room",
      );
    const v = verdict.voucher;
    const cap =
      v.maxBytes > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(v.maxBytes);
    const id = `${issuer}:${Buffer.from(v.voucherId).toString("hex")}`;
    if (!(await this.o.store.takeVoucherBytes(id, cap, Number(v.expiresAt), bytes, now)))
      throw new ApiError("QUOTA_EXCEEDED", "this voucher has no bytes left");
  }
}
