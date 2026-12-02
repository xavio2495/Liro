// The real adapters for the sponsor's two ports. Everything that touches the signer or the chain goes through the small
// `SignerLib` interface, so tests inject fakes and the unit never needs a key, a network or a chain; main.ts passes the
// real `@liro/signer` functions. The sponsor's own key arrives as a KeyHandle (keystore or fd), never as a mnemonic.

import { scrubUrls } from "@liro/service-kit";
import { AllowedMsgAllowance, BasicAllowance } from "cosmjs-types/cosmos/feegrant/v1beta1/feegrant";
import { Any } from "cosmjs-types/google/protobuf/any";
import type { AllowanceState, ChainPort, GrantRequest, KeyState, TxPort } from "./ports.js";

export const MSG_GRANT_ALLOWANCE = "/cosmos.feegrant.v1beta1.MsgGrantAllowance";
export const MSG_REVOKE_ALLOWANCE = "/cosmos.feegrant.v1beta1.MsgRevokeAllowance";
const BASIC_ALLOWANCE = "/cosmos.feegrant.v1beta1.BasicAllowance";
const ALLOWED_MSG_ALLOWANCE = "/cosmos.feegrant.v1beta1.AllowedMsgAllowance";
/** The only message types this service ever signs. */
export const SPONSOR_NATIVE_TYPE_URLS = [MSG_GRANT_ALLOWANCE, MSG_REVOKE_ALLOWANCE] as const;

type Msg = { typeUrl: string; value: unknown };

/** The slice of `@liro/signer` the adapters use (names and shapes as exported there). */
export interface SignerLib {
  planNativeTx(req: {
    net: unknown;
    handle: SponsorKey;
    messages: readonly Msg[];
    allowedTypeUrls: readonly string[];
  }): Promise<{ simulation: { status: string; message?: string; reason?: string } }>;
  broadcastNative(
    req: {
      net: unknown;
      handle: SponsorKey;
      messages: readonly Msg[];
      allowedTypeUrls: readonly string[];
    },
    plan: unknown,
  ): Promise<{ txHash: string; code: number; rawLog?: string }>;
  readFeeAllowance(
    net: unknown,
    granter: string,
    grantee: string,
  ): Promise<{
    spendLimitUqor: bigint | null;
    expiration?: string;
    allowedMessages: string[] | null;
  } | null>;
  /** Registry state of an address (public data only). */
  readKeyState(
    net: unknown,
    address: string,
  ): Promise<{ pqc: { registered: boolean }; kem: { registered: boolean } }>;
}

/** The part of a signer KeyHandle the sponsor looks at (the handle itself is passed through untouched). */
export interface SponsorKey {
  readonly address: string;
}

export class SponsorTxError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "SponsorTxError";
  }
}

const day = (unix: number) => ({ seconds: BigInt(unix), nanos: 0 });

/** Builds the grant message. Restricted when `allowedMsgs` is given, plain BasicAllowance otherwise. */
export function grantMessage(granter: string, req: GrantRequest): Msg {
  const basic = BasicAllowance.fromPartial({
    spendLimit: [{ denom: "uqor", amount: String(req.spendLimitUqor) }],
    expiration: day(req.expiresAt),
  });
  const inner = Any.fromPartial({
    typeUrl: BASIC_ALLOWANCE,
    value: BasicAllowance.encode(basic).finish(),
  });
  const allowance =
    req.allowedMsgs.length > 0
      ? Any.fromPartial({
          typeUrl: ALLOWED_MSG_ALLOWANCE,
          value: AllowedMsgAllowance.encode(
            AllowedMsgAllowance.fromPartial({ allowance: inner, allowedMessages: req.allowedMsgs }),
          ).finish(),
        })
      : inner;
  return { typeUrl: MSG_GRANT_ALLOWANCE, value: { granter, grantee: req.address, allowance } };
}

export function revokeMessage(granter: string, grantee: string): Msg {
  return { typeUrl: MSG_REVOKE_ALLOWANCE, value: { granter, grantee } };
}

export interface SignerTxPortOptions {
  lib: SignerLib;
  net: unknown;
  key: SponsorKey;
  /** The sponsor's configured address: the key must be this account (a wrong keystore is a startup error, not a payment). */
  granter: string;
}

/** Sends the sponsor's grants and revocations, one at a time, through the signer's planner (simulate first, fail closed). */
export class SignerTxPort implements TxPort {
  constructor(private readonly o: SignerTxPortOptions) {
    if (o.key.address !== o.granter) {
      throw new SponsorTxError(
        "KEY_MISMATCH",
        "the sponsor key is not the configured sponsor address",
      );
    }
  }

  private async send(message: Msg): Promise<{ txHash: string }> {
    const req = {
      net: this.o.net,
      handle: this.o.key,
      messages: [message],
      allowedTypeUrls: SPONSOR_NATIVE_TYPE_URLS,
    };
    const plan = await this.o.lib.planNativeTx(req);
    if (plan.simulation.status === "refused") {
      throw new SponsorTxError(
        "SIMULATION_REFUSED",
        `the node refused the transaction: ${scrubUrls(plan.simulation.message ?? "no reason given").slice(0, 200)}`,
      );
    }
    const res = await this.o.lib.broadcastNative(req, plan);
    if (res.code !== 0) {
      throw new SponsorTxError(
        "TX_FAILED",
        `the chain rejected the transaction (code ${res.code})`,
      );
    }
    return { txHash: res.txHash };
  }

  grant(req: GrantRequest) {
    return this.send(grantMessage(this.o.granter, req));
  }

  revoke(address: string) {
    return this.send(revokeMessage(this.o.granter, address));
  }
}

export interface SignerChainPortOptions {
  lib: SignerLib;
  net: unknown;
  granter: string;
}

/** Reads key registration and the allowance this sponsor gave an address. */
export class SignerChainPort implements ChainPort {
  constructor(private readonly o: SignerChainPortOptions) {}

  async keysOf(address: string): Promise<KeyState> {
    const s = await this.o.lib.readKeyState(this.o.net, address);
    return { pqc: s.pqc.registered, kem: s.kem.registered };
  }

  async allowanceOf(address: string): Promise<AllowanceState | null> {
    const a = await this.o.lib.readFeeAllowance(this.o.net, this.o.granter, address);
    if (!a) return null;
    return {
      expiresAt: a.expiration ? Math.floor(Date.parse(a.expiration) / 1000) : null,
      // no spend limit on chain means unbounded; the sponsor never grants that, so treat it as "nothing we know of"
      remainingUqor: a.spendLimitUqor === null ? Number.MAX_SAFE_INTEGER : Number(a.spendLimitUqor),
    };
  }
}
