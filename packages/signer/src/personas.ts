import { SignerError } from "./config.js";

/**
 * `send` can only ever pay these three demo personas. A typo in --to cannot move funds to an
 * address that is not ours. (The owner funds them from its faucet balance; testnet QOR only.)
 */
export const SEND_ALLOWLIST: Readonly<Record<string, string>> = Object.freeze({
  alice: "qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94",
  bob: "qor1z87d39cs9eqqh5mkrgw9y0g2a4tcudjx69f5fk",
  outsider: "qor16w5p2cngfumcra2d7yrgzc6960l5ewrz47z3jl",
});

/** 20 QOR per tx. */
export const MAX_SEND_UQOR = 20_000_000n;

export interface SendOpts {
  to: string;
  amountUqor: bigint;
  persona: string;
}

export function parseSend(from: string, to: string, amount: string): SendOpts {
  const persona = Object.entries(SEND_ALLOWLIST).find(([, addr]) => addr === to)?.[0];
  if (!persona) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `--to ${to} is not on the send allowlist (${Object.keys(SEND_ALLOWLIST).join(", ")})`,
    );
  }
  if (to === from) throw new SignerError("INVALID_ARGUMENT", "cannot send to yourself");
  if (!/^[1-9]\d*$/.test(amount)) {
    throw new SignerError("INVALID_ARGUMENT", "--amount-uqor must be a positive integer");
  }
  const amountUqor = BigInt(amount);
  if (amountUqor > MAX_SEND_UQOR) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `--amount-uqor ${amount} is above the cap of ${MAX_SEND_UQOR} uqor (20 QOR) per tx`,
    );
  }
  return { to, amountUqor, persona };
}
