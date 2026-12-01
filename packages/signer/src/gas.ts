import { SignerError } from "./config.js";

/**
 * THE gas and fee policy of liro-signer: every buffer in one place, one named constant per kind of tx, each with
 * the reason for its value. (Network timeouts and retries are in policy.ts.)
 *
 * MEASURED on diana, 2026-12-01 (audit): block time 1.46 s; the EVM base fee is flat at 100 gwei with
 * near-empty blocks (gasUsedRatio ~0.001), `eth_maxPriorityFeePerGas` is 12.5 gwei, so `eth_gasPrice` is
 * 112.5 gwei; a legacy tx is charged its `gasPrice` in full (the deploy and a grant both paid 168.75 gwei,
 * exactly 1.5x the quote, i.e. 50% more than needed); unused gas on the EVM lane is refunded.
 */

// ---- Cosmos lane (hybrid-signed txs: register-pqc, register-kem, open-window, send) ----------------------------

/**
 * Gas limit from a simulation: ceil(simulated x 1.02) + 2000. This is the chain's own "exact hybrid gas" rule
 * (SDK 0.12+), so it is as tight as the chain says it may be. The Cosmos lane charges the gas LIMIT, not the
 * gas used, so extra headroom is paid for in full: do not pad it. If the chain's costs change, the simulation
 * (made seconds earlier) already reflects it.
 */
export function exactHybridGas(simulatedGas: bigint): bigint {
  return (simulatedGas * 102n + 99n) / 100n + 2000n;
}

/**
 * 0.11 uqor per gas: 10% above the network's 0.1 floor (which is also the fee-market base fee). CONFIRMED live on diana
 * 2026-12-01: an owner-to-alice send at this price (gas limit 193 248, fee 21 258 uqor) was accepted, tx 35CAAC94...,
 * block 11 110 037, code 0. The SDK's client-side default is 0.15; the 10% margin over the floor keeps a small rise of
 * the base fee from rejecting the tx at CheckTx (which charges nothing, so the worst case is a retry).
 */
export const COSMOS_GAS_PRICE = Object.freeze({ numerator: 11n, denominator: 100n });

// ---- EVM lane (LiroDataRoom calls and the deploy) ---------------------------------------------------------------

/**
 * Contract calls: node estimate x 1.30. Calls are STATE-DEPENDENT (a grant writes one storage slot per recipient,
 * cold versus warm access, the 63/64 rule), so the estimate can be a little low by the time the tx is mined.
 * The headroom costs nothing in fees (unused gas is refunded); it only raises the window budget a call needs.
 */
export const EVM_CALL_GAS_LIMIT_PCT = 130n;

/** Deploy: node estimate x 1.25. Creation code is deterministic, and the measured estimate equalled the gas used (855 065), so a smaller margin than for calls is enough. */
export const EVM_DEPLOY_GAS_LIMIT_PCT = 125n;

export const evmCallGasLimit = (estimate: bigint) => (estimate * EVM_CALL_GAS_LIMIT_PCT) / 100n;
export const evmDeployGasLimit = (estimate: bigint) => (estimate * EVM_DEPLOY_GAS_LIMIT_PCT) / 100n;

/**
 * Legacy price = node quote x 1.125. EIP-1559 lets the base fee rise by at most 12.5% per block, so one step of
 * headroom keeps a tx priced now valid if the price moves before inclusion (1.5 s blocks, usually 1 to 2 blocks).
 * A legacy tx pays this price in full, so this is the real cost, not a ceiling: 126.6 gwei at today's quote,
 * against 168.75 gwei with the old x1.5. Per mille, to stay in integers.
 */
export const LEGACY_PRICE_HEADROOM_PER_MILLE = 1125n;

/**
 * EIP-1559 `maxFeePerGas` = base fee x 1.5 + tip. The unused part is refunded, so the ceiling costs nothing; x1.5
 * survives three consecutive full blocks (1.125^3 = 1.42) and is below the 168.75 gwei a legacy x1.5 used to reserve.
 */
export const EIP1559_MAX_FEE_PCT = 150n;

/**
 * EIP-1559 priority fee: 1 wei, NOT the node's 12.5 gwei suggestion. MEASURED on diana (2026-12-01): type-2 txs
 * with a tip of 0 are included at the base fee (tx 0xdf45815b…, tip 0, maxFee 123.75 gwei, effective price 100 gwei,
 * status 1, and a second one in an audit scan), and the chain's own users send 0, 1 wei, 1 gwei and 12.5 gwei.
 * Tip 1 wei rather than 0 is a hedge in case a tip floor appears; it costs 1 wei per gas, nothing. If a tx is
 * ever refused for tip, the dry run shows it first (simulate and estimate run before any send) and --fee-mode legacy
 * is the fallback.
 */
export const EIP1559_TIP_WEI = 1n;

export type FeeMode = "legacy" | "eip1559";

/** eip1559 is the default (about 21% cheaper than legacy at today's quote, 41% cheaper than the first demo txs). */
export const DEFAULT_FEE_MODE: FeeMode = "eip1559";

export function parseFeeMode(value: string | undefined): FeeMode {
  if (value === undefined) return DEFAULT_FEE_MODE;
  if (value === "legacy" || value === "eip1559") return value;
  throw new SignerError("INVALID_ARGUMENT", `--fee-mode must be legacy or eip1559, got "${value}"`);
}

export interface FeeQuote {
  mode: FeeMode;
  /** wei per gas the tx can at most be charged (legacy: its gasPrice; eip1559: maxFeePerGas). Window budgets use this. */
  maxPriceWei: bigint;
  /** wei per gas expected at today's quote (legacy: the same as the max; eip1559: base fee + 1 wei tip). */
  expectedPriceWei: bigint;
  /** eip1559 only. */
  maxPriorityFeeWei?: bigint;
}

const ceilDiv = (a: bigint, b: bigint) => (a + b - 1n) / b;

/**
 * The node's `eth_gasPrice` sets the price of every contract write, so a hostile or broken gateway must not be able to
 * pick it. A quote outside this range is not believed (NETWORK_UNAVAILABLE, nothing sent): the floor is 1 gwei (diana's
 * base fee is flat at 100 gwei; a lower quote would price the tx under the base fee), the ceiling 1000 gwei, about 9x
 * today's 112.5 gwei, which caps what a lying node can charge at roughly 1 QOR for the deploy (the largest tx).
 */
export const NODE_GAS_PRICE_MIN_WEI = 1_000_000_000n;
export const NODE_GAS_PRICE_MAX_WEI = 1_000_000_000_000n;

export function assertPlausibleNodePrice(nodeGasPriceWei: bigint): void {
  if (nodeGasPriceWei < NODE_GAS_PRICE_MIN_WEI || nodeGasPriceWei > NODE_GAS_PRICE_MAX_WEI) {
    throw new SignerError(
      "NETWORK_UNAVAILABLE",
      `the node quoted a gas price of ${nodeGasPriceWei} wei; a plausible price is ${NODE_GAS_PRICE_MIN_WEI} to ${NODE_GAS_PRICE_MAX_WEI} wei. Not using it to price a transaction. Nothing was sent.`,
    );
  }
}

/**
 * Turn the node's quote into what we will send. `eth_gasPrice` is base fee + the node's suggested tip, so for
 * eip1559 the base fee is recovered as `eth_gasPrice - eth_maxPriorityFeePerGas` (when the node's numbers do not
 * make sense, tip >= price, the whole quote is taken as the base: only ever a higher ceiling, never a lower one).
 */
export function quoteFees(mode: FeeMode, nodeGasPriceWei: bigint, nodeTipWei = 0n): FeeQuote {
  assertPlausibleNodePrice(nodeGasPriceWei);
  if (mode === "legacy") {
    const p = ceilDiv(nodeGasPriceWei * LEGACY_PRICE_HEADROOM_PER_MILLE, 1000n);
    return { mode, maxPriceWei: p, expectedPriceWei: p };
  }
  const base = nodeTipWei < nodeGasPriceWei ? nodeGasPriceWei - nodeTipWei : nodeGasPriceWei;
  return {
    mode,
    maxPriceWei: ceilDiv(base * EIP1559_MAX_FEE_PCT, 100n) + EIP1559_TIP_WEI,
    expectedPriceWei: base + EIP1559_TIP_WEI,
    maxPriorityFeeWei: EIP1559_TIP_WEI,
  };
}

export const WEI_PER_UQOR = 1_000_000_000_000n;

/** wei -> uqor, rounded up (the window budget must never be under-sized). */
export const weiToUqorCeil = (wei: bigint) => ceilDiv(wei, WEI_PER_UQOR);

/** What a tx costs in uqor: gas x price, rounded up. */
export const feeUqor = (gas: bigint, priceWei: bigint) => weiToUqorCeil(gas * priceWei);
