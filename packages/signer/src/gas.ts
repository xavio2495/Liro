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

/** 0.15 uqor per gas: the SDK's client-side default, 50% above the network's 0.1 floor. A raised floor rejects the tx at CheckTx (no fee), never overcharges. */
export const COSMOS_GAS_PRICE = Object.freeze({ numerator: 15n, denominator: 100n });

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

/** EIP-1559 `maxFeePerGas` = node quote x 1.5. The unused part is refunded, so a generous ceiling is free and survives a few full blocks. */
export const EIP1559_MAX_FEE_PCT = 150n;

export type FeeMode = "legacy" | "eip1559";

export function parseFeeMode(value: string | undefined): FeeMode {
  if (value === undefined) return "legacy";
  if (value === "legacy" || value === "eip1559") return value;
  throw new SignerError("INVALID_ARGUMENT", `--fee-mode must be legacy or eip1559, got "${value}"`);
}

export interface FeeQuote {
  mode: FeeMode;
  /** wei per gas the tx can at most be charged (legacy: its gasPrice; eip1559: maxFeePerGas). Window budgets use this. */
  maxPriceWei: bigint;
  /** wei per gas expected at today's quote (legacy: the same as the max; eip1559: base fee + tip). */
  expectedPriceWei: bigint;
  /** eip1559 only. */
  maxPriorityFeeWei?: bigint;
}

const ceilDiv = (a: bigint, b: bigint) => (a + b - 1n) / b;

/** Turn the node's `eth_gasPrice` (and, for eip1559, `eth_maxPriorityFeePerGas`) into what we will send. */
export function quoteFees(mode: FeeMode, nodeGasPriceWei: bigint, nodeTipWei = 0n): FeeQuote {
  if (mode === "legacy") {
    const p = ceilDiv(nodeGasPriceWei * LEGACY_PRICE_HEADROOM_PER_MILLE, 1000n);
    return { mode, maxPriceWei: p, expectedPriceWei: p };
  }
  const maxFee = ceilDiv(nodeGasPriceWei * EIP1559_MAX_FEE_PCT, 100n);
  return {
    mode,
    maxPriceWei: maxFee > nodeTipWei ? maxFee : nodeTipWei,
    expectedPriceWei: nodeGasPriceWei,
    maxPriorityFeeWei: nodeTipWei,
  };
}

export const WEI_PER_UQOR = 1_000_000_000_000n;

/** wei -> uqor, rounded up (the window budget must never be under-sized). */
export const weiToUqorCeil = (wei: bigint) => ceilDiv(wei, WEI_PER_UQOR);

/** What a tx costs in uqor: gas x price, rounded up. */
export const feeUqor = (gas: bigint, priceWei: bigint) => weiToUqorCeil(gas * priceWei);
