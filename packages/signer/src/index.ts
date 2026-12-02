// The library surface of @liro/signer: what a service (the gas sponsor, the indexer, the gateway client) may import.
// KEY-FREE except ONE entry: nothing here takes or returns a mnemonic or a seed. The CLI and the bridge keep key
// handling inside the package. A service gets its key through `unlockKey` (an encrypted keystore opened with its
// passphrase, returned as an opaque handle), never from readMnemonic and never from an environment or fd key source.
// A test fails if this list gains any other key-handling name.
export const PACKAGE = "@liro/signer";

export {
  assertAllowancePays,
  type FeeAllowance,
  type KeyState,
  readFeeAllowance,
  readKeyState,
} from "./chain.js";
export { evmPublicClient } from "./clients.js";
export {
  assertSendAllowed,
  type Network,
  networkFromEnv,
  profileOrRefuse,
  SignerError,
} from "./config.js";
export {
  type EvmCallDeps,
  type EvmCallRequest,
  MAX_EVM_CALLDATA_BYTES,
  planEvmCall,
  sendEvmCall,
} from "./evm-call.js";
export {
  assertPlausibleNodePrice,
  COSMOS_GAS_PRICE,
  DEFAULT_FEE_MODE,
  EIP1559_MAX_FEE_PCT,
  EIP1559_TIP_WEI,
  EVM_CALL_GAS_LIMIT_PCT,
  EVM_DEPLOY_GAS_LIMIT_PCT,
  evmCallGasLimit,
  evmDeployGasLimit,
  exactHybridGas,
  type FeeMode,
  type FeeQuote,
  feeUqor,
  NODE_GAS_PRICE_MAX_WEI,
  NODE_GAS_PRICE_MIN_WEI,
  parseFeeMode,
  quoteFees,
  WEI_PER_UQOR,
  weiToUqorCeil,
} from "./gas.js";
export { fetchJson, type JsonResponse, safeFetch } from "./http.js";
export type { KeyHandle, KeySource } from "./keystore/handle.js";
export {
  broadcastNative,
  MAX_NATIVE_MESSAGES,
  type NativeDeps,
  type NativeTxRequest,
  planNativeTx,
} from "./native.js";
export { assertNetworkEndpoints } from "./net.js";
export { evmTransport, NETWORK_POLICY } from "./policy.js";
export { escapeControl, redact, redactShort, safeJson } from "./redact.js";
export { type UnlockKeyOptions, unlockKey } from "./unlock.js";
export { type EvmWindow, readEvmWindow } from "./window.js";
export {
  broadcastWindow,
  DEFAULT_MIN_BLOCKS_LEFT,
  DEFAULT_WINDOW_MARGIN_PCT,
  MAX_WINDOW_BLOCKS,
  MAX_WINDOW_TXS,
  planWindowFor,
  type RotationVerdict,
  type WindowNeed,
  type WindowPlan,
  type WindowPlanRequest,
  windowNeed,
  windowNeedsRotation,
} from "./window-plan.js";
