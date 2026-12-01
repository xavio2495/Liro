export const PACKAGE = "@liro/signer";

export {
  assertCardFresh,
  DEFAULT_MAX_CARD_AGE_MS,
  issueCard,
  verifyCardAgainstChain,
} from "./card.js";
export { type ChainState, readChainState } from "./chain.js";
export { type Network, networkFromEnv, readMnemonic, SignerError } from "./config.js";
export { deriveIdentity, type Identity } from "./keys.js";
