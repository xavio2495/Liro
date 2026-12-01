// Low-level building blocks (canonical encoders, transcript and wrap helpers). NOT part of the stable API:
// they exist so tests and the exploit demo can build attacks byte by byte. Application code uses the root entry.
export { ML_DSA_87_SECRET_KEY_LENGTH } from "./document.js";
export {
  compareAddresses,
  contextHash,
  decodeManifest,
  encodeManifest,
  keyCommitment,
  manifestSignBytes,
  memberKeyHash,
  validateManifest,
  wrapPurpose,
  wrapTranscript,
} from "./encoding.js";
