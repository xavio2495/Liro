// The light subpath (`@liro/envelope/pure`): the pieces a service or a browser worker needs without QoreSeal, QoreSign or any
// PQC library: size classes, the canonical manifest decoder and the anchor hash of an envelope, and the strict codecs.
// Its import graph is checked by a test: nothing under @qorechain, no node: built-ins, no v1 code.
export {
  decodeEnvelopeV2,
  decodeTrailer,
  type EnvelopeV2,
  manifestHashOfEnvelope,
  TRAILER_TYPE,
  type TrailerItem,
} from "./envelope.js";
export { isV2Error, V2_ERROR_CODES, V2Error, type V2ErrorCode } from "./errors.js";
export { LEAF_KIND, type LeafKind, leafHash, linkCommit } from "./leafPure.js";
export {
  BUCKETS,
  decodeManifest,
  FORMAT_VERSION,
  type ManifestV2,
  manifestHashOfBytes,
  validateManifest,
} from "./manifest.js";
export {
  CHUNK_SIZE,
  chunkCount,
  isPaddedSize,
  padme,
  type SizeRole,
  sizePadded,
} from "./padding.js";
