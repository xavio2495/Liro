// The public face of the v2 format. `openStream` and `sealStream` are deliberately not exported: a body is opened only
// through `openBody`, which checks the key commitment first, or through the `…WithKeys` functions, whose callers hold a key
// schedule from the local signer (which checked the commitment against the DEK it kept): they are for that holder only.
export {
  type KeySchedule,
  type OpenBodyInput,
  openBody,
  openBodyWithKeys,
  openByteRangeWithKeys,
  openLeadingChunksWithKeys,
  type SealBodyInput,
  type SealedBody,
  sealBody,
} from "./body.js";
export { type BodyDigest, digestBody } from "./chunkDigest.js";
export { chunkLeaf, indexHash, merklePath, merkleRoot, verifyPath } from "./chunkTree.js";
export { R, W } from "./codec.js";
export { equalCt, fromHex, keccak256, kmac, toHex, wipe } from "./crypto.js";
export {
  type BodySink,
  chunksOfFile,
  type FileList,
  type LinkSpec,
  type OpenedDocument,
  type OpenedThumbs,
  openBodyStreamingWithKeys,
  openDocumentAsMember,
  openDocumentAsMemberStreaming,
  openDocumentViaLink,
  openDocumentViaLinkStreaming,
  openFileIndexAsMember,
  openFileIndexViaLink,
  openFileListWithKeys,
  openFileViaLink,
  openFileWithKeys,
  openThumbnailsViaLink,
  openThumbnailsWithKeys,
  type PageKeys,
  type Recipient,
  type RoomContext,
  type SealDocumentStreamingInput,
  type SealedDocumentV2,
  type StreamBundle,
  type StreamFile,
  sealDocumentV2,
  sealDocumentV2Streaming,
  type UnwrapInput,
  type UnwrappedForPage,
  unwrapForPage,
  wipePageKeys,
} from "./document.js";
export {
  decodeEntryPlaintext,
  dummyEntry,
  ENTRY_LEN,
  ENTRY_PLAINTEXT_LEN,
  type EntryPlaintext,
  encodeEntryPlaintext,
  entryTag,
  findMyEntry,
  memberKeyHash,
  openEntry,
  randomTag,
  sealEntry,
  validateEntry,
  wrapPurpose,
  wrapTranscript,
} from "./entries.js";
export {
  decodeEnvelopeV2,
  decodeTrailer,
  type EnvelopeV2,
  encodeEnvelopeV2,
  encodeTrailer,
  manifestHashOfEnvelope,
  TRAILER_TYPE,
  type TrailerItem,
} from "./envelope.js";
export { type DecodedEnvelope, decodeAnyEnvelope } from "./envelopeAny.js";
export { isV2Error, V2_ERROR_CODES, V2Error, type V2ErrorCode } from "./errors.js";
export {
  decodeHandover,
  encodeHandover,
  type Handover,
  isOwnerAt,
  ownerAt,
  ownershipTimeline,
  signHandover,
  verifyHandoverSignature,
} from "./handover.js";
export { hashPure } from "./hash.js";
export { bodyCtx, docIdEpoch0 } from "./ids.js";
export {
  type CardChainFacts,
  type CardJudgement,
  type CardV2,
  cardV2Hash,
  decodeCardV2,
  encodeCardV2,
  judgeCardV2,
  parseCardText,
  signCardV2,
  validateCardV2,
  verifyCardV2Signature,
} from "./keys/card.js";
export {
  CAPS,
  type DeviceCard,
  type DeviceList,
  decodeDeviceCard,
  decodeDeviceList,
  deviceCardHash,
  deviceCardValidAt,
  deviceListCovers,
  encodeDeviceCard,
  encodeDeviceList,
  signDeviceCard,
  signDeviceList,
  validDisplayName,
  verifyDeviceCardSignature,
  verifyDeviceListSignature,
} from "./keys/device.js";
export {
  decodeRotationCert,
  encodeRotationCert,
  judgeKeyPeriod,
  type KeyJudgement,
  type KeyPeriod,
  keyPeriods,
  REASON as ROTATION_REASON,
  type RotationCert,
  rotationCertHash,
  signRotationCert,
  verifyRotationCert,
} from "./keys/rotation.js";
export {
  ARGON2_BOUNDS,
  deriveLinkSecret,
  LINK_MODE,
  linkFetchToken,
  PHONE_MAX_KIB,
  passwordBytes,
  unwrapLink,
  wrapLink,
} from "./links.js";
export {
  decodeHint,
  decodePack,
  encodeHint,
  encodePack,
  type Pack,
  type PackSource,
  type ProfileHint,
  readPackStreaming,
  SECTION,
} from "./liropack.js";
export {
  BUCKETS,
  decodeManifest,
  encodeManifest,
  FORMAT_VERSION,
  type ManifestV2,
  manifestHashOf,
  manifestHashOfBytes,
  validateManifest,
} from "./manifest.js";
export { signManifest, verifyManifestSignature } from "./manifestSign.js";
export {
  dummyCommit,
  LEAF_KIND,
  leafHash,
  linkCommit,
  memberCommit,
  memberPath,
  memberRoot,
  memberRootCommitment,
  padLeaves,
  verifyMemberPath,
} from "./members.js";
export {
  CHUNK_SIZE,
  chunkCount,
  isPaddedSize,
  padme,
  type SizeRole,
  sizePadded,
} from "./padding.js";
export {
  decodeRoster,
  encodeRoster,
  openRoster,
  openRosterWithKeys,
  type RosterRecord,
  rosterRoot,
  sealRoster,
} from "./roster.js";
export { rosterKeyCommit } from "./schedule.js";
export {
  decodeThumb,
  encodeThumb,
  isThumbSize,
  openThumb,
  openThumbWithKeys,
  sealThumb,
  THUMB_CLASSES,
  THUMB_FORMAT,
  THUMB_MAX_SIDE,
  type Thumb,
  type ThumbFormat,
  validateThumb,
} from "./thumbs.js";
export {
  type AnchorAtV2,
  type ChainReaderV2,
  type CheckV2,
  type DocRecordV2,
  REQUIRED_CHECKS,
  ROOM_FLAGS,
  type RoleIntervalV2,
  type SignerKeysV2,
  type VerifyInputV2,
  type VerifyReportV2,
  verifyV2,
} from "./verify.js";
