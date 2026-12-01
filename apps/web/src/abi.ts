import { parseAbi } from "viem";

/** The read surface of LiroDataRoom: its four events and the two views the explorer needs. */
export const ROOM_ABI = parseAbi([
  "event DocumentRegistered(bytes32 indexed docId, address indexed uploader, bytes32 manifestHash, bytes32 bodyHash, string uri, bytes32 memberSetDigest, uint64 epoch)",
  "event GrantIssued(bytes32 indexed docId, address indexed recipient, bytes32 bodyHash, string uri, uint64 epoch, uint64 expiry)",
  "event Accessed(bytes32 indexed docId, address indexed recipient, bytes32 bodyHash, uint64 epoch)",
  "event Revoked(bytes32 indexed docId, address indexed recipient, uint64 epoch)",
  "error UnknownDocument()",
  "function getDocument(bytes32 docId) view returns (address uploader, bytes32 manifestHash, bytes32 bodyHash, string uri, bytes32 memberSetDigest, uint64 epoch)",
  "function hasAccess(bytes32 docId, address who) view returns (bool)",
]);
