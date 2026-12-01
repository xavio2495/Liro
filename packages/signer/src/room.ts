import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import {
  decodeEnvelope,
  docIdFromLabel,
  encodeEnvelope,
  evmToQorAddress,
  FILE_LIMITS,
  type KeyResolver,
  LIRO,
  manifestHash,
  mldsaKeyFingerprint,
  openDocument,
  qorToEvmAddress,
  sealDocument,
} from "@liro/envelope";
import { BaseError, bytesToHex, ContractFunctionRevertedError, hexToBytes, parseAbi } from "viem";
import { assertQorAddress } from "./chain.js";
import { evmPublicClient } from "./clients.js";
import { type Network, SignerError } from "./config.js";
import { chainFor } from "./evm.js";
import { READ_LIMITS, readBounded } from "./files.js";
import type { Identity } from "./keys.js";
import { evmTransport } from "./policy.js";
import { redactShort } from "./redact.js";

export const APP_ID: string = LIRO.appId;
export const PURPOSE: string = LIRO.purpose;
/** In-memory sealing: refuse files that would not fit comfortably in the 14 GB shared box. */
export const MAX_FILE_BYTES: number = FILE_LIMITS.bodyBytes;

const ROOM_ABI = parseAbi([
  "error UnknownDocument()",
  "function getDocument(bytes32 docId) view returns (address uploader, bytes32 manifestHash, bytes32 bodyHash, string uri, bytes32 memberSetDigest, uint64 epoch)",
  "function hasAccess(bytes32 docId, address who) view returns (bool)",
]);

/** What LiroDataRoom.getDocument returns: the on-chain anchor for a document. */
export interface DocRecord {
  /** 0x address of the account that registered the document. */
  uploader: string;
  manifestHash: Uint8Array;
  bodyHash: Uint8Array;
  uri: string;
  memberSetDigest: Uint8Array;
  epoch: bigint;
}

/** Read side of the contract. `getDocument` returns null only for a document the contract does not know. */
export interface RoomChain {
  getDocument(docId: Uint8Array): Promise<DocRecord | null>;
  hasAccess(docId: Uint8Array, who: string): Promise<boolean>;
}

const hex = (b: Uint8Array) => bytesToHex(b);

export function viemRoomChain(net: Network, contract: string): RoomChain {
  if (!/^0x[0-9a-fA-F]{40}$/.test(contract)) {
    throw new SignerError("INVALID_ARGUMENT", "contract must be a 0x… address");
  }
  const address = contract as `0x${string}`;
  const client = evmPublicClient(net, chainFor(net));
  return {
    async getDocument(docId) {
      try {
        const r = await client.readContract({
          address,
          abi: ROOM_ABI,
          functionName: "getDocument",
          args: [hex(docId) as `0x${string}`],
        });
        const [uploader, mHash, bHash, uri, setDigest, epoch] = r;
        return {
          uploader,
          manifestHash: hexToBytes(mHash),
          bodyHash: hexToBytes(bHash),
          uri,
          memberSetDigest: hexToBytes(setDigest),
          epoch,
        };
      } catch (err) {
        if (err instanceof BaseError) {
          const revert = err.walk((e) => e instanceof ContractFunctionRevertedError);
          if (
            revert instanceof ContractFunctionRevertedError &&
            revert.data?.errorName === "UnknownDocument"
          ) {
            return null;
          }
        }
        // Anything else (RPC down, no contract at that address, ...) is NOT "unknown document".
        throw new SignerError(
          "NETWORK_UNAVAILABLE",
          `getDocument on ${contract} failed: ${redactShort(String(err), 300)}`,
        );
      }
    },
    async hasAccess(docId, who) {
      try {
        return await client.readContract({
          address,
          abi: ROOM_ABI,
          functionName: "hasAccess",
          args: [hex(docId) as `0x${string}`, who as `0x${string}`],
        });
      } catch (err) {
        throw new SignerError(
          "NETWORK_UNAVAILABLE",
          `hasAccess on ${contract} failed: ${redactShort(String(err), 300)}`,
        );
      }
    },
  };
}

/** `0x` + 64 hex is used as given; a label ([a-z0-9._-]{1,64}) is hashed to a docId. Always 32 bytes. */
export function parseDocId(s: string): Uint8Array {
  if (/^0x[0-9a-f]{64}$/.test(s)) return hexToBytes(s as `0x${string}`);
  if (/^0x/i.test(s)) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "a 0x docId must be 64 lowercase hex characters (bytes32)",
    );
  }
  // A label never starts with "-" or ".": "--broadcast" must not be read as a docId.
  try {
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(s)) throw new Error("bad label");
    return docIdFromLabel(s);
  } catch {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "--doc is a 0x bytes32 or a label of [a-z0-9][a-z0-9._-]{0,63}",
    );
  }
}

export function parseEpoch(s: string): bigint {
  if (!/^(0|[1-9]\d{0,19})$/.test(s))
    throw new SignerError("INVALID_ARGUMENT", "--epoch must be a non-negative integer");
  const n = BigInt(s);
  if (n >= 1n << 64n) throw new SignerError("INVALID_ARGUMENT", "--epoch must fit in uint64");
  return n;
}

export function parseMembers(s: string): string[] {
  const list = s.split(",").filter(Boolean);
  if (list.length === 0)
    throw new SignerError("INVALID_ARGUMENT", "--to needs at least one qor1 address");
  for (const a of list) assertQorAddress(a);
  if (new Set(list).size !== list.length)
    throw new SignerError("INVALID_ARGUMENT", "--to has a duplicate address");
  return list;
}

/** Files are only ever created, never overwritten: an existing envelope may be the only copy. */
function writeNew(file: string, data: Uint8Array, mode = 0o644): string {
  try {
    writeFileSync(file, data, { flag: "wx", mode });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") {
      throw new SignerError("EXISTS", `${file} already exists; refusing to overwrite`);
    }
    throw err;
  }
  return file;
}

export interface SealFileArgs {
  id: Identity;
  net: Network;
  file: string;
  docId: Uint8Array;
  members: string[];
  epoch: bigint;
  outDir: string;
  /** Where the body will be stored (the contract needs a non-empty uri). Default: file: + the body file name. */
  uri?: string;
  /** Oldest recipient card accepted, in ms. Default: the envelope's 30 days; the CLI caps it at 365 days. */
  maxCardAgeMs?: number;
  resolver: KeyResolver;
  now?: () => number;
}

export interface SealSummary {
  docId: string;
  manifestHash: string;
  bodyHash: string;
  memberSetDigest: string;
  epoch: string;
  uri: string;
  uploader: string;
  uploaderEvm: string;
  members: string[];
  plaintextBytes: number;
  envelopeFile: string;
  bodyFile: string;
  warnings: string[];
}

/** Seal a file to `members`. Sends no transaction; the printed fields are registerDocument's arguments. */
export async function sealFile(a: SealFileArgs): Promise<SealSummary> {
  const st = statSync(a.file);
  if (!st.isFile()) throw new SignerError("INVALID_ARGUMENT", `${a.file} is not a file`);
  if (st.size > MAX_FILE_BYTES) {
    throw new SignerError(
      "FILE_TOO_LARGE",
      `${a.file} is ${st.size} bytes; the limit is ${MAX_FILE_BYTES}`,
    );
  }
  // The envelope is signed with this account's ML-DSA key; readers verify it against the chain registry.
  const onChain = await a.resolver.resolve(a.id.address);
  if (!onChain?.mldsaPublicKey) {
    throw new SignerError(
      "ORDER_NEEDS_PQC_KEY",
      `${a.id.address} has no ML-DSA key on chain: nobody could verify the envelope`,
    );
  }
  if (!equal(onChain.mldsaPublicKey, a.id.pqc.publicKey)) {
    throw new SignerError(
      "PQC_KEY_MISMATCH",
      "on-chain ML-DSA key is not the one from QORE_MNEMONIC; the envelope would not verify",
    );
  }
  // The uri is signed into the manifest and registered on chain: decide it once, before sealing.
  const stem = `doc-${hex(a.docId).slice(2, 18)}-epoch${a.epoch}`;
  // Content-addressed by default: sealDocument fills {bodyHash} before the manifest is signed.
  const uri = a.uri ?? "liro:body/{bodyHash}";
  const sealed = await sealDocument({
    context: {
      chainId: a.net.chainId,
      appId: APP_ID,
      purpose: PURPOSE,
      docId: a.docId,
      epoch: a.epoch,
    },
    plaintext: new Uint8Array(readBounded(a.file, FILE_LIMITS.bodyBytes, "input")),
    recipients: a.members,
    uploader: { address: a.id.address, secretKey: a.id.pqc.secretKey },
    resolver: a.resolver,
    bodyUri: uri,
    ...(a.maxCardAgeMs !== undefined ? { maxCardAgeMs: a.maxCardAgeMs } : {}),
    ...(a.now ? { now: a.now } : {}),
  });
  const m = sealed.envelope.manifest;
  mkdirSync(a.outDir, { recursive: true });
  const bodyFile = writeNew(join(a.outDir, `${stem}.body`), sealed.bodyCiphertext);
  const envelopeFile = writeNew(
    join(a.outDir, `${stem}.envelope`),
    encodeEnvelope(sealed.envelope),
  );
  const warnings: string[] = [];
  if (!a.members.includes(a.id.address)) {
    warnings.push(
      "the uploader is not in --to: you will not be able to open this document yourself",
    );
  }
  return {
    docId: hex(a.docId),
    manifestHash: hex(manifestHash(m)),
    bodyHash: hex(m.body.hash),
    memberSetDigest: hex(m.memberSetDigest),
    epoch: a.epoch.toString(),
    // The final uri lives in the signed manifest (a placeholder is only resolved by sealDocument).
    uri: m.body.uri,
    uploader: a.id.address,
    uploaderEvm: a.id.evmAddress,
    members: m.members.map((x) => x.address),
    plaintextBytes: st.size,
    envelopeFile,
    bodyFile,
    warnings,
  };
}

export interface OpenFileArgs {
  id: Identity;
  net: Network;
  envelopeFile: string;
  /** Default: the envelope path with `.envelope` replaced by `.body`. */
  bodyFile?: string;
  docId: Uint8Array;
  chain: RoomChain;
  resolver: KeyResolver;
  /** Default: the envelope path with `.envelope` replaced by `.plaintext`. */
  outFile?: string;
  /**
   * The room owner pinned for this contract (address and ML-DSA key fingerprint): the default deployment has one.
   * With it, a document uploaded by anyone else is refused, and so is a registry answer whose ML-DSA key for the owner
   * has another fingerprint (a gateway lying about the key). Without it (a contract of your own) the key is whatever
   * the registry says, and the summary says so.
   */
  ownerPin?: { address: string; keyFingerprint: string };
}

export interface OpenSummary {
  docId: string;
  uploader: string;
  epoch: string;
  members: string[];
  plaintextBytes: number;
  outFile: string;
  /** Does the contract currently list a live grant for this account? (Logging only: it does not gate decryption.) */
  grantLive: boolean | null;
  /** "matched": the uploader is the pinned owner and its ML-DSA key has the pinned fingerprint. "none": no pin for this contract. */
  ownerPin: "matched" | "none";
  warnings: string[];
}

/** A resolver that checks the pinned owner's ML-DSA key fingerprint every time that key is looked up. */
function pinnedResolver(
  inner: KeyResolver,
  pin: { address: string; keyFingerprint: string },
  seen: { checked: boolean; error?: SignerError },
): KeyResolver {
  return {
    async resolve(address) {
      const entry = await inner.resolve(address);
      if (address === pin.address && entry?.mldsaPublicKey) {
        const got = mldsaKeyFingerprint(entry.mldsaPublicKey);
        if (got.toLowerCase() !== pin.keyFingerprint.toLowerCase()) {
          // openDocument reports any resolver failure as RESOLVER_FAILED: keep the real reason to rethrow it
          seen.error = new SignerError(
            "OWNER_KEY_MISMATCH",
            `the registry returned an ML-DSA key with fingerprint ${got} for the owner ${address}, not the pinned ${pin.keyFingerprint}: a lying gateway, or the owner rotated the key (then the pin must be updated)`,
          );
          throw seen.error;
        }
        seen.checked = true;
      }
      return entry;
    },
  };
}

/** Open a document using the contract's record as the source of uploader, anchor and epoch. Sends no transaction. */
export async function openFile(a: OpenFileArgs): Promise<OpenSummary> {
  const outFile = resolve(a.outFile ?? a.envelopeFile.replace(/\.envelope$/, ".plaintext"));
  const bodyFile = a.bodyFile ?? a.envelopeFile.replace(/\.envelope$/, ".body");
  if (bodyFile === a.envelopeFile) {
    throw new SignerError("INVALID_ARGUMENT", "cannot infer the body file; pass --body");
  }
  if (outFile === resolve(a.envelopeFile) || outFile === resolve(bodyFile)) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "refusing to write the plaintext over the envelope or body file",
    );
  }
  if (existsSync(outFile))
    throw new SignerError("EXISTS", `${outFile} already exists; refusing to overwrite`);
  const record = await a.chain.getDocument(a.docId);
  if (!record) {
    throw new SignerError(
      "DOC_NOT_REGISTERED",
      "the contract has no record for this docId: no uploader or anchor to check against",
    );
  }
  const envBytes = new Uint8Array(readBounded(a.envelopeFile, READ_LIMITS.envelope, "envelope"));
  const envelope = decodeEnvelope(envBytes);
  const bodyCiphertext = new Uint8Array(readBounded(bodyFile, READ_LIMITS.body, "body"));
  // Everything below that decides trust comes from the contract record, never from the envelope.
  const expectedUploader = evmToQorAddress(record.uploader);
  if (a.ownerPin && expectedUploader !== a.ownerPin.address) {
    throw new SignerError(
      "OWNER_KEY_MISMATCH",
      `the contract says ${expectedUploader} uploaded this document, not the pinned owner ${a.ownerPin.address}`,
    );
  }
  const pinSeen: { checked: boolean; error?: SignerError } = { checked: false };
  const resolver = a.ownerPin ? pinnedResolver(a.resolver, a.ownerPin, pinSeen) : a.resolver;
  const opened = await (async () => {
    try {
      return await openDocument({
        envelope,
        bodyCiphertext,
        expected: {
          chainId: a.net.chainId,
          appId: APP_ID,
          purpose: PURPOSE,
          expectedUploader,
          currentEpoch: record.epoch,
          expectedManifestHash: record.manifestHash,
          expectedMemberSetDigest: record.memberSetDigest,
          docId: a.docId,
        },
        me: { address: a.id.address, keys: a.id.seal },
        resolver,
      });
    } catch (err) {
      throw pinSeen.error ?? err;
    }
  })();
  const m = envelope.manifest;
  const warnings: string[] = [];
  if (!equal(m.body.hash, record.bodyHash)) {
    throw new SignerError(
      "BODY_NOT_ANCHORED",
      "the signed body hash differs from the contract's bodyHash",
    );
  }
  // Informational only: the document is already decrypted and verified, so a failed read here is
  // a warning, not a reason to throw the plaintext away.
  let grantLive: boolean | null = null;
  try {
    grantLive = await a.chain.hasAccess(a.docId, qorToEvmAddress(a.id.address));
    if (!grantLive) {
      warnings.push(
        "the contract lists no live grant for this account (decryption does not depend on it, the audit log does)",
      );
    }
  } catch (err) {
    warnings.push(
      `could not read this account's grant status from the contract: ${redactShort(String(err), 200)}`,
    );
  }
  mkdirSync(dirname(outFile), { recursive: true });
  writeNew(outFile, opened.plaintext, 0o600);
  return {
    docId: hex(a.docId),
    uploader: expectedUploader,
    epoch: record.epoch.toString(),
    members: opened.members,
    plaintextBytes: opened.plaintext.length,
    outFile,
    grantLive,
    ownerPin: a.ownerPin && pinSeen.checked ? "matched" : "none",
    warnings,
  };
}

function equal(a: Uint8Array | undefined, b: Uint8Array | undefined): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= (a[i] as number) ^ (b[i] as number);
  return d === 0;
}
