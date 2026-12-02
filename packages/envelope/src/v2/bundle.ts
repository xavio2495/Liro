// The body plaintext, LIRO-BUNDLE/1 (SPEC-ENVELOPE-V2 §6): u32 headerLen ‖ header ‖ file bytes… ‖ zero padding to Padmé.
// Filenames, title and message exist only here, inside the ciphertext. Names are validated and refused, never sanitised.
import { sha3_256 } from "@noble/hashes/sha3.js";
import { domain } from "../domains.js";
import { R, W } from "./codec.js";
import { concat, equalCt, u32 } from "./crypto.js";
import { V2Error } from "./errors.js";
import { padme } from "./padding.js";

export interface BundleFile {
  name: string;
  mime: string;
  mtime: bigint;
  data: Uint8Array;
}
export interface BundleInput {
  title: string;
  message: string;
  files: BundleFile[];
}
export interface BundleFileInfo {
  name: string;
  mime: string;
  size: bigint;
  mtime: bigint;
  offset: bigint;
  sha3: Uint8Array;
}
export interface BundleHeader {
  title: string;
  message: string;
  files: BundleFileInfo[];
}

export const MAX_FILES = 10_000;

/** A name is NFC, 1 to 255 bytes, with no separator, NUL or control character, and not "." or "..". */
export function checkFileName(name: string): void {
  const bytes = new TextEncoder().encode(name).length;
  if (name !== name.normalize("NFC")) throw new V2Error("MALFORMED", "a file name is not in NFC");
  if (bytes < 1 || bytes > 255) throw new V2Error("MALFORMED", "a file name has the wrong length");
  if (/[\\/\0]/.test(name) || /[\x00-\x1f\x7f]/.test(name) || name === "." || name === "..") {
    throw new V2Error("MALFORMED", "a file name is not allowed");
  }
}

export function encodeHeader(h: BundleHeader): Uint8Array {
  const w = new W().str(domain("TAG_BUNDLE")).str(h.title).str(h.message).u32(h.files.length);
  for (const f of h.files)
    w.str(f.name).str(f.mime).u64(f.size).u64(f.mtime).u64(f.offset).fixed(f.sha3, 32, "sha3");
  return w.done();
}

/** Builds the padded plaintext and returns it with its header. */
export function encodeBundle(input: BundleInput): {
  plaintext: Uint8Array;
  header: BundleHeader;
  unpaddedLength: number;
} {
  if (input.files.length < 1 || input.files.length > MAX_FILES)
    throw new V2Error("MALFORMED", "a bundle has 1 to 10,000 files");
  const seen = new Set<string>();
  let offset = 0n;
  const infos: BundleFileInfo[] = input.files.map((f) => {
    checkFileName(f.name);
    if (seen.has(f.name)) throw new V2Error("MALFORMED", "two files have the same name");
    seen.add(f.name);
    const info = {
      name: f.name,
      mime: f.mime,
      size: BigInt(f.data.length),
      mtime: f.mtime,
      offset,
      sha3: sha3_256(f.data),
    };
    offset += info.size;
    return info;
  });
  const header: BundleHeader = { title: input.title, message: input.message, files: infos };
  const hb = encodeHeader(header);
  const unpadded = concat(u32(hb.length), hb, ...input.files.map((f) => f.data));
  const target = padme(unpadded.length);
  const plaintext = new Uint8Array(target);
  plaintext.set(unpadded);
  return { plaintext, header, unpaddedLength: unpadded.length };
}

/**
 * Parses `u32 headerLen ‖ header` at the start of `bytes`: the same checks as `decodeBundle` makes on its header (names,
 * contiguous offsets). `total` is the size of the whole bundle's file data announced by the header.
 */
export function decodeBundlePrefix(bytes: Uint8Array): {
  header: BundleHeader;
  prefixLength: number;
  total: bigint;
} {
  const r = new R(bytes);
  const hl = r.u32();
  if (hl > bytes.length)
    throw new V2Error("MALFORMED", "the bundle header is longer than the bundle");
  const hr = new R(bytes.subarray(4, 4 + hl));
  r.skip(hl);
  if (hr.str(64) !== domain("TAG_BUNDLE")) throw new V2Error("MALFORMED", "not a bundle");
  const title = hr.str(4096);
  const message = hr.str(64 * 1024);
  const n = hr.count(MAX_FILES, "files");
  const infos: BundleFileInfo[] = [];
  let expected = 0n;
  const seen = new Set<string>();
  for (let i = 0; i < n; i++) {
    const info: BundleFileInfo = {
      name: hr.str(1024),
      mime: hr.str(256),
      size: hr.u64(),
      mtime: hr.u64(),
      offset: hr.u64(),
      sha3: hr.fixed(32),
    };
    checkFileName(info.name);
    if (seen.has(info.name)) throw new V2Error("MALFORMED", "two files have the same name");
    seen.add(info.name);
    if (info.offset !== expected)
      throw new V2Error("MALFORMED", "files must be contiguous, in listed order");
    expected += info.size;
    infos.push(info);
  }
  hr.end();
  return { header: { title, message, files: infos }, prefixLength: 4 + hl, total: expected };
}

/** Parses a padded bundle: header checks, contiguous files, per-file SHA3-256, and padding that is all zero. */
export function decodeBundle(plaintext: Uint8Array): {
  header: BundleHeader;
  files: Array<{ info: BundleFileInfo; data: Uint8Array }>;
} {
  const { header, prefixLength: dataStart, total: expected } = decodeBundlePrefix(plaintext);
  const infos = header.files;
  if (BigInt(dataStart) + expected > BigInt(plaintext.length))
    throw new V2Error("MALFORMED", "the files are longer than the bundle");
  const files = infos.map((info) => {
    const start = dataStart + Number(info.offset);
    const data = plaintext.subarray(start, start + Number(info.size));
    if (!equalCt(sha3_256(data), info.sha3))
      throw new V2Error("CHUNK_AUTH_FAILED", "a file does not match its recorded hash");
    return { info, data };
  });
  const used = dataStart + Number(expected);
  if (padme(used) !== plaintext.length)
    throw new V2Error("MALFORMED", "the bundle is not padded to its size class");
  if (!plaintext.subarray(used).every((b) => b === 0))
    throw new V2Error("PADDING_NOT_ZERO", "the padding is not all zero");
  return { header, files };
}

/**
 * The header and sizes of a bundle whose files are not in memory: the caller has hashed each file (SHA3-256) in a first
 * pass and now only needs the framing. `prefix` is `u32 headerLen ‖ header`; the plaintext is `prefix ‖ file bytes… ‖ zeros`
 * up to `paddedLength`. Names are validated exactly as in `encodeBundle`.
 */
export function planBundle(input: {
  title: string;
  message: string;
  files: Array<{ name: string; mime: string; mtime: bigint; size: bigint; sha3: Uint8Array }>;
}): { prefix: Uint8Array; unpaddedLength: number; paddedLength: number; header: BundleHeader } {
  if (input.files.length < 1 || input.files.length > MAX_FILES)
    throw new V2Error("MALFORMED", "a bundle has 1 to 10,000 files");
  const seen = new Set<string>();
  let offset = 0n;
  const infos: BundleFileInfo[] = input.files.map((f) => {
    checkFileName(f.name);
    if (seen.has(f.name)) throw new V2Error("MALFORMED", "two files have the same name");
    seen.add(f.name);
    const info: BundleFileInfo = {
      name: f.name,
      mime: f.mime,
      size: f.size,
      mtime: f.mtime,
      offset,
      sha3: f.sha3,
    };
    offset += f.size;
    return info;
  });
  const header: BundleHeader = { title: input.title, message: input.message, files: infos };
  const hb = encodeHeader(header);
  const prefix = concat(u32(hb.length), hb);
  const unpadded = BigInt(prefix.length) + offset;
  if (unpadded > BigInt(Number.MAX_SAFE_INTEGER))
    throw new V2Error("TOO_LARGE", "the bundle is too large");
  const unpaddedLength = Number(unpadded);
  return { prefix, unpaddedLength, paddedLength: padme(unpaddedLength), header };
}

/** SHA3-256 of a file read as a stream, for the first pass of a streaming seal. */
export async function sha3OfStream(stream: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const h = sha3_256.create();
  for await (const chunk of stream) h.update(chunk);
  return h.digest();
}
