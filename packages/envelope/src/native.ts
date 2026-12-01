// Fast paths for the two bulk primitives, with byte-identical results on every path:
//   SHAKE256-32: Node's native OpenSSL (about 10x faster) -> @qorechain/pqc (pure JS) in the browser;
//   AES-256-GCM: Node's native cipher -> WebCrypto (about 11x faster than the JS one) -> @noble/ciphers.
// Node's built-in module is reached through process.getBuiltinModule, not an import, so bundlers never see it.
// The three GCM paths and both SHAKE paths are compared against each other and against published vectors in tests.
import { gcm } from "@noble/ciphers/aes.js";
import { shake256 as nobleShake256 } from "@qorechain/pqc";

type NodeCrypto = typeof import("node:crypto");
// The library target has no DOM types; this is the shape WebCrypto accepts.
type BufferSource = ArrayBufferView | ArrayBuffer;

const nodeCrypto: NodeCrypto | undefined = (
  globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }
).process?.getBuiltinModule?.("node:crypto") as NodeCrypto | undefined;

const TAG_LENGTH = 16;

/** Which implementation runs here (for diagnostics and tests). */
export const NATIVE = {
  node: nodeCrypto !== undefined,
  webcrypto: globalThis.crypto?.subtle !== undefined,
} as const;

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// --- SHAKE256, 32-byte output ---------------------------------------------------------------------------------

export const shake256Noble = (data: Uint8Array): Uint8Array => nobleShake256(data, 32);

export function shake256Node(data: Uint8Array): Uint8Array {
  if (!nodeCrypto) throw new Error("node:crypto is not available here");
  return new Uint8Array(
    nodeCrypto.createHash("shake256", { outputLength: 32 }).update(data).digest(),
  );
}

export function shake256_32(data: Uint8Array): Uint8Array {
  return nodeCrypto ? shake256Node(data) : shake256Noble(data);
}

// --- AES-256-GCM, 12-byte nonce, 16-byte tag appended (ciphertext || tag) ---------------------------------------

export const gcmNoble = {
  encrypt: async (key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array) =>
    gcm(key, nonce, aad).encrypt(pt),
  decrypt: async (key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array) =>
    gcm(key, nonce, aad).decrypt(ct),
};

export const gcmWebCrypto = {
  async encrypt(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array) {
    const k = await crypto.subtle.importKey("raw", key as BufferSource, "AES-GCM", false, [
      "encrypt",
    ]);
    const out = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce as BufferSource,
        additionalData: aad as BufferSource,
        tagLength: 128,
      },
      k,
      pt as BufferSource,
    );
    return new Uint8Array(out);
  },
  async decrypt(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array) {
    const k = await crypto.subtle.importKey("raw", key as BufferSource, "AES-GCM", false, [
      "decrypt",
    ]);
    const out = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce as BufferSource,
        additionalData: aad as BufferSource,
        tagLength: 128,
      },
      k,
      ct as BufferSource,
    );
    return new Uint8Array(out);
  },
};

export const gcmNode = {
  async encrypt(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array) {
    if (!nodeCrypto) throw new Error("node:crypto is not available here");
    const c = nodeCrypto.createCipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LENGTH });
    c.setAAD(aad);
    const body = c.update(pt);
    const rest = c.final();
    return concat(body, rest, c.getAuthTag());
  },
  async decrypt(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array) {
    if (!nodeCrypto) throw new Error("node:crypto is not available here");
    if (ct.length < TAG_LENGTH) throw new Error("ciphertext shorter than the GCM tag");
    const d = nodeCrypto.createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LENGTH });
    d.setAAD(aad);
    d.setAuthTag(ct.subarray(ct.length - TAG_LENGTH));
    const body = d.update(ct.subarray(0, ct.length - TAG_LENGTH));
    const rest = d.final(); // throws if the tag does not verify
    return concat(body, rest);
  },
};

const gcmBest = nodeCrypto ? gcmNode : globalThis.crypto?.subtle ? gcmWebCrypto : gcmNoble;

export const gcmEncrypt = (key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array) =>
  gcmBest.encrypt(key, nonce, aad, pt);
/** Throws if the tag does not verify. */
export const gcmDecrypt = (key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array) =>
  gcmBest.decrypt(key, nonce, aad, ct);
