import { mldsa87 } from "@qorechain/pqc";
import { open as qoreOpen } from "@qorechain/qoreseal";
import { describe, expect, test } from "vitest";
import {
  bodyHash,
  type Envelope,
  encodeEnvelope,
  evmToQorAddress,
  isCanonicalQorAddress,
  isLiroError,
  type LiroErrorCode,
  manifestHash,
  openDocument,
  qorToEvmAddress,
  sealDocument,
} from "../src/index.js";
import {
  contextHash,
  keyCommitment,
  ML_DSA_87_SECRET_KEY_LENGTH,
  manifestSignBytes,
  wrapPurpose,
  wrapTranscript,
} from "../src/internals.js";
import {
  baseParams,
  entropy,
  flip,
  NOW,
  openArgs,
  type Persona,
  persona,
  registry,
  sealTo,
  sealWith,
} from "./fixtures.js";

const alice = persona("alice", 0); // uploader
const bob = persona("bob", 1);
const carol = persona("carol", 2); // not a member
const all = [alice, bob, carol];

async function expectCode(p: Promise<unknown>, code: LiroErrorCode): Promise<void> {
  try {
    await p;
  } catch (e) {
    expect(isLiroError(e), String(e)).toBe(true);
    expect((e as { code: string }).code).toBe(code);
    return;
  }
  expect.unreachable(`expected ${code}, but it succeeded`);
}

/** Re-sign a (possibly altered) manifest as `signer`. */
function resign(env: Envelope, signer: Persona): Envelope {
  return {
    manifest: env.manifest,
    signature: mldsa87.sign(signer.pq.secretKey, manifestSignBytes(env.manifest)),
  };
}

describe("round trip", () => {
  test("every member opens, plaintext matches", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    for (const me of [alice, bob]) {
      const out = await openDocument(openArgs(sealed, me, alice, all));
      expect(new TextDecoder().decode(out.plaintext)).toBe("Q3 term sheet: confidential");
      expect(out.members).toHaveLength(2);
    }
  });

  test("empty plaintext round-trips", async () => {
    const sealed = await sealTo(alice, [alice], { plaintext: new Uint8Array(0) });
    const out = await openDocument(openArgs(sealed, alice, alice, all));
    expect(out.plaintext).toHaveLength(0);
  });

  test("same test entropy gives byte-identical envelopes; fresh randomness does not", async () => {
    const a = await sealTo(alice, [alice, bob]);
    const b = await sealTo(alice, [alice, bob]);
    expect(encodeEnvelope(a.envelope)).toEqual(encodeEnvelope(b.envelope));
    expect(a.bodyCiphertext).toEqual(b.bodyCiphertext);
    const c = await sealTo(alice, [alice, bob], { testEntropy: entropy(2, 9) });
    expect(encodeEnvelope(c.envelope)).not.toEqual(encodeEnvelope(a.envelope));
    const r1 = await sealTo(alice, [alice, bob], { testEntropy: undefined });
    const r2 = await sealTo(alice, [alice, bob], { testEntropy: undefined });
    expect(r1.bodyCiphertext).not.toEqual(r2.bodyCiphertext);
    await openDocument(openArgs(r1, bob, alice, all));
  });

  test("recipient input order does not matter", async () => {
    const a = await sealTo(alice, [alice, bob]);
    const b = await sealTo(alice, [bob, alice]);
    expect(encodeEnvelope(a.envelope)).toEqual(encodeEnvelope(b.envelope));
  });

  test("pinned ML-DSA-87 secret key length matches the library", () => {
    expect(mldsa87.keygen(new Uint8Array(32)).secretKey.length).toBe(ML_DSA_87_SECRET_KEY_LENGTH);
  });
});

describe("context binding: wrong context fails explicitly, before any decryption", () => {
  test.each([
    ["chainId", { chainId: "qorechain-vladi" }],
    ["appId", { appId: "other-app" }],
    ["purpose", { purpose: "dataroom/other" }],
  ])("wrong %s -> CONTEXT_MISMATCH", async (_f, patch) => {
    const sealed = await sealTo(alice, [alice, bob]);
    const args = openArgs(sealed, bob, alice, all);
    args.expected = { ...args.expected, ...patch };
    await expectCode(openDocument(args), "CONTEXT_MISMATCH");
  });

  test("wrong docId -> CONTEXT_MISMATCH", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const args = openArgs(sealed, bob, alice, all);
    args.expected = { ...args.expected, docId: new Uint8Array(32).fill(1) } as typeof args.expected;
    await expectCode(openDocument(args), "CONTEXT_MISMATCH");
  });

  test("stale epoch -> EPOCH_STALE, future epoch -> EPOCH_MISMATCH", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const stale = openArgs(sealed, bob, alice, all);
    stale.expected = { ...stale.expected, currentEpoch: 2n };
    await expectCode(openDocument(stale), "EPOCH_STALE");
    const future = openArgs(sealed, bob, alice, all);
    future.expected = { ...future.expected, currentEpoch: 0n };
    await expectCode(openDocument(future), "EPOCH_MISMATCH");
  });

  test("the wrap KDF itself is context-bound (QoreSeal cannot open an entry under another transcript)", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const m = sealed.envelope.manifest;
    const mine = m.members.find((x) => x.address === bob.address);
    if (!mine) throw new Error("fixture");
    const good = wrapTranscript(
      contextHash(m, m.uploader, m.memberSetDigest),
      bob.address,
      mine.keyHash,
    );
    const dek = qoreOpen({
      chainId: m.chainId,
      purpose: wrapPurpose(good),
      envelope: mine.entry,
      keys: bob.seal,
      aad: good,
    });
    expect(dek).toHaveLength(32);
    const otherSet = wrapTranscript(
      contextHash(m, m.uploader, new Uint8Array(32)),
      bob.address,
      mine.keyHash,
    );
    expect(() =>
      qoreOpen({
        chainId: m.chainId,
        purpose: wrapPurpose(otherSet),
        envelope: mine.entry,
        keys: bob.seal,
        aad: otherSet,
      }),
    ).toThrow();
  });
});

describe("authenticity and tampering", () => {
  test("flipped bit anywhere in the manifest -> BAD_SIGNATURE", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const tampered = structuredClone(sealed.envelope);
    flip((tampered.manifest.members[1] as { entry: Uint8Array }).entry, 100);
    await expectCode(
      openDocument({ ...openArgs(sealed, bob, alice, all), envelope: tampered }),
      "BAD_SIGNATURE",
    );
    const t2 = structuredClone(sealed.envelope);
    t2.manifest.body.uri = "ipfs://evil";
    await expectCode(
      openDocument({ ...openArgs(sealed, bob, alice, all), envelope: t2 }),
      "BAD_SIGNATURE",
    );
  });

  test("swapped recipient set (member added) -> BAD_SIGNATURE; caller-expected set differs -> SET_MISMATCH", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const withCarol = await sealTo(alice, [alice, bob, carol]);
    // Bob splices Carol's member list into Alice's signed manifest
    const spliced = structuredClone(sealed.envelope);
    spliced.manifest.members = withCarol.envelope.manifest.members;
    spliced.manifest.memberSetDigest = withCarol.envelope.manifest.memberSetDigest;
    await expectCode(
      openDocument({ ...openArgs(sealed, bob, alice, all), envelope: spliced }),
      "BAD_SIGNATURE",
    );
    // a perfectly valid envelope for a DIFFERENT set than the room says
    const args = openArgs(withCarol, bob, alice, all);
    args.expected = {
      ...args.expected,
      members: [alice.address, bob.address],
    } as typeof args.expected;
    await expectCode(openDocument(args), "SET_MISMATCH");
  });

  test("co-recipient forgery: Bob signs a manifest naming himself -> UPLOADER_MISMATCH", async () => {
    const forged = await sealTo(bob, [alice, bob], {
      plaintext: new TextEncoder().encode("wire the money to Bob"),
    });
    await expectCode(openDocument(openArgs(forged, alice, alice, all)), "UPLOADER_MISMATCH");
  });

  test("co-recipient forgery: Bob signs a manifest naming Alice -> BAD_SIGNATURE", async () => {
    const forged = await sealTo(bob, [alice, bob]);
    const claimsAlice = structuredClone(forged.envelope);
    claimsAlice.manifest.uploader = alice.address;
    const env = resign(claimsAlice, bob);
    await expectCode(
      openDocument({ ...openArgs(forged, alice, alice, all), envelope: env }),
      "BAD_SIGNATURE",
    );
  });

  test("co-recipient forgery: Bob swaps the body for one he encrypted under the DEK -> BODY_HASH_MISMATCH", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const other = await sealTo(alice, [alice, bob], {
      plaintext: new TextEncoder().encode("forged"),
      testEntropy: entropy(2, 5),
    });
    await expectCode(
      openDocument({
        ...openArgs(sealed, alice, alice, all),
        bodyCiphertext: other.bodyCiphertext,
      }),
      "BODY_HASH_MISMATCH",
    );
    const flipped = sealed.bodyCiphertext.slice();
    flip(flipped, 0);
    await expectCode(
      openDocument({ ...openArgs(sealed, alice, alice, all), bodyCiphertext: flipped }),
      "BODY_HASH_MISMATCH",
    );
  });

  test("manifest not matching the on-chain anchor -> MANIFEST_NOT_ANCHORED", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const other = await sealTo(alice, [alice, bob], { testEntropy: entropy(2, 3) });
    const args = openArgs(sealed, bob, alice, all);
    args.expected = {
      ...args.expected,
      expectedManifestHash: manifestHash(other.envelope.manifest),
    } as typeof args.expected;
    await expectCode(openDocument(args), "MANIFEST_NOT_ANCHORED");
    args.expected = {
      ...args.expected,
      expectedManifestHash: manifestHash(sealed.envelope.manifest),
    } as typeof args.expected;
    await openDocument(args);
  });

  test("uploader with no registered key -> UPLOADER_UNRESOLVED", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const args = openArgs(sealed, bob, alice, all);
    await expectCode(openDocument({ ...args, resolver: registry(bob) }), "UPLOADER_UNRESOLVED");
  });

  test("signed tamper that the uploader's key vouches for still fails integrity: entry corrupted -> ENTRY_UNWRAP_FAILED", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const env = structuredClone(sealed.envelope);
    const bobEntry = env.manifest.members.find((x) => x.address === bob.address);
    if (!bobEntry) throw new Error("fixture");
    flip(bobEntry.entry, bobEntry.entry.length - 5); // inside the wrapped DEK / GCM tag of the entry
    await expectCode(
      openDocument(openArgs(sealed, bob, alice, all, { envelope: resign(env, alice) })),
      "ENTRY_UNWRAP_FAILED",
    );
  });

  test("uploader signs a wrong key commitment (equivocation) -> COMMITMENT_FAILED", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const env = structuredClone(sealed.envelope);
    env.manifest.keyCommitment = keyCommitment(new Uint8Array(32).fill(7));
    await expectCode(
      openDocument(openArgs(sealed, bob, alice, all, { envelope: resign(env, alice) })),
      "COMMITMENT_FAILED",
    );
  });
});

describe("recipients and keys", () => {
  test("non-member -> NOT_A_RECIPIENT", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    await expectCode(openDocument(openArgs(sealed, carol, alice, all)), "NOT_A_RECIPIENT");
  });

  test("Carol claims Bob's address with her own keys -> KEY_MISMATCH", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const args = openArgs(sealed, bob, alice, all);
    args.me = { address: bob.address, keys: carol.seal };
    await expectCode(openDocument(args), "KEY_MISMATCH");
  });

  test("keys without a seed, or with a mismatched decapsulation key -> KEY_MISMATCH", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const noSeed = openArgs(sealed, bob, alice, all);
    noSeed.me = { address: bob.address, keys: { ...bob.seal, seed: new Uint8Array(0) } };
    await expectCode(openDocument(noSeed), "KEY_MISMATCH");
    const swappedDk = openArgs(sealed, bob, alice, all);
    swappedDk.me = {
      address: bob.address,
      keys: { ...bob.seal, mlkemSecretKey: carol.seal.mlkemSecretKey },
    };
    await expectCode(openDocument(swappedDk), "KEY_MISMATCH");
  });

  test("recipient without a card -> RECIPIENT_UNVERIFIED (no ML-KEM-only fallback)", async () => {
    const noCard = { ...bob, omitCard: true };
    await expectCode(
      sealTo(alice, [alice, bob], { resolver: registry(alice, noCard) }),
      "RECIPIENT_UNVERIFIED",
    );
  });

  test("card signed for a different ML-KEM key -> RECIPIENT_UNVERIFIED", async () => {
    const swapped = { ...bob, card: carol.card };
    await expectCode(
      sealTo(alice, [alice, bob], { resolver: registry(alice, swapped) }),
      "RECIPIENT_UNVERIFIED",
    );
  });

  test("unregistered recipient -> RECIPIENT_UNRESOLVED", async () => {
    await expectCode(
      sealTo(alice, [alice, bob], { resolver: registry(alice) }),
      "RECIPIENT_UNRESOLVED",
    );
  });

  test("card older than the max age -> CARD_TOO_OLD; within a looser limit it passes", async () => {
    const old = persona("bob", 1, new Date(Date.UTC(2026, 9, 1)));
    await expectCode(
      sealTo(alice, [alice, old], { resolver: registry(alice, old) }),
      "CARD_TOO_OLD",
    );
    await sealTo(alice, [alice, old], {
      resolver: registry(alice, old),
      maxCardAgeMs: 90 * 86_400_000,
    });
  });

  test("duplicate recipients and bad arguments -> INVALID_ARGUMENT", async () => {
    await expectCode(
      sealWith({
        ...baseParams(alice, [alice, bob]),
        recipients: [alice.address, alice.address],
        testEntropy: undefined,
      }),
      "INVALID_ARGUMENT",
    );
    await expectCode(
      sealWith({ ...baseParams(alice, [alice, bob]), recipients: [], testEntropy: undefined }),
      "INVALID_ARGUMENT",
    );
    const bad = baseParams(alice, [alice, bob]);
    bad.context = { ...bad.context, purpose: "has space" };
    await expectCode(sealWith(bad), "INVALID_ARGUMENT");
  });
});

describe("bindings that the signature alone cannot give", () => {
  test("body hash and commitment are pinned in the signed manifest", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    expect(sealed.envelope.manifest.body.hash).toEqual(bodyHash(sealed.bodyCiphertext));
    expect(sealed.envelope.manifest.body.size).toBe(sealed.bodyCiphertext.length);
  });
});

describe("hardening", () => {
  test("non-canonical addresses are rejected everywhere", async () => {
    const upper = alice.address.toUpperCase();
    await expectCode(
      sealTo(alice, [alice, bob], { recipients: [upper, bob.address] }),
      "INVALID_ARGUMENT",
    );
    await expectCode(
      sealTo(alice, [alice, bob], { uploader: { address: upper, secretKey: alice.pq.secretKey } }),
      "INVALID_ARGUMENT",
    );
    const flipped = `${bob.address.slice(0, -1)}${bob.address.endsWith("q") ? "p" : "q"}`; // bad checksum
    await expectCode(
      sealTo(alice, [alice, bob], { recipients: [alice.address, flipped] }),
      "INVALID_ARGUMENT",
    );
    const sealed = await sealTo(alice, [alice, bob]);
    const a = openArgs(sealed, bob, alice, all);
    a.expected = { ...a.expected, expectedUploader: upper };
    await expectCode(openDocument(a), "INVALID_ARGUMENT");
    const b = openArgs(sealed, bob, alice, all);
    b.me = { address: bob.address.toUpperCase(), keys: bob.seal };
    await expectCode(openDocument(b), "INVALID_ARGUMENT");
  });

  test("0x <-> qor1 helper matches the live diana vector (same 20 bytes)", () => {
    const qor = "qor178nscfyp0cq2ac5x7un4u98xrj4ayp6pt0kw08";
    expect(evmToQorAddress("0xF1E70C24817E00aee286f7275e14e61cABD20741")).toBe(qor);
    expect(evmToQorAddress("0xf1e70c24817e00aee286f7275e14e61cabd20741")).toBe(qor);
    expect(qorToEvmAddress(qor)).toBe("0xf1e70c24817e00aee286f7275e14e61cabd20741");
    expect(isCanonicalQorAddress(qor)).toBe(true);
    expect(isCanonicalQorAddress(qor.toUpperCase())).toBe(false);
    expect(() => evmToQorAddress("0x1234")).toThrow();
  });

  test("a transcript including the uploader: Alice's entries cannot be re-signed as Bob's own document", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const env = structuredClone(sealed.envelope);
    env.manifest.uploader = bob.address;
    // opener was (wrongly) told Bob is the uploader, and the "contract" anchored Bob's re-signed manifest
    const args = openArgs(sealed, alice, bob, all, { envelope: resign(env, bob) });
    await expectCode(openDocument(args), "ENTRY_UNWRAP_FAILED");
  });

  test("resolver transport failure -> RESOLVER_FAILED (not 'unregistered')", async () => {
    const boom = { resolve: async () => Promise.reject(new Error("503 from REST")) };
    await expectCode(sealTo(alice, [alice, bob], { resolver: boom }), "RESOLVER_FAILED");
    const sealed = await sealTo(alice, [alice, bob]);
    await expectCode(
      openDocument({ ...openArgs(sealed, bob, alice, all), resolver: boom }),
      "RESOLVER_FAILED",
    );
  });

  test("RECIPIENT_UNVERIFIED / UNRESOLVED carry a machine-readable reason", async () => {
    const reason = async (p: Promise<unknown>): Promise<string | undefined> => {
      try {
        await p;
      } catch (e) {
        return (e as { details?: Record<string, string> }).details?.reason;
      }
    };
    expect(
      await reason(
        sealTo(alice, [alice, bob], { resolver: registry(alice, { ...bob, omitCard: true }) }),
      ),
    ).toBe("missing_card");
    expect(
      await reason(
        sealTo(alice, [alice, bob], { resolver: registry(alice, { ...bob, card: carol.card }) }),
      ),
    ).toBe("wrong_address");
    expect(await reason(sealTo(alice, [alice, bob], { resolver: registry(alice) }))).toBe(
      "not_registered",
    );
    const otherChain = { ...bob, card: { ...bob.card, chainId: "qorechain-vladi" } };
    expect(
      await reason(sealTo(alice, [alice, bob], { resolver: registry(alice, otherChain) })),
    ).toBe("wrong_chain");
    const future = persona("bob", 1, new Date(NOW + 3_600_000));
    expect(
      await reason(sealTo(alice, [alice, future], { resolver: registry(alice, future) })),
    ).toBe("issued_in_future");
  });

  test("a body padded to a different length is rejected before decryption", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const padded = new Uint8Array(sealed.bodyCiphertext.length + 1);
    padded.set(sealed.bodyCiphertext);
    await expectCode(
      openDocument({ ...openArgs(sealed, bob, alice, all), bodyCiphertext: padded }),
      "BODY_HASH_MISMATCH",
    );
  });

  test("the on-chain anchor fields are required: omitting any is INVALID_ARGUMENT, never a silent skip", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    for (const field of ["expectedManifestHash", "docId", "expectedMemberSetDigest"] as const) {
      const a = openArgs(sealed, bob, alice, all);
      const expected: Record<string, unknown> = { ...a.expected };
      delete expected[field];
      await expectCode(
        openDocument({ ...a, expected } as unknown as Parameters<typeof openDocument>[0]),
        "INVALID_ARGUMENT",
      );
    }
  });

  test("a member-set digest that differs from the on-chain record -> SET_MISMATCH", async () => {
    const sealed = await sealTo(alice, [alice, bob]);
    const other = await sealTo(alice, [alice, bob, carol], { testEntropy: entropy(3, 4) });
    const a = openArgs(sealed, bob, alice, all);
    a.expected = {
      ...a.expected,
      expectedMemberSetDigest: other.envelope.manifest.memberSetDigest,
    };
    await expectCode(openDocument(a), "SET_MISMATCH");
  });

  test("a card that fails QoreSeal's check gets an honest unknown_card_error reason, not a guessed one", async () => {
    const bad = structuredClone(bob.card);
    bad.signature = { ...bad.signature, pq: { ...bad.signature.pq } } as typeof bad.signature;
    const pq = (bad.signature as unknown as { pq?: { signature?: string } }).pq;
    if (pq?.signature)
      pq.signature = `${pq.signature.slice(0, -2)}${pq.signature.endsWith("00") ? "11" : "00"}`;
    try {
      await sealTo(alice, [alice, bob], { resolver: registry(alice, { ...bob, card: bad }) });
      expect.unreachable("a card with a corrupted signature was accepted");
    } catch (e) {
      expect(isLiroError(e, "RECIPIENT_UNVERIFIED")).toBe(true);
      const d = (e as { details?: Record<string, string> }).details;
      expect(d?.reason).toBe("unknown_card_error");
      expect(d?.sdkCode).toBe("CARD_INVALID");
    }
  });

  test("bodyUri: {bodyHash} becomes the hex of the signed body hash; a uri without it is unchanged", async () => {
    const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    const a = await sealTo(alice, [alice, bob], { bodyUri: "liro:body/{bodyHash}" });
    expect(a.envelope.manifest.body.uri).toBe(`liro:body/${hexOf(a.envelope.manifest.body.hash)}`);
    expect(a.envelope.manifest.body.uri).toMatch(/^liro:body\/[0-9a-f]{64}$/);
    await openDocument(openArgs(a, bob, alice, all)); // the signed uri is part of what opens
    const twice = await sealTo(alice, [alice, bob], { bodyUri: "x/{bodyHash}/{bodyHash}" });
    const h = hexOf(twice.envelope.manifest.body.hash);
    expect(twice.envelope.manifest.body.uri).toBe(`x/${h}/${h}`);
    const plain = await sealTo(alice, [alice, bob], { bodyUri: "ipfs://bafy-example" });
    expect(plain.envelope.manifest.body.uri).toBe("ipfs://bafy-example");
    // same plaintext + entropy => same ciphertext regardless of the uri (the body does not depend on it)
    expect(plain.bodyCiphertext).toEqual(a.bodyCiphertext);
    // a uri that would exceed the limit only after expansion is refused
    await expectCode(
      sealTo(alice, [alice, bob], { bodyUri: "{bodyHash}".repeat(40) }),
      "INVALID_ARGUMENT",
    );
  });
});
