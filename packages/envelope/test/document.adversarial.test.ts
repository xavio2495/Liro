import { mldsa87 } from "@qorechain/pqc";
import { open as qoreOpen, signRecipientCard } from "@qorechain/qoreseal";
import { beforeAll, beforeEach, describe, expect, test, vi } from "vitest";
import {
  type Envelope,
  isLiroError,
  type LiroErrorCode,
  manifestHash,
  memberSetDigest,
  openDocument,
  type SealedDocument,
  sealDocument,
} from "../src/index.js";
import { manifestSignBytes } from "../src/internals.js";
import {
  baseParams,
  CHAIN_ID,
  corruptedEntry,
  NOW,
  openArgs,
  type Persona,
  persona,
  registry,
  sealTo,
  sealWith,
} from "./fixtures.js";

// Reviewer-written adversarial suite for sealDocument/openDocument.
// Spies on QoreSeal's open() so "wrong context never reaches QoreSeal" is asserted, not assumed.
vi.mock("@qorechain/qoreseal", async (importOriginal) => {
  const real = await importOriginal<typeof import("@qorechain/qoreseal")>();
  return { ...real, open: vi.fn(real.open) };
});

const alice = persona("alice", 0); // uploader + member
const bob = persona("bob", 1); // member
const carol = persona("carol", 2); // not a member
const all = [alice, bob, carol];

let sealed: SealedDocument;
beforeAll(async () => {
  sealed = await sealTo(alice, [alice, bob]);
});
beforeEach(() => {
  vi.mocked(qoreOpen).mockClear();
});

async function codeOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    expect(isLiroError(e), `non-LiroError escaped: ${String(e)}`).toBe(true);
    return (e as { code: string }).code;
  }
  return "OK";
}
async function expectCode(p: Promise<unknown>, code: LiroErrorCode): Promise<void> {
  expect(await codeOf(p)).toBe(code);
}

const clone = (e: Envelope): Envelope => ({
  manifest: structuredClone(e.manifest),
  signature: e.signature.slice(),
});
const sign = (e: Envelope, who: Persona = alice): Envelope => ({
  manifest: e.manifest,
  signature: mldsa87.sign(who.pq.secretKey, manifestSignBytes(e.manifest)),
});
/** Mutate a copy of the sealed envelope and re-sign it as the (legitimate) uploader. */
const forged = (mutate: (e: Envelope) => void, who: Persona = alice): Envelope => {
  const e = clone(sealed.envelope);
  mutate(e);
  return sign(e, who);
};
const args = (me: Persona, over: Record<string, unknown> = {}) =>
  openArgs(sealed, me, alice, all, over);

describe("baseline", () => {
  test("members open; spy sees one qoreseal open per successful open", async () => {
    for (const me of [alice, bob]) {
      const out = await openDocument(args(me));
      expect(new TextDecoder().decode(out.plaintext)).toContain("term sheet");
    }
    expect(vi.mocked(qoreOpen)).toHaveBeenCalledTimes(2);
  });
});

describe("earliest fault wins, and nothing before 'unwrap' reaches QoreSeal", () => {
  const notReached = () => expect(vi.mocked(qoreOpen)).not.toHaveBeenCalled();

  test("UPLOADER_MISMATCH beats BAD_SIGNATURE", async () => {
    const e = clone(sealed.envelope);
    e.manifest.uploader = bob.address; // unsigned edit: signature is also invalid now
    await expectCode(openDocument(args(alice, { envelope: e })), "UPLOADER_MISMATCH");
    notReached();
  });

  test("BAD_SIGNATURE beats anchor, context, epoch, recipient and body faults", async () => {
    const e = clone(sealed.envelope);
    e.signature[10] = (e.signature[10] as number) ^ 1;
    const body = sealed.bodyCiphertext.slice();
    body[0] = (body[0] as number) ^ 1;
    const a = args(carol, {
      envelope: e,
      bodyCiphertext: body,
    });
    a.expected = {
      ...a.expected,
      chainId: "other-chain",
      currentEpoch: 9n,
      expectedManifestHash: new Uint8Array(32).fill(1),
    };
    await expectCode(openDocument(a), "BAD_SIGNATURE");
    notReached();
  });

  test("MANIFEST_NOT_ANCHORED beats CONTEXT_MISMATCH", async () => {
    const a = args(alice);
    a.expected = {
      ...a.expected,
      purpose: "dataroom/other",
      expectedManifestHash: new Uint8Array(32).fill(1),
    };
    await expectCode(openDocument(a), "MANIFEST_NOT_ANCHORED");
    notReached();
  });

  test("CONTEXT_MISMATCH beats SET_MISMATCH and EPOCH_STALE", async () => {
    const a = args(alice);
    a.expected = {
      ...a.expected,
      purpose: "dataroom/other",
      currentEpoch: 5n,
      members: [alice.address],
    };
    await expectCode(openDocument(a), "CONTEXT_MISMATCH");
    notReached();
  });

  test("SET_MISMATCH beats EPOCH_STALE", async () => {
    const a = args(alice);
    a.expected = { ...a.expected, currentEpoch: 5n, members: [alice.address] };
    await expectCode(openDocument(a), "SET_MISMATCH");
    notReached();
  });

  test("EPOCH_STALE beats NOT_A_RECIPIENT", async () => {
    const a = args(carol);
    a.expected = { ...a.expected, currentEpoch: 5n };
    await expectCode(openDocument(a), "EPOCH_STALE");
    notReached();
  });

  test("NOT_A_RECIPIENT beats BODY_HASH_MISMATCH", async () => {
    const body = sealed.bodyCiphertext.slice();
    body[0] = (body[0] as number) ^ 1;
    await expectCode(openDocument(args(carol, { bodyCiphertext: body })), "NOT_A_RECIPIENT");
    notReached();
  });

  test("KEY_MISMATCH beats BODY_HASH_MISMATCH", async () => {
    const body = sealed.bodyCiphertext.slice();
    body[0] = (body[0] as number) ^ 1;
    // carol presents bob's address with her own keys
    const a = args(carol, { bodyCiphertext: body });
    a.me = { address: bob.address, keys: carol.seal };
    await expectCode(openDocument(a), "KEY_MISMATCH");
    notReached();
  });

  test("BODY_HASH_MISMATCH beats ENTRY_UNWRAP_FAILED and never reaches QoreSeal", async () => {
    const e = forged((m) => {
      const mem = m.manifest.members.find((x) => x.address === alice.address);
      (mem as { entry: Uint8Array }).entry = corruptedEntry((mem as { entry: Uint8Array }).entry);
    });
    const body = sealed.bodyCiphertext.slice();
    body[0] = (body[0] as number) ^ 1;
    await expectCode(
      openDocument(args(alice, { envelope: e, bodyCiphertext: body })),
      "BODY_HASH_MISMATCH",
    );
    notReached();
  });

  test("ENTRY_UNWRAP_FAILED beats COMMITMENT_FAILED", async () => {
    const e = forged((m) => {
      m.manifest.keyCommitment = new Uint8Array(32).fill(9);
      const mem = m.manifest.members.find((x) => x.address === alice.address);
      (mem as { entry: Uint8Array }).entry = corruptedEntry((mem as { entry: Uint8Array }).entry);
    });
    await expectCode(openDocument(args(alice, { envelope: e })), "ENTRY_UNWRAP_FAILED");
  });

  test("COMMITMENT_FAILED beats BODY_DECRYPT_FAILED", async () => {
    const e = forged((m) => {
      m.manifest.keyCommitment = new Uint8Array(32).fill(9);
      m.manifest.body.nonce = new Uint8Array(12).fill(3);
    });
    await expectCode(openDocument(args(alice, { envelope: e })), "COMMITMENT_FAILED");
  });
});

describe("re-signed forgeries (the uploader's key is valid, the content is inconsistent)", () => {
  test("entries swapped between two recipients -> both fail ENTRY_UNWRAP_FAILED", async () => {
    const e = forged((m) => {
      const [x, y] = m.manifest.members as unknown as [
        { entry: Uint8Array; address: string },
        { entry: Uint8Array; address: string },
      ];
      const t = x.entry;
      x.entry = y.entry;
      y.entry = t;
    });
    for (const me of [alice, bob]) {
      await expectCode(openDocument(args(me, { envelope: e })), "ENTRY_UNWRAP_FAILED");
    }
  });

  test("keyHashes swapped between recipients (digest recomputed) -> KEY_MISMATCH", async () => {
    const e = forged((m) => {
      const [x, y] = m.manifest.members as unknown as [
        { keyHash: Uint8Array },
        { keyHash: Uint8Array },
      ];
      const t = x.keyHash;
      x.keyHash = y.keyHash;
      y.keyHash = t;
      m.manifest.memberSetDigest = memberSetDigest(m.manifest.members);
    });
    for (const me of [alice, bob]) {
      await expectCode(openDocument(args(me, { envelope: e })), "KEY_MISMATCH");
    }
  });

  test("member removed and digest recomputed -> remaining member's entry no longer unwraps", async () => {
    const e = forged((m) => {
      m.manifest.members = m.manifest.members.filter((x) => x.address !== bob.address);
      m.manifest.memberSetDigest = memberSetDigest(m.manifest.members);
    });
    await expectCode(openDocument(args(alice, { envelope: e })), "ENTRY_UNWRAP_FAILED");
  });

  test("member set digest edited but members kept (re-signed) -> SET_MISMATCH", async () => {
    const e = forged((m) => {
      m.manifest.memberSetDigest = new Uint8Array(32).fill(5);
    });
    await expectCode(openDocument(args(alice, { envelope: e })), "SET_MISMATCH");
  });

  test("epoch replay: manifest edited to the new epoch and re-signed -> not accepted, entries are bound to the old one", async () => {
    const e = forged((m) => {
      m.manifest.epoch = 2n;
    });
    const a = args(alice, { envelope: e });
    a.expected = { ...a.expected, currentEpoch: 2n };
    await expectCode(openDocument(a), "ENTRY_UNWRAP_FAILED");
  });

  test.each([
    ["chainId", (m: Envelope) => (m.manifest.chainId = "qorechain-other")],
    ["appId", (m: Envelope) => (m.manifest.appId = "other-app")],
    ["purpose", (m: Envelope) => (m.manifest.purpose = "dataroom/other")],
    ["docId", (m: Envelope) => (m.manifest.docId = new Uint8Array(32).fill(1))],
  ])(
    "%s edited, re-signed, and the caller expects the edited value -> ENTRY_UNWRAP_FAILED",
    async (field, mutate) => {
      const e = forged(mutate);
      const a = args(alice, { envelope: e });
      const mm = e.manifest;
      a.expected = {
        ...a.expected,
        chainId: mm.chainId,
        appId: mm.appId,
        purpose: mm.purpose,
        docId: mm.docId,
      };
      expect(field).toBeTruthy();
      await expectCode(openDocument(a), "ENTRY_UNWRAP_FAILED");
    },
  );

  test("body nonce edited and re-signed -> BODY_DECRYPT_FAILED", async () => {
    const e = forged((m) => {
      m.manifest.body.nonce = new Uint8Array(12).fill(0xaa);
    });
    await expectCode(openDocument(args(alice, { envelope: e })), "BODY_DECRYPT_FAILED");
  });

  test("body tag flipped with the signed hash updated -> BODY_DECRYPT_FAILED", async () => {
    const body = sealed.bodyCiphertext.slice();
    body[body.length - 1] = (body[body.length - 1] as number) ^ 1;
    const { bodyHash } = await import("../src/index.js");
    const e = forged((m) => {
      m.manifest.body.hash = bodyHash(body);
    });
    await expectCode(
      openDocument(args(alice, { envelope: e, bodyCiphertext: body })),
      "BODY_DECRYPT_FAILED",
    );
  });

  test("uploader key signs but names another uploader -> UPLOADER_MISMATCH (name is checked against the contract record)", async () => {
    const e = forged((m) => {
      m.manifest.uploader = bob.address;
    }, bob);
    await expectCode(openDocument(args(alice, { envelope: e })), "UPLOADER_MISMATCH");
  });
});

describe("required on-chain anchors", () => {
  test.each([
    ["expectedManifestHash", 31],
    ["expectedManifestHash", 33],
    ["docId", 0],
    ["expectedMemberSetDigest", 16],
  ] as const)("%s of %i bytes -> INVALID_ARGUMENT", async (field, len) => {
    const a = args(alice);
    a.expected = { ...a.expected, [field]: new Uint8Array(len) };
    await expectCode(openDocument(a), "INVALID_ARGUMENT");
    expect(vi.mocked(qoreOpen)).not.toHaveBeenCalled();
  });

  test("all-zero anchors (an unregistered contract slot) -> MANIFEST_NOT_ANCHORED, never an open", async () => {
    const a = args(alice);
    a.expected = { ...a.expected, expectedManifestHash: new Uint8Array(32) };
    await expectCode(openDocument(a), "MANIFEST_NOT_ANCHORED");
    expect(vi.mocked(qoreOpen)).not.toHaveBeenCalled();
  });

  test("anchor of another valid document (replay of a different owner-signed doc) -> MANIFEST_NOT_ANCHORED", async () => {
    const other = await sealTo(alice, [alice, bob], { testEntropy: undefined });
    const a = args(alice);
    a.expected = { ...a.expected, expectedManifestHash: manifestHash(other.envelope.manifest) };
    await expectCode(openDocument(a), "MANIFEST_NOT_ANCHORED");
  });
});

describe("signature handling", () => {
  test.each([
    ["empty", () => new Uint8Array(0)],
    ["truncated", () => sealed.envelope.signature.slice(0, 100)],
    ["oversized", () => new Uint8Array(sealed.envelope.signature.length + 64)],
    ["all zero", () => new Uint8Array(sealed.envelope.signature.length)],
  ])("%s signature -> BAD_SIGNATURE (typed, never a raw throw)", async (_n, make) => {
    const e = clone(sealed.envelope);
    e.signature = make();
    await expectCode(openDocument(args(alice, { envelope: e })), "BAD_SIGNATURE");
  });

  test("a signature by Bob over a manifest that names Alice -> BAD_SIGNATURE", async () => {
    const e = sign(clone(sealed.envelope), bob);
    await expectCode(openDocument(args(alice, { envelope: e })), "BAD_SIGNATURE");
  });

  test("a manifest carrying its own signer public key is ignored (key comes from the resolver)", async () => {
    const e = clone(sealed.envelope);
    (e.manifest as unknown as Record<string, unknown>).signerPublicKey = bob.pq.publicKey;
    const s = sign(e, bob);
    await expectCode(openDocument(args(alice, { envelope: s })), "BAD_SIGNATURE");
  });

  test("resolver returns a malformed ML-DSA key -> typed error, not a raw throw", async () => {
    const bad = {
      resolve: async (a: string) => ({
        address: a,
        mlkemPublicKey: alice.seal.mlkemPublicKey,
        mldsaPublicKey: new Uint8Array(10),
      }),
    };
    const code = await codeOf(openDocument(args(alice, { resolver: bad })));
    expect(["BAD_SIGNATURE", "UPLOADER_UNRESOLVED", "RESOLVER_FAILED"]).toContain(code);
  });

  test("null / missing envelope parts -> INVALID_ARGUMENT", async () => {
    await expectCode(
      openDocument(args(alice, { envelope: undefined as unknown as Envelope })),
      "INVALID_ARGUMENT",
    );
    await expectCode(
      openDocument(args(alice, { bodyCiphertext: "x" as unknown as Uint8Array })),
      "INVALID_ARGUMENT",
    );
  });

  test("wrong secret key for the address: sealing refuses (UPLOADER_KEY_MISMATCH); a signature made that way still fails at open -> BAD_SIGNATURE", async () => {
    await expectCode(
      sealWith(
        baseParams(alice, [alice, bob], {
          uploader: { address: alice.address, secretKey: bob.pq.secretKey },
        }),
      ),
      "UPLOADER_KEY_MISMATCH",
    );
    // bypass the seal-time self-check: sign alice's manifest with bob's key by hand
    const wrong = sign(clone(sealed.envelope), bob);
    await expectCode(openDocument(args(bob, { envelope: wrong })), "BAD_SIGNATURE");
  });

  test("uploader with no registered ML-DSA key -> UPLOADER_UNRESOLVED at seal time", async () => {
    await expectCode(
      sealWith(baseParams(alice, [alice, bob], { resolver: registry(bob) })),
      "UPLOADER_UNRESOLVED",
    );
  });
});

describe("seed-only key path", () => {
  test("another person's seed with consistent derived keys -> KEY_MISMATCH", async () => {
    const a = args(alice);
    a.me = { address: alice.address, keys: bob.seal };
    await expectCode(openDocument(a), "KEY_MISMATCH");
  });

  test("seed swapped but expanded keys kept -> KEY_MISMATCH", async () => {
    const a = args(alice);
    a.me = { address: alice.address, keys: { ...alice.seal, seed: bob.seal.seed } };
    await expectCode(openDocument(a), "KEY_MISMATCH");
  });

  test("x25519 secret key tampered (seed intact) -> KEY_MISMATCH", async () => {
    const a = args(alice);
    const x = alice.seal.x25519SecretKey.slice();
    x[0] = (x[0] as number) ^ 1;
    a.me = { address: alice.address, keys: { ...alice.seal, x25519SecretKey: x } };
    await expectCode(openDocument(a), "KEY_MISMATCH");
  });

  test("seed of the wrong length -> KEY_MISMATCH", async () => {
    const a = args(alice);
    a.me = { address: alice.address, keys: { ...alice.seal, seed: alice.seal.seed.slice(0, 31) } };
    await expectCode(openDocument(a), "KEY_MISMATCH");
  });
});

describe("recipient cards at seal time", () => {
  const MAX = 30 * 24 * 60 * 60 * 1000;

  test("age boundary: exactly max age passes, +1 ms fails with CARD_TOO_OLD", async () => {
    const edge = persona("bob", 1, new Date(NOW - MAX));
    await sealTo(alice, [alice, edge], { resolver: registry(alice, edge) });
    const over = persona("bob", 1, new Date(NOW - MAX - 1));
    await expectCode(
      sealTo(alice, [alice, over], { resolver: registry(alice, over) }),
      "CARD_TOO_OLD",
    );
  });

  test("a non-finite or negative maxCardAgeMs must not silently disable the age check", async () => {
    const stale = persona("bob", 1, new Date(NOW - 400 * 86_400_000));
    for (const maxCardAgeMs of [Number.NaN, Number.POSITIVE_INFINITY]) {
      const code = await codeOf(
        sealTo(alice, [alice, stale], { resolver: registry(alice, stale), maxCardAgeMs }),
      );
      expect(code, `maxCardAgeMs=${maxCardAgeMs}`).not.toBe("OK");
    }
  });

  test("issuedAt: 4 min ahead passes (clock skew), 6 min ahead fails as issued_in_future", async () => {
    const ok = persona("bob", 1, new Date(NOW + 4 * 60_000));
    await sealTo(alice, [alice, ok], { resolver: registry(alice, ok) });
    const fut = persona("bob", 1, new Date(NOW + 6 * 60_000));
    try {
      await sealTo(alice, [alice, fut], { resolver: registry(alice, fut) });
      expect.unreachable();
    } catch (e) {
      expect(isLiroError(e, "RECIPIENT_UNVERIFIED")).toBe(true);
      expect((e as { details?: Record<string, string> }).details?.reason).toBe("issued_in_future");
    }
  });

  test("card for another account (carol's card served for bob) -> RECIPIENT_UNVERIFIED", async () => {
    const resolver = {
      resolve: async (a: string) => {
        const p = a === bob.address ? bob : alice;
        return {
          address: a,
          mlkemPublicKey: p.seal.mlkemPublicKey,
          mldsaPublicKey: p.pq.publicKey,
          card: a === bob.address ? carol.card : p.card,
        };
      },
    };
    await expectCode(sealTo(alice, [alice, bob], { resolver }), "RECIPIENT_UNVERIFIED");
  });

  test("card for another chain -> RECIPIENT_UNVERIFIED (wrong_chain)", async () => {
    const other = signRecipientCard({
      chainId: "qorechain-vladi",
      address: bob.address,
      keys: bob.seal,
      classicalKey: (await import("@qorechain/qoresign")).deriveClassicalKey({
        mnemonic:
          "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        index: 1,
      }),
      pqKey: bob.pq,
      issuedAt: new Date(NOW - 1000),
    });
    const resolver = registry(alice, { ...bob, card: other });
    try {
      await sealTo(alice, [alice, bob], { resolver });
      expect.unreachable();
    } catch (e) {
      expect(isLiroError(e, "RECIPIENT_UNVERIFIED")).toBe(true);
      expect((e as { details?: Record<string, string> }).details?.reason).toBe("wrong_chain");
    }
    expect(CHAIN_ID).toBe("qorechain-diana");
  });

  test("card signed by an ML-DSA key other than the on-chain one -> RECIPIENT_UNVERIFIED", async () => {
    const resolver = {
      resolve: async (a: string) => {
        const p = a === bob.address ? bob : alice;
        return {
          address: a,
          mlkemPublicKey: p.seal.mlkemPublicKey,
          mldsaPublicKey: a === bob.address ? carol.pq.publicKey : p.pq.publicKey,
          card: p.card,
        };
      },
    };
    await expectCode(sealTo(alice, [alice, bob], { resolver }), "RECIPIENT_UNVERIFIED");
  });

  test("more than MAX_RECIPIENTS -> INVALID_ARGUMENT", async () => {
    const many = Array.from({ length: 1000 }, () => alice.address);
    await expectCode(
      sealWith(baseParams(alice, [alice], { recipients: many, testEntropy: undefined })),
      "INVALID_ARGUMENT",
    );
  });
});

describe("misc", () => {
  test("2 MiB plaintext round-trips", async () => {
    const big = new Uint8Array(2 * 1024 * 1024).map((_, i) => (i * 31) & 0xff);
    const s = await sealTo(alice, [alice, bob], { plaintext: big, testEntropy: undefined });
    const out = await openDocument(openArgs(s, bob, alice, all));
    expect(out.plaintext.length).toBe(big.length);
    expect(out.plaintext.every((v, i) => v === ((i * 31) & 0xff))).toBe(true);
  });

  test("two seals of the same plaintext differ in DEK commitment, nonce and entries", async () => {
    const a = await sealTo(alice, [alice, bob], { testEntropy: undefined });
    const b = await sealTo(alice, [alice, bob], { testEntropy: undefined });
    expect(a.envelope.manifest.keyCommitment).not.toEqual(b.envelope.manifest.keyCommitment);
    expect(a.envelope.manifest.body.nonce).not.toEqual(b.envelope.manifest.body.nonce);
    expect(manifestHash(a.envelope.manifest)).not.toEqual(manifestHash(b.envelope.manifest));
  });

  test("error objects never carry plaintext or key bytes", async () => {
    const e = forged((m) => {
      m.manifest.keyCommitment = new Uint8Array(32).fill(9);
    });
    try {
      await openDocument(args(alice, { envelope: e }));
      expect.unreachable();
    } catch (err) {
      const text = JSON.stringify({
        m: (err as Error).message,
        d: (err as { details?: unknown }).details,
      });
      expect(text).not.toContain("term sheet");
      expect(text).not.toContain(Buffer.from(alice.seal.seed).toString("hex"));
    }
  });
});
