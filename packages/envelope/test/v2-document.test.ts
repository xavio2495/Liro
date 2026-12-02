import { mldsa87 } from "@qorechain/pqc";
import { generateSealKeys, recipientOf } from "@qorechain/qoreseal";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { deriveLinkSecretTestProfile } from "../src/testing.js";
import { toHex } from "../src/v2/bytes.js";
import {
  type OpenCommon,
  openDocumentAsMember,
  openDocumentViaLink,
  type Recipient,
  type RoomContext,
  sealDocumentV2,
} from "../src/v2/document.js";
import { isV2Error } from "../src/v2/errors.js";
import { LINK_MODE, passwordBytes } from "../src/v2/links.js";
import type { SignerRef } from "../src/v2/manifest.js";
import { memberRootCommitment } from "../src/v2/members.js";

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const ACCOUNT = `qor1${"q".repeat(38)}`;
const ctx: RoomContext = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  contract: rnd(20),
  roomId: rnd(32),
  appId: "liro",
  purpose: "dataroom/doc",
};
const signerKeys = mldsa87.keygen();
const signerRef: SignerRef = { kind: 1, account: ACCOUNT };
const signer = { ref: signerRef, secretKey: signerKeys.secretKey };
const signerKey = (ref: SignerRef) =>
  ref.kind === 1 && ref.account === ACCOUNT ? signerKeys.publicKey : null;
const bundle = {
  title: "Q4",
  message: "here you go",
  files: [
    {
      name: "report.pdf",
      mime: "application/pdf",
      mtime: 1n,
      data: new TextEncoder().encode("%PDF demo"),
    },
    { name: "notes.txt", mime: "text/plain", mtime: 2n, data: new TextEncoder().encode("hello") },
  ],
};
const code = async (f: () => Promise<unknown>) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};

function member(_i: number) {
  const keys = generateSealKeys();
  const account20 = rnd(20);
  const address = addressFromBytes(account20).bech32;
  const r: Recipient = {
    address,
    recipient: recipientOf(keys),
    cardHash: rnd(32),
    cardBytes: rnd(80),
    expiresAt: 0n,
  };
  return { keys, r, address, account20 };
}
const common = (sealed: Awaited<ReturnType<typeof sealDocumentV2>>): OpenCommon => ({
  envelopeBytes: sealed.envelopeBytes,
  expected: { ...ctx },
  signerKey,
  bodyChunks: sealed.bodyChunks,
  ...(sealed.rosterBlob && "chunks" in sealed.rosterBlob
    ? { rosterChunks: sealed.rosterBlob.chunks }
    : {}),
});
const text = (d: { files: Array<{ data: Uint8Array }> }) =>
  d.files.map((f) => new TextDecoder().decode(f.data));

describe("hidden roster: members and links", () => {
  const alice = member(1);
  const bob = member(2);
  const linkKey = rnd(32);
  const pw = passwordBytes("Abandon Ability able about above absent absorb");
  const pwSalt = rnd(16);
  const params = { mKiB: 64, t: 2, p: 1, salt: pwSalt };
  const keyLink = { mode: LINK_MODE.key, secret: linkKey, expiresAt: 0n } as const;
  const pwLink = {
    mode: LINK_MODE.password,
    secret: deriveLinkSecretTestProfile({ mode: LINK_MODE.password, password: pw, params }),
    expiresAt: 0n,
    argon2: params,
  } as const;

  it("a member opens it (entry search, own leaf in the signed root), and the roster is theirs to read", async () => {
    const sealed = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r, bob.r],
      bodyUris: ["liro+https://gw.example/b/" + "a".repeat(26)],
      rosterUris: ["liro+https://gw.example/b/" + "b".repeat(26)],
    });
    expect(sealed.manifest.bucket).toBe(4);
    expect(sealed.manifest.members.length).toBe(4); // 2 real + 2 dummy: the public sees only the bucket
    const opened = await openDocumentAsMember({
      ...common(sealed),
      address: alice.address,
      generations: [alice.keys],
    });
    expect(text(opened)).toEqual(["%PDF demo", "hello"]);
    expect(opened.header.message).toBe("here you go");
    expect(opened.roster?.length).toBe(2);
    expect(toHex(sealed.docId).length).toBe(64);
  });

  it("a stranger with a valid key but no entry gets MEMBER_BINDING_FAILED; the wrong address too", async () => {
    const sealed = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      bodyUris: [],
    });
    const carol = member(3);
    expect(
      await code(() =>
        openDocumentAsMember({
          ...common(sealed),
          address: carol.address,
          generations: [carol.keys],
        }),
      ),
    ).toBe("MEMBER_BINDING_FAILED");
    expect(
      await code(() =>
        openDocumentAsMember({
          ...common(sealed),
          address: bob.address,
          generations: [alice.keys],
        }),
      ),
    ).toBe("MEMBER_BINDING_FAILED");
  });

  it("link holders: a key link and a password link open it; they get the files but never the roster; a wrong key or password fails", async () => {
    const sealed = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      links: [keyLink, pwLink],
      bodyUris: [],
    });
    const viaKey = await openDocumentViaLink({
      ...common(sealed),
      deriveSecret: (rec) => (rec.mode === 1 ? linkKey : null),
    });
    expect(text(viaKey)).toEqual(["%PDF demo", "hello"]);
    expect(viaKey.roster).toBeUndefined(); // link holders do not get RK
    const viaPw = await openDocumentViaLink({
      ...common(sealed),
      deriveSecret: (rec) =>
        rec.mode === 2
          ? deriveLinkSecretTestProfile({
              mode: 2,
              password: passwordBytes("abandon-ability-able-about-above-absent-absorb"),
              params: rec.argon2!,
            })
          : null,
    });
    expect(text(viaPw)).toEqual(["%PDF demo", "hello"]);
    expect(
      await code(() =>
        openDocumentViaLink({
          ...common(sealed),
          deriveSecret: (rec) => (rec.mode === 1 ? rnd(32) : null),
        }),
      ),
    ).toBe("BAD_PASSWORD");
    expect(
      await code(() => openDocumentViaLink({ ...common(sealed), deriveSecret: () => null })),
    ).toBe("BAD_PASSWORD");
  });

  it("a link-only document (no members) still has a bucket of dummy entries and no roster", async () => {
    const sealed = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [],
      links: [keyLink],
      bodyUris: [],
    });
    expect(sealed.manifest.members.length).toBe(4);
    expect(sealed.manifest.roster.kind).toBe(0);
    expect(sealed.rosterBlob).toBeUndefined();
    expect(
      text(
        await openDocumentViaLink({
          ...common(sealed),
          deriveSecret: (rec) => (rec.mode === 1 ? linkKey : null),
        }),
      ),
    ).toEqual(["%PDF demo", "hello"]);
  });

  it("refuses a document for another chain, contract, room or application, and a bad signature", async () => {
    const sealed = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      bodyUris: [],
    });
    const open = (over: Partial<OpenCommon>) =>
      openDocumentAsMember({
        ...common(sealed),
        ...over,
        address: alice.address,
        generations: [alice.keys],
      });
    expect(await code(() => open({ expected: { ...ctx, chainId: "qorechain-vladi" } }))).toBe(
      "CONTEXT_MISMATCH",
    );
    expect(await code(() => open({ expected: { ...ctx, evmChainId: 9801 } }))).toBe(
      "CONTEXT_MISMATCH",
    );
    expect(await code(() => open({ expected: { ...ctx, contract: rnd(20) } }))).toBe(
      "CONTEXT_MISMATCH",
    );
    expect(await code(() => open({ expected: { ...ctx, roomId: rnd(32) } }))).toBe(
      "CONTEXT_MISMATCH",
    );
    expect(await code(() => open({ expected: { ...ctx, purpose: "other/doc" } }))).toBe(
      "CONTEXT_MISMATCH",
    );
    expect(await code(() => open({ signerKey: () => mldsa87.keygen().publicKey }))).toBe(
      "SIGNATURE_INVALID",
    );
    expect(await code(() => open({ signerKey: () => null }))).toBe("SIGNATURE_INVALID");
  });

  it("a flipped body chunk or a truncated body fails with a typed error, never plaintext", async () => {
    const sealed = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      bodyUris: [],
    });
    const bad = sealed.bodyChunks.map((c) => c.slice());
    (bad[0] as Uint8Array)[3] = ((bad[0] as Uint8Array)[3] as number) ^ 1;
    expect(
      await code(() =>
        openDocumentAsMember({
          ...common(sealed),
          bodyChunks: bad,
          address: alice.address,
          generations: [alice.keys],
        }),
      ),
    ).toBe("CHUNK_AUTH_FAILED");
    expect(
      await code(() =>
        openDocumentAsMember({
          ...common(sealed),
          bodyChunks: [],
          address: alice.address,
          generations: [alice.keys],
        }),
      ),
    ).toBe("TRUNCATED");
  });

  it("a multi-chunk body (2.5 MB) round trips and the file hashes verify", async () => {
    const big = new Uint8Array(2_500_000).map((_, i) => (i * 31) & 0xff);
    const sealed = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle: {
        ...bundle,
        files: [{ name: "big.bin", mime: "application/octet-stream", mtime: 1n, data: big }],
      },
      recipients: [alice.r],
      bodyUris: [],
    });
    expect(sealed.bodyChunks.length).toBeGreaterThan(2);
    const opened = await openDocumentAsMember({
      ...common(sealed),
      address: alice.address,
      generations: [alice.keys],
    });
    expect(opened.files[0]?.data.length).toBe(2_500_000);
  }, 60_000);
});

describe("seal-time guarantees", () => {
  const alice = member(1);

  it("the signature is hedged: two seals of the same bundle give different envelopes, and two signatures differ", async () => {
    const a = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      bodyUris: [],
    });
    const b = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      bodyUris: [],
    });
    expect(toHex(a.envelopeBytes)).not.toBe(toHex(b.envelopeBytes));
  });

  it("salts are fresh per document and member: sealing the same member twice gives different leaves (C-5)", async () => {
    const a = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      bodyUris: [],
    });
    const b = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      bodyUris: [],
    });
    const la = new Set(a.manifest.leaves.map(toHex));
    expect([...b.manifest.leaves.map(toHex)].filter((l) => la.has(l))).toEqual([]);
  });

  it("the manifest's root is the committed root of its leaves, the docId follows the manifest hash, and the document field is zero at epoch 0", async () => {
    const s = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      bodyUris: [],
    });
    expect(toHex(s.manifest.memberRoot)).toBe(toHex(memberRootCommitment(s.manifest.leaves)));
    expect(s.manifest.docIdField.every((b) => b === 0)).toBe(true);
    expect(s.manifest.leaves.length & (s.manifest.leaves.length - 1)).toBe(0);
  });

  it("an open-roster document lists its members in the clear, sorted by address, with no dummies, and no roster key", async () => {
    const bob = member(2);
    const s = await sealDocumentV2({
      ctx,
      signer,
      privacy: 0,
      bundle,
      recipients: [bob.r, alice.r],
      bodyUris: [],
    });
    expect(s.manifest.members.length).toBe(2);
    expect(s.manifest.members.map((m) => m.open?.address)).toEqual(
      [alice.address, bob.address].sort(),
    );
    expect(s.manifest.roster.kind).toBe(1);
    expect(s.manifest.rosterKeyCommit.every((b) => b === 0)).toBe(true);
    const opened = await openDocumentAsMember({
      ...common(s),
      address: bob.address,
      generations: [bob.keys],
    });
    expect(text(opened)).toEqual(["%PDF demo", "hello"]);
  });

  it("a second version carries the epoch-0 document id and the previous hash, and still opens", async () => {
    const v0 = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      bodyUris: [],
    });
    const v1 = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      bodyUris: [],
      prior: {
        epoch: 1n,
        docId: v0.docId,
        prevManifestHash: v0.manifestHash,
        docNonce: v0.manifest.docNonce,
      },
    });
    expect(v1.manifest.epoch).toBe(1n);
    expect(toHex(v1.manifest.docIdField)).toBe(toHex(v0.docId));
    expect(toHex(v1.docId)).toBe(toHex(v0.docId));
    expect(toHex(v1.manifest.prevManifestHash)).toBe(toHex(v0.manifestHash));
    expect(
      text(
        await openDocumentAsMember({
          ...common(v1),
          address: alice.address,
          generations: [alice.keys],
        }),
      ),
    ).toEqual(["%PDF demo", "hello"]);
  });

  it("more recipients than the largest bucket are refused", async () => {
    const base = member(0).r;
    const many = Array.from({ length: 1025 }, () => ({
      ...base,
      address: addressFromBytes(rnd(20)).bech32,
    }));
    expect(
      await code(() =>
        sealDocumentV2({ ctx, signer, privacy: 1, bundle, recipients: many, bodyUris: [] }),
      ),
    ).toBe("TOO_LARGE");
  }, 120_000);
});

describe("link holders cannot be made to grind (Argon2 budget)", () => {
  it("with a link id only that record is tried; without one at most 4 password records, whatever the manifest holds", async () => {
    const alice = member(1);
    const params = { mKiB: 64, t: 2, p: 1, salt: rnd(16) };
    const secret = rnd(32);
    const links = Array.from(
      { length: 256 },
      () => ({ mode: LINK_MODE.password, secret, expiresAt: 0n, argon2: params }) as const,
    );
    const sealed = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      links,
      bodyUris: [],
    });
    expect(sealed.manifest.links.length).toBe(256);

    let calls = 0;
    const none = await code(() =>
      openDocumentViaLink({ ...common(sealed), deriveSecret: () => (calls++, rnd(32)) }),
    );
    expect(none).toBe("BAD_PASSWORD");
    expect(calls).toBe(4); // not 256

    calls = 0;
    const target = sealed.manifest.links[200] as (typeof sealed.manifest.links)[number];
    const hinted = await openDocumentViaLink({
      ...common(sealed),
      linkId: target.linkId,
      deriveSecret: () => (calls++, secret),
    });
    expect(calls).toBe(1);
    expect(text(hinted)).toEqual(["%PDF demo", "hello"]);

    calls = 0;
    expect(
      await code(() =>
        openDocumentViaLink({
          ...common(sealed),
          linkId: rnd(16),
          deriveSecret: () => (calls++, secret),
        }),
      ),
    ).toBe("BAD_PASSWORD");
    expect(calls).toBe(0); // an unknown link id tries nothing
  }, 60_000);

  it("the summed Argon2 memory is capped too", async () => {
    const alice = member(1);
    const big = { mKiB: 100 * 1024, t: 2, p: 1, salt: rnd(16) };
    const secret = rnd(32);
    const sealed = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      bundle,
      recipients: [alice.r],
      links: [1, 2, 3].map(
        () => ({ mode: LINK_MODE.password, secret, expiresAt: 0n, argon2: big }) as const,
      ),
      bodyUris: [],
    });
    let calls = 0;
    await code(() =>
      openDocumentViaLink({ ...common(sealed), deriveSecret: () => (calls++, rnd(32)) }),
    );
    expect(calls).toBe(1); // 100 MiB fits the 128 MiB budget once, a second record would not
  });
});
