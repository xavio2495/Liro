// The four exploit -> fix scenes. Each prints ATTACK / RAW QORESEAL / LIRO and returns the number of failed expectations.
// The resolver and the people are injected: offline fixtures today, the REST resolver + real accounts later.
import assert from "node:assert/strict";
import {
  isLiroError,
  type KeyResolver,
  type LiroErrorCode,
  manifestHash,
  memberSetDigest,
  type OpenDocumentParams,
  openDocument,
  sealDocument,
} from "@liro/envelope";
import {
  compareAddresses,
  contextHash,
  manifestSignBytes,
  memberKeyHash,
  wrapPurpose,
  wrapTranscript,
} from "@liro/envelope/internals";
import { testEntropyLength } from "@liro/envelope/testing";
import { gcm } from "@noble/ciphers/aes.js";
import { mldsa87 } from "@qorechain/pqc";
import {
  deriveKey,
  hybridSharedSecret,
  isQoreSealError,
  mlkemDecapsulate,
  mlkemEncapsulate,
  parseEnvelope,
  open as qoreOpen,
  recipientHint,
  type SealKeyPair,
  x25519Agree,
  x25519PublicKey,
} from "@qorechain/qoreseal";
import { sealEntropyLength, sealWithEntropy } from "@qorechain/qoreseal/testing";

/** What the scenes need to act as one account: its address, QoreSeal keys and ML-DSA-87 keys. */
export interface Actor {
  name: string;
  address: string;
  seal: SealKeyPair;
  pq: { publicKey: Uint8Array; secretKey: Uint8Array };
}
export interface People {
  owner: Actor;
  alice: Actor;
  bob: Actor;
  outsider: Actor;
}
export interface SceneContext {
  people: People;
  /** Resolves ML-KEM key, ML-DSA key and recipient card by address: offline fixture or the REST resolver. */
  resolver: KeyResolver;
  chainId: string;
  /** Clock handed to sealDocument (card-age checks). */
  now: () => number;
  /** Fixed entropy -> byte-identical runs. Set false to use real randomness. */
  deterministic?: boolean;
  log?: (line: string) => void;
}

const APP_ID = "liro";
const PURPOSE = "dataroom/doc";
const DOC_ID = new Uint8Array(32).fill(0xd0);
const TERM_SHEET = "Term sheet: wire $2.0M to Owner Holdings, acct ...4411";
const TERM_SHEET_V2 =
  "Term sheet (revised after Bob left): wire $2.0M to Owner Holdings, acct ...4411";
const FORGED = "Term sheet: wire $2.0M to BOB LLC, acct ...9902";
const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const concat = (...p: Uint8Array[]) => {
  const out = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of p) {
    out.set(x, o);
    o += x.length;
  }
  return out;
};
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);
const entropy = (n: number, seed: number) => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (seed * 131 + i * 17 + (i >> 8)) & 0xff;
  return out;
};

export async function runScenes(ctx: SceneContext): Promise<number> {
  const { people, resolver, chainId } = ctx;
  const { owner, alice, bob, outsider } = people;
  const say = ctx.log ?? ((s: string) => console.log(s));
  const det = ctx.deterministic !== false;
  let failures = 0;
  // tag: what a held expectation is called on screen ([BLOCKED] = Liro stopped it, [EXPLOITED] = the raw attack worked).
  const pass = (ok: boolean, text: string, tag = "OK") => {
    if (!ok) failures++;
    say(`  ${(ok ? `[${tag}]` : "[FAIL]").padEnd(12)} ${text}`);
  };
  const header = (n: number, title: string, attack: string) => {
    say(`\nSCENE ${n}  ${title}`);
    say(`  ATTACK  ${attack}`);
  };
  const rawRecipient = (a: Actor) => ({
    mlkemPublicKey: a.seal.mlkemPublicKey,
    x25519PublicKey: a.seal.x25519PublicKey,
  });

  // --- the room: owner uploads, alice and bob are members -------------------------------------
  const members = [owner, alice, bob];
  const raw = sealWithEntropy(
    {
      chainId,
      purpose: PURPOSE,
      recipients: members.map(rawRecipient),
      plaintext: enc(TERM_SHEET),
    },
    det
      ? entropy(sealEntropyLength("hybrid", 3), 1)
      : crypto.getRandomValues(new Uint8Array(sealEntropyLength("hybrid", 3))),
  );
  const sealLiro = (uploader: Actor, to: Actor[], text: string, seed: number, epoch = 1n) =>
    sealDocument({
      context: { chainId, appId: APP_ID, purpose: PURPOSE, docId: DOC_ID, epoch },
      plaintext: enc(text),
      recipients: to.map((a) => a.address),
      uploader: { address: uploader.address, secretKey: uploader.pq.secretKey },
      resolver,
      now: ctx.now,
      ...(det ? { testEntropy: entropy(testEntropyLength(to.length), seed) } : {}),
    });
  const good = await sealLiro(owner, members, TERM_SHEET, 1);
  const openLiro = (
    me: Actor,
    over: Partial<OpenDocumentParams> = {},
    exp: Partial<OpenDocumentParams["expected"]> = {},
  ) =>
    openDocument({
      envelope: good.envelope,
      bodyCiphertext: good.bodyCiphertext,
      expected: {
        chainId,
        appId: APP_ID,
        purpose: PURPOSE,
        expectedUploader: owner.address,
        currentEpoch: 1n,
        // what LiroDataRoom.getDocument returns for the room's current document: the app always has these
        docId: DOC_ID,
        expectedManifestHash: manifestHash(good.envelope.manifest),
        expectedMemberSetDigest: good.envelope.manifest.memberSetDigest,
        ...exp,
      },
      me: { address: me.address, keys: me.seal },
      resolver,
      ...over,
    });
  async function blocked(
    label: string,
    code: LiroErrorCode,
    run: () => Promise<unknown>,
    detail?: (d: Record<string, string>) => string,
  ) {
    try {
      await run();
      pass(false, `LIRO    ${label}: ACCEPTED (expected ${code})`);
    } catch (e) {
      const got = isLiroError(e) ? e.code : `unexpected: ${String(e)}`;
      pass(got === code, `LIRO    ${label}: ${got}`, "BLOCKED");
      if (isLiroError(e) && e.details && detail) say(`            ${detail(e.details)}`);
    }
  }

  say(`Room: owner uploads, alice + bob are members, outsider is not. Chain ${chainId}.`);
  for (const a of [owner, alice, bob]) {
    const ok =
      dec((await openLiro(a)).plaintext) === TERM_SHEET &&
      dec(qoreOpen({ chainId, purpose: PURPOSE, envelope: raw, keys: a.seal })) === TERM_SHEET;
    pass(ok, `baseline: ${a.name} opens the genuine document (raw and Liro)`);
  }

  // Bob is a legitimate recipient: he unwraps the DEK from his own raw entry using exported QoreSeal primitives.
  const parsed = parseEnvelope(raw);
  const bobHint = recipientHint(parsed.salt, bob.seal.mlkemPublicKey);
  const bobRaw = parsed.entries.find((e) => eq(e.hint, bobHint));
  assert(bobRaw?.x25519Ciphertext, "bob's raw entry");
  const fixedHeader = parsed.header.subarray(0, 28);
  const ZERO12 = new Uint8Array(12);
  const rawDek = gcm(
    deriveKey({
      shared: hybridSharedSecret({
        mlkemSharedSecret: mlkemDecapsulate(bob.seal.mlkemSecretKey, bobRaw.mlkemCiphertext),
        x25519SharedSecret: x25519Agree(bob.seal.x25519SecretKey, bobRaw.x25519Ciphertext),
        x25519Ciphertext: bobRaw.x25519Ciphertext,
        x25519PublicKey: bob.seal.x25519PublicKey,
      }),
      chainId,
      purpose: PURPOSE,
      salt: parsed.salt,
    }),
    ZERO12,
    concat(fixedHeader, bobRaw.hint, bobRaw.mlkemCiphertext, bobRaw.x25519Ciphertext),
  ).decrypt(bobRaw.wrappedKey);
  const rebuildRaw = (entries: Uint8Array[], text: string) => {
    const nonce = new Uint8Array(12).fill(0xb0);
    const hdr = concat(fixedHeader, ...entries, nonce);
    return concat(hdr, gcm(rawDek, nonce, hdr).encrypt(enc(text)));
  };
  const entryBytes = (e: (typeof parsed.entries)[number]) =>
    concat(e.hint, e.mlkemCiphertext, e.x25519Ciphertext ?? new Uint8Array(0), e.wrappedKey);

  // Bob also holds the Liro DEK (he is a member of the Liro document too).
  const bobLiro = good.envelope.manifest.members.find((m) => m.address === bob.address);
  assert(bobLiro, "bob's liro entry");
  const ctxHash = contextHash(
    good.envelope.manifest,
    owner.address,
    good.envelope.manifest.memberSetDigest,
  );
  const liroTranscript = wrapTranscript(ctxHash, bob.address, bobLiro.keyHash);
  const liroDek = qoreOpen({
    chainId,
    purpose: wrapPurpose(liroTranscript),
    envelope: bobLiro.entry,
    keys: bob.seal,
    aad: liroTranscript,
  });

  // ===== SCENE 1: co-recipient forgery =======================================================
  header(
    1,
    "Co-recipient forgery",
    `bob holds the DEK and rewrites the body around ${alice.name}'s untouched entry`,
  );
  const forgedRaw = rebuildRaw(parsed.entries.map(entryBytes), FORGED);
  try {
    const got = dec(qoreOpen({ chainId, purpose: PURPOSE, envelope: forgedRaw, keys: alice.seal }));
    say(`  RAW     ${alice.name} opens it: NO ERROR -> "${got}"`);
    pass(got === FORGED, "RAW     forgery accepted silently", "EXPLOITED");
  } catch (e) {
    pass(false, `RAW     forgery unexpectedly failed: ${String(e)}`);
  }
  const nonce = new Uint8Array(12).fill(0xb0);
  await blocked("swap body, keep owner's signed manifest", "BODY_HASH_MISMATCH", () =>
    openLiro(alice, { bodyCiphertext: gcm(liroDek, nonce, ctxHash).encrypt(enc(FORGED)) }),
  );
  const bobsDoc = await sealLiro(bob, members, FORGED, 2);
  await blocked("bob signs his own document as himself", "UPLOADER_MISMATCH", () =>
    openLiro(alice, { envelope: bobsDoc.envelope, bodyCiphertext: bobsDoc.bodyCiphertext }),
  );
  const claimsOwner = structuredClone(bobsDoc.envelope);
  claimsOwner.manifest.uploader = owner.address;
  claimsOwner.signature = mldsa87.sign(bob.pq.secretKey, manifestSignBytes(claimsOwner.manifest));
  await blocked("bob signs with his key but names the owner", "BAD_SIGNATURE", () =>
    openLiro(alice, { envelope: claimsOwner, bodyCiphertext: bobsDoc.bodyCiphertext }),
  );

  // ===== SCENE 2: set malleability ===========================================================
  header(
    2,
    "Set malleability",
    `bob swaps his slot for ${outsider.name}'s entry; the room still thinks it is {owner, alice, bob}`,
  );
  const outEntry = (() => {
    const m = mlkemEncapsulate(outsider.seal.mlkemPublicKey);
    const eSk = crypto.getRandomValues(new Uint8Array(32));
    const ctX = x25519PublicKey(eSk);
    const kek = deriveKey({
      shared: hybridSharedSecret({
        mlkemSharedSecret: m.sharedSecret,
        x25519SharedSecret: x25519Agree(eSk, outsider.seal.x25519PublicKey),
        x25519Ciphertext: ctX,
        x25519PublicKey: outsider.seal.x25519PublicKey,
      }),
      chainId,
      purpose: PURPOSE,
      salt: parsed.salt,
    });
    const hint = recipientHint(parsed.salt, outsider.seal.mlkemPublicKey);
    return concat(
      hint,
      m.cipherText,
      ctX,
      gcm(kek, ZERO12, concat(fixedHeader, hint, m.cipherText, ctX)).encrypt(rawDek),
    );
  })();
  const splicedRaw = rebuildRaw(
    parsed.entries.map((e) => (eq(e.hint, bobHint) ? outEntry : entryBytes(e))),
    TERM_SHEET,
  );
  try {
    const a = dec(qoreOpen({ chainId, purpose: PURPOSE, envelope: splicedRaw, keys: alice.seal }));
    const o = dec(
      qoreOpen({ chainId, purpose: PURPOSE, envelope: splicedRaw, keys: outsider.seal }),
    );
    say(`  RAW     ${alice.name} opens it: NO ERROR, nothing looks different`);
    say(`  RAW     ${outsider.name} opens it too: "${o.slice(0, 24)}..."`);
    pass(
      a === TERM_SHEET && o === TERM_SHEET,
      "RAW     member set changed without the owner",
      "EXPLOITED",
    );
  } catch (e) {
    pass(false, `RAW     splice unexpectedly failed: ${String(e)}`);
  }
  const spliced = structuredClone(good.envelope);
  const swapped = {
    address: outsider.address,
    keyHash: memberKeyHash(outsider.seal.mlkemPublicKey, outsider.seal.x25519PublicKey),
    entry: bobLiro.entry,
  };
  spliced.manifest.members = spliced.manifest.members
    .map((m) => (m.address === bob.address ? swapped : m))
    .sort((a, b) => compareAddresses(a.address, b.address));
  spliced.manifest.memberSetDigest = memberSetDigest(spliced.manifest.members);
  await blocked("entry spliced into the owner's signed manifest", "BAD_SIGNATURE", () =>
    openLiro(alice, { envelope: spliced }),
  );
  const other = await sealLiro(owner, [owner, alice, outsider], TERM_SHEET, 3);
  await blocked(
    "a genuine owner-signed document for another set, shown as the room's",
    "MANIFEST_NOT_ANCHORED",
    () =>
      openLiro(
        alice,
        { envelope: other.envelope, bodyCiphertext: other.bodyCiphertext },
        { members: members.map((m) => m.address) },
      ),
  );

  say(
    "  NOTE    a member can always leak what they can read. Liro makes the member list and the document unforgeable and attributable.",
  );

  // ===== SCENE 3: context confusion ==========================================================
  header(3, "Context confusion", "open with the wrong purpose, then on the wrong chain");
  for (const [what, openChain, openPurpose] of [
    ["wrong purpose", chainId, "dataroom/other"],
    ["wrong chain", "qorechain-vladi", PURPOSE],
  ] as const) {
    try {
      qoreOpen({ chainId: openChain, purpose: openPurpose, envelope: raw, keys: alice.seal });
      pass(false, `RAW     ${what} was accepted`);
    } catch (e) {
      const code = isQoreSealError(e) ? e.code : String(e);
      say(`  RAW     ${alice.name}, ${what}: ${code} (same code as corruption or a wrong key)`);
      pass(
        code === "DECRYPTION_FAILED",
        `RAW     ${what}: no signal that the context is the problem`,
        "VAGUE",
      );
    }
  }
  const ctxDetail = (d: Record<string, string>) =>
    `field=${d.field} expected=${d.expected} actual=${d.actual}`;
  await blocked(
    "wrong purpose",
    "CONTEXT_MISMATCH",
    () => openLiro(alice, {}, { purpose: "dataroom/other" }),
    ctxDetail,
  );
  await blocked(
    "wrong chain",
    "CONTEXT_MISMATCH",
    () => openLiro(alice, {}, { chainId: "qorechain-vladi" }),
    ctxDetail,
  );
  await blocked("old epoch replayed after the room moved on", "EPOCH_STALE", () =>
    openLiro(alice, {}, { currentEpoch: 2n }),
  );

  // ===== SCENE 4: the outsider ===============================================================
  header(4, "The outsider", `${outsider.name} was never a member; then tries to pose as bob`);
  try {
    qoreOpen({ chainId, purpose: PURPOSE, envelope: raw, keys: outsider.seal });
    pass(false, "RAW     outsider opened the document");
  } catch (e) {
    const code = isQoreSealError(e) ? e.code : String(e);
    say(`  RAW     ${outsider.name}: ${code} (hint-based, not signed)`);
    pass(code === "NOT_A_RECIPIENT", "RAW     outsider cannot read it");
  }
  await blocked("outsider opens the Liro document", "NOT_A_RECIPIENT", () => openLiro(outsider));
  await blocked("outsider claims bob's address with her own keys", "KEY_MISMATCH", () =>
    openLiro(outsider, { me: { address: bob.address, keys: outsider.seal } }),
  );

  // ===== SCENE 5: replay of an older document ===============================================
  header(
    5,
    "Replay of an older document",
    `${bob.name} was removed at epoch 1 and replays the old owner-signed envelope he still holds`,
  );
  try {
    const got = dec(qoreOpen({ chainId, purpose: PURPOSE, envelope: raw, keys: bob.seal }));
    say(`  RAW     ${bob.name} opens the old envelope: NO ERROR -> "${got.slice(0, 28)}..."`);
    pass(
      got === TERM_SHEET,
      "RAW     nothing says this is no longer the room's document",
      "NO SIGNAL",
    );
  } catch (e) {
    pass(false, `RAW     old envelope unexpectedly failed: ${String(e)}`);
  }
  const old = await sealLiro(owner, members, TERM_SHEET, 5, 0n);
  const current = await sealLiro(owner, [owner, alice], TERM_SHEET_V2, 6, 1n);
  const anchored = {
    expectedManifestHash: manifestHash(current.envelope.manifest),
    expectedMemberSetDigest: current.envelope.manifest.memberSetDigest,
  };
  const nowOpen = await openLiro(
    alice,
    { envelope: current.envelope, bodyCiphertext: current.bodyCiphertext },
    anchored,
  );
  pass(
    dec(nowOpen.plaintext) === TERM_SHEET_V2,
    `LIRO    ${alice.name} opens the current document (the contract's anchor)`,
  );
  await blocked(
    "old owner-signed manifest, no longer anchored by the contract",
    "MANIFEST_NOT_ANCHORED",
    () => openLiro(bob, { envelope: old.envelope, bodyCiphertext: old.bodyCiphertext }, anchored),
  );
  say(
    "  NOTE    what bob already downloaded stays readable to him. Liro stops him presenting it as the room's current document.",
  );

  say(
    failures === 0
      ? "\nRESULT  raw QoreSeal: exploited in scenes 1 and 2, vague in scene 3, fine in scene 4, no signal in scene 5.\n        Liro: every attack blocked with an explicit error."
      : `\n${failures} EXPECTATION(S) FAILED`,
  );
  return failures;
}
