import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { v2 } from "@liro/envelope";
import { bech32ToHex, generateMnemonic } from "@qorechain/sdk";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { aadResponse, b64u, openField, sealField, unb64u } from "../src/bridge/crypto.js";
import { type ChainContext, type RouteCtx } from "../src/bridge/routes.js";
import { sealBegin, sealFinish } from "../src/bridge/routes-seal.js";
import { SealStore, SignedStore } from "../src/bridge/seal-store.js";
import type { BridgeUi } from "../src/bridge/server.js";
import type { Operation } from "../src/bridge/terminal.js";
import { issueCardV2 } from "../src/card-v2.js";
import { type Network, SignerError } from "../src/config.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import { encodeKeystoreData } from "../src/keystore/data.js";
import { writeKeystoreFile } from "../src/keystore/file.js";
import { handleFromData, newKeystoreData } from "../src/keystore/handle.js";
import { type KeystoreSession, openKeystoreSession } from "../src/keystore/session.js";

const PASS = "a long enough passphrase";
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const PIN = `0x${"6d".repeat(32)}`;
const NET = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: "",
  rpc: "",
  evmRpc: "",
  profile: "diana",
} as unknown as Network;
const root = mkdtempSync(join(tmpdir(), "liro-seal-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const rnd = (n: number) => new Uint8Array(randomBytes(n));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const hex20 = (addr: string) =>
  Uint8Array.from(Buffer.from(bech32ToHex(addr).replace(/^0x/, ""), "hex"));
const T0 = 1_800_000_000;
const NOW = new Date(T0 * 1000);
const roomId = rnd(32);
const contract = rnd(20);

async function keystore(name: string): Promise<KeystoreSession> {
  const dir = join(root, name);
  mkdirSync(dir);
  const path = join(dir, "keystore.json");
  const data = await newKeystoreData({
    mnemonic: generateMnemonic(256),
    network: "diana",
    sendNetworks: [],
  });
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  return openKeystoreSession({ path, passphrase: async () => PASS, allowWeakKdf: true });
}

/** A card for an identity, issued the way keys card does, against a fake registry. */
function cardOf(id: ReturnType<KeystoreSession["handle"]["identity"]>, at = NOW) {
  return issueCardV2({
    id,
    net: NET,
    state: {
      pqc: { registered: true, publicKey: id.pqc.publicKey },
      kem: { registered: true, publicKey: id.seal.mlkemPublicKey, registeredHeight: 100n },
    },
    seq: 1n,
    now: at,
  }).bytes;
}

interface Person {
  address: string;
  id: ReturnType<KeystoreSession["handle"]["identity"]>;
}
const registry = new Map<string, Person>();
function person(ks: KeystoreSession): Person {
  const p = { address: ks.handle.address, id: ks.handle.identity() };
  registry.set(hex(hex20(p.address)), p);
  return p;
}

function world(me: Person) {
  const state = {
    uploader: true,
    anchored: null as null | { manifestHash: Uint8Array; epoch: bigint },
    watermark: 0n as bigint | null,
  };
  const chain: ChainContext = {
    reader: {
      room: async () => ({ flags: 0 }),
      getDocument: async () =>
        state.anchored
          ? {
              manifestHash: state.anchored.manifestHash,
              epoch: state.anchored.epoch,
              formatVersion: 2,
              status: 1,
              anchoredAt: BigInt(T0),
              anchoredBlock: 450n,
              registeredAt: BigInt(T0),
              registeredBlock: 450n,
            }
          : null,
      uploaderInterval: async (_r: Uint8Array, a: Uint8Array) =>
        state.uploader && hex(a) === hex(hex20(me.address))
          ? { grantedAt: 1n, revokedAt: 0n, compromisedSince: 0n, regranted: false }
          : null,
      kemKeyOf: async (a: Uint8Array) => {
        const p = registry.get(hex(a));
        return p ? { publicKey: p.id.seal.mlkemPublicKey, registeredHeight: 100n } : null;
      },
      cardsNotBefore: async () => state.watermark,
    } as never,
    keys: {
      resolve: async (ref) =>
        ref.kind === 1 ? (registry.get(hex(hex20(ref.account)))?.id.pqc.publicKey ?? null) : null,
      account20: (a) => hex20(a),
    },
    contract: { address: contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
    expected: {
      chainId: "qorechain-diana",
      evmChainId: 9800,
      appId: "liro",
      purpose: "dataroom/doc",
    },
  };
  return { chain, state };
}

const KEY = rnd(32);
const REQ_MAC = rnd(32);
function ctxFor(
  ks: KeystoreSession,
  chain: ChainContext,
  seals: SealStore,
  o: { answer?: boolean; sessionId?: string; alive?: boolean } = {},
) {
  const asked: Operation[] = [];
  const path = "/v2/seal/x";
  const ctx: RouteCtx = {
    path,
    origin: "https://app.example",
    now: () => NOW,
    ks,
    id: ks.handle.identity(),
    ui: {} as BridgeUi,
    sessionId: o.sessionId ?? "s1",
    sessionAlive: () => o.alive ?? true,
    seals,
    signed: new SignedStore(),
    net: () => ({}) as never,
    chain: async () => chain,
    sealResult: (pt) => sealField(KEY, "s2c", 1n, aadResponse(path, 1n, REQ_MAC), pt),
    confirm: async (op) => {
      asked.push({ ...op, origin: "https://app.example" });
      if (o.answer === false) throw new SignerError("CONFIRM_REFUSED", "refused");
    },
  };
  return { ctx, asked };
}
const open = (s: string) =>
  JSON.parse(
    new TextDecoder().decode(openField(KEY, "s2c", 1n, aadResponse("/v2/seal/x", 1n, REQ_MAC), s)),
  );
const code = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

let meKs: KeystoreSession;
let bobKs: KeystoreSession;
let me: Person;
let bob: Person;
beforeAll(async () => {
  meKs = await keystore("me");
  bobKs = await keystore("bob");
  me = person(meKs);
  bob = person(bobKs);
});
afterAll(() => {
  meKs.lock();
  bobKs.lock();
});

/** What the page does with the keys it was given: seals a small body and reports the roots. */
async function pageSide(begun: { bodyCtx: string; sealed: string }, text = "hello from the page") {
  const keys = open(begun.sealed);
  const data = new TextEncoder().encode(text);
  const r = await v2.sealBundleWithKeys({
    keys: { encKey: unb64u(keys.body.encKey), noncePrefix: unb64u(keys.body.noncePrefix) },
    bodyCtx: unb64u(begun.bodyCtx),
    bundle: {
      title: "t",
      message: "m",
      files: [
        {
          name: "a.txt",
          mime: "text/plain",
          mtime: 1n,
          size: BigInt(data.length),
          stream: async function* () {
            yield data;
          },
        },
      ],
    },
    onBodyChunk: () => {},
  });
  return {
    body: {
      chunkCount: r.body.chunkCount,
      sizePadded: r.body.sizePadded,
      root: b64u(r.body.root),
      indexHash: b64u(r.body.indexHash),
    },
    fileCount: r.fileCount,
  };
}

describe("seal/begin and seal/finish", () => {
  it("the page seals from derived keys only; the bridge signs once; another member opens it", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, asked } = ctxFor(meKs, w.chain, seals);
    const begun = (await sealBegin.run(ctx, { room: hex(roomId), privacy: 1 })) as {
      sealId: string;
      bodyCtx: string;
      salt: string;
      sealed: string;
    };
    expect(seals.size).toBe(1);
    const keys = open(begun.sealed);
    expect(Object.keys(keys).sort()).toEqual(["body", "fileIndex", "thumbs"]); // no DEK, no room key
    expect(Object.keys(keys.thumbs)).toHaveLength(63);
    const page = await pageSide(begun);
    const out = (await sealFinish.run(ctx, {
      sealId: begun.sealId,
      ...page,
      recipients: [{ card: b64u(cardOf(me.id)) }, { card: b64u(cardOf(bob.id)) }],
      bodyUris: ["liro+https://gateway.example/blob/1"],
    })) as {
      manifest: string;
      manifestHash: string;
      envelope: string;
      docId: string;
      epoch: string;
      recipients: number;
      sealed: string;
    };
    // the prompt: facts the bridge derived
    expect(asked).toHaveLength(1);
    const text = asked[0]?.lines.join("\n") as string;
    expect(text).toContain(me.address);
    expect(text).toContain(bob.address);
    expect(text).toContain(hex(roomId));
    expect(text).toContain(hex(contract));
    expect(text).toContain("NEW document");
    expect(asked[0]?.typeCount).toBeUndefined();
    expect(seals.size).toBe(0); // a state makes one document
    // the document is a valid v2 document: anchor it in the fake chain and open it as Bob
    w.state.anchored = {
      manifestHash: unb64u(
        out.manifestHash.length === 64
          ? b64u(Uint8Array.from(Buffer.from(out.manifestHash, "hex")))
          : out.manifestHash,
      ),
      epoch: 0n,
    };
    const opened = await v2.unwrapForPage({
      envelopeBytes: unb64u(out.envelope),
      docId: Uint8Array.from(Buffer.from(out.docId, "hex")),
      reader: w.chain.reader,
      keys: w.chain.keys,
      contract: w.chain.contract,
      expected: w.chain.expected,
      address: bob.address,
      generations: bobKs.handle.sealKeysToTry(),
    });
    expect(opened.report.ok).toBe(true);
    // the gateway's verifier registered at upload is the SHA-256 of the token this member's open yields
    expect(createHash("sha256").update(opened.keys.memberFetchToken).digest("hex")).toBe(
      (out as unknown as { memberFetchVerifier: string }).memberFetchVerifier,
    );
    expect(opened.keys.body.encKey.length).toBe(32);
    v2.wipePageKeys(opened.keys);
    // the secrets of the seal came back sealed, not in the clear
    const secrets = open(out.sealed);
    expect(secrets).toHaveProperty("roomTagKeys");
    expect(JSON.stringify({ ...out, sealed: "…" })).not.toContain(
      Object.values(secrets.roomTagKeys as Record<string, string>)[0] ?? "~none~",
    );
  });

  it("the answer carries the member fetch verifier, a fresh one for every document", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const seal = async () => {
      const { ctx } = ctxFor(meKs, w.chain, seals);
      const b = (await sealBegin.run(ctx, { room: hex(roomId), privacy: 1 })) as {
        sealId: string;
        bodyCtx: string;
        sealed: string;
      };
      const page = await pageSide(b);
      return (await sealFinish.run(ctx, {
        sealId: b.sealId,
        ...page,
        recipients: [{ card: b64u(cardOf(me.id)) }],
        bodyUris: [],
      })) as { memberFetchVerifier: string };
    };
    const a = await seal();
    const b = await seal();
    expect(a.memberFetchVerifier).toMatch(/^[0-9a-f]{64}$/);
    expect(b.memberFetchVerifier).toMatch(/^[0-9a-f]{64}$/);
    expect(a.memberFetchVerifier).not.toBe(b.memberFetchVerifier); // a new key and content id each time
  });

  it("a refusal ends the seal and returns nothing; a bad card or a failed check leaves it so the page can fix and retry", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const begin = async (c: RouteCtx) =>
      (await sealBegin.run(c, { room: hex(roomId), privacy: 0 })) as {
        sealId: string;
        bodyCtx: string;
        sealed: string;
      };
    {
      const { ctx } = ctxFor(meKs, w.chain, seals, { answer: false });
      const b = await begin(ctx);
      const page = await pageSide(b);
      const body = {
        sealId: b.sealId,
        ...page,
        recipients: [{ card: b64u(cardOf(me.id)) }],
        bodyUris: [],
      };
      expect(await code(sealFinish.run(ctx, body))).toBe("CONFIRM_REFUSED");
      expect(seals.size).toBe(0);
      expect(await code(sealFinish.run(ctx, body))).toBe("BAD_PARAMS"); // the seal is gone
    }
    {
      const { ctx, asked } = ctxFor(meKs, w.chain, seals);
      const b = await begin(ctx);
      const page = await pageSide(b);
      w.state.watermark = BigInt(T0 + 60); // Bob raised his watermark above the card's issue time
      const bad = await sealFinish
        .run(ctx, {
          sealId: b.sealId,
          ...page,
          recipients: [{ card: b64u(cardOf(me.id)) }, { card: b64u(cardOf(bob.id)) }],
          bodyUris: [],
        })
        .catch((e: SignerError) => e);
      expect((bad as SignerError).code).toBe("CARD_INVALID");
      expect((bad as SignerError).message).toContain(me.address); // names the account whose card is void
      expect(asked).toHaveLength(0);
      expect(seals.size).toBe(1); // still there
      w.state.watermark = 0n;
      const ok = await sealFinish.run(ctx, {
        sealId: b.sealId,
        ...page,
        recipients: [{ card: b64u(cardOf(me.id)) }, { card: b64u(cardOf(bob.id)) }],
        bodyUris: [],
      });
      expect(ok).toHaveProperty("envelope");
    }
  });

  it("only an uploader of the room can begin, and a stale or wrong continuation is refused", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx } = ctxFor(meKs, w.chain, seals);
    w.state.uploader = false;
    expect(await code(sealBegin.run(ctx, { room: hex(roomId), privacy: 1 }))).toBe(
      "NOT_AN_UPLOADER",
    );
    w.state.uploader = true;
    const prev = rnd(32);
    const doc = rnd(32);
    const cont = {
      room: hex(roomId),
      privacy: 1,
      epoch: "1",
      docId: hex(doc),
      prevManifestHash: hex(prev),
      docNonce: hex(rnd(16)),
    };
    expect(await code(sealBegin.run(ctx, cont))).toBe("WRONG_EPOCH"); // nothing anchored
    w.state.anchored = { manifestHash: prev, epoch: 0n };
    expect(await code(sealBegin.run(ctx, cont))).toBeUndefined();
    expect(await code(sealBegin.run(ctx, { ...cont, prevManifestHash: hex(rnd(32)) }))).toBe(
      "WRONG_EPOCH",
    );
    expect(await code(sealBegin.run(ctx, { ...cont, epoch: "3" }))).toBe("WRONG_EPOCH");
    expect(await code(sealBegin.run(ctx, { room: hex(roomId), privacy: 1, docId: hex(doc) }))).toBe(
      "BAD_PARAMS",
    ); // a first version has no docId
  });

  it("the page's numbers are checked: a size that is not a padded size is refused and a count of zero too", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx } = ctxFor(meKs, w.chain, seals);
    const b = (await sealBegin.run(ctx, { room: hex(roomId), privacy: 1 })) as {
      sealId: string;
      bodyCtx: string;
      sealed: string;
    };
    const page = await pageSide(b);
    const recipients = [{ card: b64u(cardOf(me.id)) }];
    const fin = (over: object) =>
      sealFinish.run(ctx, {
        sealId: b.sealId,
        ...page,
        recipients,
        bodyUris: [],
        ...over,
      } as never);
    expect(await code(fin({ body: { ...page.body, sizePadded: 12_345 } }))).toBe("BAD_PARAMS");
    expect(await code(fin({ body: { ...page.body, chunkCount: 99 } }))).toBe("BAD_PARAMS");
    expect(await code(fin({ fileCount: 0 }))).toBe("BAD_PARAMS");
    expect(await code(fin({ bodyUris: ["https://not-allowed.example/x"] }))).toBe("BAD_PARAMS");
    expect(seals.size).toBe(1); // still usable once the numbers are right
    expect(await code(fin({}))).toBeUndefined();
  });

  it("a contract that is not the pinned one is refused before anything is made", async () => {
    const w = world(me);
    w.chain.contract.codeHash = `0x${"00".repeat(32)}`;
    const seals = new SealStore(() => T0 * 1000);
    expect(
      await code(
        sealBegin.run(ctxFor(meKs, w.chain, seals).ctx, { room: hex(roomId), privacy: 1 }),
      ),
    ).toBe("CODEHASH_MISMATCH");
    expect(seals.size).toBe(0);
  });

  it("recipients: a duplicate, a card for another network and a missing registration are refused naming them", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx } = ctxFor(meKs, w.chain, seals);
    const b = (await sealBegin.run(ctx, { room: hex(roomId), privacy: 1 })) as {
      sealId: string;
      bodyCtx: string;
      sealed: string;
    };
    const page = await pageSide(b);
    const fin = (recipients: unknown) =>
      sealFinish.run(ctx, { sealId: b.sealId, ...page, recipients, bodyUris: [] } as never);
    const mine = b64u(cardOf(me.id));
    expect(await code(fin([{ card: mine }, { card: mine }]))).toBe("BAD_PARAMS");
    expect(await code(fin([]))).toBe("BAD_PARAMS");
    expect(await code(fin([{ card: "AAAA" }]))).toBe("BAD_PARAMS");
    expect(await code(fin([{ card: mine, extra: 1 }]))).toBe("BAD_PARAMS");
    registry.delete(hex(hex20(bob.address)));
    const missing = await fin([{ card: mine }, { card: b64u(cardOf(bob.id)) }]).catch(
      (e: SignerError) => e,
    );
    expect((missing as SignerError).message).toContain(bob.address);
    registry.set(hex(hex20(bob.address)), bob);
  });

  it("more than sixteen recipients need the count typed", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, asked } = ctxFor(meKs, w.chain, seals);
    const b = (await sealBegin.run(ctx, { room: hex(roomId), privacy: 1 })) as {
      sealId: string;
      bodyCtx: string;
      sealed: string;
    };
    const page = await pageSide(b);
    const many: Person[] = [me];
    for (let i = 0; i < 17; i++) {
      const d = await newKeystoreData({
        mnemonic: generateMnemonic(256),
        network: "diana",
        sendNetworks: [],
      });
      const h = await handleFromData(d);
      many.push({ address: h.address, id: h.identity() });
      registry.set(hex(hex20(h.address)), many[many.length - 1] as Person);
    }
    await sealFinish.run(ctx, {
      sealId: b.sealId,
      ...page,
      recipients: many.map((p) => ({ card: b64u(cardOf(p.id)) })),
      bodyUris: [],
    });
    expect(asked[0]?.typeCount).toBe(18);
    expect(asked[0]?.lines.join("\n")).toContain("and 10 more");
  });

  it("seals belong to their session, expire, are limited to four per session and are wiped on lock", async () => {
    const w = world(me);
    let t = T0 * 1000;
    const seals = new SealStore(() => t);
    const mk = (sessionId: string) => ctxFor(meKs, w.chain, seals, { sessionId }).ctx;
    const ids: string[] = [];
    for (let i = 0; i < 4; i++)
      ids.push(
        ((await sealBegin.run(mk("s1"), { room: hex(roomId), privacy: 1 })) as { sealId: string })
          .sealId,
      );
    expect(await code(sealBegin.run(mk("s1"), { room: hex(roomId), privacy: 1 }))).toBe(
      "RATE_LIMITED",
    );
    expect(seals.size).toBe(4);
    // another session cannot finish them
    const page = {
      body: { chunkCount: 1, sizePadded: 1, root: b64u(rnd(32)), indexHash: b64u(rnd(32)) },
      fileCount: 1,
    };
    expect(
      await code(
        sealFinish.run(mk("s2"), {
          sealId: ids[0],
          ...page,
          recipients: [{ card: b64u(cardOf(me.id)) }],
          bodyUris: [],
        }),
      ),
    ).toBe("BAD_PARAMS");
    // expiry
    t += 31 * 60_000;
    expect(
      await code(
        sealFinish.run(mk("s1"), {
          sealId: ids[1],
          ...page,
          recipients: [{ card: b64u(cardOf(me.id)) }],
          bodyUris: [],
        }),
      ),
    ).toBe("BAD_PARAMS");
    // lock wipes every state
    const fresh = (
      (await sealBegin.run(mk("s1"), { room: hex(roomId), privacy: 1 })) as { sealId: string }
    ).sealId;
    const state = seals.peek("s1", fresh).state;
    seals.wipeAll();
    expect(state.alive).toBe(false);
    expect(seals.size).toBe(0);
  });
});
