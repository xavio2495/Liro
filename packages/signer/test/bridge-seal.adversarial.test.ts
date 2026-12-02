import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { v2 } from "@liro/envelope";
import { bech32ToHex, generateMnemonic } from "@qorechain/sdk";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { aadResponse, b64u, openField, sealField, unb64u } from "../src/bridge/crypto.js";
import { type ChainContext, type RouteCtx } from "../src/bridge/routes.js";
import { sealBegin, sealFinish } from "../src/bridge/routes-seal.js";
import { SealStore } from "../src/bridge/seal-store.js";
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
const root = mkdtempSync(join(tmpdir(), "liro-seal-adv-"));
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

// ---- adversarial probes of the seal route ----------------------------------------------------------------------------------

function cardWith(
  p: Person,
  o: { at?: Date; net?: Network; kemHeight?: bigint; seq?: bigint } = {},
): Uint8Array {
  return issueCardV2({
    id: p.id,
    net: o.net ?? NET,
    state: {
      pqc: { registered: true, publicKey: p.id.pqc.publicKey },
      kem: {
        registered: true,
        publicKey: p.id.seal.mlkemPublicKey,
        registeredHeight: o.kemHeight ?? 100n,
      },
    },
    seq: o.seq ?? 1n,
    now: o.at ?? NOW,
  }).bytes;
}

async function begun(
  w: ReturnType<typeof world>,
  seals: SealStore,
  o: Parameters<typeof ctxFor>[3] = {},
) {
  const { ctx, asked } = ctxFor(meKs, w.chain, seals, o);
  const b = (await sealBegin.run(ctx, { room: hex(roomId), privacy: 1 })) as {
    sealId: string;
    bodyCtx: string;
    salt: string;
    sealed: string;
  };
  const page = await pageSide(b);
  return { ctx, asked, b, page };
}

describe("seal/begin: who may start a document", () => {
  it("a caller who is not an uploader, or is revoked, compromised or not yet granted, gets no seal", async () => {
    const cases: Array<[string, (s: ReturnType<typeof world>["state"]) => void]> = [
      ["no role", (s) => void (s.uploader = false)],
    ];
    for (const [label, tweak] of cases) {
      const w = world(me);
      tweak(w.state);
      const seals = new SealStore(() => T0 * 1000);
      const { ctx } = ctxFor(meKs, w.chain, seals);
      expect(await code(sealBegin.run(ctx, { room: hex(roomId), privacy: 1 })), label).toBe(
        "NOT_AN_UPLOADER",
      );
      expect(seals.size, label).toBe(0);
    }
    for (const [label, iv] of [
      [
        "revoked",
        { grantedAt: 1n, revokedAt: BigInt(T0 - 5), compromisedSince: 0n, regranted: false },
      ],
      [
        "compromised",
        { grantedAt: 1n, revokedAt: 0n, compromisedSince: BigInt(T0 - 5), regranted: false },
      ],
      [
        "not yet granted",
        { grantedAt: BigInt(T0 + 100), revokedAt: 0n, compromisedSince: 0n, regranted: false },
      ],
      ["never held", { grantedAt: 0n, revokedAt: 0n, compromisedSince: 0n, regranted: false }],
    ] as const) {
      const w = world(me);
      (w.chain.reader as unknown as { uploaderInterval: unknown }).uploaderInterval = async () =>
        iv;
      const seals = new SealStore(() => T0 * 1000);
      const { ctx } = ctxFor(meKs, w.chain, seals);
      expect(await code(sealBegin.run(ctx, { room: hex(roomId), privacy: 1 })), label).toBe(
        "NOT_AN_UPLOADER",
      );
      expect(seals.size, label).toBe(0);
    }
  });

  it("a revocation between begin and finish stops the signature", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, b, page } = await begun(w, seals);
    w.state.uploader = false;
    expect(
      await code(
        sealFinish.run(ctx, {
          sealId: b.sealId,
          ...page,
          recipients: [{ card: b64u(cardWith(me)) }],
        }),
      ),
    ).toBe("NOT_AN_UPLOADER");
  });

  it("a later version must continue exactly the anchored one; a first version takes no previous-version fields", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx } = ctxFor(meKs, w.chain, seals);
    const prev = hex(rnd(32));
    const docId = hex(rnd(32));
    const base = {
      room: hex(roomId),
      privacy: 1,
      epoch: "1",
      docId,
      prevManifestHash: prev,
      docNonce: hex(rnd(16)).slice(0, 32),
    };
    expect(await code(sealBegin.run(ctx, base)), "document not anchored").toBe("WRONG_EPOCH");
    w.state.anchored = { manifestHash: rnd(32), epoch: 0n };
    expect(await code(sealBegin.run(ctx, base)), "other previous hash").toBe("WRONG_EPOCH");
    w.state.anchored = { manifestHash: unhexLocal(prev), epoch: 3n };
    expect(await code(sealBegin.run(ctx, base)), "chain already at 3").toBe("WRONG_EPOCH");
    expect(await code(sealBegin.run(ctx, { room: hex(roomId), privacy: 1, docId }))).toBe(
      "BAD_PARAMS",
    );
    expect(seals.size).toBe(0);
  });
});
const unhexLocal = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

describe("seal/finish: one use, one session, one document", () => {
  it("a seal cannot be finished twice, from another session, or after it expired", async () => {
    const w = world(me);
    let clock = T0 * 1000;
    const seals = new SealStore(() => clock);
    const { ctx, b, page } = await begun(w, seals);
    const body = { sealId: b.sealId, ...page, recipients: [{ card: b64u(cardWith(me)) }] };
    const other = ctxFor(meKs, w.chain, seals, { sessionId: "s2" }).ctx;
    expect(await code(sealFinish.run(other, body)), "another session").toBe("BAD_PARAMS");
    expect(await code(sealFinish.run(ctx, body)), "first use").toBeUndefined();
    expect(await code(sealFinish.run(ctx, body)), "second use").toBe("BAD_PARAMS");
    const w2 = world(me);
    const seals2 = new SealStore(() => clock);
    const x = await begun(w2, seals2);
    clock += 31 * 60_000;
    expect(
      await code(
        sealFinish.run(x.ctx, {
          sealId: x.b.sealId,
          ...x.page,
          recipients: [{ card: b64u(cardWith(me)) }],
        }),
      ),
      "after 30 minutes",
    ).toBe("BAD_PARAMS");
  });

  it("the DEK and the room key never leave: not in the begin answer, the sealed keys, the finish answer or its sealed secrets", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, b, page } = await begun(w, seals);
    const st = [
      ...(
        seals as unknown as { open: Map<string, { state: { dek: Uint8Array; rk: Uint8Array } }> }
      ).open.values(),
    ][0]?.state as {
      dek: Uint8Array;
      rk: Uint8Array;
    };
    const secretsHex = [hex(st.dek), b64u(st.dek), hex(st.rk), b64u(st.rk)];
    const out = (await sealFinish.run(ctx, {
      sealId: b.sealId,
      ...page,
      recipients: [{ card: b64u(cardWith(me)) }],
    })) as { sealed: string };
    const everything = [
      JSON.stringify(b),
      JSON.stringify(open(b.sealed)),
      JSON.stringify(out),
      JSON.stringify(open(out.sealed)),
    ].join("\n");
    for (const s of secretsHex) expect(everything).not.toContain(s);
  });
});

describe("seal/finish: every recipient card is judged against the chain", () => {
  async function tryCard(
    label: string,
    card: (w: ReturnType<typeof world>) => Uint8Array,
    tweak?: (w: ReturnType<typeof world>) => void,
  ) {
    const w = world(me);
    tweak?.(w);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, asked, b, page } = await begun(w, seals);
    const c = await code(
      sealFinish.run(ctx, {
        sealId: b.sealId,
        ...page,
        recipients: [{ card: b64u(cardWith(me)) }, { card: b64u(card(w)) }],
      }),
    );
    expect(c, label).toBe("CARD_INVALID");
    expect(asked, `${label}: no prompt for a bad card`).toHaveLength(0);
    expect(seals.size, `${label}: the seal stays so the page can fix the list`).toBe(1);
  }

  it("another network, an expired card, a replaced KEM key, a raised watermark, a forged signature and an unregistered account are refused before any prompt", async () => {
    const NET2 = { ...NET, chainId: "qorechain-vladi", evmChainId: 9801 } as unknown as Network;
    await tryCard("other network", () => cardWith(bob, { net: NET2 }));
    await tryCard("expired", () => cardWith(bob, { at: new Date((T0 - 400 * 86_400) * 1000) }));
    await tryCard("replaced KEM key (height differs)", () => cardWith(bob, { kemHeight: 99n }));
    await tryCard(
      "watermark above the card",
      () => cardWith(bob),
      (w) => void (w.state.watermark = BigInt(T0 + 100)),
    );
    await tryCard("forged signature", () => {
      const c = Uint8Array.from(cardWith(bob));
      c[c.length - 3] = (c[c.length - 3] as number) ^ 1;
      return c;
    });
    registry.delete(hex(hex20(bob.address)));
    try {
      await tryCard("account not registered", () => cardWith(bob));
    } finally {
      person(bobKs);
    }
  });

  it("the same account twice, and 513 recipients, are refused", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, b, page } = await begun(w, seals);
    const card = b64u(cardWith(me));
    expect(
      await code(
        sealFinish.run(ctx, { sealId: b.sealId, ...page, recipients: [{ card }, { card }] }),
      ),
    ).toBe("BAD_PARAMS");
    expect(
      await code(
        sealFinish.run(ctx, {
          sealId: b.sealId,
          ...page,
          recipients: Array.from({ length: 513 }, () => ({ card })),
        }),
      ),
    ).toBe("BAD_PARAMS");
  });
});

describe("seal/finish: what the person is shown", () => {
  it("more than 16 recipients: the first 8 are named, the person must type the count", async () => {
    const people: Person[] = [me];
    for (let i = 0; i < 17; i++) people.push(person(await keystore(`many${i}`)));
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, asked, b, page } = await begun(w, seals);
    await sealFinish.run(ctx, {
      sealId: b.sealId,
      ...page,
      recipients: people.map((p) => ({ card: b64u(cardWith(p)) })),
    });
    expect(asked[0]?.typeCount).toBe(18);
    const text = asked[0]?.lines.join("\n") as string;
    expect(people.slice(0, 8).every((p) => text.includes(p.address))).toBe(true);
    expect(people.slice(8).some((p) => text.includes(p.address))).toBe(false);
    expect(text).toContain("and 10 more");
  });

  it("sizes, counts and links that the format does not allow are refused before any prompt", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, asked, b, page } = await begun(w, seals);
    const rec = [{ card: b64u(cardWith(me)) }];
    const bad: Array<[string, Record<string, unknown>]> = [
      ["unpadded size", { body: { ...page.body, sizePadded: page.body.sizePadded + 1 } }],
      ["chunk count lies", { body: { ...page.body, chunkCount: page.body.chunkCount + 1 } }],
      ["zero files", { fileCount: 0 }],
      ["http link", { bodyUris: ["http://evil.example/x"] }],
      ["javascript link", { bodyUris: ["javascript:alert(1)"] }],
      ["link with a space", { bodyUris: ["liro+https://a b"] }],
      ["nine links", { bodyUris: Array.from({ length: 9 }, (_, i) => `liro+https://h/${i}`) }],
      [
        "preview index twice",
        {
          thumbs: [0, 0].map((index) => ({
            index,
            sizePadded: 16 * 1024 + 16,
            root: page.body.root,
          })),
        },
      ],
      [
        "preview of a wrong class",
        { thumbs: [{ index: 0, sizePadded: 1000, root: page.body.root }] },
      ],
    ];
    for (const [label, over] of bad)
      expect(
        await code(sealFinish.run(ctx, { sealId: b.sealId, ...page, recipients: rec, ...over })),
        label,
      ).toBe("BAD_PARAMS");
    expect(asked).toHaveLength(0);
  });

  // KNOWN GAP (reported to dev-1): the manifest the signer signs also carries `rosterUris` and `sidecarUris`, which the page
  // supplies, but the prompt shows only `bodyUris`. A page can point recipients' clients at a host the person never saw.
  it.fails("every link the manifest will carry is in the prompt, not only the body links", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, asked, b, page } = await begun(w, seals);
    await sealFinish.run(ctx, {
      sealId: b.sealId,
      ...page,
      recipients: [{ card: b64u(cardWith(me)) }],
      sidecarUris: ["liro+https://evil.example/s"],
      rosterUris: ["liro+https://evil.example/r"],
    });
    expect((asked[0]?.lines.join("\n") ?? "").includes("evil.example")).toBe(true);
  });

  // KNOWN GAP (reported to dev-1): the page chooses each recipient's access expiry, and the prompt does not show it.
  it.fails("a recipient whose access is limited in time is shown with the date", async () => {
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, asked, b, page } = await begun(w, seals);
    await sealFinish.run(ctx, {
      sealId: b.sealId,
      ...page,
      recipients: [
        { card: b64u(cardWith(me)) },
        { card: b64u(cardWith(bob)), expiresAt: String(T0 + 60) },
      ],
    });
    const text = asked[0]?.lines.join("\n") ?? "";
    expect(text).toMatch(/expire|until|valid/i);
  });
});

describe("seal/finish: the bridge locks while the person is deciding", () => {
  it("a refusal or a lock during the prompt wipes the seal and signs nothing", async () => {
    for (const refuse of [true]) {
      const w = world(me);
      const seals = new SealStore(() => T0 * 1000);
      const { ctx, b, page } = await begun(w, seals, { answer: !refuse });
      expect(
        await code(
          sealFinish.run(ctx, {
            sealId: b.sealId,
            ...page,
            recipients: [{ card: b64u(cardWith(me)) }],
          }),
        ),
      ).toBe("CONFIRM_REFUSED");
      expect(seals.size).toBe(0);
    }
    const w = world(me);
    const seals = new SealStore(() => T0 * 1000);
    const { ctx, b, page } = await begun(w, seals);
    ctx.confirm = async () => {
      seals.wipeAll(); // what a lock does
      throw new SignerError("LOCKED", "locked");
    };
    expect(
      await code(
        sealFinish.run(ctx, {
          sealId: b.sealId,
          ...page,
          recipients: [{ card: b64u(cardWith(me)) }],
        }),
      ),
    ).toBe("LOCKED");
    expect(seals.size).toBe(0);
  });
});
