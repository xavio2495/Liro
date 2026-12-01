import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isLiroError, type KeyResolver, mldsaKeyFingerprint } from "@liro/envelope";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { issueCard } from "../src/card.js";
import type { ChainState } from "../src/chain.js";
import { type Network, SignerError } from "../src/config.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import { loadCards, restResolver } from "../src/resolver.js";
import {
  type DocRecord,
  openFile,
  parseDocId,
  parseEpoch,
  parseMembers,
  type RoomChain,
  sealFile,
} from "../src/room.js";

const NET: Network = {
  chainId: "qorechain-diana",
  rest: "https://rest.invalid",
  rpc: "https://rpc.invalid",
  evmRpc: "https://evm.invalid",
};
const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);
const hexToBytes = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));

let owner: Identity;
let alice: Identity;
let bob: Identity;
let outsider: Identity;
let dir: string;
let cardsDir: string;

const keyState = (who: Identity): Pick<ChainState, "pqc" | "kem"> => ({
  pqc: { registered: true, publicKey: who.pqc.publicKey },
  kem: { registered: true, publicKey: who.seal.mlkemPublicKey },
});

/** Fake REST registry: addresses listed in `registry` are registered; `broken` makes every read fail like a 503. */
function fakeResolver(
  registry: Identity[],
  opts: { broken?: boolean; cards?: boolean } = {},
): KeyResolver {
  const cards = new Map(
    registry.map((who) => [
      who.address,
      issueCard(who, NET.chainId, keyState(who), new Date(NOW - 3_600_000)),
    ]),
  );
  return restResolver({
    net: NET,
    ...(opts.cards === false ? {} : { cards }),
    readKeys: async (_net, address) => {
      if (opts.broken) throw new SignerError("NETWORK_UNAVAILABLE", "HTTP 503");
      const who = registry.find((x) => x.address === address);
      return who ? keyState(who) : { pqc: { registered: false }, kem: { registered: false } };
    },
  });
}

function fakeChain(records: Map<string, DocRecord>, live = true): RoomChain {
  const key = (d: Uint8Array) => Buffer.from(d).toString("hex");
  return {
    getDocument: async (docId) => records.get(key(docId)) ?? null,
    hasAccess: async () => live,
  };
}

const recordOf = (s: Awaited<ReturnType<typeof sealFile>>, uploader: Identity): DocRecord => ({
  uploader: uploader.evmAddress,
  manifestHash: hexToBytes(s.manifestHash),
  bodyHash: hexToBytes(s.bodyHash),
  uri: s.uri,
  memberSetDigest: hexToBytes(s.memberSetDigest),
  epoch: BigInt(s.epoch),
});

let n = 0;
async function sealDoc(
  over: { who?: Identity; members?: string[]; epoch?: bigint; resolver?: KeyResolver } = {},
) {
  const out = join(dir, `out${n++}`);
  const file = join(dir, `doc${n}.txt`);
  writeFileSync(file, "Term sheet: wire $2.0M to Owner Holdings");
  const docId = parseDocId(`term-sheet-${n}`);
  const summary = await sealFile({
    id: over.who ?? owner,
    net: NET,
    file,
    docId,
    members: over.members ?? [owner.address, alice.address, bob.address],
    epoch: over.epoch ?? 0n,
    outDir: out,
    resolver: over.resolver ?? fakeResolver([owner, alice, bob, outsider]),
    now: () => NOW,
  });
  return { summary, docId, out };
}

beforeAll(async () => {
  [owner, alice, bob, outsider] = await Promise.all([
    deriveIdentity(generateMnemonic(128)),
    deriveIdentity(generateMnemonic(128)),
    deriveIdentity(generateMnemonic(128)),
    deriveIdentity(generateMnemonic(128)),
  ]);
  dir = mkdtempSync(join(tmpdir(), "liro-room-"));
  cardsDir = join(dir, "cards");
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const code = async (p: Promise<unknown>): Promise<string> => {
  try {
    await p;
  } catch (e) {
    if (e instanceof SignerError) return e.code;
    if (isLiroError(e)) return e.code;
    return `other:${String(e)}`;
  }
  return "OK";
};

describe("seal -> open round trip (offline)", () => {
  it("members open the document; the summary is registerDocument's arguments", async () => {
    const { summary, docId } = await sealDoc();
    expect(summary.docId).toMatch(/^0x[0-9a-f]{64}$/);
    for (const f of [summary.manifestHash, summary.bodyHash, summary.memberSetDigest]) {
      expect(f).toMatch(/^0x[0-9a-f]{64}$/);
    }
    expect(summary.epoch).toBe("0");
    // Content-addressed: the signed manifest carries liro:body/<body hash hex>, and so does the summary.
    expect(summary.uri).toBe(`liro:body/${summary.bodyHash.slice(2)}`);
    expect(summary.warnings).toEqual([]);
    expect(existsSync(summary.envelopeFile) && existsSync(summary.bodyFile)).toBe(true);

    const chain = fakeChain(
      new Map([[Buffer.from(docId).toString("hex"), recordOf(summary, owner)]]),
    );
    for (const [i, who] of [alice, bob, owner].entries()) {
      const out = join(dir, `plain${n}-${i}`);
      const r = await openFile({
        id: who,
        net: NET,
        envelopeFile: summary.envelopeFile,
        docId,
        chain,
        resolver: fakeResolver([owner, alice, bob]),
        outFile: out,
      });
      expect(readFileSync(out, "utf8")).toBe("Term sheet: wire $2.0M to Owner Holdings");
      expect(r.plaintextBytes).toBe(40);
      expect(r.grantLive).toBe(true);
      expect(statSync(out).mode & 0o777).toBe(0o600);
      expect(JSON.stringify(r)).not.toContain("Term sheet");
    }
  });

  it("warns when the uploader is not a member, and says so when no grant is live", async () => {
    const { summary, docId } = await sealDoc({ members: [alice.address, bob.address] });
    expect(summary.warnings[0]).toMatch(/uploader is not in --to/);
    const chain = fakeChain(
      new Map([[Buffer.from(docId).toString("hex"), recordOf(summary, owner)]]),
      false,
    );
    const r = await openFile({
      id: alice,
      net: NET,
      envelopeFile: summary.envelopeFile,
      docId,
      chain,
      resolver: fakeResolver([owner, alice, bob]),
      outFile: join(dir, `plain-nogrant-${n}`),
    });
    expect(r.grantLive).toBe(false);
    expect(r.warnings[0]).toMatch(/no live grant/);
  });

  it("never overwrites: a second seal into the same dir and an existing plaintext file both refuse", async () => {
    const { summary, docId, out } = await sealDoc({ epoch: 0n });
    await expect(
      sealFile({
        id: owner,
        net: NET,
        file: join(dir, `doc${n}.txt`),
        docId,
        members: [owner.address, alice.address],
        epoch: 0n,
        outDir: out,
        resolver: fakeResolver([owner, alice]),
        now: () => NOW,
      }),
    ).rejects.toMatchObject({ code: "EXISTS" });
    const chain = fakeChain(
      new Map([[Buffer.from(docId).toString("hex"), recordOf(summary, owner)]]),
    );
    const plain = join(dir, `plain-exists-${n}`);
    writeFileSync(plain, "precious");
    expect(
      await code(
        openFile({
          id: alice,
          net: NET,
          envelopeFile: summary.envelopeFile,
          docId,
          chain,
          resolver: fakeResolver([owner]),
          outFile: plain,
        }),
      ),
    ).toBe("EXISTS");
    expect(readFileSync(plain, "utf8")).toBe("precious");
  });
});

describe("open trusts the contract record, not the envelope", () => {
  async function opened(
    mutate: (r: DocRecord) => DocRecord | null,
    who = alice,
    docIdOverride?: Uint8Array,
  ) {
    const { summary, docId } = await sealDoc();
    const rec = mutate(recordOf(summary, owner));
    const records = new Map<string, DocRecord>();
    if (rec) records.set(Buffer.from(docId).toString("hex"), rec);
    return code(
      openFile({
        id: who,
        net: NET,
        envelopeFile: summary.envelopeFile,
        docId: docIdOverride ?? docId,
        chain: fakeChain(records),
        resolver: fakeResolver([owner, alice, bob]),
        outFile: join(dir, `plain-${n}-${Math.random().toString(16).slice(2)}`),
      }),
    );
  }

  it("a document the contract does not know -> DOC_NOT_REGISTERED", async () => {
    expect(await opened(() => null)).toBe("DOC_NOT_REGISTERED");
  });
  it("another uploader on record (co-recipient forgery) -> UPLOADER_MISMATCH", async () => {
    expect(await opened((r) => ({ ...r, uploader: bob.evmAddress }))).toBe("UPLOADER_MISMATCH");
  });
  it("a different manifest hash on record -> MANIFEST_NOT_ANCHORED", async () => {
    expect(await opened((r) => ({ ...r, manifestHash: new Uint8Array(32).fill(9) }))).toBe(
      "MANIFEST_NOT_ANCHORED",
    );
  });
  it("the room moved to a later epoch -> EPOCH_STALE", async () => {
    expect(await opened((r) => ({ ...r, epoch: 1n }))).toBe("EPOCH_STALE");
  });
  it("a non-member -> NOT_A_RECIPIENT", async () => {
    expect(await opened((r) => r, outsider)).toBe("NOT_A_RECIPIENT");
  });
  it("an envelope presented under another docId -> CONTEXT_MISMATCH (when the record exists for that id)", async () => {
    const { summary } = await sealDoc();
    const other = parseDocId("some-other-doc");
    const records = new Map([[Buffer.from(other).toString("hex"), recordOf(summary, owner)]]);
    const c = await code(
      openFile({
        id: alice,
        net: NET,
        envelopeFile: summary.envelopeFile,
        docId: other,
        chain: fakeChain(records),
        resolver: fakeResolver([owner, alice, bob]),
        outFile: join(dir, `plain-other-${n}`),
      }),
    );
    expect(c).toBe("CONTEXT_MISMATCH");
  });
  it("a tampered envelope file -> BAD_SIGNATURE or MALFORMED_MANIFEST, never an open", async () => {
    const { summary, docId } = await sealDoc();
    const bytes = readFileSync(summary.envelopeFile);
    bytes[bytes.length - 3] = (bytes[bytes.length - 3] as number) ^ 1; // inside the signature
    const bad = join(dir, `tampered-${n}.envelope`);
    writeFileSync(bad, bytes);
    writeFileSync(bad.replace(/\.envelope$/, ".body"), readFileSync(summary.bodyFile));
    const chain = fakeChain(
      new Map([[Buffer.from(docId).toString("hex"), recordOf(summary, owner)]]),
    );
    const c = await code(
      openFile({
        id: alice,
        net: NET,
        envelopeFile: bad,
        docId,
        chain,
        resolver: fakeResolver([owner, alice]),
        outFile: join(dir, `plain-t-${n}`),
      }),
    );
    expect(c).toBe("BAD_SIGNATURE");
  });
});

describe("seal refuses before it signs", () => {
  it("a recipient without a card -> RECIPIENT_UNVERIFIED", async () => {
    expect(
      await code(sealDoc({ resolver: fakeResolver([owner, alice, bob], { cards: false }) })),
    ).toBe("RECIPIENT_UNVERIFIED");
  });
  it("an unregistered recipient -> RECIPIENT_UNRESOLVED", async () => {
    expect(
      await code(
        sealDoc({ members: [owner.address, outsider.address], resolver: fakeResolver([owner]) }),
      ),
    ).toBe("RECIPIENT_UNRESOLVED");
  });
  it("a REST outage is never read as 'not registered': NETWORK_UNAVAILABLE at the uploader check", async () => {
    expect(
      await code(sealDoc({ resolver: fakeResolver([owner, alice, bob], { broken: true }) })),
    ).toBe("NETWORK_UNAVAILABLE");
  });
  it("an outage while looking up a recipient -> RESOLVER_FAILED", async () => {
    const ok = fakeResolver([owner, alice, bob]);
    const flaky: KeyResolver = {
      resolve: async (address) => {
        if (address === bob.address) throw new SignerError("NETWORK_UNAVAILABLE", "HTTP 503");
        return ok.resolve(address);
      },
    };
    expect(await code(sealDoc({ resolver: flaky }))).toBe("RESOLVER_FAILED");
  });
  it("sealing as an account with no ML-DSA key on chain -> ORDER_NEEDS_PQC_KEY", async () => {
    expect(
      await code(
        sealDoc({ who: outsider, members: [alice.address], resolver: fakeResolver([alice]) }),
      ),
    ).toBe("ORDER_NEEDS_PQC_KEY");
  });
  it("the on-chain ML-DSA key is not this mnemonic's -> PQC_KEY_MISMATCH", async () => {
    const resolver: KeyResolver = {
      resolve: async (address) => ({
        address,
        mldsaPublicKey: (address === owner.address ? alice : owner).pqc.publicKey,
        mlkemPublicKey: alice.seal.mlkemPublicKey,
      }),
    };
    expect(await code(sealDoc({ resolver }))).toBe("PQC_KEY_MISMATCH");
  });
});

describe("argument parsing", () => {
  it("docId: 0x bytes32 as given, labels hashed, anything else refused", () => {
    const h = `0x${"ab".repeat(32)}`;
    expect(Buffer.from(parseDocId(h)).toString("hex")).toBe("ab".repeat(32));
    expect(parseDocId("term-sheet")).toHaveLength(32);
    expect(parseDocId("term-sheet")).toEqual(parseDocId("term-sheet"));
    expect(parseDocId("term-sheet")).not.toEqual(parseDocId("term-sheet-2"));
    for (const bad of [
      "0x1234",
      `0x${"AB".repeat(32)}`,
      "Has Space",
      "UPPER",
      "",
      "x".repeat(65),
    ]) {
      expect(() => parseDocId(bad)).toThrow(SignerError);
    }
  });
  it("epoch: only canonical non-negative integers below 2^64", () => {
    expect(parseEpoch("0")).toBe(0n);
    expect(parseEpoch("18446744073709551615")).toBe(2n ** 64n - 1n);
    for (const bad of ["-1", "01", "1e3", "1.5", "", "18446744073709551616", "0x10", " 1"]) {
      expect(() => parseEpoch(bad)).toThrow(SignerError);
    }
  });
  it("members: valid lowercase qor1, no duplicates", () => {
    expect(parseMembers(`${alice.address},${bob.address}`)).toEqual([alice.address, bob.address]);
    expect(() => parseMembers(`${alice.address},${alice.address}`)).toThrow(SignerError);
    expect(() => parseMembers(alice.address.toUpperCase())).toThrow(SignerError);
    expect(() => parseMembers("")).toThrow(SignerError);
    expect(() => parseMembers("qor1notanaddress")).toThrow(SignerError);
  });
});

describe("cards directory", () => {
  it("loads cards by address; a stray or broken json file is an error, not silently skipped", () => {
    const d = join(dir, "cards-ok");
    mkdirSync(d, { recursive: true });
    writeFileSync(
      join(d, "a.json"),
      JSON.stringify(issueCard(alice, NET.chainId, keyState(alice))),
    );
    writeFileSync(join(d, "notes.txt"), "ignored");
    expect([...loadCards(d).keys()]).toEqual([alice.address]);
    writeFileSync(join(d, "b.json"), "{ not json");
    expect(() => loadCards(d)).toThrow(/CARD_FILE_INVALID|not valid JSON/);
    rmSync(join(d, "b.json"));
    writeFileSync(join(d, "c.json"), JSON.stringify({ hello: "world" }));
    expect(() => loadCards(d)).toThrow(SignerError);
    rmSync(join(d, "c.json"));
    writeFileSync(
      join(d, "dup.json"),
      JSON.stringify(issueCard(alice, NET.chainId, keyState(alice))),
    );
    expect(() => loadCards(d)).toThrow(/two cards/);
  });
  it("restResolver returns null only when nothing is registered, and throws on transport errors", async () => {
    const r = fakeResolver([alice]);
    expect(await r.resolve(bob.address)).toBeNull();
    const hit = await r.resolve(alice.address);
    expect(hit?.mlkemPublicKey).toEqual(alice.seal.mlkemPublicKey);
    expect(hit?.mldsaPublicKey).toEqual(alice.pqc.publicKey);
    expect(hit?.card?.address).toBe(alice.address);
    await expect(fakeResolver([alice], { broken: true }).resolve(alice.address)).rejects.toThrow(
      /503/,
    );
    await expect(r.resolve("QOR1UPPER")).rejects.toThrow(SignerError);
  });
});

describe("SEC-05: open pins the room owner's key", () => {
  const open = async (over: {
    pin?: { address: string; keyFingerprint: string };
    registry?: Identity[];
    uploader?: Identity;
  }) => {
    const { summary, docId } = await sealDoc();
    const chain = fakeChain(
      new Map([[Buffer.from(docId).toString("hex"), recordOf(summary, over.uploader ?? owner)]]),
    );
    return openFile({
      id: alice,
      net: NET,
      envelopeFile: summary.envelopeFile,
      docId,
      chain,
      resolver: fakeResolver(over.registry ?? [owner, alice, bob]),
      outFile: join(dir, `pin-plain${n++}`),
      ...(over.pin ? { ownerPin: over.pin } : {}),
    });
  };
  const pinFor = (who: Identity) => ({
    address: who.address,
    keyFingerprint: mldsaKeyFingerprint(who.pqc.publicKey),
  });

  it("without a pin (a contract of your own) the summary says there was none", async () => {
    expect((await open({})).ownerPin).toBe("none");
  });

  it("with the right pin the document opens and the summary says it matched", async () => {
    expect((await open({ pin: pinFor(owner) })).ownerPin).toBe("matched");
  });

  it("a registry that returns a DIFFERENT ML-DSA key for the owner is refused (a lying gateway)", async () => {
    // the pin was taken from outsider's key; the registry answers with owner's real key under owner's address
    const pin = {
      address: owner.address,
      keyFingerprint: mldsaKeyFingerprint(outsider.pqc.publicKey),
    };
    expect(await code(open({ pin }))).toBe("OWNER_KEY_MISMATCH");
  });

  it("a document uploaded by anyone but the pinned owner is refused before any key is fetched", async () => {
    expect(await code(open({ pin: pinFor(owner), uploader: bob }))).toBe("OWNER_KEY_MISMATCH");
  });
});
