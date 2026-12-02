import { mldsa87 } from "@qorechain/pqc";
import { generateSealKeys, recipientOf } from "@qorechain/qoreseal";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { qorToEvmAddress } from "../src/encoding.js";
import { fromHex } from "../src/v2/bytes.js";
import { type RoomContext, type SealedDocumentV2, sealDocumentV2 } from "../src/v2/document.js";
import { TRAILER_TYPE } from "../src/v2/envelope.js";
import { encodeHandover, signHandover } from "../src/v2/handover.js";
import { type SignerRef, signerHash } from "../src/v2/manifest.js";
import {
  type ChainReaderV2,
  ROOM_FLAGS,
  type RoleIntervalV2,
  type VerifyInputV2,
  verifyV2,
} from "../src/v2/verify.js";
import { rnd } from "./support/v2-fixtures.js";

const PIN = `0x${"6d".repeat(32)}`;
const ctx: RoomContext = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  contract: rnd(20),
  roomId: rnd(32),
  appId: "liro",
  purpose: "dataroom/doc",
};
const bundle = {
  title: "t",
  message: "m",
  files: [
    { name: "a.txt", mime: "text/plain", mtime: 1n, data: new TextEncoder().encode("hello") },
  ],
};

interface Acct {
  address: string;
  account20: Uint8Array;
  kp: ReturnType<typeof mldsa87.keygen>;
  ref: SignerRef;
}
const acct = (): Acct => {
  const account20 = rnd(20);
  const address = addressFromBytes(account20).bech32;
  return { address, account20, kp: mldsa87.keygen(), ref: { kind: 1, account: address } };
};

class FakeChain implements ChainReaderV2 {
  flags = 0;
  roomExists = true;
  docs = new Map<string, Array<{ hash: Uint8Array; at: bigint; block: bigint }>>();
  roles = new Map<string, RoleIntervalV2>();
  noHistory = false;
  noRoles = false;
  async room() {
    return this.roomExists ? { flags: this.flags } : null;
  }
  private key = (d: Uint8Array) => Buffer.from(d).toString("hex");
  anchor(docId: Uint8Array, hash: Uint8Array, at = 1_800_000_000n) {
    const arr = this.docs.get(this.key(docId)) ?? [];
    arr.push({ hash, at, block: 100n + BigInt(arr.length) });
    this.docs.set(this.key(docId), arr);
  }
  async getDocument(_r: Uint8Array, docId: Uint8Array) {
    const arr = this.docs.get(this.key(docId));
    if (!arr?.length) return null;
    const last = arr[arr.length - 1] as (typeof arr)[number];
    return {
      manifestHash: last.hash,
      epoch: BigInt(arr.length - 1),
      formatVersion: 2,
      status: 1,
      anchoredAt: last.at,
      anchoredBlock: last.block,
      registeredAt: (arr[0] as (typeof arr)[number]).at,
      registeredBlock: (arr[0] as (typeof arr)[number]).block,
    };
  }
  get anchorAt() {
    if (this.noHistory) return undefined;
    return async (_r: Uint8Array, docId: Uint8Array, epoch: bigint) => {
      const a = this.docs.get(this.key(docId))?.[Number(epoch)];
      return a
        ? { manifestHash: a.hash, anchoredAt: a.at, anchoredBlock: a.block, status: 1 }
        : null;
    };
  }
  get uploaderInterval() {
    if (this.noRoles) return undefined;
    return async (_r: Uint8Array, account20: Uint8Array) =>
      this.roles.get(this.key(account20)) ?? {
        grantedAt: 0n,
        revokedAt: 0n,
        compromisedSince: 0n,
        regranted: false,
      };
  }
  grant(a: Acct, over: Partial<RoleIntervalV2> = {}) {
    this.roles.set(this.key(a.account20), {
      grantedAt: 1n,
      revokedAt: 0n,
      compromisedSince: 0n,
      regranted: false,
      ...over,
    });
  }
}

const owner = acct();
const members = [0, 1].map(() => {
  const keys = generateSealKeys();
  const a = acct();
  return {
    keys,
    a,
    r: {
      address: a.address,
      recipient: recipientOf(keys),
      cardHash: rnd(32),
      cardBytes: rnd(60),
      expiresAt: 0n,
    },
  };
});
const keyMap = new Map<string, Uint8Array>();
const reg = (a: Acct) => keyMap.set(a.address, a.kp.publicKey);
reg(owner);
const keys = {
  resolve: async (ref: SignerRef) =>
    ref.kind === 3 ? ref.publicKey : (keyMap.get(ref.account) ?? null),
  account20: (address: string) => fromHex(qorToEvmAddress(address).slice(2)),
};

async function seal(
  signer: Acct | { ref: SignerRef; kp: { secretKey: Uint8Array } },
  over: Partial<Parameters<typeof sealDocumentV2>[0]> = {},
) {
  return sealDocumentV2({
    ctx,
    signer: { ref: signer.ref, secretKey: signer.kp.secretKey },
    privacy: 1,
    bundle,
    recipients: [members[0]!.r],
    bodyUris: [],
    ...over,
  });
}
const input = (
  chain: ChainReaderV2,
  d: SealedDocumentV2,
  over: Partial<VerifyInputV2> = {},
): VerifyInputV2 => ({
  envelopeBytes: d.envelopeBytes,
  docId: d.docId,
  reader: chain,
  keys,
  contract: { address: ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
  expected: {
    chainId: ctx.chainId,
    evmChainId: ctx.evmChainId,
    appId: ctx.appId,
    purpose: ctx.purpose,
  },
  ...over,
});
const status = (r: Awaited<ReturnType<typeof verifyV2>>, id: string) =>
  r.checks.find((c) => c.id === id)?.status;

describe("a genuine first version", () => {
  it("is authentic when every check passes, and lists body and roster as not checked", async () => {
    const chain = new FakeChain();
    chain.grant(owner);
    const d = await seal(owner);
    chain.anchor(d.docId, d.manifestHash);
    const r = await verifyV2(input(chain, d));
    expect(r.checks.filter((c) => c.status === "fail")).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.partial).toBe(false);
    expect(r.unchecked).toEqual(["body", "roster"]);
    expect(r.anchoredAt).toBe(1_800_000_000n);
    expect(r.isCurrent).toBe(true);
  });

  it("with the body supplied its chunk root and padded size are checked; a flipped chunk fails", async () => {
    const chain = new FakeChain();
    chain.grant(owner);
    const d = await seal(owner);
    chain.anchor(d.docId, d.manifestHash);
    expect(status(await verifyV2(input(chain, d, { bodyChunks: d.bodyChunks })), "body")).toBe(
      "pass",
    );
    const bad = d.bodyChunks.map((c) => c.slice());
    (bad[0] as Uint8Array)[1] = ((bad[0] as Uint8Array)[1] as number) ^ 1;
    const r = await verifyV2(input(chain, d, { bodyChunks: bad }));
    expect(status(r, "body")).toBe("fail");
    expect(r.ok).toBe(false);
  });
});

describe("what makes a document not verified", () => {
  it("a contract whose code is not pinned gates everything else: nothing else is read", async () => {
    const chain = new FakeChain();
    const d = await seal(owner);
    chain.anchor(d.docId, d.manifestHash);
    const r = await verifyV2(
      input(chain, d, {
        contract: {
          address: ctx.contract,
          codeHash: `0x${"ab".repeat(32)}`,
          pinnedCodeHashes: [PIN],
        },
      }),
    );
    expect(status(r, "contract")).toBe("fail");
    expect(status(r, "record")).toBe("skip");
    expect(r.ok).toBe(false);
    expect(
      status(
        await verifyV2(
          input(chain, d, {
            contract: {
              address: ctx.contract,
              codeHash: null,
              pinnedCodeHashes: [PIN],
              codeHashError: "503",
            },
          }),
        ),
        "contract",
      ),
    ).toBe("fail");
  });

  it("another chain, contract or purpose, an unknown room, a wrong docId and a missing record", async () => {
    const chain = new FakeChain();
    chain.grant(owner);
    const d = await seal(owner);
    chain.anchor(d.docId, d.manifestHash);
    expect(
      status(
        await verifyV2(
          input(chain, d, { expected: { ...input(chain, d).expected, purpose: "x/y" } }),
        ),
        "context",
      ),
    ).toBe("fail");
    expect(
      status(
        await verifyV2(
          input(chain, d, {
            contract: { address: rnd(20), codeHash: PIN, pinnedCodeHashes: [PIN] },
          }),
        ),
        "context",
      ),
    ).toBe("fail");
    const noRoom = new FakeChain();
    noRoom.roomExists = false;
    expect(status(await verifyV2(input(noRoom, d)), "room")).toBe("fail");
    expect(status(await verifyV2(input(chain, d, { docId: rnd(32) })), "docid")).toBe("fail");
    expect(status(await verifyV2(input(new FakeChain(), d)), "record")).toBe("fail");
  });

  it("junk anchored under the real document's key does not match the manifest", async () => {
    const chain = new FakeChain();
    chain.grant(owner);
    const d = await seal(owner);
    chain.anchor(d.docId, rnd(32));
    const r = await verifyV2(input(chain, d));
    expect(status(r, "anchor")).toBe("fail");
    expect(r.ok).toBe(false);
  });

  it("a signature under another key fails; an unresolvable key is a skip (partial), never authentic", async () => {
    const chain = new FakeChain();
    chain.grant(owner);
    const d = await seal(owner);
    chain.anchor(d.docId, d.manifestHash);
    const wrongKey = { ...keys, resolve: async () => mldsa87.keygen().publicKey };
    expect(status(await verifyV2(input(chain, d, { keys: wrongKey })), "signature")).toBe("fail");
    const none = await verifyV2(input(chain, d, { keys: { ...keys, resolve: async () => null } }));
    expect(status(none, "signature")).toBe("skip");
    expect(none.ok).toBe(false);
    expect(none.partial).toBe(true);
  });

  it("E-2: a relayer's own-key version of epoch 1, correctly chained, is NOT authorised and NOT verified", async () => {
    const relayer = acct();
    reg(relayer);
    const chain = new FakeChain();
    chain.grant(owner);
    const v0 = await seal(owner);
    chain.anchor(v0.docId, v0.manifestHash);
    const forged = await seal(relayer, {
      prior: {
        epoch: 1n,
        docId: v0.docId,
        prevManifestHash: v0.manifestHash,
        docNonce: v0.manifest.docNonce,
      },
    });
    chain.anchor(v0.docId, forged.manifestHash, 1_800_000_100n);
    const r = await verifyV2(
      input(chain, forged, { docId: v0.docId, epoch0Envelope: async () => v0.envelopeBytes }),
    );
    expect(status(r, "authorised")).toBe("fail");
    expect(status(r, "continuity")).toBe("fail");
    expect(r.ok).toBe(false);
  });

  it("E-2: an authorised account that is not the owner is 'sender changed' unless a signed hand-over names it, or the room is a team room", async () => {
    const other = acct();
    reg(other);
    const chain = new FakeChain();
    chain.grant(owner);
    chain.grant(other);
    const v0 = await seal(owner);
    chain.anchor(v0.docId, v0.manifestHash);
    const prior = {
      epoch: 1n,
      docId: v0.docId,
      prevManifestHash: v0.manifestHash,
      docNonce: v0.manifest.docNonce,
    };
    const v1 = await seal(other, { prior });
    chain.anchor(v0.docId, v1.manifestHash, 1_800_000_100n);
    const src = { docId: v0.docId, epoch0Envelope: async () => v0.envelopeBytes };
    const changed = await verifyV2(input(chain, v1, src));
    expect(status(changed, "authorised")).toBe("pass");
    expect(status(changed, "continuity")).toBe("fail");
    // with a hand-over from the owner to the other account, signed by the owner
    const st = {
      roomId: ctx.roomId,
      docId: v0.docId,
      fromSignerHash: signerHash(owner.ref),
      toSignerHash: signerHash(other.ref),
      effectiveEpoch: 1n,
    };
    const handover = encodeHandover({
      ...st,
      fromRef: owner.ref,
      signature: signHandover(owner.kp.secretKey, st),
    });
    const v1h = await seal(other, {
      prior,
      trailer: [{ type: TRAILER_TYPE.handover, bytes: handover }],
    });
    const chain2 = new FakeChain();
    chain2.grant(owner);
    chain2.grant(other);
    chain2.anchor(v0.docId, v0.manifestHash);
    chain2.anchor(v0.docId, v1h.manifestHash, 1_800_000_100n);
    const handed = await verifyV2(input(chain2, v1h, src));
    expect(status(handed, "continuity")).toBe("pass");
    expect(handed.ok).toBe(true);
    // a team room lets any uploader continue
    chain.flags = ROOM_FLAGS.TEAM_EDIT;
    const team = await verifyV2(input(chain, v1, src));
    expect(status(team, "continuity")).toBe("pass");
    expect(team.notes.join(" ")).toMatch(/team room/);
  });

  it("the previous owner cannot keep signing after a hand-over", async () => {
    const other = acct();
    reg(other);
    const chain = new FakeChain();
    chain.grant(owner);
    chain.grant(other);
    const v0 = await seal(owner);
    chain.anchor(v0.docId, v0.manifestHash);
    const prior1 = {
      epoch: 1n,
      docId: v0.docId,
      prevManifestHash: v0.manifestHash,
      docNonce: v0.manifest.docNonce,
    };
    const st = {
      roomId: ctx.roomId,
      docId: v0.docId,
      fromSignerHash: signerHash(owner.ref),
      toSignerHash: signerHash(other.ref),
      effectiveEpoch: 1n,
    };
    const handover = encodeHandover({
      ...st,
      fromRef: owner.ref,
      signature: signHandover(owner.kp.secretKey, st),
    });
    const v1 = await seal(other, {
      prior: prior1,
      trailer: [{ type: TRAILER_TYPE.handover, bytes: handover }],
    });
    chain.anchor(v0.docId, v1.manifestHash, 1_800_000_100n);
    // the old owner signs epoch 2 and carries the same hand-over: not the owner any more
    const v2 = await seal(owner, {
      prior: {
        epoch: 2n,
        docId: v0.docId,
        prevManifestHash: v1.manifestHash,
        docNonce: v0.manifest.docNonce,
      },
      trailer: [{ type: TRAILER_TYPE.handover, bytes: handover }],
    });
    chain.anchor(v0.docId, v2.manifestHash, 1_800_000_200n);
    const r = await verifyV2(
      input(chain, v2, { docId: v0.docId, epoch0Envelope: async () => v0.envelopeBytes }),
    );
    expect(status(r, "continuity")).toBe("fail");
    expect(r.ok).toBe(false);
  });

  it("anonymous signers are valid only in a room that allows them", async () => {
    const anon = { kp: mldsa87.keygen(), ref: undefined as unknown as SignerRef };
    anon.ref = { kind: 3, publicKey: anon.kp.publicKey };
    const chain = new FakeChain();
    const d = await seal(anon as never);
    chain.anchor(d.docId, d.manifestHash);
    expect(status(await verifyV2(input(chain, d)), "authorised")).toBe("fail");
    chain.flags = ROOM_FLAGS.ANON_DROP;
    const ok = await verifyV2(input(chain, d));
    expect(status(ok, "authorised")).toBe("pass");
  });
});

describe("the signer's rights are judged when the version was recorded", () => {
  const verifyWith = async (iv: Partial<RoleIntervalV2> | null) => {
    const chain = new FakeChain();
    if (iv) chain.grant(owner, iv);
    const d = await seal(owner);
    chain.anchor(d.docId, d.manifestHash, 1_800_000_000n);
    return verifyV2(input(chain, d));
  };
  it("held when recorded: pass, even if the role was removed later (with a note)", async () => {
    const r = await verifyWith({ grantedAt: 1_700_000_000n, revokedAt: 1_900_000_000n });
    expect(status(r, "authorised")).toBe("pass");
    expect(r.notes.join(" ")).toMatch(/since lost upload rights/);
    expect(r.ok).toBe(true);
  });
  it("revoked before it was recorded, granted after it, compromised before it, or never held: fail", async () => {
    expect(
      status(await verifyWith({ grantedAt: 1n, revokedAt: 1_700_000_000n }), "authorised"),
    ).toBe("fail");
    expect(status(await verifyWith({ grantedAt: 1_900_000_000n }), "authorised")).toBe("fail");
    expect(
      status(await verifyWith({ grantedAt: 1n, compromisedSince: 1_700_000_000n }), "authorised"),
    ).toBe("fail");
    expect(status(await verifyWith(null), "authorised")).toBe("fail");
  });
  it("re-granted: a version inside the current stint passes; one from before it is partial; compromised wins over re-granted", async () => {
    const inStint = await verifyWith({ grantedAt: 1_700_000_000n, regranted: true });
    expect(status(inStint, "authorised")).toBe("pass");
    const before = await verifyWith({ grantedAt: 1_900_000_000n, regranted: true });
    expect(status(before, "authorised")).toBe("skip");
    expect(before.ok).toBe(false);
    expect(before.partial).toBe(true);
    expect(
      status(
        await verifyWith({
          grantedAt: 1_700_000_000n,
          regranted: true,
          compromisedSince: 1_790_000_000n,
        }),
        "authorised",
      ),
    ).toBe("fail");
  });
  it("a read that succeeds with null (never held a role) FAILS with a plain sentence; only a read that throws is partial", async () => {
    const run = async (read: () => Promise<RoleIntervalV2 | null>) => {
      const chain = new FakeChain();
      const d = await seal(owner);
      chain.anchor(d.docId, d.manifestHash, 1_800_000_000n);
      const reader = Object.create(chain, { uploaderInterval: { value: read } });
      return verifyV2({ ...input(chain, d), reader });
    };
    const never = await run(async () => null);
    expect(status(never, "authorised")).toBe("fail");
    expect(never.checks.find((c) => c.id === "authorised")?.detail).toBe(
      "this account never held upload rights in this room",
    );
    expect(never.ok).toBe(false);
    expect(never.partial).toBe(false);
    const broken = await run(async () => {
      throw new Error("the node is down");
    });
    expect(status(broken, "authorised")).toBe("skip");
    expect(broken.checks.find((c) => c.id === "authorised")?.detail).toBe(
      "the signer's rights could not be read",
    );
    expect(broken.partial).toBe(true);
  });
  it("an unreadable interval is partial, never 'unsigned' and never authentic", async () => {
    const chain = new FakeChain();
    chain.noRoles = true;
    const d = await seal(owner);
    chain.anchor(d.docId, d.manifestHash);
    const r = await verifyV2(input(chain, d));
    expect(status(r, "authorised")).toBe("skip");
    expect(r.partial).toBe(true);
  });
});

describe("versions and lineage", () => {
  it("a second version passes with a matching lineage; a wrong previous hash fails; no history is partial", async () => {
    const chain = new FakeChain();
    chain.grant(owner);
    const v0 = await seal(owner);
    chain.anchor(v0.docId, v0.manifestHash);
    const prior = {
      epoch: 1n,
      docId: v0.docId,
      prevManifestHash: v0.manifestHash,
      docNonce: v0.manifest.docNonce,
    };
    const v1 = await seal(owner, { prior });
    chain.anchor(v0.docId, v1.manifestHash, 1_800_000_100n);
    const src = { docId: v0.docId, epoch0Envelope: async () => v0.envelopeBytes };
    const good = await verifyV2(input(chain, v1, src));
    expect(good.ok).toBe(true);
    expect(good.epoch).toBe(1n);
    const bad = await seal(owner, { prior: { ...prior, prevManifestHash: rnd(32) } });
    const chain2 = new FakeChain();
    chain2.grant(owner);
    chain2.anchor(v0.docId, v0.manifestHash);
    chain2.anchor(v0.docId, bad.manifestHash, 1_800_000_100n);
    expect(status(await verifyV2(input(chain2, bad, src)), "lineage")).toBe("fail");
    const nohist = new FakeChain();
    nohist.grant(owner);
    nohist.noHistory = true;
    nohist.anchor(v0.docId, v0.manifestHash);
    nohist.anchor(v0.docId, v1.manifestHash, 1_800_000_100n);
    const r = await verifyV2(input(nohist, v1, src));
    expect(status(r, "lineage")).toBe("skip");
    expect(r.partial).toBe(true);
    expect(r.ok).toBe(false);
  });

  it("without the first version, continuity is a skip: a later version is partial, never authentic", async () => {
    const chain = new FakeChain();
    chain.grant(owner);
    const v0 = await seal(owner);
    chain.anchor(v0.docId, v0.manifestHash);
    const v1 = await seal(owner, {
      prior: {
        epoch: 1n,
        docId: v0.docId,
        prevManifestHash: v0.manifestHash,
        docNonce: v0.manifest.docNonce,
      },
    });
    chain.anchor(v0.docId, v1.manifestHash, 1_800_000_100n);
    const r = await verifyV2(input(chain, v1, { docId: v0.docId }));
    expect(status(r, "continuity")).toBe("skip");
    expect(r.ok).toBe(false);
    expect(r.partial).toBe(true);
  });

  it("an older version is checked against its own anchor and reported as not current", async () => {
    const chain = new FakeChain();
    chain.grant(owner);
    const v0 = await seal(owner);
    chain.anchor(v0.docId, v0.manifestHash);
    const v1 = await seal(owner, {
      prior: {
        epoch: 1n,
        docId: v0.docId,
        prevManifestHash: v0.manifestHash,
        docNonce: v0.manifest.docNonce,
      },
    });
    chain.anchor(v0.docId, v1.manifestHash, 1_800_000_100n);
    const r = await verifyV2(input(chain, v0));
    expect(r.isCurrent).toBe(false);
    expect(status(r, "anchor")).toBe("pass");
    expect(r.notes.join(" ")).toMatch(/older version/);
  });

  it("garbage input is a failed parse, not a throw", async () => {
    const chain = new FakeChain();
    const r = await verifyV2({
      ...input(chain, await seal(owner)),
      envelopeBytes: new Uint8Array(50),
    });
    expect(status(r, "parse")).toBe("fail");
    expect(r.ok).toBe(false);
  });
});
