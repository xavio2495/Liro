import { generateSealKeys, recipientOf } from "@qorechain/qoreseal";
import { dummyEntry, randomTag, sealEntry } from "../../src/v2/entries.js";
import { type ManifestV2 } from "../../src/v2/manifest.js";
import {
  dummyCommit,
  leafHash,
  memberCommit,
  memberRootCommitment,
  padLeaves,
} from "../../src/v2/members.js";
import { CHUNK_SIZE } from "../../src/v2/padding.js";

// A valid manifest with real entries, leaves and roots, for the v2 tests.
export const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
export const ACCOUNT = `qor1${"q".repeat(38)}`;
const members = Array.from({ length: 2 }, () => generateSealKeys());
const throwaway = recipientOf(generateSealKeys());

export function build(over: { privacy?: 0 | 1; epoch?: bigint } = {}): ManifestV2 {
  const privacy = over.privacy ?? 1;
  const epoch = over.epoch ?? 0n;
  const docCtx = rnd(32);
  const recs = members.map((k, i) => {
    const salt = rnd(16);
    const cardHash = rnd(32);
    const address = `qor1${String(i).repeat(38)}`;
    return {
      address,
      salt,
      cardHash,
      keyHash: rnd(32),
      leaf: leafHash(1, memberCommit(salt, address, rnd(32), cardHash), 0n),
      entry: sealEntry({
        chainId: "qorechain-diana",
        docCtx,
        address,
        recipient: recipientOf(k),
        plaintext: {
          dek: rnd(32),
          rk: rnd(32),
          salt,
          roomTagKey: rnd(32),
          expiresAt: 0n,
          cardHash,
        },
      }),
    };
  });
  const bucket = privacy === 1 ? 4 : recs.length;
  const dummies = Array.from({ length: bucket - recs.length }, () => ({
    entry: dummyEntry("qorechain-diana", throwaway),
    leaf: leafHash(3, dummyCommit(rnd(32)), 0n),
  }));
  const leaves = padLeaves([...recs.map((r) => r.leaf), ...dummies.map((d) => d.leaf)], []);
  const memberRecords =
    privacy === 1
      ? [...recs, ...dummies].map((r) => ({ tag: randomTag(), entry: r.entry }))
      : [...recs]
          .sort((a, b) => (a.address < b.address ? -1 : 1))
          .map((r) => ({
            tag: randomTag(),
            entry: r.entry,
            open: {
              address: r.address,
              keyHash: r.keyHash,
              salt: r.salt,
              cardHash: r.cardHash,
              expiresAt: 0n,
            },
          }));
  return {
    chainId: "qorechain-diana",
    evmChainId: 9800n,
    contract: rnd(20),
    roomId: rnd(32),
    docIdField: epoch === 0n ? new Uint8Array(32) : rnd(32),
    docNonce: rnd(16),
    appId: "liro",
    purpose: "dataroom/doc",
    epoch,
    prevManifestHash: epoch === 0n ? new Uint8Array(32) : rnd(32),
    privacyMode: privacy,
    signer: { kind: 1, account: ACCOUNT },
    memberRoot: memberRootCommitment(leaves),
    bucket,
    leaves,
    members: memberRecords,
    links: [],
    body: {
      contentId: rnd(16),
      bodyAuthor: rnd(32),
      salt: rnd(16),
      chunkSize: CHUNK_SIZE,
      chunkCount: 1,
      sizePadded: 1000n,
      root: rnd(32),
      indexHash: rnd(32),
      uris: [`liro+https://gw.example/b/${"a".repeat(26)}`],
    },
    sidecars: [],
    roster: {
      kind: privacy === 1 ? 2 : 1,
      sizePadded: 500n,
      root: rnd(32),
      uris: [`liro+https://gw.example/b/${"b".repeat(26)}`],
    },
    rosterRoot: rnd(32),
    rosterKeyCommit: privacy === 1 ? rnd(32) : new Uint8Array(32),
    bodyCommit: rnd(32),
  };
}
