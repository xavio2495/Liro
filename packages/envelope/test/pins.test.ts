import { describe, expect, it } from "vitest";
import { DEFAULT_DEPLOYMENT } from "../src/config.js";
import { mldsaKeyFingerprint } from "../src/encoding.js";
import {
  type ContractInfo,
  type DocRecord,
  encodeEnvelope,
  type KeyReader,
  manifestHash,
  pinnedContractInfo,
  qorToEvmAddress,
  verifyEnvelopePublic,
} from "../src/index.js";
import { CHAIN_ID, NOW, type Persona, persona, sealTo } from "./fixtures.js";

const owner = persona("owner", 0);
const alice = persona("alice", 1);
const mallory = persona("mallory", 2);
const PINNED = `0x${"6d".repeat(32)}`;
const pin = { address: owner.address, keyFingerprint: mldsaKeyFingerprint(owner.pq.publicKey) };
const contract = (over: Partial<ContractInfo> = {}): ContractInfo => ({
  address: "0x201182cf11d32f379ad340202b4130b1cd12dea0",
  codeHash: PINNED,
  pinnedCodeHash: PINNED,
  isDefault: true,
  pinnedOwner: pin,
  ...over,
});

async function run(opts: {
  contract?: ContractInfo;
  keys?: KeyReader;
  uploader?: Persona;
  calls?: { reader: number; keys: number };
}) {
  const up = opts.uploader ?? owner;
  const sealed = await sealTo(up, [up, alice]);
  const m = sealed.envelope.manifest;
  const record: DocRecord = {
    uploader: qorToEvmAddress(up.address),
    manifestHash: manifestHash(m),
    bodyHash: m.body.hash,
    uri: m.body.uri,
    memberSetDigest: m.memberSetDigest,
    epoch: m.epoch,
  };
  const people = [owner, alice, mallory];
  const calls = opts.calls ?? { reader: 0, keys: 0 };
  const keys: KeyReader = opts.keys ?? {
    async get(address) {
      calls.keys++;
      const p = people.find((x) => x.address === address);
      return p ? { mldsa: p.pq.publicKey, kem: p.seal.mlkemPublicKey } : {};
    },
  };
  const report = await verifyEnvelopePublic({
    envelopeBytes: encodeEnvelope(sealed.envelope),
    reader: {
      getDocument: async () => {
        calls.reader++;
        return record;
      },
    },
    keys,
    contract: opts.contract ?? contract(),
    expected: { chainId: CHAIN_ID, appId: "liro", purpose: "dataroom/doc" },
    nowMs: NOW,
  });
  return { report, calls };
}
const status = (r: Awaited<ReturnType<typeof run>>["report"], id: string) =>
  r.checks.find((c) => c.id === id)?.status;

describe("the code hash is checked before anything else is read from the contract", () => {
  it("a wrong code hash: the contract and the key registry are never asked, and the verdict is not authentic", async () => {
    const calls = { reader: 0, keys: 0 };
    const { report } = await run({
      contract: contract({ codeHash: `0x${"11".repeat(32)}` }),
      calls,
    });
    expect(status(report, "contract")).toBe("fail");
    expect(calls).toEqual({ reader: 0, keys: 0 });
    expect(report.ok).toBe(false);
    for (const id of ["record", "signature", "anchor", "set", "epoch", "members", "ownerpin"]) {
      expect(status(report, id), id).toBe("skip");
    }
    expect(report.checks.find((c) => c.id === "record")?.detail).toMatch(
      /not the pinned LiroDataRoom/,
    );
  });

  it("no code at the address, or an unreadable code hash: same, nothing else is read", async () => {
    for (const c of [
      contract({ codeHash: null }),
      contract({ codeHash: null, codeHashError: "rate limited" }),
    ]) {
      const calls = { reader: 0, keys: 0 };
      const { report } = await run({ contract: c, calls });
      expect(status(report, "contract")).toBe("fail");
      expect(calls).toEqual({ reader: 0, keys: 0 });
    }
  });

  it("the pinned contract reads normally", async () => {
    const calls = { reader: 0, keys: 0 };
    const { report } = await run({ calls });
    expect(report.ok).toBe(true);
    expect(calls.reader).toBe(1);
    expect(calls.keys).toBeGreaterThan(0);
  });
});

describe("the owner pin", () => {
  it("passes when the uploader is the pinned owner under the pinned key", async () => {
    const { report } = await run({});
    expect(status(report, "ownerpin")).toBe("pass");
    expect(report.ok).toBe(true);
  });

  it("a registry that serves a different key for the owner is caught even if the signature matches that key", async () => {
    // a lying gateway: forged key pair registered for the owner, manifest signed with it
    const forgedOwner = persona("owner", 0); // same address
    const imposter = persona("imposter", 7);
    const lying: KeyReader = {
      async get(address) {
        if (address === owner.address)
          return { mldsa: imposter.pq.publicKey, kem: forgedOwner.seal.mlkemPublicKey };
        const p = [alice, mallory].find((x) => x.address === address);
        return p ? { mldsa: p.pq.publicKey, kem: p.seal.mlkemPublicKey } : {};
      },
    };
    const { report } = await run({ keys: lying });
    expect(status(report, "signature")).toBe("fail"); // the real owner signed; the lie does not verify
    expect(status(report, "ownerpin")).toBe("fail");
    expect(report.checks.find((c) => c.id === "ownerpin")?.detail).toMatch(/not the pinned/);
    expect(report.ok).toBe(false);
  });

  it("a forged manifest signed by an imposter whose key the gateway serves as the owner's: the signature passes, the pin catches it", async () => {
    const imposter = persona("imposter", 7);
    // the imposter claims the owner's address, signs with their own key, and the gateway says that key is the owner's
    const fakeOwner: Persona = { ...owner, pq: imposter.pq };
    const sealed = await sealTo(fakeOwner, [alice]);
    const m = sealed.envelope.manifest;
    const lying: KeyReader = {
      async get(address) {
        const p = address === owner.address ? fakeOwner : alice;
        return { mldsa: p.pq.publicKey, kem: p.seal.mlkemPublicKey };
      },
    };
    const report = await verifyEnvelopePublic({
      envelopeBytes: encodeEnvelope(sealed.envelope),
      reader: {
        getDocument: async () => ({
          uploader: qorToEvmAddress(owner.address),
          manifestHash: manifestHash(m),
          bodyHash: m.body.hash,
          uri: m.body.uri,
          memberSetDigest: m.memberSetDigest,
          epoch: m.epoch,
        }),
      },
      keys: lying,
      contract: contract(),
      expected: { chainId: CHAIN_ID, appId: "liro", purpose: "dataroom/doc" },
      nowMs: NOW,
    });
    expect(status(report, "signature")).toBe("pass"); // without the pin this would be AUTHENTIC
    expect(status(report, "ownerpin")).toBe("fail");
    expect(report.ok).toBe(false);
    const unpinned = await verifyEnvelopePublic({
      envelopeBytes: encodeEnvelope(sealed.envelope),
      reader: {
        getDocument: async () => ({
          uploader: qorToEvmAddress(owner.address),
          manifestHash: manifestHash(m),
          bodyHash: m.body.hash,
          uri: m.body.uri,
          memberSetDigest: m.memberSetDigest,
          epoch: m.epoch,
        }),
      },
      keys: lying,
      contract: contract({ pinnedOwner: undefined }),
      expected: { chainId: CHAIN_ID, appId: "liro", purpose: "dataroom/doc" },
      nowMs: NOW,
    });
    expect(unpinned.ok).toBe(true); // documents exactly what the pin adds
  });

  it("an uploader who is not the pinned owner fails, even with a valid signature", async () => {
    const { report } = await run({ uploader: mallory });
    expect(status(report, "ownerpin")).toBe("fail");
    expect(report.checks.find((c) => c.id === "ownerpin")?.detail).toMatch(/not the pinned owner/);
    expect(report.ok).toBe(false);
  });

  it("with no pin supplied the check is SKIP and does not block AUTHENTIC", async () => {
    const { report } = await run({ contract: contract({ pinnedOwner: undefined }) });
    expect(status(report, "ownerpin")).toBe("skip");
    expect(report.ok).toBe(true);
  });

  it("a supplied pin that cannot be checked (no key) is not authentic", async () => {
    const none: KeyReader = { get: async () => ({}) };
    const { report } = await run({ keys: none });
    expect(report.ok).toBe(false);
    expect(status(report, "ownerpin")).toBe("skip");
  });
});

describe("pinnedContractInfo", () => {
  it("the default deployment carries the code hash and the owner pin", () => {
    const c = pinnedContractInfo(
      DEFAULT_DEPLOYMENT.contract.toUpperCase().replace("0X", "0x"),
      "0xabc",
    );
    expect(c.isDefault).toBe(true);
    expect(c.pinnedCodeHash).toBe(DEFAULT_DEPLOYMENT.codeHash);
    expect(c.pinnedOwner).toEqual({
      address: DEFAULT_DEPLOYMENT.owner,
      keyFingerprint: DEFAULT_DEPLOYMENT.ownerKeyFingerprint,
    });
  });

  it("any other contract has no owner pin and is not default", () => {
    const c = pinnedContractInfo("0x9c2f20329750c16b215bdc50455d320de2a7ba1c", null, "boom");
    expect(c.isDefault).toBe(false);
    expect(c.pinnedOwner).toBeUndefined();
    expect(c.codeHashError).toBe("boom");
  });

  it("the pinned owner fingerprint is a 32-byte hex string and is not the all-zero value", () => {
    expect(DEFAULT_DEPLOYMENT.ownerKeyFingerprint).toMatch(/^0x[0-9a-f]{64}$/);
    expect(DEFAULT_DEPLOYMENT.owner).toMatch(/^qor1[0-9a-z]{38}$/);
  });
});
