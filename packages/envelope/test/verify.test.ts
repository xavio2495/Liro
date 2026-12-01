import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { compareAddresses, encodeManifest } from "../src/encoding.js";
import {
  type ContractInfo,
  type DocRecord,
  encodeEnvelope,
  type KeyReader,
  manifestHash,
  qorToEvmAddress,
  type RoomReader,
  verifyEnvelopePublic,
} from "../src/index.js";
import { CHAIN_ID, NOW, type Persona, persona, sealTo } from "./fixtures.js";

// verifyEnvelopePublic is the keyless check the web page and a reviewer's CLI both run.

const owner = persona("owner", 0);
const alice = persona("alice", 1);
const bob = persona("bob", 2);
const PINNED = `0x${"6d".repeat(32)}`;
const contract: ContractInfo = {
  address: "0x201182cf11d32f379ad340202b4130b1cd12dea0",
  codeHash: PINNED,
  pinnedCodeHash: PINNED,
  isDefault: true,
};

const keysOf = (people: Persona[]): KeyReader => ({
  async get(address) {
    const p = people.find((x) => x.address === address);
    return p ? { mldsa: p.pq.publicKey, kem: p.seal.mlkemPublicKey } : {};
  },
});

async function check(
  members: Persona[],
  over: Partial<Parameters<typeof verifyEnvelopePublic>[0]> = {},
  people: Persona[] = [owner, ...members],
) {
  const sealed = await sealTo(owner, members);
  const record: DocRecord = {
    uploader: qorToEvmAddress(owner.address),
    manifestHash: manifestHash(sealed.envelope.manifest),
    bodyHash: sealed.envelope.manifest.body.hash,
    uri: sealed.envelope.manifest.body.uri,
    memberSetDigest: sealed.envelope.manifest.memberSetDigest,
    epoch: sealed.envelope.manifest.epoch,
  };
  const reader: RoomReader = { getDocument: async () => record };
  return verifyEnvelopePublic({
    envelopeBytes: encodeEnvelope(sealed.envelope),
    reader,
    keys: keysOf(people),
    contract,
    expected: { chainId: CHAIN_ID, appId: "liro", purpose: "dataroom/doc" },
    nowMs: NOW,
    ...over,
  });
}
const status = (r: Awaited<ReturnType<typeof check>>, id: string) =>
  r.checks.find((c) => c.id === id)?.status;

describe("the contract is part of the verdict", () => {
  it("a genuine envelope against the pinned contract is authentic, not partial", async () => {
    const r = await check([owner, alice, bob]);
    expect(r.ok).toBe(true);
    expect(r.partial).toBe(false);
    expect(status(r, "contract")).toBe("pass");
  });

  it("no contract identity supplied -> fail closed, never authentic", async () => {
    const r = await check([owner, alice], { contract: undefined });
    expect(status(r, "contract")).toBe("fail");
    expect(r.ok).toBe(false);
    expect(r.partial).toBe(false);
  });

  it("a contract whose code hash is not the pinned one -> fail (a self-deployed room can vouch for anything)", async () => {
    const r = await check([owner, alice], {
      contract: { ...contract, codeHash: `0x${"ab".repeat(32)}`, isDefault: false },
    });
    expect(status(r, "contract")).toBe("fail");
    expect(r.checks.find((c) => c.id === "contract")?.detail).toMatch(
      /can make any file look authentic/,
    );
    expect(r.ok).toBe(false);
  });

  it("a code-hash read that failed (RPC down) is a failed check, never an abort or a pass", async () => {
    const r = await check([owner, alice], {
      contract: { ...contract, codeHash: null, codeHashError: "503 too many concurrent requests" },
    });
    expect(status(r, "contract")).toBe("fail");
    expect(r.checks.find((c) => c.id === "contract")?.detail).toMatch(
      /could not read the code.*503/,
    );
    expect(r.ok).toBe(false);
  });

  it("an address with no code -> fail", async () => {
    const r = await check([owner, alice], { contract: { ...contract, codeHash: null } });
    expect(status(r, "contract")).toBe("fail");
    expect(r.checks.find((c) => c.id === "contract")?.detail).toMatch(/no contract code/);
  });

  it("another address with the same pinned code passes, and says it is not the default room", async () => {
    const r = await check([owner, alice], {
      contract: { ...contract, address: `0x${"11".repeat(20)}`, isDefault: false },
    });
    expect(status(r, "contract")).toBe("pass");
    expect(r.checks.find((c) => c.id === "contract")?.detail).toMatch(/not the default room/);
  });

  it("the code hash compares case-insensitively", async () => {
    const r = await check([owner, alice], {
      contract: { ...contract, codeHash: PINNED.toUpperCase().replace("0X", "0x") },
    });
    expect(status(r, "contract")).toBe("pass");
  });
});

describe("partial verification is never reported as authentic", () => {
  it("a failure is a failure, not partial", async () => {
    const r = await check([owner, alice], { contract: undefined });
    expect(r.partial).toBe(false);
  });
});

describe("cards", () => {
  it("two cards for the same address -> fail; the verifier does not pick one", async () => {
    const r = await check([owner, alice], { cards: [alice.card, alice.card] });
    expect(status(r, "cards")).toBe("fail");
    expect(r.checks.find((c) => c.id === "cards")?.detail).toMatch(/more than one card/);
    expect(r.ok).toBe(false);
  });

  it("one valid card per member still passes", async () => {
    const r = await check([owner, alice], { cards: [owner.card, alice.card] });
    expect(status(r, "cards")).toBe("pass");
    expect(r.ok).toBe(true);
  });
});

describe("the contract's record must agree with the signed manifest, with or without the body file", () => {
  const record = async (over: Partial<DocRecord>) => {
    const sealed = await sealTo(owner, [owner, alice], { bodyUri: "liro:body/{bodyHash}" });
    const m = sealed.envelope.manifest;
    const rec: DocRecord = {
      uploader: qorToEvmAddress(owner.address),
      manifestHash: manifestHash(m),
      bodyHash: m.body.hash,
      uri: m.body.uri,
      memberSetDigest: m.memberSetDigest,
      epoch: m.epoch,
      ...over,
    };
    return verifyEnvelopePublic({
      envelopeBytes: encodeEnvelope(sealed.envelope),
      reader: { getDocument: async () => rec },
      keys: keysOf([owner, alice]),
      contract,
      expected: { chainId: CHAIN_ID, appId: "liro", purpose: "dataroom/doc" },
      nowMs: NOW,
    });
  };

  it("a consistent record passes recordmatch", async () => {
    const r = await record({});
    expect(status(r, "recordmatch")).toBe("pass");
    expect(r.ok).toBe(true);
  });

  it("a contract bodyHash that differs from the signed one fails, no body file needed", async () => {
    const r = await record({ bodyHash: new Uint8Array(32).fill(7) });
    expect(status(r, "recordmatch")).toBe("fail");
    expect(status(r, "body")).toBe("skip");
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.id === "recordmatch")?.detail).toMatch(/body hash/);
  });

  it("a contract uri that differs from the signed one fails", async () => {
    const r = await record({ uri: "ipfs://somewhere-else" });
    expect(status(r, "recordmatch")).toBe("fail");
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.id === "recordmatch")?.detail).toMatch(/location/);
  });

  it("with no record the check is SKIP (reported with the others that need it), never pass", async () => {
    const r = await check([owner, alice], { reader: { getDocument: async () => null } });
    expect(status(r, "recordmatch")).toBe("skip");
    expect(r.ok).toBe(false);
  });
});

describe("unchecked: optional checks that were skipped are listed next to the verdict", () => {
  it("lists body and cards when neither was supplied, and nothing when both were", async () => {
    const bare = await check([owner, alice]);
    expect(bare.ok).toBe(true);
    expect(bare.unchecked).toEqual(["body", "cards"]);
  });
});

describe("member lookups: no ceiling, bounded concurrency, honest partial", () => {
  const room = (n: number) => Array.from({ length: n }, (_, i) => persona(`m${i}`, 10 + i));

  it("a room well past the old 64-member ceiling reaches AUTHENTIC", async () => {
    const many = room(100);
    const r = await check(many, {}, [owner, ...many]);
    expect(status(r, "members")).toBe("pass");
    expect(r.ok).toBe(true);
    expect(r.partial).toBe(false);
  }, 90_000);

  it("lookups overlap, but never more than `concurrency` at once", async () => {
    const many = room(24);
    const people = [owner, ...many];
    let inFlight = 0;
    let peak = 0;
    const keys: KeyReader = {
      async get(address) {
        inFlight++;
        peak = Math.max(peak, inFlight);
        await new Promise((r) => setTimeout(r, 5));
        inFlight--;
        return keysOf(people).get(address);
      },
    };
    const r = await check(many, { keys, concurrency: 4 }, people);
    expect(r.ok).toBe(true);
    expect(peak).toBeGreaterThan(1);
    expect(peak).toBeLessThanOrEqual(4);
  }, 60_000);

  it("a member that is not registered is a FAIL, not partial", async () => {
    const many = room(3);
    const r = await check(many, {}, [owner, ...many.slice(1)]); // the first member has no keys on chain
    expect(status(r, "members")).toBe("fail");
    expect(r.ok).toBe(false);
    expect(r.partial).toBe(false);
  });

  it("lookups that could not be completed make the verdict partial, never authentic and never a false FAIL", async () => {
    const many = room(3);
    const people = [owner, ...many];
    const down = many[1] as Persona;
    const keys: KeyReader = {
      async get(address) {
        if (address === down.address) throw new Error("gateway timeout");
        return keysOf(people).get(address);
      },
    };
    const r = await check(many, { keys }, people);
    expect(status(r, "members")).toBe("skip");
    expect(r.checks.some((c) => c.status === "fail")).toBe(false);
    expect(r.ok).toBe(false);
    expect(r.partial).toBe(true);
    expect(r.checks.find((c) => c.id === "members")?.detail).toMatch(
      /registry unreachable \(gateway timeout\)/,
    );
  });

  it("a dead registry stops being hit after a bounded number of failures", async () => {
    const many = room(60);
    const people = [owner, ...many];
    let calls = 0;
    const keys: KeyReader = {
      async get(address) {
        if (address === owner.address) return keysOf(people).get(address); // the uploader's key resolves
        calls++;
        throw new Error("down");
      },
    };
    const r = await check(many, { keys, concurrency: 8 }, people);
    expect(r.partial).toBe(true);
    expect(calls).toBeLessThan(60);
    expect(calls).toBeLessThanOrEqual(16 + 8);
  }, 90_000);
});

describe("the member cap", () => {
  it("a manifest may not list more than MAX_RECIPIENTS members, at encode or decode", async () => {
    const sealed = await sealTo(owner, [owner, alice]);
    const base = sealed.envelope.manifest;
    const make = (n: number) => {
      const members = Array.from({ length: n }, (_, i) => {
        const b = new Uint8Array(20);
        new DataView(b.buffer).setUint32(0, i + 1);
        return {
          address: addressFromBytes(b).bech32,
          keyHash: new Uint8Array(32).fill(1),
          entry: new Uint8Array(8).fill(1),
        };
      }).sort((x, y) => compareAddresses(x.address, y.address));
      return { ...base, members };
    };
    expect(() => encodeManifest(make(1024))).not.toThrow();
    expect(() => encodeManifest(make(1025))).toThrow(/at most 1024 members/);
  });
});
