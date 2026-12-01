import { describe, expect, it } from "vitest";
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
    uri: "x",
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
  it("more than 64 members: the member lookup is skipped, nothing fails, the verdict is partial", async () => {
    const many = Array.from({ length: 65 }, (_, i) => persona(`m${i}`, 10 + i));
    const r = await check(many, {}, [owner, ...many]);
    expect(status(r, "members")).toBe("skip");
    expect(status(r, "cards")).toBe("skip");
    expect(r.checks.some((c) => c.status === "fail")).toBe(false);
    expect(r.ok).toBe(false);
    expect(r.partial).toBe(true);
  }, 60_000);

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
