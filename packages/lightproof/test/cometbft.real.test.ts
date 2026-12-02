import { describe, expect, it } from "vitest";
import { headerHash, merkleRoot, precommitSignBytes, validatorSetHash } from "../src/cometbft.js";
import { bytesToHex, fromHex, nativeCommitVerifier } from "../src/index.js";
import { block, clone, real } from "./headers-support.js";

describe("the native commit verifier on real diana commits", () => {
  for (const h of real.heights) {
    it(`height ${h}: the recomputed header hash is the block id, the set hash is the header's, every signature verifies`, async () => {
      const b = block(h);
      const f = await nativeCommitVerifier.inspect(
        b.signedHeader,
        { validators: b.validators },
        real.chainId,
      );
      const hash = bytesToHex(headerHash(b.signedHeader.header));
      expect(hash).toBe(b.signedHeader.commit.block_id.hash.toLowerCase());
      expect(bytesToHex(f.commitBlockHash)).toBe(hash);
      expect(bytesToHex(validatorSetHash({ validators: b.validators }))).toBe(
        b.signedHeader.header.validators_hash.toLowerCase(),
      );
      expect(f.commitHeight).toBe(h);
      expect(f.invalidSignatures).toBe(0);
      expect(f.unknownValidators).toBe(0);
      expect(f.signedPower * 3n).toBeGreaterThan(f.totalPower * 2n);
    });
  }

  it("the next validator set hashes to the next_validators_hash of the header", () => {
    const b = block(real.checkpoint);
    expect(bytesToHex(validatorSetHash({ validators: b.nextValidators }))).toBe(
      b.signedHeader.header.next_validators_hash.toLowerCase(),
    );
  });

  it("merkle: the empty tree, one item and a tree that is not a power of two", () => {
    expect(bytesToHex(merkleRoot([]))).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    expect(merkleRoot([new Uint8Array([1])]).length).toBe(32);
    expect(merkleRoot([new Uint8Array([1]), new Uint8Array([2]), new Uint8Array([3])])).not.toEqual(
      merkleRoot([
        new Uint8Array([1]),
        new Uint8Array([2]),
        new Uint8Array([3]),
        new Uint8Array(0),
      ]),
    );
  });
});

describe("what the verifier reports when the data is wrong", () => {
  const b = block(real.checkpoint);
  const run = (signed = b.signedHeader, validators = b.validators, chainId = real.chainId) =>
    nativeCommitVerifier.inspect(signed, { validators }, chainId);

  it("a header field changed: the header hash no longer is the signed block id", async () => {
    const s = clone(b.signedHeader);
    s.header.app_hash = `${s.header.app_hash.slice(0, -1)}${s.header.app_hash.endsWith("0") ? "1" : "0"}`;
    const f = await run(s);
    expect(bytesToHex(headerHash(s.header))).not.toBe(bytesToHex(f.commitBlockHash));
  });

  it("each field of the header counts in its hash", () => {
    const base = bytesToHex(headerHash(b.signedHeader.header));
    const variants: Array<(h: typeof b.signedHeader.header) => void> = [
      (h) => {
        h.chain_id = `${h.chain_id}x`;
      },
      (h) => {
        h.height = String(Number(h.height) + 1);
      },
      (h) => {
        h.time = h.time.replace(/(\d)Z$/, (_m, d: string) => `${(Number(d) + 1) % 10}Z`);
      },
      (h) => {
        h.version.block = "12";
      },
      (h) => {
        h.proposer_address = h.proposer_address.replace(/^./, (c) => (c === "A" ? "B" : "A"));
      },
      (h) => {
        h.last_block_id.parts.total += 1;
      },
      (h) => {
        h.validators_hash = h.next_validators_hash.replace(/^./, (c) => (c === "A" ? "B" : "A"));
      },
      (h) => {
        h.evidence_hash = "AA".repeat(32);
      },
    ];
    variants.forEach((mutate, i) => {
      const h = clone(b.signedHeader.header);
      mutate(h);
      expect(bytesToHex(headerHash(h)), `variant ${i}`).not.toBe(base);
    });
  });

  it("a flipped signature byte is counted as invalid, and its power is not added", async () => {
    const s = clone(b.signedHeader);
    const sig = s.commit.signatures[0];
    if (!sig?.signature) throw new Error("fixture has no signature");
    const raw = Uint8Array.from(atob(sig.signature), (c) => c.charCodeAt(0));
    raw[5] = (raw[5] as number) ^ 1;
    sig.signature = btoa(String.fromCharCode(...raw));
    const f = await run(s);
    expect(f.invalidSignatures).toBe(1);
    const whole = await run();
    expect(f.signedPower).toBeLessThan(whole.signedPower);
  });

  it("another chain id: nobody's signature verifies", async () => {
    const f = await run(b.signedHeader, b.validators, "qorechain-vladi");
    expect(f.signedPower).toBe(0n);
    expect(f.invalidSignatures).toBe(
      b.signedHeader.commit.signatures.filter((x) => x.block_id_flag === 2).length,
    );
  });

  it("another height or round in the commit: no signature verifies", async () => {
    const s = clone(b.signedHeader);
    s.commit.round = 1;
    expect((await run(s)).signedPower).toBe(0n);
    const t = clone(b.signedHeader);
    t.commit.height = String(Number(t.commit.height) + 1);
    expect((await run(t)).signedPower).toBe(0n);
  });

  it("signatures from validators the supplied set does not hold are unknown, not counted", async () => {
    const f = await run(b.signedHeader, b.validators.slice(1));
    expect(f.unknownValidators).toBe(1);
    expect(f.signedPower).toBeLessThan(f.totalPower * 2n);
  });

  it("a validator listed twice, a key that does not match its address, or a foreign key type is refused", async () => {
    const dup = [...b.validators, b.validators[0]] as typeof b.validators;
    await expect(run(b.signedHeader, dup)).rejects.toThrow();
    const wrong = clone(b.validators);
    (wrong[0] as { address: string }).address = (wrong[1] as { address: string }).address;
    await expect(run(b.signedHeader, wrong)).rejects.toThrow();
    const other = clone(b.validators);
    (other[0] as { pub_key: { type: string } }).pub_key.type = "tendermint/PubKeySecp256k1";
    await expect(run(b.signedHeader, other)).rejects.toThrow();
  });

  it("the vote bytes are the canonical, length-delimited ones", () => {
    const m = precommitSignBytes({
      chainId: "c",
      height: 5n,
      round: 0n,
      blockId: null,
      timestamp: "2026-01-01T00:00:00Z",
    });
    // length, type=2, height=5 (sfixed64), no round, no block id, timestamp seconds, chain id
    expect(m[0]).toBe(m.length - 1);
    expect(bytesToHex(m.subarray(1, 12))).toBe("0802110500000000000000");
    expect(fromHex("0802")).toEqual(Uint8Array.of(8, 2));
  });
});
