import { describe, expect, it } from "vitest";
import {
  ChainTrustError,
  DEFAULT_TRUSTING_PERIOD_MS,
  MAX_TRUSTING_PERIOD_MS,
  TrustedHeaderChain,
  type TrustedHeaderChainOptions,
} from "../src/index.js";
import { addr, CHAIN_ID, FakeChain, fakeVerifier, T0, vals } from "./fake-chain.js";

const DAY = 86_400_000;

function chainOver(
  fake: FakeChain,
  over: Partial<TrustedHeaderChainOptions> = {},
  checkpointHeight = 100,
): TrustedHeaderChain {
  return new TrustedHeaderChain({
    checkpoint: {
      chainId: CHAIN_ID,
      height: checkpointHeight,
      hash: fake.blockHashOf(checkpointHeight),
    },
    verifier: fakeVerifier,
    source: fake.source(),
    trustingPeriodMs: 14 * DAY,
    now: () => T0 + 1000 * 1000 + 5000, // a little after height 1000's time
    ...over,
  });
}

const stable = () => new FakeChain({ setFor: () => vals(0, 10), from: 100, last: 400 });

/** every 20 blocks four of the ten validators are replaced: neighbours overlap, far-apart sets do not */
const rotating = () =>
  new FakeChain({
    setFor: (h) => vals(Math.floor(Math.max(0, h - 100) / 20) * 4, 10),
    from: 100,
    last: 400,
  });

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return "ok";
  } catch (e) {
    if (e instanceof ChainTrustError) return e.code;
    throw e;
  }
}

describe("the header chain moves from a checkpoint by the light-client rules", () => {
  it("returns the pinned header itself, and the next one by an adjacent step", async () => {
    const fake = stable();
    const chain = chainOver(fake);
    const cp = await chain.headerAt(100);
    expect(cp.height).toBe(100);
    expect(Buffer.from(cp.appHash).toString("hex")).toBe(
      fake.headers.get(100)?.app_hash.toLowerCase(),
    );
    const next = await chain.headerAt(101);
    expect(next.height).toBe(101);
    expect(chain.trustedHeight).toBe(101);
  });

  it("skips ahead in one hop when the same validators keep signing", async () => {
    const fake = stable();
    const chain = chainOver(fake);
    await chain.headerAt(300);
    // the checkpoint (its header and its next set) and the target's header: the set that signs it and the set after it
    // are the one the trusted header announced (same hash), so neither is fetched again
    expect(fake.fetches).toBe(3);
    expect(chain.trustedHeight).toBe(300);
  });

  it("bisects when the validators have changed too much to skip, and still arrives", async () => {
    const fake = rotating();
    const chain = chainOver(fake);
    const h = await chain.headerAt(400);
    expect(h.height).toBe(400);
    expect(fake.fetches).toBeGreaterThan(10); // many pivots, each with its sets
    // with the sets of 100 and 400 sharing nobody, no single hop could have been trusted
    const first = fake.sets.get(101)?.validators.map((v) => v.address) ?? [];
    const last = fake.sets.get(400)?.validators.map((v) => v.address) ?? [];
    expect(first.filter((a) => last.includes(a))).toEqual([]);
  });

  it("serves a lower height from the hash chain, and refuses one whose link is broken", async () => {
    const fake = stable();
    const chain = chainOver(fake);
    await chain.headerAt(300);
    const mid = await chain.headerAt(250);
    expect(Buffer.from(mid.appHash).toString("hex")).toBe(
      fake.headers.get(250)?.app_hash.toLowerCase(),
    );
    // a header at 180 that is not the block 181 builds on
    const other = stable();
    const h = other.headers.get(180);
    if (!h) throw new Error("no header");
    h.app_hash = "BB".repeat(32);
    const lying = chainOver(fake);
    lying.headerAt = lying.headerAt.bind(lying);
    const liar = new TrustedHeaderChain({
      checkpoint: { chainId: CHAIN_ID, height: 100, hash: fake.blockHashOf(100) },
      verifier: fakeVerifier,
      source: {
        ...fake.source(),
        signedHeader: async (x) =>
          x === 180
            ? { header: h, commit: fake.commits.get(180) as never }
            : fake.source().signedHeader(x),
      },
      trustingPeriodMs: 14 * DAY,
      now: () => T0 + 1_005_000,
    });
    await liar.headerAt(300);
    expect(await code(liar.headerAt(180))).toBe("INVALID");
  });

  it("serves the same header twice without fetching again", async () => {
    const fake = stable();
    const chain = chainOver(fake);
    await chain.headerAt(200);
    const n = fake.fetches;
    await chain.headerAt(200);
    expect(fake.fetches).toBe(n);
  });
});

describe("it fails closed", () => {
  it("a header that is not the pinned block", async () => {
    const fake = stable();
    const chain = chainOver(fake, {
      checkpoint: { chainId: CHAIN_ID, height: 100, hash: "00".repeat(32) },
    });
    expect(await code(chain.headerAt(101))).toBe("INVALID");
  });

  it("a checkpoint of another chain id", async () => {
    const fake = stable();
    const chain = chainOver(fake, {
      checkpoint: { chainId: "other", height: 100, hash: fake.blockHashOf(100) },
    });
    expect(await code(chain.headerAt(100))).toBe("INVALID");
  });

  it("a trusted header older than the trusting period: no further hop", async () => {
    const fake = stable();
    const chain = chainOver(fake, { now: () => T0 + 100_000 + 15 * DAY });
    await chain.headerAt(100); // the pinned header itself is the pin, it is returned
    expect(await code(chain.headerAt(101))).toBe("EXPIRED");
    expect(await code(chain.headerAt(300))).toBe("EXPIRED");
    expect(chain.trustedHeight).toBe(100);
  });

  it("a height below the checkpoint, and one that has not been committed yet", async () => {
    const fake = stable();
    const chain = chainOver(fake);
    expect(await code(chainOver(fake, { maxBackwardSteps: 10 }).headerAt(50))).toBe("TOO_OLD");
    expect(await code(chain.headerAt(401))).toBe("GAP");
    expect(await code(chain.headerAt(0))).toBe("INVALID");
  });

  it("a commit signed by less than two thirds", async () => {
    const fake = new FakeChain({
      setFor: () => vals(0, 10),
      from: 100,
      last: 400,
      signersFor: (h) => vals(0, h === 200 ? 6 : 10).map((v) => v.address), // 6 of 10
    });
    const chain = chainOver(fake);
    expect(await code(chain.headerAt(200))).toBe("INVALID");
    expect(chain.trustedHeight).toBe(100);
  });

  it("a commit that signs another header", async () => {
    const fake = stable();
    const c = fake.commits.get(150);
    if (!c) throw new Error("no commit");
    c.block_id.hash = "CC".repeat(32);
    const chain = chainOver(fake);
    expect(await code(chain.headerAt(150))).toBe("INVALID");
  });

  it("a header whose fields were changed after it was signed", async () => {
    const fake = stable();
    const h = fake.headers.get(150);
    if (!h) throw new Error("no header");
    h.app_hash = "DD".repeat(32);
    const chain = chainOver(fake);
    expect(await code(chain.headerAt(150))).toBe("INVALID");
  });

  it("validators that are not the header's validators hash", async () => {
    // a rotating chain, so the set of block 250 is not one the chain already holds and must come from the node
    const fake = rotating();
    fake.sets.set(250, {
      validators: vals(900, 10).map((v) => ({
        address: v.address,
        pub_key: { type: "fake", value: "" },
        voting_power: "10",
      })),
    });
    const chain = chainOver(fake);
    expect(await code(chain.headerAt(250))).toBe("INVALID");
  });

  it("a wrong set offered for a block whose validators the chain already holds is never used", async () => {
    const fake = stable();
    fake.sets.set(150, {
      validators: vals(50, 10).map((v) => ({
        address: v.address,
        pub_key: { type: "fake", value: "" },
        voting_power: "10",
      })),
    });
    const chain = chainOver(fake);
    // the header says its validators are the set announced earlier (same hash): the announced set verifies the commit
    expect((await chain.headerAt(150)).height).toBe(150);
    expect(fake.fetches).toBe(3);
  });

  it("an adjacent block whose validators are not the announced next set", async () => {
    // block 130's own set differs from what block 129 announced, and everyone in it signs
    const fake = new FakeChain({
      setFor: (h) => vals(h >= 130 ? 50 : 0, 10),
      from: 100,
      last: 400,
    });
    const h129 = fake.headers.get(129);
    if (!h129) throw new Error("no header");
    // announce the old set as the next one at 129, which the real block 130 does not use
    h129.next_validators_hash = fake.headers.get(128)?.next_validators_hash ?? "";
    const chain = chainOver(fake);
    await chain.headerAt(129).catch(() => undefined);
    expect(await code(chain.headerAt(130))).toBe("INVALID");
    expect(chain.trustedHeight).toBeLessThan(130);
  });

  it("time that does not move forward, and time in the future", async () => {
    const back = stable();
    const hb = back.headers.get(150);
    if (!hb) throw new Error("no header");
    hb.time = back.headers.get(100)?.time ?? hb.time;
    const cb = back.commits.get(150);
    if (!cb) throw new Error("no commit");
    cb.block_id.hash = back.blockHashOf(150); // keep it self-consistent so only the time is wrong
    for (const s of cb.signatures) s.signature = `ok:${CHAIN_ID}:150:${cb.block_id.hash}`;
    expect(await code(chainOver(back).headerAt(150))).toBe("INVALID");
    const early = stable();
    expect(await code(chainOver(early, { now: () => T0 + 100_000 + 5_000 }).headerAt(300))).toBe(
      "INVALID",
    );
  });

  it("when the source fails, or answers for another height or chain", async () => {
    const fake = stable();
    const broken = chainOver(fake, {
      source: {
        ...fake.source(),
        validatorSet: async () => {
          throw new Error("down");
        },
      },
    });
    expect(await code(broken.headerAt(100))).toBe("SOURCE");
    const wrongHeight = chainOver(fake, {
      source: {
        ...fake.source(),
        signedHeader: async (h) => fake.source().signedHeader(h === 150 ? 151 : h),
      },
    });
    expect(await code(wrongHeight.headerAt(150))).toBe("INVALID");
  });

  it("validators replaced at every block: no skip is ever trusted, so it goes block by block, and a step limit stops it", async () => {
    const fake = new FakeChain({ setFor: (h) => vals((h - 100) * 10, 10), from: 100, last: 200 });
    const chain = chainOver(fake);
    // sound but slow: each adjacent hop is checked against the set the previous header announced
    const h = await chain.headerAt(130);
    expect(h.height).toBe(130);
    const capped = chainOver(fake, { maxSteps: 20 });
    expect(await code(capped.headerAt(180))).toBe("LIMIT");
    expect(capped.trustedHeight).toBeLessThan(180);
  });

  it("gives up rather than fetch without end", async () => {
    const fake = rotating();
    const chain = chainOver(fake, { maxSteps: 2 });
    expect(await code(chain.headerAt(400))).toBe("LIMIT");
  });

  it("a trust level below a third or at one is refused", () => {
    const fake = stable();
    expect(() => chainOver(fake, { trustLevel: { numerator: 1n, denominator: 4n } })).toThrow(
      RangeError,
    );
    expect(() => chainOver(fake, { trustLevel: { numerator: 1n, denominator: 1n } })).toThrow(
      RangeError,
    );
  });
});

describe("invalid signatures are surfaced, not hidden", () => {
  it("a commit with one bad signature out of four still has its quorum, and says so", async () => {
    const fake = new FakeChain({ setFor: () => vals(0, 4), from: 100, last: 200 });
    const c = fake.commits.get(150);
    const sig = c?.signatures[0];
    if (!sig) throw new Error("no signature");
    sig.signature = "forged";
    const chain = chainOver(fake);
    const h = await chain.headerAt(150);
    expect(h.warnings).toEqual([{ height: 150, kind: "invalid-signatures", count: 1 }]);
    const clean = await chain.headerAt(151);
    expect(clean.warnings).toEqual([]);
  });

  it("signatures from addresses outside the set are reported too", async () => {
    const fake = new FakeChain({
      setFor: () => vals(0, 4),
      from: 100,
      last: 200,
      signersFor: (h) =>
        h === 150
          ? [...vals(0, 4).map((v) => v.address), addr(999)]
          : vals(0, 4).map((v) => v.address),
    });
    const h = await chainOver(fake).headerAt(150);
    expect(h.warnings).toEqual([{ height: 150, kind: "unknown-validators", count: 1 }]);
  });
});

describe("calls are serialised", () => {
  it("parallel requests for different heights leave a consistent trusted state", async () => {
    const fake = rotating();
    const chain = chainOver(fake);
    const [a, b, c] = await Promise.all([
      chain.headerAt(250),
      chain.headerAt(400),
      chain.headerAt(180),
    ]);
    expect([a.height, b.height, c.height]).toEqual([250, 400, 180]);
    expect(chain.trustedHeight).toBe(400);
  });
});

describe("the trusting period", () => {
  it("defaults to 14 days and is refused above 20 (the unbonding period is 21)", () => {
    expect(DEFAULT_TRUSTING_PERIOD_MS).toBe(14 * DAY);
    expect(MAX_TRUSTING_PERIOD_MS).toBe(20 * DAY);
    const fake = stable();
    const base = {
      checkpoint: { chainId: CHAIN_ID, height: 100, hash: fake.blockHashOf(100) },
      verifier: fakeVerifier,
      source: fake.source(),
    };
    expect(() => new TrustedHeaderChain(base)).not.toThrow();
    expect(() => new TrustedHeaderChain({ ...base, trustingPeriodMs: 20 * DAY })).not.toThrow();
    expect(() => new TrustedHeaderChain({ ...base, trustingPeriodMs: 20 * DAY + 1 })).toThrow(
      RangeError,
    );
    expect(() => new TrustedHeaderChain({ ...base, trustingPeriodMs: 0 })).toThrow(RangeError);
    expect(() => new TrustedHeaderChain({ ...base, trustingPeriodMs: 21 * DAY })).toThrow(
      RangeError,
    );
  });

  it("with no period given, a header 15 days old is not trusted for the next hop and one 13 days old is", async () => {
    const fake = stable();
    const old = chainOver(fake, {
      trustingPeriodMs: undefined,
      now: () => T0 + 100_000 + 15 * DAY,
    });
    expect(await code(old.headerAt(101))).toBe("EXPIRED");
    const fresh = chainOver(fake, {
      trustingPeriodMs: undefined,
      now: () => T0 + 100_000 + 13 * DAY,
    });
    expect(await code(fresh.headerAt(101))).toBe("ok");
  });

  it("a verified header can be kept as the next checkpoint", async () => {
    const fake = stable();
    const chain = chainOver(fake);
    expect(chain.latestTrusted()).toBeUndefined();
    await chain.headerAt(300);
    const kept = chain.latestTrusted();
    expect(kept?.height).toBe(300);
    expect(kept?.hash).toBe(fake.blockHashOf(300).toLowerCase());
    // a new chain started from it carries on
    const again = chainOver(fake, {}, 300);
    expect((await again.headerAt(350)).height).toBe(350);
  });
});

describe("witnesses", () => {
  it("agreeing witnesses change nothing; a witness that has another block is a fork and halts the chain", async () => {
    const fake = stable();
    const same = chainOver(fake, { witnesses: [fake.source(), fake.source()] });
    expect((await same.headerAt(200)).warnings).toEqual([]);

    const other = stable();
    const h = other.headers.get(200);
    if (!h) throw new Error("no header");
    h.app_hash = "EE".repeat(32);
    const forked = chainOver(fake, { witnesses: [fake.source(), other.source()] });
    expect(await code(forked.headerAt(200))).toBe("FORK");
    expect(forked.trustedHeight).toBeUndefined();
    expect(await code(forked.headerAt(101))).toBe("FORK"); // halted: it does not carry on as if nothing happened
  });

  it("a witness that cannot answer is a warning on the header, not a pass for the witness and not a failure", async () => {
    const fake = stable();
    const down = { ...fake.source(), signedHeader: async () => Promise.reject(new Error("down")) };
    const chain = chainOver(fake, { witnesses: [down] });
    const h = await chain.headerAt(200);
    expect(h.warnings).toEqual([{ height: 200, kind: "witness-unreachable", count: 1 }]);
  });
});

describe("below the checkpoint", () => {
  it("a height just under the pin is reached by the hash chain, further than the limit is refused", async () => {
    const fake = new FakeChain({ setFor: () => vals(0, 10), from: 50, last: 400 });
    const chain = chainOver(fake, { maxBackwardSteps: 100 }, 100);
    const h = await chain.headerAt(60);
    expect(Buffer.from(h.appHash).toString("hex")).toBe(
      fake.headers.get(60)?.app_hash.toLowerCase(),
    );
    expect(await code(chainOver(fake, { maxBackwardSteps: 10 }, 100).headerAt(60))).toBe("TOO_OLD");
  });
});
