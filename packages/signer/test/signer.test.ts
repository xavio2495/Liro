import { derivePqcCanonical } from "@qorechain/sdk";
import { beforeAll, describe, expect, it } from "vitest";
import { assertCardFresh, issueCard, verifyCardAgainstChain } from "../src/card.js";
import { type ChainState, readChainState } from "../src/chain.js";
import { networkFromEnv, readMnemonic, SignerError } from "../src/config.js";
import { assertStepAllowed, buildPlan, dryRun } from "../src/flow.js";
import { deriveIdentity, type Identity } from "../src/keys.js";

// Public BIP-39 test vector. Never funded; unit tests only.
const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const OTHER = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const NET = {
  chainId: "qorechain-diana",
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  signBytesVersion: "v2" as const,
};

let id: Identity;
let other: Identity;

beforeAll(async () => {
  id = await deriveIdentity(MNEMONIC);
  other = await deriveIdentity(OTHER);
});

const unregistered: ChainState = {
  pqc: { registered: false },
  kem: { registered: false },
  account: null,
  balanceUqor: 0n,
};
const registered = (who: Identity): ChainState => ({
  pqc: { registered: true, publicKey: who.pqc.publicKey },
  kem: { registered: true, publicKey: who.seal.mlkemPublicKey },
  account: { accountNumber: 7n, sequence: 3n },
  balanceUqor: 5_000_000n,
});

const codeOf = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("config", () => {
  it("reads the mnemonic from the environment only and never echoes it", () => {
    expect(readMnemonic({ QORE_MNEMONIC: `  ${MNEMONIC}  ` })).toBe(MNEMONIC);
    expect(codeOf(() => readMnemonic({}))).toBe("NO_MNEMONIC");
  });

  it("refuses any chain but diana", () => {
    expect(networkFromEnv({}).chainId).toBe("qorechain-diana");
    expect(codeOf(() => networkFromEnv({ QORE_CHAIN_ID: "qorechain-vladi" }))).toBe(
      "NETWORK_REFUSED",
    );
  });

  it("rejects a bad mnemonic without leaking it", async () => {
    const bad = "not a real mnemonic phrase at all";
    const err = await deriveIdentity(bad).catch((e: Error) => e);
    expect((err as SignerError).code).toBe("BAD_MNEMONIC");
    expect((err as Error).message).not.toContain("real mnemonic");
  });
});

describe("identity", () => {
  it("derives one eth-native account with matching qor1/0x forms and the canonical ML-DSA key", () => {
    expect(id.address).toMatch(/^qor1/);
    expect(id.evmAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
    const canonical = derivePqcCanonical(id.address, MNEMONIC);
    expect(Buffer.from(id.pqc.publicKey).equals(Buffer.from(canonical.publicKey))).toBe(true);
    expect(id.seal.mlkemPublicKey).toHaveLength(1568);
  });

  it("is deterministic and distinct per mnemonic", () => {
    expect(other.address).not.toBe(id.address);
  });
});

describe("step order guards", () => {
  it("register-pqc refuses when a key is already registered (the chain charges first)", () => {
    expect(codeOf(() => assertStepAllowed("register-pqc", registered(id), id))).toBe(
      "ORDER_ALREADY_REGISTERED",
    );
    expect(codeOf(() => assertStepAllowed("register-pqc", unregistered, id))).toBeUndefined();
  });

  it("register-kem needs the ML-DSA key first", () => {
    expect(codeOf(() => assertStepAllowed("register-kem", unregistered, id))).toBe(
      "ORDER_NEEDS_PQC_KEY",
    );
  });

  it("register-kem refuses a different registered ML-DSA key", () => {
    const state: ChainState = {
      ...unregistered,
      pqc: { registered: true, publicKey: other.pqc.publicKey },
    };
    expect(codeOf(() => assertStepAllowed("register-kem", state, id))).toBe("PQC_KEY_MISMATCH");
  });

  it("register-kem refuses a second KEM key and allows the first", () => {
    expect(codeOf(() => assertStepAllowed("register-kem", registered(id), id))).toBe(
      "ORDER_ALREADY_REGISTERED",
    );
    const ok: ChainState = { ...registered(id), kem: { registered: false } };
    expect(codeOf(() => assertStepAllowed("register-kem", ok, id))).toBeUndefined();
  });
});

describe("dry-run", () => {
  it("signs offline, broadcasts nothing and prints no secret", async () => {
    const plan = await buildPlan("register-pqc", id, NET, unregistered);
    expect(plan.signMode).toBe("classical");
    expect(plan.gasSource).toBe("fixed-cap");
    expect(plan.fee.gas).toBe("600000");
    const report = await dryRun(plan, id, NET);
    const text = JSON.stringify(report);
    expect(report.broadcast).toBe(false);
    expect(report.messages[0]?.typeUrl).toBe("/qorechain.pqc.v1.MsgRegisterPQCKeyV2");
    expect(text).not.toContain(MNEMONIC);
    expect(text).not.toContain(id.account.privateKey);
    expect(text).not.toContain(Buffer.from(id.pqc.secretKey).toString("hex"));
  });

  it("builds a hybrid KEM registration with the ML-KEM-1024 key", async () => {
    const plan = await buildPlan("register-kem", id, NET, unregistered);
    expect(plan.signMode).toBe("hybrid");
    const report = await dryRun(plan, id, NET);
    expect(report.messages[0]?.typeUrl).toBe("/qorechain.pqc.v1.MsgRegisterKEMKey");
    expect(report.messages[0]?.detail).toContain("1568 bytes");
  });
});

describe("recipient card", () => {
  const now = new Date("2026-12-01T12:00:00Z");

  it("issues a card that verifies against the on-chain keys", () => {
    const card = issueCard(id, NET.chainId, registered(id), now);
    expect(card.address).toBe(id.address);
    expect(() =>
      verifyCardAgainstChain({ card, chainId: NET.chainId, state: registered(id), now }),
    ).not.toThrow();
  });

  it("refuses to issue before the KEM key is on chain, or if it is not ours", () => {
    const noKem: ChainState = { ...registered(id), kem: { registered: false } };
    expect(codeOf(() => issueCard(id, NET.chainId, noKem, now))).toBe("ORDER_NEEDS_KEM_KEY");
    const wrongKem: ChainState = {
      ...registered(id),
      kem: { registered: true, publicKey: other.seal.mlkemPublicKey },
    };
    expect(codeOf(() => issueCard(id, NET.chainId, wrongKem, now))).toBe("KEM_KEY_MISMATCH");
  });

  it("rejects a card when the chain holds a different KEM key (binding to the on-chain entry)", () => {
    const card = issueCard(id, NET.chainId, registered(id), now);
    const swapped: ChainState = {
      ...registered(id),
      kem: { registered: true, publicKey: other.seal.mlkemPublicKey },
    };
    expect(() =>
      verifyCardAgainstChain({ card, chainId: NET.chainId, state: swapped, now }),
    ).toThrow(/different ML-KEM/);
  });

  it("rejects a card signed by a key that is not the on-chain ML-DSA key", () => {
    const card = issueCard(id, NET.chainId, registered(id), now);
    const forged: ChainState = {
      ...registered(id),
      pqc: { registered: true, publicKey: other.pqc.publicKey },
    };
    expect(() =>
      verifyCardAgainstChain({ card, chainId: NET.chainId, state: forged, now }),
    ).toThrow();
  });

  it("rejects a card for another chain", () => {
    const card = issueCard(id, NET.chainId, registered(id), now);
    expect(() =>
      verifyCardAgainstChain({ card, chainId: "qorechain-vladi", state: registered(id), now }),
    ).toThrow();
  });

  it("enforces the max age and rejects cards from the future", () => {
    const card = issueCard(id, NET.chainId, registered(id), now);
    const day = 86_400_000;
    expect(() => assertCardFresh(card, { now: new Date(now.getTime() + 29 * day) })).not.toThrow();
    expect(codeOf(() => assertCardFresh(card, { now: new Date(now.getTime() + 31 * day) }))).toBe(
      "CARD_TOO_OLD",
    );
    expect(codeOf(() => assertCardFresh(card, { now: new Date(now.getTime() - 2 * day) }))).toBe(
      "CARD_FROM_FUTURE",
    );
    expect(
      codeOf(() =>
        assertCardFresh(card, { maxAgeMs: day, now: new Date(now.getTime() + 2 * day) }),
      ),
    ).toBe("CARD_TOO_OLD");
  });
});

describe("chain reads never turn a failure into 'not registered'", () => {
  const addr = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
  const ok = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  // Route by URL; `broken` names which endpoint misbehaves.
  const fetchWith =
    (broken: "pqc" | "kem" | "account" | "balance", how: () => Response | Promise<Response>) =>
    async (url: string | URL | Request) => {
      const u = String(url);
      const which = u.includes("/pqc/v1/account/")
        ? "pqc"
        : u.includes("/pqc/v1/kem/")
          ? "kem"
          : u.includes("/auth/")
            ? "account"
            : "balance";
      if (which === broken) return how();
      if (which === "pqc") return ok({ found: false });
      if (which === "kem") return ok({ found: false, key: null });
      if (which === "account") return ok({ message: "not found" }, 404);
      return ok({ balance: { denom: "uqor", amount: "0" } });
    };
  const read = (f: ReturnType<typeof fetchWith>) =>
    readChainState(NET, addr, f as unknown as typeof fetch);

  it("reads a genuinely unregistered account as unregistered", async () => {
    const s = await read(fetchWith("balance", () => ok({ balance: { amount: "0" } })));
    expect(s.pqc.registered).toBe(false);
    expect(s.kem.registered).toBe(false);
    expect(s.account).toBeNull();
  });

  for (const broken of ["pqc", "kem", "account", "balance"] as const) {
    it(`throws on a 503 from the ${broken} endpoint`, async () => {
      await expect(
        read(fetchWith(broken, () => ok({ error: "unavailable" }, 503))),
      ).rejects.toThrow();
    });
    it(`throws on a non-JSON 502 from the ${broken} endpoint`, async () => {
      await expect(
        read(fetchWith(broken, () => new Response("<html>bad gateway</html>", { status: 502 }))),
      ).rejects.toThrow();
    });
    it(`throws when the ${broken} request itself fails (timeout/reset)`, async () => {
      await expect(
        read(
          fetchWith(broken, () => {
            throw new Error("socket hang up");
          }),
        ),
      ).rejects.toThrow();
    });
  }

  it("throws on a 200 with an unreadable pqc body", async () => {
    await expect(read(fetchWith("pqc", () => ok({ unexpected: true })))).rejects.toThrow();
  });
});
