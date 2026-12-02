import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getAddress } from "viem";
import { afterAll, describe, expect, it, vi } from "vitest";
import { type Network, SignerError } from "../src/config.js";
import {
  buildV2Deploy,
  type DeployOutcome,
  deployV2,
  descriptorFor,
  MAX_RUNTIME_BYTES,
  parseCouncilArgs,
} from "../src/deploy-v2.js";
import type { Identity } from "../src/keys.js";

const codeOf = async (p: Promise<unknown> | (() => unknown)): Promise<string | undefined> => {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};
const messageOf = async (p: Promise<unknown>): Promise<string> => {
  try {
    await p;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  return "";
};

const root = mkdtempSync(join(tmpdir(), "liro-dv2a-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
function artifact(name: string, content: unknown) {
  const path = join(root, descriptorFor(name).artifactPath);
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, typeof content === "string" ? content : JSON.stringify(content));
}
const art = (creation: string, runtime: string) => ({
  bytecode: { object: creation },
  deployedBytecode: { object: runtime },
});
artifact("LiroRooms", art("0x60806040", "0x6080"));
artifact("LiroKeyStatus", art("0x6080aa", "0x6080bb"));
artifact("LiroCouncil", art("0x6080cc", "0x6080dd"));

const addr = (n: number) => `0x${n.toString(16).padStart(2, "0").repeat(20)}`;
const OWNERS = [addr(0x11), addr(0x22), addr(0x33)];
const council = (o: { owners?: string; threshold?: string; delay?: string }) =>
  parseCouncilArgs({ owners: OWNERS.join(","), threshold: "2", delay: "172800", ...o });

describe("council arguments", () => {
  it("accepts one to sixteen owners and refuses seventeen", () => {
    const n = (k: number) => Array.from({ length: k }, (_, i) => addr(i + 1)).join(",");
    expect(council({ owners: n(1), threshold: "1" }).owners).toHaveLength(1);
    expect(council({ owners: n(16), threshold: "16" }).owners).toHaveLength(16);
    expect(() => council({ owners: n(17), threshold: "2" })).toThrow(SignerError);
  });

  it("refuses duplicates in any letter case, the zero address, and a stray comma", () => {
    const a = getAddress(addr(0xab));
    for (const owners of [
      `${a},${a.toLowerCase()}`,
      `${addr(1)},${addr(1)}`,
      `${addr(1)},0x${"0".repeat(40)}`,
      `${addr(1)},${addr(2)},`,
      `,${addr(1)}`,
      "",
      `${addr(1)},,${addr(2)}`,
    ])
      expect(() => council({ owners, threshold: "1" }), owners).toThrow(SignerError);
  });

  it("refuses thresholds and delays that are not plain whole numbers in range", () => {
    for (const threshold of ["0", "4", "-1", "1.5", "1e1", "0x2", " 2", "2 ", "", "٢"])
      expect(() => council({ threshold }), `threshold ${JSON.stringify(threshold)}`).toThrow(
        SignerError,
      );
    for (const delay of ["604801", "-1", "1e3", "0x10", "1.0", " 5", "99999999999999999999999"])
      expect(() => council({ delay }), `delay ${JSON.stringify(delay)}`).toThrow(SignerError);
    expect(council({ delay: "604800" }).delay).toBe(604800n);
    expect(council({ delay: "0" }).delay).toBe(0n); // the contract decides whether zero is allowed
    expect(council({ threshold: "002" }).threshold).toBe(2);
  });

  it("an address with a wrong checksum is refused: a mistyped owner decides who controls a room", () => {
    const good = getAddress(`0x${"ab".repeat(10)}${"cd".repeat(10)}`);
    const flipped = good
      .split("")
      .map((c, i) =>
        i > 1 && /[a-f]/i.test(c) ? (c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase()) : c,
      )
      .join("");
    expect(flipped).not.toBe(good);
    expect(() => council({ owners: [flipped, addr(2), addr(3)].join(",") })).toThrow(SignerError);
  });
});

describe("buildV2Deploy", () => {
  it("a runtime of exactly the chain's limit is accepted and one byte more is refused", () => {
    artifact("LiroRooms", art("0x6080", `0x${"60".repeat(MAX_RUNTIME_BYTES)}`));
    expect(buildV2Deploy("LiroRooms", undefined, `${root}/`).runtimeBytes).toBe(MAX_RUNTIME_BYTES);
    artifact("LiroRooms", art("0x6080", `0x${"60".repeat(MAX_RUNTIME_BYTES + 1)}`));
    expect(() => buildV2Deploy("LiroRooms", undefined, `${root}/`)).toThrow(/above the 24576/);
    artifact("LiroRooms", art("0x60806040", "0x6080"));
  });

  it("refuses a missing, empty, truncated, non-JSON or non-hex artifact", async () => {
    const cases: Array<[string, unknown]> = [
      ["not json", "{"],
      ["empty object", {}],
      ["no runtime", { bytecode: { object: "0x6080" } }],
      ["empty creation", art("0x", "0x6080")],
      ["non-hex creation", art("0xzz", "0x6080")],
      ["no 0x prefix", art("6080", "6080")],
      ["an unlinked library placeholder", art("0x6080__$abc$__", "0x6080")],
    ];
    for (const [label, c] of cases) {
      artifact("LiroKeyStatus", c);
      const code = await codeOf(() => buildV2Deploy("LiroKeyStatus", undefined, `${root}/`));
      expect(code, label).toBe("NO_ARTIFACT");
    }
    artifact("LiroKeyStatus", art("0x6080aa", "0x6080bb"));
    expect(await codeOf(() => buildV2Deploy("LiroKeyStatus", undefined, `${root}/nowhere/`))).toBe(
      "NO_ARTIFACT",
    );
  });

  it("a singleton given council arguments, and a council given none, are refused", () => {
    expect(() => buildV2Deploy("LiroRooms", council({}), `${root}/`)).toThrow(SignerError);
    expect(() => buildV2Deploy("LiroCouncil", undefined, `${root}/`)).toThrow(SignerError);
  });
});

describe("deployV2: never success unless the chain agrees", () => {
  const net = {
    chainId: "qorechain-diana",
    evmChainId: 9800,
    rest: "",
    rpc: "",
    evmRpc: "",
    profile: "diana",
  } as unknown as Network;
  const id = {
    address: `qor1${"a".repeat(38)}`,
    evmAddress: addr(0xab),
  } as unknown as Identity;
  const plan = {
    gasLimit: 1_000_000n,
    fees: { mode: "eip1559", maxPriceWei: 5n },
    gasPriceWei: 5n,
    expectedFeeUqor: 7n,
    windowCostUqor: 9n,
  };
  const okWindow = { ok: true, problems: [], window: { live: true } };
  const deps = (over: object = {}) => ({
    root: `${root}/`,
    plan: (async () => plan) as never,
    window: (async () => okWindow) as never,
    hasCode: async () => false,
    ...over,
  });
  const base = {
    net,
    id,
    name: "LiroKeyStatus",
    force: false,
    feeMode: "eip1559" as const,
    env: {},
  };
  const TX = `0x${"7a".repeat(32)}`;
  const NEW = addr(0xcd);
  const good = (over: Partial<DeployOutcome> = {}): DeployOutcome => ({
    txHash: TX,
    contractAddress: NEW,
    gasUsed: "900000",
    block: "12",
    effectiveGasPriceWei: "5",
    code: "0x6080bb",
    read: async (fn) => ({ version: [2, 0], MAX_BATCH: 256n, cardsNotBefore: 0n })[fn],
    ...over,
  });
  const live = (send: () => Promise<DeployOutcome>) =>
    deployV2({ ...base, live: true }, deps({ send }));

  it("no code, empty code, a one-byte difference, or longer code all fail", async () => {
    for (const code of [undefined, "0x", "0x6080ba", "0x6080bbbb", "0x6080", "0x6080BB00"])
      expect(
        await codeOf(() => live(async () => good({ code: code as never }))),
        String(code),
      ).toBe("DEPLOY_UNVERIFIED");
  });

  it("a read-back that throws, returns nothing, or is off by one fails", async () => {
    const reads: Array<[string, DeployOutcome["read"]]> = [
      [
        "throws",
        async () => {
          throw new Error("execution reverted");
        },
      ],
      ["undefined", async () => undefined],
      ["version 2.1", async (fn) => ({ version: [2, 1], MAX_BATCH: 256n, cardsNotBefore: 0n })[fn]],
      [
        "MAX_BATCH 255",
        async (fn) => ({ version: [2, 0], MAX_BATCH: 255n, cardsNotBefore: 0n })[fn],
      ],
      [
        "a string where a number belongs",
        async (fn) => ({ version: [2, 0], MAX_BATCH: "256", cardsNotBefore: 0n })[fn],
      ],
    ];
    for (const [label, read] of reads)
      expect(await codeOf(() => live(async () => good({ read }))), label).toBe("DEPLOY_UNVERIFIED");
  });

  it("a council whose owners come back reordered, short, or with another threshold fails", async () => {
    artifact("LiroCouncil", art("0x6080cc", "0x6080dd"));
    const c = council({});
    const answer = (o: Record<string, unknown>) => async (fn: string) =>
      ({ getOwners: c.owners, threshold: 2n, delay: 172800n, MAX_OWNERS: 16n, ...o })[fn];
    const run = (read: DeployOutcome["read"]) =>
      deployV2(
        { ...base, name: "LiroCouncil", council: c, live: true },
        deps({ send: async () => good({ code: "0x6080dd", read }) }),
      );
    await run(answer({})); // control: the honest answer passes
    for (const [label, o] of [
      ["reordered", { getOwners: [...c.owners].reverse() }],
      ["short", { getOwners: c.owners.slice(1) }],
      ["extra", { getOwners: [...c.owners, addr(0x44)] }],
      ["threshold 1", { threshold: 1n }],
      ["delay 0", { delay: 0n }],
    ] as const)
      expect(await codeOf(() => run(answer(o))), label).toBe("DEPLOY_UNVERIFIED");
  });

  it("a dry run never sends, even when the window or the plan say everything is ready", async () => {
    const send = vi.fn();
    await deployV2({ ...base, live: false }, deps({ send }));
    await deployV2(
      { ...base, live: false, force: true },
      deps({ send, hasCode: async () => true }),
    );
    expect(send).not.toHaveBeenCalled();
  });

  it("an existing singleton stops a live run before anything is sent, on both singletons", async () => {
    const send = vi.fn(async () => good());
    for (const [name, envName] of [
      ["LiroRooms", "LIRO_ROOMS_ADDRESS"],
      ["LiroKeyStatus", "LIRO_KEY_STATUS_ADDRESS"],
    ] as const) {
      const env = { [envName]: addr(0xee) };
      expect(
        await codeOf(
          deployV2({ ...base, name, live: true, env }, deps({ send, hasCode: async () => true })),
        ),
        name,
      ).toBe("ALREADY_DEPLOYED");
    }
    // the other singleton's variable does not trigger the guard for this one
    await live(async () => good()); // control: no env, no guard
    expect(send).not.toHaveBeenCalled();
  });

  it("a failed verification tells the operator which transaction and address to look at", async () => {
    // the money is spent and a contract exists; an error without them leaves nothing to follow up
    const msg = await messageOf(live(async () => good({ code: "0x6080ff" })));
    expect(msg).toContain(TX);
    expect(msg.toLowerCase()).toContain(NEW.toLowerCase());
  });
});

// A copy of the repository's real artifacts with one byte flipped, deployed through the pinned path (dev-1's DEP-5).
describe("the pinned build: a tampered artifact is refused before anything else happens", () => {
  const { readFileSync } = require("node:fs") as typeof import("node:fs");
  const real = new URL("../../../", import.meta.url).pathname;
  const copy = mkdtempSync(join(tmpdir(), "liro-dv2pin-"));
  afterAll(() => rmSync(copy, { recursive: true, force: true }));
  const names = ["LiroRooms", "LiroKeyStatus", "LiroCouncil"] as const;
  const load = (n: string) =>
    JSON.parse(readFileSync(join(real, descriptorFor(n).artifactPath), "utf8"));
  const put = (n: string, a: unknown) => {
    const p = join(copy, descriptorFor(n).artifactPath);
    mkdirSync(join(p, ".."), { recursive: true });
    writeFileSync(p, JSON.stringify(a));
  };
  const flip = (hex: string, at: number) => {
    const i = 2 + at * 2;
    return `${hex.slice(0, i)}${hex[i] === "0" ? "1" : "0"}${hex.slice(i + 1)}`;
  };
  const net = {
    chainId: "qorechain-diana",
    evmChainId: 9800,
    rest: "",
    rpc: "",
    evmRpc: "",
    profile: "diana",
  } as unknown as Network;
  const id = { address: `qor1${"a".repeat(38)}`, evmAddress: addr(0xab) } as unknown as Identity;
  const never = vi.fn();
  const run = (name: string, extra: object = {}) =>
    deployV2(
      {
        net,
        id,
        name,
        live: true,
        force: false,
        feeMode: "eip1559" as const,
        env: {},
        ...(name === "LiroCouncil" ? { council: council({}) } : {}),
      },
      {
        root: `${copy}/`,
        plan: never as never,
        window: never as never,
        hasCode: never,
        send: never,
        ...extra,
      },
    );
  const { RUNTIME_CODE_HASHES } = require("@liro/abi") as typeof import("@liro/abi");

  it("control: the untouched real artifacts pass the pin check (and then stop at the injected plan)", async () => {
    for (const n of names) put(n, load(n));
    for (const n of names) {
      const r = await codeOf(run(n, { pins: RUNTIME_CODE_HASHES }));
      expect(r, n).not.toBe("CODE_NOT_PINNED");
    }
  });

  it("one flipped byte anywhere in the runtime code is CODE_NOT_PINNED, before any network call", async () => {
    never.mockClear();
    for (const n of names) {
      const a = load(n);
      const len = (a.deployedBytecode.object.length - 2) / 2;
      for (const at of [0, 1, Math.floor(len / 2), len - 1]) {
        put(n, {
          ...a,
          deployedBytecode: { ...a.deployedBytecode, object: flip(a.deployedBytecode.object, at) },
        });
        expect(await codeOf(run(n, { pins: RUNTIME_CODE_HASHES })), `${n}@${at}`).toBe(
          "CODE_NOT_PINNED",
        );
      }
    }
    expect(never).not.toHaveBeenCalled();
  });

  it("a missing pin and an empty pin table are refusals, not skips", async () => {
    for (const n of names) put(n, load(n));
    expect(await codeOf(run("LiroRooms", { pins: {} }))).toBe("CODE_NOT_PINNED");
    expect(
      await codeOf(
        run("LiroRooms", { pins: { LiroKeyStatus: RUNTIME_CODE_HASHES.LiroKeyStatus } }),
      ),
    ).toBe("CODE_NOT_PINNED");
  });

  // KNOWN GAP (reported to dev-1): the pin covers the RUNTIME code only, but the transaction carries the CREATION code. A
  // tampered constructor that still ends in the genuine runtime passes the pin and the code check, and can set any storage.
  it.fails("a flipped byte in the creation code (constructor) is refused as well", async () => {
    for (const n of names) put(n, load(n));
    const a = load("LiroRooms");
    put("LiroRooms", { ...a, bytecode: { ...a.bytecode, object: flip(a.bytecode.object, 3) } });
    expect(await codeOf(run("LiroRooms", { pins: RUNTIME_CODE_HASHES }))).toBe("CODE_NOT_PINNED");
  });
});
