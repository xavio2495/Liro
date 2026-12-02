import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { describe, expect, it } from "vitest";
import {
  COMPROMISE_WINDOW,
  CREATION_CODE_SHA256,
  DEPLOY_DESCRIPTORS,
  DOC_STATUS,
  ESCROW_CLOSE_REASON,
  ESCROW_LIMITS,
  ESCROW_NATIVE_TOKEN,
  ESCROW_ORDER_STATE,
  FORMAT_VERSION,
  IMMUTABLE_RANGES,
  LIMITS,
  liroCouncilAbi,
  liroEscrowAbi,
  liroKeyStatusAbi,
  liroRoomsAbi,
  ROLE,
  ROOM_FLAG,
  RUNTIME_CODE_HASHES,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..", "..", "..");
const rooms = readFileSync(join(repo, "contracts/src/v2/LiroRooms.sol"), "utf8");

type Item = { type: string; name?: string };
const names = (abi: readonly Item[], type: string) =>
  abi
    .filter((i) => i.type === type)
    .map((i) => i.name)
    .sort();

/** value of `uint8|uint64|uint256 internal constant NAME = <expr>;`, for `N`, `1 << N` and `N days` */
function solConstant(name: string): number {
  const m = new RegExp(`constant ${name} = ([^;]+);`).exec(rooms);
  if (!m?.[1]) throw new Error(`constant ${name} not found in LiroRooms.sol`);
  const expr = m[1].trim();
  const shift = /^(\d+) << (\d+)$/.exec(expr);
  if (shift) return Number(shift[1]) * 2 ** Number(shift[2]);
  const days = /^(\d+) days$/.exec(expr);
  if (days) return Number(days[1]) * 86_400;
  if (/^(0x[0-9a-fA-F]+|\d+)$/.test(expr)) return Number(expr);
  throw new Error(`cannot read ${name} = ${expr}`);
}

/** value returned by `function NAME() external pure returns (...) { return N; }` */
function solPure(name: string): number {
  const m = new RegExp(
    `function ${name}\\(\\) external pure returns \\([^)]*\\) \\{\\s*return ([^;]+);`,
  ).exec(rooms);
  if (!m?.[1]) throw new Error(`function ${name} not found in LiroRooms.sol`);
  const v = m[1].trim();
  return /^\d+$/.test(v) ? Number(v) : solConstant(v);
}

describe("generated ABIs", () => {
  it("match the Foundry artifacts exactly", () => {
    // gen.mjs --check exits 1 when src/generated.ts differs from contracts/out-v2
    execFileSync("node", [join(repo, "packages/abi/scripts/gen.mjs"), "--check"], {
      stdio: "pipe",
    });
  });

  it("LiroRooms exposes the V2 interface", () => {
    expect(names(liroRoomsAbi, "function")).toEqual(
      [
        "CONFIRM_WINDOW",
        "MAX_BATCH_OPS",
        "MAX_INITIAL_HOLDERS",
        "MAX_LEAVES_PER_CALL",
        "acceptAdmin",
        "anchor",
        "anchorAt",
        "anchorBatch",
        "anchorReceipts",
        "anchorTranscript",
        "anchorsPage",
        "attestAccess",
        "cancelAdminChange",
        "cancelMigration",
        "cancelRoleChange",
        "createRoom",
        "docCount",
        "docsPage",
        "executeCompromised",
        "executeMigration",
        "executeRoles",
        "getDocument",
        "getDocuments",
        "getRoom",
        "isRevoked",
        "logHeadOf",
        "memberLeaf",
        "markCompromised",
        "openChannel",
        "pause",
        "proposeAdmin",
        "proposeCompromised",
        "proposeMigration",
        "proposeRoles",
        "removeRoles",
        "retireDocument",
        "revokeLeaves",
        "roleIntervalOf",
        "roleOf",
        "unpause",
        "version",
      ].sort(),
    );
    expect(names(liroRoomsAbi, "event")).toContain("DocumentAnchored");
    expect(names(liroRoomsAbi, "event")).toContain("DocumentSuperseded");
    expect(names(liroRoomsAbi, "error")).toContain("PrevMismatch");
    // no payable function, no receive, no fallback
    expect(liroRoomsAbi.some((i) => i.type === "receive" || i.type === "fallback")).toBe(false);
    expect(
      liroRoomsAbi.some(
        (i) =>
          i.type === "function" && (i as { stateMutability: string }).stateMutability === "payable",
      ),
    ).toBe(false);
  });

  it("LiroKeyStatus and LiroCouncil expose what the spec lists", () => {
    expect(names(liroKeyStatusAbi, "function")).toEqual(
      [
        "MAX_BATCH",
        "cardsNotBefore",
        "cardsNotBeforeMany",
        "raiseCardsNotBefore",
        "recordRotation",
        "version",
      ].sort(),
    );
    expect(names(liroCouncilAbi, "function")).toEqual(
      expect.arrayContaining([
        "propose",
        "confirm",
        "execute",
        "queue",
        "quorumAtOf",
        "revokeConfirmation",
      ]),
    );
  });
});

describe("constants agree with the Solidity source", () => {
  it("roles", () => {
    for (const [k, v] of Object.entries(ROLE)) expect(solConstant(k), k).toBe(v);
  });
  it("room flags", () => {
    for (const [k, v] of Object.entries(ROOM_FLAG)) expect(solConstant(k), k).toBe(v);
  });
  it("document status and format version", () => {
    expect(solConstant("ST_ACTIVE")).toBe(DOC_STATUS.ACTIVE);
    expect(solConstant("ST_RETIRED")).toBe(DOC_STATUS.RETIRED);
    expect(solConstant("ST_RELAYED")).toBe(DOC_STATUS.RELAYED);
    expect(solConstant("FORMAT_VERSION")).toBe(FORMAT_VERSION);
  });
  it("windows and limits", () => {
    expect(solConstant("IMMEDIATE_WINDOW")).toBe(COMPROMISE_WINDOW.IMMEDIATE);
    expect(solConstant("MAX_BACKDATE")).toBe(COMPROMISE_WINDOW.MAX_BACKDATE);
    expect(solConstant("MAX_ROOM_DELAY")).toBe(LIMITS.MAX_ROOM_DELAY_SECONDS);
    expect(solConstant("CONFIRM_WINDOW_SECONDS")).toBe(LIMITS.CONFIRM_WINDOW_SECONDS);
    expect(solConstant("MAX_HISTORY_PAGE")).toBe(LIMITS.MAX_HISTORY_PAGE);
    expect(solConstant("MAX_PAGE")).toBe(LIMITS.MAX_PAGE);
    expect(solPure("MAX_LEAVES_PER_CALL")).toBe(LIMITS.MAX_LEAVES_PER_CALL);
    expect(solPure("MAX_BATCH_OPS")).toBe(LIMITS.MAX_BATCH_OPS);
    expect(solPure("MAX_INITIAL_HOLDERS")).toBe(LIMITS.MAX_INITIAL_HOLDERS);
    expect(solPure("CONFIRM_WINDOW")).toBe(LIMITS.CONFIRM_WINDOW_SECONDS);
  });
});

describe("deploy descriptors", () => {
  const abis = {
    LiroRooms: liroRoomsAbi,
    LiroKeyStatus: liroKeyStatusAbi,
    LiroCouncil: liroCouncilAbi,
  } as const;

  it("name every contract once, in deploy order, with an artifact path that exists", () => {
    expect(DEPLOY_DESCRIPTORS.map((d) => d.name)).toEqual([
      "LiroKeyStatus",
      "LiroRooms",
      "LiroCouncil",
    ]);
    for (const d of DEPLOY_DESCRIPTORS)
      expect(existsSync(join(repo, d.artifactPath)), d.name).toBe(true);
  });

  it("take the constructor inputs from the ABI", () => {
    const by = Object.fromEntries(DEPLOY_DESCRIPTORS.map((d) => [d.name, d.constructorInputs]));
    expect(by.LiroRooms).toEqual([]);
    expect(by.LiroKeyStatus).toEqual([]);
    expect(by.LiroCouncil?.map((i) => i.type)).toEqual(["address[]", "uint256", "uint64"]);
  });

  it("only read back functions that exist as views with the right number of inputs", () => {
    for (const d of DEPLOY_DESCRIPTORS) {
      for (const rb of d.readBacks) {
        const fn = (abis[d.name] as readonly unknown[]).find(
          (i) =>
            (i as { type: string; name?: string }).type === "function" &&
            (i as { name?: string }).name === rb.fn,
        ) as { stateMutability: string; inputs: unknown[] } | undefined;
        expect(fn, `${d.name}.${rb.fn} is in the ABI`).toBeDefined();
        expect(["view", "pure"], `${d.name}.${rb.fn}`).toContain(fn?.stateMutability);
        expect(fn?.inputs.length, `${d.name}.${rb.fn} inputs`).toBe(rb.args.length);
        if ("ctorArg" in rb.expect)
          expect(rb.expect.ctorArg).toBeLessThan(d.constructorInputs.length);
      }
    }
  });

  it("expect what the Solidity source says", () => {
    const rb = (name: string, fn: string) =>
      DEPLOY_DESCRIPTORS.find((d) => d.name === name)?.readBacks.find((r) => r.fn === fn)?.expect;
    expect(rb("LiroRooms", "MAX_BATCH_OPS")).toEqual({ value: BigInt(solPure("MAX_BATCH_OPS")) });
    expect(rb("LiroRooms", "MAX_LEAVES_PER_CALL")).toEqual({
      value: BigInt(solPure("MAX_LEAVES_PER_CALL")),
    });
    expect(rb("LiroRooms", "CONFIRM_WINDOW")).toEqual({ value: BigInt(solPure("CONFIRM_WINDOW")) });
    const council = readFileSync(join(repo, "contracts/src/v2/LiroCouncil.sol"), "utf8");
    expect(/MAX_OWNERS = 16;/.test(council)).toBe(true);
    expect(rb("LiroCouncil", "MAX_OWNERS")).toEqual({ value: 16n });
    const keys = readFileSync(join(repo, "contracts/src/v2/LiroKeyStatus.sol"), "utf8");
    expect(/MAX_MANY = 256;/.test(keys)).toBe(true);
    expect(rb("LiroKeyStatus", "MAX_BATCH")).toEqual({ value: 256n });
  });
});

describe("event fixture", () => {
  const file = join(repo, "packages/abi/test/fixtures/v2-events.json");
  const fixture = JSON.parse(readFileSync(file, "utf8")) as {
    emitter: string;
    events: {
      index: number;
      name: string;
      roomId: string;
      topics: string[];
      seq: number;
      headAfter: string;
    }[];
    finalHeads: { roomId: string; seq: number; head: string }[];
  };

  it("has every event kind of LiroRooms", () => {
    const kinds = new Set(fixture.events.map((e) => e.name));
    for (const e of names(liroRoomsAbi, "event"))
      expect(kinds.has(e as string), `${e} is in the fixture`).toBe(true);
  });

  it("numbers the events per room and ends at the heads the contract reported", () => {
    const last = new Map<string, { seq: number; head: string }>();
    for (const e of fixture.events) {
      const prev = last.get(e.roomId)?.seq ?? 0;
      expect(e.seq, `event ${e.index}`).toBe(prev + 1);
      last.set(e.roomId, { seq: e.seq, head: e.headAfter });
    }
    expect(fixture.finalHeads.length).toBe(last.size);
    for (const h of fixture.finalHeads) {
      expect(last.get(h.roomId)).toEqual({ seq: h.seq, head: h.head });
    }
  });
});

const keccak256 = (b: Uint8Array) => `0x${bytesToHex(keccak_256(b))}`;

describe("code pins", () => {
  it("the hash used for the pins answers the published test vectors", () => {
    expect(keccak256(new Uint8Array())).toBe(
      "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    );
    expect(keccak256(new TextEncoder().encode("abc"))).toBe(
      "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
    );
    // longer than one 136-byte block
    expect(keccak256(new Uint8Array(200).fill(7))).toBe(
      "0x4143ef737e81b990c8b604140712d1b0667457ad90b65918a9fa319d00c5b361",
    );
  });

  it("pins every contract, as 32-byte hashes", () => {
    for (const name of ["LiroRooms", "LiroKeyStatus", "LiroCouncil", "LiroEscrow"] as const) {
      expect(RUNTIME_CODE_HASHES[name]).toMatch(/^0x[0-9a-f]{64}$/);
      expect(CREATION_CODE_SHA256[name]).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(new Set(Object.values(RUNTIME_CODE_HASHES)).size).toBe(4);
  });

  it("the pins are the hashes of the built artifacts", () => {
    for (const name of ["LiroRooms", "LiroKeyStatus", "LiroCouncil", "LiroEscrow"] as const) {
      const a = JSON.parse(
        readFileSync(join(repo, `contracts/out-v2/${name}.sol/${name}.json`), "utf8"),
      );
      const code = hexToBytes(a.deployedBytecode.object.slice(2));
      // the immutables of a contract (the escrow's constructor arguments) are zeroed before hashing
      for (const [start, length] of (
        IMMUTABLE_RANGES as Record<string, readonly (readonly number[])[]>
      )[name] ?? [])
        code.fill(0, start, start + (length as number));
      expect(keccak256(code)).toBe(RUNTIME_CODE_HASHES[name]);
      expect(
        createHash("sha256")
          .update(hexToBytes(a.bytecode.object.slice(2)))
          .digest("hex"),
      ).toBe(CREATION_CODE_SHA256[name]);
    }
  });
});

describe("LiroEscrow", () => {
  const src = readFileSync(join(repo, "contracts/src/v2/LiroEscrow.sol"), "utf8");
  const art = JSON.parse(
    readFileSync(join(repo, "contracts/out-v2/LiroEscrow.sol/LiroEscrow.json"), "utf8"),
  );
  /** `uint256 public constant NAME = N;` / `N days` / `N hours`, in seconds */
  const seconds = (name: string): number => {
    const m = new RegExp(`constant ${name} = (\\d+)( days| hours)?;`).exec(src);
    if (!m?.[1]) throw new Error(`constant ${name} not found in LiroEscrow.sol`);
    return Number(m[1]) * (m[2] === " days" ? 86_400 : m[2] === " hours" ? 3_600 : 1);
  };
  const enumOf = (name: string): string[] => {
    const m = new RegExp(`enum ${name} \\{([^}]*)\\}`).exec(src);
    if (!m?.[1]) throw new Error(`enum ${name} not found`);
    return m[1].split(",").map((x) => x.trim());
  };

  it("exposes the payment surface", () => {
    expect(names(liroEscrowAbi, "function")).toEqual(
      [
        "MAX_CONFIRM_WINDOW",
        "MAX_DELIVER_WINDOW",
        "MAX_DISPUTE_WINDOW",
        "MIN_CONFIRM_WINDOW",
        "MIN_DELIVER_WINDOW",
        "MIN_DISPUTE_WINDOW",
        "MIN_TOKEN_DELAY",
        "activateToken",
        "cancelTokenProposal",
        "claim",
        "closeOffer",
        "confirm",
        "createOffer",
        "creditOf",
        "decline",
        "dispute",
        "markDelivered",
        "nativeQuantum",
        "offer",
        "offerCount",
        "offerIdOf",
        "order",
        "orderIdOf",
        "pay",
        "proposeToken",
        "refund",
        "removeToken",
        "resolve",
        "settleSplit",
        "tokenAdmin",
        "tokenConfig",
        "tokenDelay",
        "tokenProposal",
        "withdraw",
      ].sort(),
    );
    expect(names(liroEscrowAbi, "event")).toEqual(
      [
        "OfferClosed",
        "OfferCreated",
        "OrderClosed",
        "OrderConfirmed",
        "OrderDelivered",
        "OrderDisputed",
        "OrderPaid",
        "TokenActivated",
        "TokenProposalCancelled",
        "TokenProposed",
        "TokenRemoved",
        "Withdrawn",
      ].sort(),
    );
    expect(liroEscrowAbi).toEqual(art.abi);
  });

  it("the typed constants are the Solidity ones", () => {
    for (const k of Object.keys(ESCROW_LIMITS) as (keyof typeof ESCROW_LIMITS)[])
      expect(seconds(k), k).toBe(ESCROW_LIMITS[k]);
    expect(enumOf("State").map((n) => n.toUpperCase())).toEqual(Object.keys(ESCROW_ORDER_STATE));
    expect(Object.values(ESCROW_ORDER_STATE)).toEqual([0, 1, 2, 3, 4, 5]);
    expect(enumOf("Reason").map((n) => n.toUpperCase())).toEqual(Object.keys(ESCROW_CLOSE_REASON));
    expect(Object.values(ESCROW_CLOSE_REASON)).toEqual([0, 1, 2, 3, 4]);
    expect(ESCROW_NATIVE_TOKEN).toBe("0x0000000000000000000000000000000000000000");
  });

  it("has immutables, so its code pin is the hash of the code with their ranges zeroed", () => {
    const refs = Object.values(art.deployedBytecode.immutableReferences).flat() as {
      start: number;
      length: number;
    }[];
    expect(refs.length).toBeGreaterThan(0);
    expect(IMMUTABLE_RANGES.LiroEscrow.length).toBe(refs.length);
    expect("LiroRooms" in IMMUTABLE_RANGES).toBe(false);
  });
});
