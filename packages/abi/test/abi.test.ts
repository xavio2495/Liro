import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  COMPROMISE_WINDOW,
  DOC_STATUS,
  FORMAT_VERSION,
  LIMITS,
  liroCouncilAbi,
  liroKeyStatusAbi,
  liroRoomsAbi,
  ROLE,
  ROOM_FLAG,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..", "..", "..");
const rooms = readFileSync(join(repo, "contracts/src/v2/LiroRooms.sol"), "utf8");
const haveArtifacts = existsSync(join(repo, "contracts/out-v2/LiroRooms.sol/LiroRooms.json"));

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
  it.skipIf(!haveArtifacts)("match the Foundry artifacts exactly", () => {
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
