import { LIMITS } from "./constants.js";
import { liroCouncilAbi, liroKeyStatusAbi, liroRoomsAbi } from "./generated.js";

/** What a deploy must read back from a fresh contract before it is trusted. */
export interface ReadBack {
  /** name of a view or pure function of the contract */
  readonly fn: string;
  /** arguments of the call */
  readonly args: readonly unknown[];
  /** the value the call must return: either a literal, or the value of a constructor argument by position */
  readonly expect: { readonly value: unknown } | { readonly ctorArg: number };
}

export interface ContractDescriptor {
  readonly name: "LiroRooms" | "LiroKeyStatus" | "LiroCouncil";
  /** path of the Foundry artifact, from the repository root (profile v2) */
  readonly artifactPath: string;
  /** the constructor inputs, taken from the ABI */
  readonly constructorInputs: readonly { readonly name: string; readonly type: string }[];
  readonly readBacks: readonly ReadBack[];
}

type AbiItem = { type: string; inputs?: readonly { name: string; type: string }[] };

function ctor(abi: readonly AbiItem[]): readonly { name: string; type: string }[] {
  const c = abi.find((i) => i.type === "constructor");
  return (c?.inputs ?? []).map((i) => ({ name: i.name, type: i.type }));
}

const ZERO = "0x0000000000000000000000000000000000000000";

/** Descriptors for the three V2 contracts, in the order the deploy runbook uses. */
export const DEPLOY_DESCRIPTORS: readonly ContractDescriptor[] = [
  {
    name: "LiroKeyStatus",
    artifactPath: "contracts/out-v2/LiroKeyStatus.sol/LiroKeyStatus.json",
    constructorInputs: ctor(liroKeyStatusAbi),
    readBacks: [
      { fn: "version", args: [], expect: { value: [2, 0] } },
      { fn: "MAX_BATCH", args: [], expect: { value: 256n } },
      { fn: "cardsNotBefore", args: [ZERO], expect: { value: 0n } },
    ],
  },
  {
    name: "LiroRooms",
    artifactPath: "contracts/out-v2/LiroRooms.sol/LiroRooms.json",
    constructorInputs: ctor(liroRoomsAbi),
    readBacks: [
      { fn: "version", args: [], expect: { value: [2, 0] } },
      { fn: "MAX_BATCH_OPS", args: [], expect: { value: BigInt(LIMITS.MAX_BATCH_OPS) } },
      {
        fn: "MAX_LEAVES_PER_CALL",
        args: [],
        expect: { value: BigInt(LIMITS.MAX_LEAVES_PER_CALL) },
      },
      {
        fn: "MAX_INITIAL_HOLDERS",
        args: [],
        expect: { value: BigInt(LIMITS.MAX_INITIAL_HOLDERS) },
      },
      { fn: "CONFIRM_WINDOW", args: [], expect: { value: BigInt(LIMITS.CONFIRM_WINDOW_SECONDS) } },
    ],
  },
  {
    name: "LiroCouncil",
    artifactPath: "contracts/out-v2/LiroCouncil.sol/LiroCouncil.json",
    constructorInputs: ctor(liroCouncilAbi),
    readBacks: [
      // constructor arguments: (address[] owners_, uint256 threshold_, uint64 delay_)
      { fn: "getOwners", args: [], expect: { ctorArg: 0 } },
      { fn: "threshold", args: [], expect: { ctorArg: 1 } },
      { fn: "delay", args: [], expect: { ctorArg: 2 } },
      { fn: "MAX_OWNERS", args: [], expect: { value: 16n } },
    ],
  },
];
