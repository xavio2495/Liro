// Recomputes a room's `logHead` from its events, exactly as the contract folds it (SPEC-CONTRACT-V2 §3.3):
//   head' = keccak256(head ‖ uint64 seq ‖ topic0 ‖ fields)
//   fields = keccak256(topics[1..] ‖ data)                          for every event except LeavesRevoked
//   fields = keccak256(abi.encode(roomId, docId, leaves[]))          for LeavesRevoked (not the raw log data)
// with seq counted per room from 1 and the room taken from topic 1, except RoleChangeProposed and CompromiseProposed
// (topic 2) and RoleChangeCancelled (only the pending id is in the log: the room comes from the proposal that made it).
// A client that recomputes this and compares it with `logHeadOf` (a state read it can prove) detects an indexer that
// withheld, added, reordered or altered any event.
import { liroRoomsAbi } from "@liro/abi";
import {
  concat,
  encodeAbiParameters,
  encodePacked,
  getAbiItem,
  type Hex,
  keccak256,
  toEventSelector,
} from "viem";

const ZERO_HEAD: Hex = `0x${"0".repeat(64)}`;

const selector = (name: string): Hex => {
  const item = getAbiItem({ abi: liroRoomsAbi, name } as never);
  if (!item || (item as { type?: string }).type !== "event")
    throw new Error(`the contract ABI has no event ${name}`);
  return toEventSelector(item as never);
};

/**
 * Every event the contract declares, by topic0, with whether its non-indexed data holds a dynamic type (bytes, string or
 * an array). Static data folds as the raw words; a dynamic event needs its own encoding rule (today only LeavesRevoked
 * has one), so any other dynamic event, and any event the ABI does not know, is refused instead of folded wrongly.
 */
const KNOWN = new Map<string, { name: string; dynamic: boolean }>();
for (const item of liroRoomsAbi as readonly {
  type: string;
  name?: string;
  inputs?: readonly { type: string; indexed?: boolean }[];
}[]) {
  if (item.type !== "event" || !item.name) continue;
  const dynamic = (item.inputs ?? []).some(
    (i) => !i.indexed && (i.type === "bytes" || i.type === "string" || i.type.endsWith("[]")),
  );
  KNOWN.set(selector(item.name).toLowerCase(), { name: item.name, dynamic });
}
/** Events with a dynamic field that this fold knows how to encode. */
const SPECIAL_DYNAMIC = new Set(["LeavesRevoked"]);
export const unsupportedDynamicEvents = (): string[] =>
  [...KNOWN.values()].filter((e) => e.dynamic && !SPECIAL_DYNAMIC.has(e.name)).map((e) => e.name);

/** topic0 of a contract event by name, from the generated ABI. */
export const topicOf = (name: string): Hex => selector(name);

/** topic0 of the four events whose folding is special, taken from the contract's own generated ABI. */
export const TOPIC = {
  leavesRevoked: selector("LeavesRevoked"),
  roleChangeProposed: selector("RoleChangeProposed"),
  roleChangeCancelled: selector("RoleChangeCancelled"),
  compromiseProposed: selector("CompromiseProposed"),
} as const;

export interface RawLog {
  topics: readonly Hex[];
  data: Hex;
}

export class LogFoldError extends Error {
  constructor(message: string) {
    super(`logfold: ${message}`);
    this.name = "LogFoldError";
  }
}

/** Keeps the head and sequence of every room it has seen, in the order logs are fed. */
export class LogFold {
  private readonly heads = new Map<string, { seq: number; head: Hex }>();
  /** pending role-change id → room, learned from RoleChangeProposed */
  private readonly pending = new Map<string, Hex>();
  private readonly proposedTopics: Set<string>;

  /** `topics` are the real topic0 values of the contract's events (from its ABI), so a selector change is caught by a test. */
  constructor(
    topics: {
      roleChangeProposed: Hex;
      compromiseProposed: Hex;
      roleChangeCancelled: Hex;
      leavesRevoked: Hex;
    } = TOPIC,
  ) {
    this.t = topics;
    this.proposedTopics = new Set([
      topics.roleChangeProposed.toLowerCase(),
      topics.compromiseProposed.toLowerCase(),
    ]);
  }
  private readonly t: {
    roleChangeProposed: Hex;
    compromiseProposed: Hex;
    roleChangeCancelled: Hex;
    leavesRevoked: Hex;
  };

  /** The room an event belongs to. */
  roomOf(log: RawLog): Hex {
    const topic0 = log.topics[0]?.toLowerCase();
    if (!topic0) throw new LogFoldError("a log without topics");
    if (topic0 === this.t.roleChangeCancelled.toLowerCase()) {
      const id = log.topics[1]?.toLowerCase();
      const room = id ? this.pending.get(id) : undefined;
      if (!room) throw new LogFoldError("RoleChangeCancelled for a proposal this fold never saw");
      return room;
    }
    const room = this.proposedTopics.has(topic0) ? log.topics[2] : log.topics[1];
    if (!room) throw new LogFoldError("an event without its room topic");
    return room;
  }

  /** Folds one log in; returns the room's new head and sequence number. */
  add(log: RawLog): {
    roomId: Hex;
    seq: number;
    head: Hex;
    /** Set when this event opened a proposal a later RoleChangeCancelled will name (so a restart can restore it). */
    proposal?: { id: Hex; roomId: Hex };
  } {
    const topic0 = log.topics[0];
    if (!topic0) throw new LogFoldError("a log without topics");
    const known = KNOWN.get(topic0.toLowerCase());
    if (!known)
      throw new LogFoldError(`an event this contract ABI does not declare (topic ${topic0})`);
    if (known.dynamic && !SPECIAL_DYNAMIC.has(known.name)) {
      throw new LogFoldError(
        `${known.name} has a dynamic field and no encoding rule: refusing to fold it as static words`,
      );
    }
    const roomId = this.roomOf(log);
    // both kinds of proposal are cancelled through RoleChangeCancelled(id): remember the room of each
    let proposal: { id: Hex; roomId: Hex } | undefined;
    if (this.proposedTopics.has(topic0.toLowerCase()) && log.topics[1]) {
      this.pending.set(log.topics[1].toLowerCase(), roomId);
      proposal = { id: log.topics[1], roomId };
    }
    let fields: Hex;
    if (topic0.toLowerCase() === this.t.leavesRevoked.toLowerCase()) {
      const [docId, leaves] = [log.topics[2] as Hex, decodeLeaves(log.data)];
      fields = keccak256(
        encodeAbiParameters(
          [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32[]" }],
          [log.topics[1] as Hex, docId, leaves],
        ),
      );
    } else {
      fields = keccak256(concat([...log.topics.slice(1), log.data]));
    }
    const key = roomId.toLowerCase();
    const cur = this.heads.get(key) ?? { seq: 0, head: ZERO_HEAD };
    const seq = cur.seq + 1;
    const head = keccak256(
      encodePacked(
        ["bytes32", "uint64", "bytes32", "bytes32"],
        [cur.head, BigInt(seq), topic0, fields],
      ),
    );
    this.heads.set(key, { seq, head });
    return { roomId, seq, head, ...(proposal ? { proposal } : {}) };
  }

  /** An independent copy: a range is folded on the copy, checked against the chain, and only then adopted. */
  clone(): LogFold {
    const c = new LogFold(this.t);
    for (const [k, v] of this.heads) c.heads.set(k, { ...v });
    for (const [k, v] of this.pending) c.pending.set(k, v);
    return c;
  }

  /** Puts back what a restart lost: the head and sequence of a room, and the room of an open proposal. */
  restore(roomId: string, state: { seq: number; head: Hex }): void {
    this.heads.set(roomId.toLowerCase(), { seq: state.seq, head: state.head });
  }
  restoreProposal(id: string, roomId: Hex): void {
    this.pending.set(id.toLowerCase(), roomId);
  }

  /** Head and sequence of a room (zero head, sequence 0 before its first event). */
  headOf(roomId: string): { seq: number; head: Hex } {
    return this.heads.get(roomId.toLowerCase()) ?? { seq: 0, head: ZERO_HEAD };
  }

  /** True when this fold's head and sequence for the room equal what the contract reports (`logHeadOf`). */
  matches(roomId: string, onChain: { head: Hex; seq: number | bigint }): boolean {
    const mine = this.headOf(roomId);
    return (
      mine.head.toLowerCase() === onChain.head.toLowerCase() &&
      BigInt(mine.seq) === BigInt(onChain.seq)
    );
  }
}

/** LeavesRevoked's data is abi.encode(bytes32[] leaves). */
function decodeLeaves(data: Hex): Hex[] {
  const hex = data.slice(2);
  if (hex.length < 128 || hex.length % 64 !== 0)
    throw new LogFoldError("LeavesRevoked data is malformed");
  const offset = Number.parseInt(hex.slice(0, 64), 16);
  if (offset !== 32) throw new LogFoldError("LeavesRevoked data has an unexpected layout");
  const n = Number.parseInt(hex.slice(64, 128), 16);
  if (!Number.isSafeInteger(n) || hex.length !== 128 + n * 64)
    throw new LogFoldError("LeavesRevoked leaf count does not match");
  return Array.from({ length: n }, (_, i) => `0x${hex.slice(128 + i * 64, 192 + i * 64)}` as Hex);
}
