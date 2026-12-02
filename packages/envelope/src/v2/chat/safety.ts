// The safety number of a chat (PLAN-CHAT §3, RESEARCH-CHAT §2.3): a digest of every member's account and registered account
// key. Two people who read the same 60 digits to each other saw the same keys from the chain; a difference means someone is
// being shown a forged key.
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import { domain } from "../../domains.js";
import { concat } from "../bytes.js";
import { W } from "../codec.js";
import { V2Error } from "../errors.js";
import { MLDSA87_PK } from "../keys/device.js";

export interface SafetyMember {
  account: string;
  /** the account's ML-DSA-87 key as registered on chain */
  accountKey: Uint8Array;
}

const compareBytes = (a: Uint8Array, b: Uint8Array): number => {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = (a[i] as number) - (b[i] as number);
    if (d !== 0) return d;
  }
  return a.length - b.length;
};

/** 12 groups of 5 digits. The order the members are given in does not matter; the same account twice is refused. */
export function chatSafetyNumber(members: readonly SafetyMember[]): string {
  if (members.length < 2)
    throw new V2Error("MALFORMED", "a safety number compares at least two members");
  const entries = members.map((m) => {
    if (m.accountKey.length !== MLDSA87_PK)
      throw new V2Error("MALFORMED", "an account key is an ML-DSA-87 public key");
    return new W().str(m.account).fixed(sha3_256(m.accountKey), 32, "key hash").done();
  });
  entries.sort(compareBytes);
  if (new Set(members.map((m) => m.account)).size !== members.length)
    throw new V2Error("MALFORMED", "an account is listed twice");
  const digest = shake256(
    concat(new W().str(domain("CHAT_SAFETY")).u32(entries.length).done(), ...entries),
    {
      dkLen: 60,
    },
  );
  const groups: string[] = [];
  for (let i = 0; i < 60; i += 5) {
    let n = 0;
    for (let j = 0; j < 5; j++) n = n * 256 + (digest[i + j] as number);
    groups.push(String(n % 100_000).padStart(5, "0"));
  }
  return groups.join(" ");
}
