/**
 * A read-only probe of a live network, for a nightly job and an opt-in smoke test. It runs the whole light-client path
 * (header chain from the pinned checkpoint to the tip, then proofs) and checks the things that would silently break it
 * if the chain or a contract changed under us: the code hash of each pinned contract, a registry entry under both key
 * layouts, and a few storage words whose layout and value are known. It sends nothing and signs nothing.
 */

import { bytesToHex, concatBytes, fromHex, word } from "./bytes.js";
import { ChainTrustError, type Checkpoint } from "./chain.js";
import { createLightClient, trustReport } from "./client.js";
import { ProofError } from "./ics23.js";

export interface ProbeExpectation {
  /** contracts whose code hash must be one of the pinned ones */
  contracts: { name: string; address: string; codeHashes: readonly string[] }[];
  /** a registered account: its KEM entry (key by 20-byte address) and ML-DSA entry (key by bech32) must exist */
  registered?: { address: string; kemKeyBytes: number };
  /** known storage words: `value` is the expected 32-byte word as a decimal string */
  words: { name: string; address: string; slot: bigint; value: bigint }[];
}

export interface ProbeOptions {
  chainId: string;
  checkpoint: Checkpoint;
  cometRpc: string;
  evmRpc: string;
  trustingPeriodSeconds: number;
  expect: ProbeExpectation;
  fetch?: typeof fetch;
  now?: () => number;
}

export type ProbeStatus = "ok" | "changed" | "expired" | "unreachable";

export interface ProbeCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface ProbeReport {
  /** ok: all good. changed: something proven differs from what we pinned (alert). expired: the pin is too old to start. unreachable: a node did not answer. */
  status: ProbeStatus;
  stateHeight?: number;
  summary?: string;
  checks: ProbeCheck[];
}

/** Run the probe. It never throws for a network or proof problem: it reports it. */
export async function liveProbe(o: ProbeOptions): Promise<ProbeReport> {
  const checks: ProbeCheck[] = [];
  const add = (name: string, ok: boolean, detail: string): void => {
    checks.push({ name, ok, detail });
  };
  const client = createLightClient({
    chainId: o.chainId,
    checkpoint: o.checkpoint,
    cometRpc: o.cometRpc,
    evmRpc: o.evmRpc,
    trustingPeriodSeconds: o.trustingPeriodSeconds,
    ...(o.fetch ? { fetch: o.fetch } : {}),
    ...(o.now ? { now: o.now } : {}),
  });
  let h: number;
  try {
    h = await client.latestStateHeight();
  } catch (e) {
    add("the node answers", false, String(e));
    return { status: "unreachable", checks };
  }
  try {
    for (const c of o.expect.contracts) {
      const v = await client.reader.codeHash(c.address, h);
      const got = v.value ? `0x${bytesToHex(v.value)}` : null;
      const pinned = c.codeHashes.map((x) => x.toLowerCase());
      add(`${c.name} code hash is pinned`, got !== null && pinned.includes(got), got ?? "no code");
    }

    const reg = o.expect.registered;
    if (reg) {
      const kem = await client.reader.pqcKem(reg.address, h);
      add(
        "registry: KEM entry (key by 20-byte address)",
        kem.value !== null &&
          kem.value.algorithmId === 2 &&
          kem.value.publicKey.length === reg.kemKeyBytes,
        kem.value
          ? `algorithm ${kem.value.algorithmId}, ${kem.value.publicKey.length} bytes`
          : "absent",
      );
      const acct = await client.reader.pqcAccount(reg.address, h);
      add(
        "registry: ML-DSA entry (key by bech32 address)",
        acct.value !== null && acct.value.publicKey.length > 0,
        acct.value
          ? `${acct.value.publicKey.length} bytes, created at ${acct.value.registeredHeight}`
          : "absent",
      );
    }

    // known words, read in one batched request per contract and again one by one: the two paths must agree
    const byContract = new Map<string, typeof o.expect.words>();
    for (const w of o.expect.words)
      byContract.set(w.address, [...(byContract.get(w.address) ?? []), w]);
    for (const [address, ws] of byContract) {
      const batched = await client.reader.storageWords(
        address,
        ws.map((w) => word(w.slot)),
        h,
      );
      for (const [i, w] of ws.entries()) {
        const got = BigInt(`0x${bytesToHex((batched[i] as { value: Uint8Array }).value)}`);
        add(`storage layout: ${w.name}`, got === w.value, `read ${got}, expected ${w.value}`);
        const single = await client.reader.read("evm", evmKey(address, w.slot), h);
        const one = single.value ? BigInt(`0x${bytesToHex(single.value)}`) : 0n;
        add(
          `storage layout: ${w.name} (single proof agrees with the batch)`,
          one === got,
          `single ${one}, batch ${got}`,
        );
      }
    }
    const last = await client.reader.codeHash(
      o.expect.contracts[0]?.address ?? "0x0000000000000000000000000000000000000001",
      h,
    );
    add(
      "the header chain reaches the tip from the pinned checkpoint",
      true,
      `verified at block ${h + 1}`,
    );
    return {
      status: checks.every((c) => c.ok) ? "ok" : "changed",
      stateHeight: h,
      summary: trustReport(last, client.witnessCount).summary,
      checks,
    };
  } catch (e) {
    if (e instanceof ChainTrustError && (e.code === "EXPIRED" || e.code === "TOO_OLD")) {
      add("the pinned checkpoint can start a chain", false, e.message);
      return { status: "expired", stateHeight: h, checks };
    }
    if (e instanceof ChainTrustError && (e.code === "SOURCE" || e.code === "GAP")) {
      add("headers could be fetched", false, e.message);
      return { status: "unreachable", stateHeight: h, checks };
    }
    if (e instanceof ChainTrustError || e instanceof ProofError) {
      add("verification", false, `${e.name}: ${e.message}`);
      return { status: "changed", stateHeight: h, checks };
    }
    add("the probe ran", false, String(e));
    return { status: "unreachable", stateHeight: h, checks };
  }
}

function evmKey(address: string, slot: bigint): Uint8Array {
  return concatBytes(Uint8Array.of(0x02), fromHex(address), word(slot));
}
