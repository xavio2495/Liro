// Statistical check that two samples of fixed-length byte strings (real member entries and dummy entries) cannot be told
// apart by looking at any single bit position. It is the test behind SPEC-ENVELOPE-V2 §7.3 ("Dummy entries"): a real
// X25519 ephemeral public key never has bit 255 set, so a dummy built from uniformly random bytes is exposed half the time
// and the bucketed member count of an L1 envelope leaks. This test tool is independent of any generator: give it two
// arrays of entries.
//
// Method: for every bit position compare the share of ones in the two samples with a two-sided two-proportion z-test.
// Positions that are constant and equal in both samples are skipped (headers, the zero hint); a position that is
// constant in both but different is an immediate failure. `zMax` is set so the chance that two identically distributed
// samples raise a flag anywhere in an entry of 1,872 bytes (14,976 positions) is about 1e-5. It is a per-bit test: it does
// not see joint structure between bits (a header-field classifier is a separate, later addition).

export interface Flag {
  /** Bit index from the start of the entry, most significant bit of each byte first. */
  bit: number;
  byte: number;
  /** Bit within the byte, 0 = most significant. */
  bitInByte: number;
  z: number;
  realShare: number;
  dummyShare: number;
}

export interface Comparison {
  length: number;
  positions: number;
  skippedConstant: number;
  flags: Flag[];
  /** Set when the samples do not all have the same length. */
  lengthMismatch: boolean;
}

function counts(sample: Uint8Array[], length: number): Uint32Array {
  const c = new Uint32Array(length * 8);
  for (const e of sample) {
    for (let i = 0; i < length; i++) {
      const b = e[i] as number;
      for (let k = 0; k < 8; k++) if (b & (0x80 >> k)) c[i * 8 + k] = (c[i * 8 + k] as number) + 1;
    }
  }
  return c;
}

export function compareSamples(
  real: Uint8Array[],
  dummy: Uint8Array[],
  opts: { zMax?: number } = {},
): Comparison {
  const zMax = opts.zMax ?? 6;
  const length = real[0]?.length ?? 0;
  const lengthMismatch = [...real, ...dummy].some((e) => e.length !== length);
  if (lengthMismatch || real.length < 2 || dummy.length < 2) {
    return { length, positions: 0, skippedConstant: 0, flags: [], lengthMismatch };
  }
  const n1 = real.length;
  const n2 = dummy.length;
  const c1 = counts(real, length);
  const c2 = counts(dummy, length);
  const flags: Flag[] = [];
  let skipped = 0;
  for (let bit = 0; bit < length * 8; bit++) {
    const a = c1[bit] as number;
    const b = c2[bit] as number;
    const p1 = a / n1;
    const p2 = b / n2;
    const constant1 = a === 0 || a === n1;
    const constant2 = b === 0 || b === n2;
    let z: number;
    if (constant1 && constant2) {
      if (p1 === p2) {
        skipped++;
        continue;
      }
      z = Number.POSITIVE_INFINITY;
    } else {
      const p = (a + b) / (n1 + n2);
      const se = Math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2));
      z = Math.abs(p1 - p2) / se;
    }
    if (z > zMax) {
      flags.push({
        bit,
        byte: bit >> 3,
        bitInByte: bit & 7,
        z,
        realShare: p1,
        dummyShare: p2,
      });
    }
  }
  return { length, positions: length * 8, skippedConstant: skipped, flags, lengthMismatch };
}

/** Throws with the first flagged positions when the two samples can be told apart. */
export function assertIndistinguishable(real: Uint8Array[], dummy: Uint8Array[], zMax = 6): void {
  const r = compareSamples(real, dummy, { zMax });
  if (r.lengthMismatch)
    throw new Error("entries differ in length: real and dummy are distinguishable by size");
  if (r.flags.length > 0) {
    const f = r.flags
      .slice(0, 8)
      .map(
        (x) =>
          `byte ${x.byte} bit ${x.bitInByte} (real ${x.realShare.toFixed(3)}, dummy ${x.dummyShare.toFixed(3)}, z ${x.z.toFixed(1)})`,
      )
      .join("; ");
    throw new Error(`${r.flags.length} bit position(s) separate real from dummy entries: ${f}`);
  }
}
