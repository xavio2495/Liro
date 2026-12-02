import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import {
  decodeTrailer,
  encodeEnvelopeV2,
  encodeTrailer,
  TRAILER_TYPE,
} from "../src/v2/envelope.js";
import { decodeAnyEnvelope } from "../src/v2/envelopeAny.js";
import { isV2Error } from "../src/v2/errors.js";
import { decodeHandover, encodeHandover, signHandover } from "../src/v2/handover.js";
import { decodePack, encodePack } from "../src/v2/liropack.js";
import { decodeManifest, encodeManifest, type SignerRef, signerHash } from "../src/v2/manifest.js";
import { signManifest } from "../src/v2/manifestSign.js";
import { decodeRoster, encodeRoster } from "../src/v2/roster.js";
import { build, rnd } from "./support/v2-fixtures.js";

// SEC-13 style mutation fuzzing of every v2 decoder: whatever the bytes, the only outcomes are a valid result or a typed V2Error.
// Never another exception type, never a hang. FUZZ_N sets the number of mutations per decoder (the default keeps the normal
// run quick; CI runs 20,000).
const N = Number(process.env.FUZZ_N ?? 1500);

// a small deterministic generator, so a failure can be replayed
function prng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 0x1_0000_0000;
  };
}

function mutate(src: Uint8Array, r: () => number): Uint8Array {
  const b = Array.from(src);
  const ops = 1 + Math.floor(r() * 3);
  for (let k = 0; k < ops; k++) {
    const at = Math.floor(r() * Math.max(1, b.length));
    switch (Math.floor(r() * 6)) {
      case 0:
        b[at] = Math.floor(r() * 256);
        break;
      case 1:
        b[at] = (b[at] ?? 0) ^ (1 << Math.floor(r() * 8));
        break;
      case 2:
        b.length = at;
        break;
      case 3:
        b.splice(
          at,
          0,
          ...Array.from({ length: 1 + Math.floor(r() * 8) }, () => Math.floor(r() * 256)),
        );
        break;
      case 4:
        b.splice(at, 1 + Math.floor(r() * 8));
        break;
      default: {
        const to = Math.floor(r() * Math.max(1, b.length));
        b.splice(to, 0, ...b.slice(at, at + 1 + Math.floor(r() * 16)));
      }
    }
  }
  // the first bytes decide the format and the lengths: mutate them often
  if (b.length > 8 && r() < 0.3) b[Math.floor(r() * 8)] = Math.floor(r() * 256);
  return Uint8Array.from(b);
}

function fuzz(name: string, valid: Uint8Array, decode: (b: Uint8Array) => unknown, seed: number) {
  it(`${name}: ${N} mutations give only valid results or typed errors, quickly`, () => {
    const r = prng(seed);
    const started = Date.now();
    let accepted = 0;
    let rejected = 0;
    for (let i = 0; i < N; i++) {
      const input = mutate(valid, r);
      try {
        decode(input);
        accepted++;
      } catch (e) {
        if (!isV2Error(e))
          throw new Error(
            `${name}: mutation ${i} threw ${e instanceof Error ? `${e.name}: ${e.message}` : String(e)}`,
          );
        rejected++;
      }
    }
    expect(accepted + rejected).toBe(N);
    expect(rejected).toBeGreaterThan(N / 10);
    expect(Date.now() - started).toBeLessThan(60_000);
  }, 120_000);
}

describe("v2 decoders under mutation", () => {
  const kp = mldsa87.keygen();
  const manifest = build();
  const manifestBytes = encodeManifest(manifest);
  const envelope = encodeEnvelopeV2({
    manifestBytes,
    signature: signManifest(kp.secretKey, manifestBytes),
    trailer: [{ type: TRAILER_TYPE.deviceCard, bytes: rnd(40) }],
  });
  const ref: SignerRef = { kind: 1, account: `qor1${"q".repeat(38)}` };
  const ho = {
    roomId: rnd(32),
    docId: rnd(32),
    fromSignerHash: signerHash(ref),
    toSignerHash: rnd(32),
    effectiveEpoch: 3n,
  };
  const handover = encodeHandover({
    ...ho,
    fromRef: ref,
    signature: signHandover(kp.secretKey, ho),
  });
  const roster = encodeRoster([
    { leafHash: rnd(32), salt: rnd(16), expiresAt: 0n, cardBytes: rnd(60) },
  ]);
  const pack = encodePack({ envelope, roster, body: rnd(500) });
  const trailer = encodeTrailer([
    { type: 1, bytes: rnd(10) },
    { type: 4, bytes: rnd(20) },
  ]);

  fuzz("manifest", manifestBytes, decodeManifest, 1);
  fuzz("envelope", envelope, (b) => decodeAnyEnvelope(b), 2);
  fuzz(
    "envelope manifest part",
    envelope,
    (b) => {
      const d = decodeAnyEnvelope(b);
      if (d.version === 2) decodeManifest(d.envelope.manifestBytes);
    },
    3,
  );
  fuzz("pack", pack, decodePack, 4);
  fuzz("roster", roster, (b) => decodeRoster(b), 5);
  fuzz("hand-over", handover, decodeHandover, 6);
  fuzz("trailer", trailer, decodeTrailer, 7);
});
