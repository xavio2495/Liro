import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import * as pkg from "../src/index.js";
import { toHex } from "../src/v2/crypto.js";
import {
  decodeAnyEnvelope,
  decodeTrailer,
  encodeEnvelopeV2,
  encodeTrailer,
  isPaddedSize,
  isV2Error,
  manifestHashOfEnvelope,
  signManifest,
  TRAILER_TYPE,
} from "../src/v2/index.js";
import { encodeManifest, manifestHashOfBytes } from "../src/v2/manifest.js";
import { build } from "./support/v2-fixtures.js";

const code = (f: () => unknown) => {
  try {
    f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : e instanceof Error ? e.name : String(e);
  }
};

describe("the v2 wire form and decoder dispatch", () => {
  const kp = mldsa87.keygen();
  const manifestBytes = encodeManifest(build());
  const sig = signManifest(kp.secretKey, manifestBytes);
  const env = encodeEnvelopeV2({ manifestBytes, signature: sig, trailer: [] });

  it("round trips, and starts with the magic and version 2", () => {
    expect(Array.from(env.slice(0, 5))).toEqual([0x4c, 0x49, 0x52, 0x4f, 2]);
    const d = decodeAnyEnvelope(env);
    expect(d.version).toBe(2);
    expect(d.version === 2 && toHex(d.envelope.manifestBytes)).toBe(toHex(manifestBytes));
  });

  it("the gateway's function: manifestHashOfEnvelope returns the anchor hash of a canonical manifest, and refuses a bad one", () => {
    expect(toHex(manifestHashOfEnvelope(env))).toBe(toHex(manifestHashOfBytes(manifestBytes)));
    const bad = new Uint8Array(manifestBytes);
    bad[bad.length - 1] = (bad[bad.length - 1] as number) ^ 1; // bodyCommit: still canonical, different hash
    expect(
      toHex(
        manifestHashOfEnvelope(
          encodeEnvelopeV2({ manifestBytes: bad, signature: sig, trailer: [] }),
        ),
      ),
    ).not.toBe(toHex(manifestHashOfBytes(manifestBytes)));
    const junk = new Uint8Array([...manifestBytes, 1]);
    expect(
      code(() =>
        manifestHashOfEnvelope(
          encodeEnvelopeV2({ manifestBytes: junk, signature: sig, trailer: [] }),
        ),
      ),
    ).toBe("MALFORMED");
  });

  it("a version other than 2 and input without the magic are UNSUPPORTED_FORMAT; legacy input only goes to v1 on request", () => {
    for (const v of [0, 1, 3, 255]) {
      const b = env.slice();
      b[4] = v;
      expect(code(() => decodeAnyEnvelope(b))).toBe("UNSUPPORTED_FORMAT");
    }
    const v1ish = new Uint8Array([0, 0, 0, 5, 1, 2, 3, 4, 5, 0, 0, 0, 0]);
    expect(code(() => decodeAnyEnvelope(v1ish))).toBe("UNSUPPORTED_FORMAT");
    // with the flag it is handed to the frozen v1 decoder, which has its own (non-v2) error for junk
    expect(code(() => decodeAnyEnvelope(v1ish, { allowLegacy: true }))).not.toBe(
      "UNSUPPORTED_FORMAT",
    );
  });

  it("the magic read as a u32 is above the envelope size cap, so no v1 envelope can start with it", () => {
    expect(
      new DataView(new Uint8Array([0x4c, 0x49, 0x52, 0x4f]).buffer).getUint32(0),
    ).toBeGreaterThan(8 * 1024 * 1024);
  });

  it("refuses a wrong-size signature, trailing bytes and truncation", () => {
    expect(() =>
      encodeEnvelopeV2({ manifestBytes, signature: new Uint8Array(10), trailer: [] }),
    ).toThrow(/4,627/);
    expect(code(() => decodeAnyEnvelope(new Uint8Array([...env, 0])))).toBe("MALFORMED");
    expect(code(() => decodeAnyEnvelope(env.slice(0, env.length - 3)))).toBe("MALFORMED");
  });
});

describe("the trailer", () => {
  it("round trips items, refuses unknown types, duplicates, too many items and more than 512 KiB", () => {
    const items = [
      { type: TRAILER_TYPE.deviceCard, bytes: new Uint8Array([1, 2, 3]) },
      { type: TRAILER_TYPE.handover, bytes: new Uint8Array([4]) },
    ];
    expect(decodeTrailer(encodeTrailer(items)).map((i) => i.type)).toEqual([1, 4]);
    expect(() => encodeTrailer([{ type: 9, bytes: new Uint8Array(1) }])).toThrow(/unknown/);
    expect(() =>
      encodeTrailer([items[0] as (typeof items)[0], items[0] as (typeof items)[0]]),
    ).toThrow(/duplicate/);
    expect(() =>
      encodeTrailer(
        Array.from({ length: 33 }, (_, i) => ({ type: 1, bytes: new Uint8Array([i]) })),
      ),
    ).toThrow(/too many/);
    expect(() => encodeTrailer([{ type: 1, bytes: new Uint8Array(512 * 1024 + 1) }])).toThrow(
      /larger/,
    );
    expect(code(() => decodeTrailer(new Uint8Array([1, 9, 0, 0, 0, 0])))).toBe("MALFORMED");
  });
});

describe("what the package exports", () => {
  it("v2 is exported, with the gateway's pure functions, and the raw stream functions are not", () => {
    expect(typeof pkg.v2.isPaddedSize).toBe("function");
    expect(typeof pkg.v2.manifestHashOfEnvelope).toBe("function");
    expect(isPaddedSize("body", 16 + 16)).toBe(true);
    expect("openStream" in pkg.v2).toBe(false);
    expect("sealStream" in pkg.v2).toBe(false);
    expect(typeof pkg.v2.openBody).toBe("function");
  });
});
