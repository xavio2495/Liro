import { describe, expect, it } from "vitest";
import { isV2Error } from "../src/v2/errors.js";
import {
  decodeHint,
  decodePack,
  encodeHint,
  encodePack,
  PACK_MAGIC,
  type Pack,
} from "../src/v2/liropack.js";

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const code = (f: () => unknown) => {
  try {
    f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const pack = (): Pack => ({
  hint: encodeHint({ network: "diana", contract: rnd(20), roomId: rnd(32), docId: rnd(32) }),
  envelope: rnd(300),
  roster: rnd(100),
  bodyIndex: rnd(64),
  body: rnd(5000),
  sidecars: rnd(40),
  migration: rnd(30),
});

describe("the .liro container", () => {
  it("round trips every section, and only the envelope is required", () => {
    const p = pack();
    const back = decodePack(encodePack(p));
    for (const k of Object.keys(p) as Array<keyof Pack>)
      expect(Array.from(back[k] as Uint8Array)).toEqual(Array.from(p[k] as Uint8Array));
    const minimal = decodePack(encodePack({ envelope: rnd(10) }));
    expect(minimal.body).toBeUndefined();
  });

  it("the profile hint round trips and is only a hint (decoding checks lengths, not meaning)", () => {
    const h = { network: "diana", contract: rnd(20), roomId: rnd(32), docId: rnd(32) };
    expect(decodeHint(encodeHint(h)).network).toBe("diana");
    expect(["MALFORMED", "TOO_LARGE"]).toContain(code(() => decodeHint(rnd(10))));
  });

  it("refuses a wrong magic, a wrong version, truncation and trailing bytes", () => {
    const good = encodePack(pack());
    expect(code(() => decodePack(new Uint8Array(30)))).toBe("UNSUPPORTED_FORMAT");
    const wrongVersion = good.slice();
    wrongVersion[PACK_MAGIC.length] = 2;
    expect(code(() => decodePack(wrongVersion))).toBe("UNSUPPORTED_FORMAT");
    expect(code(() => decodePack(good.slice(0, good.length - 1)))).toBe("MALFORMED");
    expect(code(() => decodePack(new Uint8Array([...good, 0])))).toBe("MALFORMED");
  });

  it("refuses an unknown section type, a repeat, an out-of-order section and a missing envelope", () => {
    const build = (sections: Array<[number, Uint8Array]>) => {
      const parts: number[] = [...PACK_MAGIC, 1, 0, 0, 0, sections.length];
      for (const [t, b] of sections) parts.push(t, 0, 0, 0, 0, 0, 0, 0, b.length, ...b);
      return new Uint8Array(parts);
    };
    expect(
      code(() =>
        decodePack(
          build([
            [2, rnd(3)],
            [9, rnd(3)],
          ]),
        ),
      ),
    ).toBe("MALFORMED");
    expect(
      code(() =>
        decodePack(
          build([
            [2, rnd(3)],
            [2, rnd(3)],
          ]),
        ),
      ),
    ).toBe("NON_CANONICAL");
    expect(
      code(() =>
        decodePack(
          build([
            [3, rnd(3)],
            [2, rnd(3)],
          ]),
        ),
      ),
    ).toBe("NON_CANONICAL");
    expect(code(() => decodePack(build([[1, rnd(3)]])))).toBe("MALFORMED");
  });

  it("a section length longer than the file is refused before anything is taken, and over its cap is too large", () => {
    const huge = new Uint8Array([...PACK_MAGIC, 1, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0xff, 0xff]); // envelope claims 65,535 bytes
    expect(code(() => decodePack(huge))).toBe("MALFORMED");
    const capped = new Uint8Array([
      ...PACK_MAGIC,
      1,
      0,
      0,
      0,
      1,
      1,
      0,
      0,
      0,
      0,
      0,
      0xff,
      0xff,
      0xff,
    ]); // hint claims 16 MB
    expect(code(() => decodePack(capped))).toBe("TOO_LARGE");
  });

  it("the body section is returned as a view of the file, never copied", () => {
    const bytes = encodePack(pack());
    const back = decodePack(bytes);
    expect((back.body as Uint8Array).buffer).toBe(bytes.buffer);
  });

  it("decoder fuzz: random single-byte mutations and cuts give only typed errors", () => {
    const good = encodePack(pack());
    for (let i = 0; i < 1500; i++) {
      const b = good.slice();
      b[Math.floor(Math.random() * b.length)] = Math.floor(Math.random() * 256);
      const cut = i % 3 === 0 ? b.slice(0, Math.floor(Math.random() * b.length)) : b;
      try {
        decodePack(cut);
      } catch (e) {
        expect(isV2Error(e), String(e)).toBe(true);
      }
    }
  });
});
