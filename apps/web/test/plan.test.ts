import { describe, expect, it } from "vitest";
import { FILE_LIMITS, planFiles } from "../src/plan.js";

const e = (name: string, size = 100) => ({ name, size });

describe("planFiles: decide what to read from names and sizes alone", () => {
  it("one envelope, one body, any cards", () => {
    const p = planFiles([e("a.envelope"), e("a.body"), e("owner.card.json"), e("alice.card.json")]);
    expect(p).toEqual({ envelope: 0, body: 1, cards: [2, 3], ignored: [], errors: [] });
  });

  it("files of any other type are listed but never selected for reading", () => {
    const p = planFiles([e("a.envelope"), e("notes.txt"), e("photo.png", 50_000_000), e("x")]);
    expect(p.envelope).toBe(0);
    expect(p.cards).toEqual([]);
    expect(p.ignored).toEqual(["notes.txt", "photo.png", "x"]);
  });

  it("two envelopes or two bodies is an error, not a guess", () => {
    expect(planFiles([e("a.envelope"), e("b.envelope")]).errors).toEqual([
      "more than one .envelope file: verify one document at a time",
    ]);
    expect(planFiles([e("a.envelope"), e("a.body"), e("b.body")]).errors[0]).toMatch(
      /more than one \.body/,
    );
    expect(planFiles([e("a.envelope"), e("b.envelope")]).envelope).toBeUndefined();
  });

  it("size limits: an oversized envelope or body is refused, an oversized card json is ignored", () => {
    expect(planFiles([e("a.envelope", FILE_LIMITS.envelope + 1)]).errors[0]).toMatch(/limited to/);
    expect(planFiles([e("a.envelope"), e("a.body", FILE_LIMITS.body + 1)]).errors[0]).toMatch(
      /limited to/,
    );
    const p = planFiles([
      e("a.envelope"),
      e("huge.json", FILE_LIMITS.card + 1),
      e("ok.json", FILE_LIMITS.card),
    ]);
    expect(p.cards).toEqual([2]);
    expect(p.ignored).toEqual(["huge.json (too large for a card)"]);
    expect(p.errors).toEqual([]);
  });

  it("at the limits exactly is accepted", () => {
    expect(
      planFiles([e("a.envelope", FILE_LIMITS.envelope), e("a.body", FILE_LIMITS.body)]).errors,
    ).toEqual([]);
  });

  it("too many card files is an error", () => {
    const cards = Array.from({ length: FILE_LIMITS.maxCards + 1 }, (_, i) => e(`c${i}.json`));
    expect(planFiles([e("a.envelope"), ...cards]).errors).toEqual([
      `more than ${FILE_LIMITS.maxCards} card files`,
    ]);
  });

  it("no envelope: nothing selected, no error (the page asks for one)", () => {
    const p = planFiles([e("a.body")]);
    expect(p.envelope).toBeUndefined();
    expect(p.errors).toEqual([]);
  });
});
