import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ATTEST_WARNING, assertAttestAllowed, PUBLIC_ATTESTATION } from "../src/attest-guard.js";

const ok = [`Open document ab…: ${ATTEST_WARNING}.`];
const code = (f: () => void): string | undefined => {
  try {
    f();
  } catch (e) {
    return (e as { code?: string }).code;
  }
  return undefined;
};

describe("attestAccess publishes the caller's address, so it is gated", () => {
  it("a room with a hidden roster (the default flags) refuses it, even with the override", () => {
    expect(code(() => assertAttestAllowed({ roomFlags: 0, override: true, promptLines: ok }))).toBe(
      "ATTEST_HIDDEN_ROSTER",
    );
    expect(code(() => assertAttestAllowed({ roomFlags: 1, override: true, promptLines: ok }))).toBe(
      "ATTEST_HIDDEN_ROSTER",
    );
  });
  it("a public-attestation room still refuses without the explicit override", () => {
    expect(
      code(() =>
        assertAttestAllowed({ roomFlags: PUBLIC_ATTESTATION, override: false, promptLines: ok }),
      ),
    ).toBe("ATTEST_NEEDS_OVERRIDE");
  });
  it("with the override, a prompt that does not say what is published is refused", () => {
    expect(
      code(() =>
        assertAttestAllowed({
          roomFlags: PUBLIC_ATTESTATION,
          override: true,
          promptLines: ["Open document ab…?", "Continue (y/N)"],
        }),
      ),
    ).toBe("ATTEST_PROMPT_INCOMPLETE");
  });
  it("only a public-attestation room + the override + the plain sentence in the prompt passes", () => {
    expect(
      code(() =>
        assertAttestAllowed({ roomFlags: PUBLIC_ATTESTATION | 1, override: true, promptLines: ok }),
      ),
    ).toBeUndefined();
  });
  it("the sentence is the one product-head set", () => {
    expect(ATTEST_WARNING).toBe("this publishes your address as having opened this document");
  });
});

describe("nothing else in the signer can send attestAccess yet", () => {
  const walk = (d: string): string[] =>
    readdirSync(d).flatMap((n) => {
      const p = join(d, n);
      return statSync(p).isDirectory() ? walk(p) : p.endsWith(".ts") ? [p] : [];
    });
  it("only the guard names it: a new caller has to go through assertAttestAllowed", () => {
    const hits = walk(join(__dirname, "..", "src")).filter((p) =>
      /attestAccess/i.test(readFileSync(p, "utf8")),
    );
    expect(hits.map((p) => p.split("/src/")[1])).toEqual(["attest-guard.ts"]);
  });
});
