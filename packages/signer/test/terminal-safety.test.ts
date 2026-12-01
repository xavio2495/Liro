import { describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { escapeControl, redact, safeJson } from "../src/redact.js";
import { formatReport, type VerifyOutcome } from "../src/verify.js";

// SEC-07: text from a gateway, an envelope or a card is untrusted. Printed raw, an ANSI/OSC/CSI sequence can clear or
// recolour the screen, rewrite the window title, hide a line, or make "FAIL" look like "PASS".
const ESC = "\u001b";
/** True when the text still holds a character that acts on a terminal (written without a regex on purpose). */
const hasUnsafe = (t: string) =>
  [...t].some((ch) => {
    const c = ch.codePointAt(0) ?? 0;
    return c < 0x20 || (c >= 0x7f && c <= 0x9f) || (c >= 0x2028 && c <= 0x202e);
  });
const ATTACK = `${ESC}[2J${ESC}[1;32mPASS${ESC}[0m${ESC}]0;pwned\u0007\r\u009b31m‮txt.exe x\u007f`;

describe("escapeControl", () => {
  it("turns every terminal-acting character into a visible \\uXXXX escape and drops none silently", () => {
    const out = escapeControl(ATTACK);
    expect(hasUnsafe(out)).toBe(false);
    expect(out).toContain("\\u001b[2J");
    expect(out).toContain("\\u0007");
    expect(out).toContain("\\u009b");
    expect(out).toContain("\\u202e");
    expect(out).toContain("PASS"); // ordinary text survives
  });

  it("a newline cannot fake a second report line, unless the caller says the text is multi-line", () => {
    expect(escapeControl("a\nPASS  forged")).toBe("a\\u000aPASS  forged");
    expect(escapeControl("a\nb", true)).toBe("a\nb");
    expect(escapeControl("tab\there")).toBe("tab\\u0009here");
  });

  it("leaves normal text, accents, CJK and emoji alone", () => {
    const t = "Zürich 東京 ✔ 🔒 — plain text, 123";
    expect(escapeControl(t)).toBe(t);
  });
});

describe("safeJson", () => {
  it("is valid JSON that parses back to the same value, with no raw terminal character in the text", () => {
    const v = { uri: ATTACK, n: 1, nested: [{ s: `a${"\u009b"}b` }] };
    const text = safeJson(v);
    expect(hasUnsafe(text.replaceAll("\n", ""))).toBe(false); // the pretty-printing newlines are structure
    expect(JSON.parse(text)).toEqual(v);
  });
});

describe("it is applied where untrusted text is printed", () => {
  it("error messages: redact() also makes control characters visible", () => {
    const out = redact(`gateway said: ${ATTACK}`, {});
    expect(out).not.toContain(ESC);
    expect(out).toContain("\\u001b");
  });

  it("a SignerError built from a gateway's text is safe to print", () => {
    const e = new SignerError("NETWORK_UNAVAILABLE", `node: ${ATTACK}`);
    expect(e.message).not.toContain(ESC);
  });

  it("verify-envelope's text report: titles and details from the envelope cannot add or recolour lines", () => {
    const outcome = {
      exitCode: 1,
      verdict: `NOT VERIFIED ${ESC}[2J`,
      report: {
        ok: false,
        partial: false,
        unchecked: [],
        checks: [
          {
            id: "uploader",
            title: "uploader",
            status: "fail",
            detail: `x\nPASS  signature  forged ${ATTACK}`,
          },
        ],
      },
    } as unknown as VerifyOutcome;
    const text = formatReport(outcome);
    expect(text).not.toContain(ESC);
    expect(text.split("\n")).toHaveLength(3); // the one check line, the blank line, the verdict: no forged line
  });
});
