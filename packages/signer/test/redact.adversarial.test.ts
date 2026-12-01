import { describe, expect, it } from "vitest";
import { escapeControl, redact, safeJson } from "../src/redact.js";

// Reviewer-written probes for redaction of error text. The forms that are NOT yet redacted are in redact-gap.test.ts.

const W =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const R = (t: string, env: Record<string, string | undefined> = {}) => redact(t, env);

describe("URLs keep scheme and host only", () => {
  it("drops userinfo, path, query and fragment", () => {
    expect(R("GET https://user:pw@rpc.example:8545/v2/KEYKEYKEY?apikey=S&a=1#frag failed")).toBe(
      "GET https://rpc.example:8545 failed",
    );
  });
  it("is case-insensitive about the scheme and handles ws/wss/http", () => {
    for (const s of ["HTTPS", "wss", "ws", "http"]) {
      expect(R(`${s}://rpc.example/v2/KEYKEYKEY`)).not.toContain("KEYKEYKEY");
    }
  });
  it("several URLs in one message are each cut", () => {
    const out = R("a https://x.example/k1 b https://y.example/?token=k2 c");
    expect(out).not.toMatch(/k1|k2/);
    expect(out).toContain("https://x.example");
    expect(out).toContain("https://y.example");
  });
  it("a password containing a slash or at-sign never survives past its first characters", () => {
    const out = R("GET https://user:pa/ss@host.example/v2/KEYKEYKEY failed");
    expect(out).not.toMatch(/KEYKEYKEY|pa\/ss/);
  });
});

describe("credential assignments lose their value", () => {
  it.each([
    ["api_key=SECRET123&x=1", "SECRET123"],
    ["apikey: SECRET123", "SECRET123"],
    ["x-api-key: SECRET123", "SECRET123"],
    ["token=SECRET123", "SECRET123"],
    ["password='SECRET 123'", "SECRET"],
    ['secret="SECRET123"', "SECRET123"],
    ["Authorization: Bearer abc.def.SECRET", "SECRET"],
    ["access_token = SECRET123", "SECRET123"],
  ])("%s", (text, secret) => {
    expect(R(text)).not.toContain(secret);
  });
});

describe("mnemonics", () => {
  it("the exact mnemonic from the environment, in any sentence", () => {
    const env = { QORE_MNEMONIC: W };
    expect(R(`failed for ${W}!`, env)).not.toContain("abandon");
  });
  it("tabs and repeated spaces between words are still caught", () => {
    expect(R(W.split(" ").join("  \t"))).not.toContain("abandon");
  });
  it("a 24-word run is one redaction", () => {
    const words = Array.from({ length: 24 }, () => "legal");
    expect(R(`x ${words.join(" ")} y`)).toBe("x [mnemonic redacted] y");
  });
  it("7 words in a row are not mistaken for a mnemonic (the threshold is 8 since SIG-S-46: a truncated mnemonic is still removed)", () => {
    const words = Array.from({ length: 7 }, () => "legal").join(" ");
    expect(R(words)).toBe(words);
    expect(R(Array.from({ length: 11 }, () => "legal").join(" "))).toBe("[mnemonic redacted]");
  });
});

// Code points a terminal acts on (or that reorder text): C0, DEL, C1, line/paragraph separators, bidi controls.
const unsafe = (text: string) =>
  [...text].some((c) => {
    const n = c.codePointAt(0) ?? 0;
    return (
      n <= 0x1f ||
      (n >= 0x7f && n <= 0x9f) ||
      (n >= 0x2028 && n <= 0x202e) ||
      (n >= 0x2060 && n <= 0x206f)
    );
  });
const code = (n: number) => String.fromCodePoint(n);

describe("escapeControl and safeJson", () => {
  it("makes every terminal-acting character visible, never drops it", () => {
    const evil = [
      "a",
      code(0x1b),
      "[31mred",
      code(0x1b),
      "[0m",
      code(0x07),
      code(0x9b),
      "2J",
      code(0x202e),
      "evil",
      code(0x2028),
      "x",
      code(0),
      code(0x7f),
    ].join("");
    const out = escapeControl(evil);
    expect(unsafe(out)).toBe(false);
    expect(out).toContain("\\u001b");
    expect(out).toContain("\\u202e");
    expect(out).toContain("\\u009b");
  });
  it("a newline inside a value cannot fake a second report line", () => {
    expect(escapeControl("PASS ok\nPASS fake")).not.toContain("\n");
  });
  it("safeJson stays valid JSON with the same value when parsed", () => {
    const v = { a: `x${code(0x202e)}y${code(0x9b)}z${code(0x2028)}`, n: [1, 2], s: "line\nbreak" };
    const text = safeJson(v);
    expect(unsafe(text.replaceAll("\n", ""))).toBe(false);
    expect(JSON.parse(text)).toEqual(v);
  });
  it("redact also escapes control characters", () => {
    expect(unsafe(R(`bad${code(0x1b)}]0;pwned${code(7)}`))).toBe(false);
  });
});
