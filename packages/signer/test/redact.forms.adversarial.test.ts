import { describe, expect, it } from "vitest";
import { redact } from "../src/redact.js";

// Regression tests for forms of secrets that redact() once let through unchanged (found in review, fixed in 64224da).
const W =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const R = (t: string) => redact(t, {});

describe("credential forms that survive redact()", () => {
  it("HTTP Basic credentials after the scheme word", () => {
    expect(R("Authorization: Basic dXNlcjpTRUNSRVRQQVNT")).not.toContain("dXNlcjp");
  });
  it('JSON-quoted keys: {"apiKey":"..."}', () => {
    expect(R('{"apiKey":"SECRET123","other":1}')).not.toContain("SECRET123");
    expect(R('{"token":"SECRET123"}')).not.toContain("SECRET123");
  });
  it("a URL whose slashes are JSON-escaped", () => {
    expect(R('{"url":"https:\\/\\/rpc.example\\/v2\\/KEYKEYKEY"}')).not.toContain("KEYKEYKEY");
  });
  it("a host and path without a scheme", () => {
    expect(R("failed: rpc.example.com/v2/KEYKEYKEY returned 503")).not.toContain("KEYKEYKEY");
  });
});

describe("mnemonic forms that survive redact()", () => {
  const forms: Array<[string, string]> = [
    ["newlines", W.split(" ").join("\n")],
    ["CRLF", W.split(" ").join("\r\n")],
    ["no-break spaces", W.split(" ").join(" ")],
    ["upper case", W.toUpperCase()],
    ["comma separated", W.split(" ").join(", ")],
    ["a JSON array", JSON.stringify(W.split(" "))],
  ];
  it.each(forms)("%s", (_n, text) => {
    expect(R(text).toLowerCase()).not.toContain("abandon");
  });
});

describe("invisible characters that survive escapeControl", () => {
  it("Unicode tag characters (U+E0000 block, used to hide text) are made visible", () => {
    const out = R(`ok${String.fromCodePoint(0xe0041)}${String.fromCodePoint(0xe0042)}done`);
    expect(
      [...out].some(
        (c) => (c.codePointAt(0) ?? 0) >= 0xe0000 && (c.codePointAt(0) ?? 0) <= 0xe007f,
      ),
    ).toBe(false);
  });
});
