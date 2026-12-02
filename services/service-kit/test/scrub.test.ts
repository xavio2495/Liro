import { describe, expect, it } from "vitest";
import { safeMessage, scrubUrls } from "../src/scrub.js";

describe("scrubUrls", () => {
  it("replaces every URL, whatever its scheme, path or key", () => {
    const viem =
      "HTTP request failed.\n\nStatus: 429\nURL: https://rpc.example.eu/v1/SECRETKEY123?x=1\nRequest body: {}\nDetails: wss://u:p@node.example/ws and http://127.0.0.1:8545/path)";
    const out = scrubUrls(viem);
    expect(out).not.toMatch(/SECRETKEY123|example|127\.0\.0\.1|u:p/);
    expect(out).toContain("URL: [url]");
  });
  it("leaves ordinary text alone", () => {
    expect(scrubUrls("the chain is on chain 9801, expected 9800")).toBe(
      "the chain is on chain 9801, expected 9800",
    );
  });
  it("safeMessage scrubs, cuts and falls back", () => {
    expect(safeMessage(new Error(`bad ${"x".repeat(500)} https://k.example/KEY`), 50).length).toBe(
      50,
    );
    expect(safeMessage("not an error")).toBe("unknown error");
    expect(safeMessage(new Error("see https://a.example/KEY"))).toBe("see [url]");
  });

  it("removes bare host names, the resolver's own wording, and a path that has spaces or brackets", () => {
    expect(scrubUrls("getaddrinfo ENOTFOUND KEY123.rpc.example")).not.toMatch(
      /KEY123|rpc\.example/,
    );
    expect(scrubUrls("connect ECONNREFUSED node-7.example.eu:8545")).not.toMatch(/node-7|8545/);
    expect(scrubUrls("fetch failed for key.rpc.example:443/path")).not.toMatch(/key\.rpc|443/);
    expect(scrubUrls("https://h.example/a b/SECRET")).not.toMatch(/SECRET/);
    expect(scrubUrls("https://h.example/a]b)c/SECRET")).not.toMatch(/SECRET/);
  });
  it("keeps the words that explain what went wrong", () => {
    expect(scrubUrls("getaddrinfo ENOTFOUND a.b.example")).toMatch(/ENOTFOUND/);
    expect(scrubUrls("the endpoint answered 429 (rate limited)")).toBe(
      "the endpoint answered 429 (rate limited)",
    );
  });
});
