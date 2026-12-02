import { describe, expect, it } from "vitest";
import { scrubUrls } from "../src/scrub.js";

describe("scrubUrls", () => {
  it("removes URLs of any scheme and case, with credentials, queries and trailing punctuation", () => {
    for (const t of [
      "URL: https://rpc.example/v1/SECRET",
      "wss://x/SECRET ok",
      "HTTPS://X/SECRET",
      "https://u:p@h/SECRET?x=1",
      "fetch failed: https://h/SECRET.",
    ])
      expect(scrubUrls(t), t).not.toContain("SECRET");
  });

  // KNOWN GAP (reported to dev-3): a keyed host name is not a URL. Node's DNS errors print the bare name
  // ("getaddrinfo ENOTFOUND <name>") and providers that put the key in the sub-domain are common.
  it.fails("a bare host name from a DNS error does not survive", () => {
    expect(scrubUrls("getaddrinfo ENOTFOUND SECRET-sub.rpc.example")).not.toContain("SECRET");
  });

  // KNOWN GAP (low): the pattern stops at a closing bracket, a quote or a space, so the rest of a path that contains one is left
  it.fails("a path that contains a bracket or a space is removed whole", () => {
    expect(scrubUrls("(https://h/a)b)SECRET")).not.toContain("SECRET");
    expect(scrubUrls("https://h/a b/SECRET")).not.toContain("SECRET");
  });
});
