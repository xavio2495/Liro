import { describe, expect, it } from "vitest";
import { bech32Encode, fromHex, pqcAccountKey, pqcKemKey } from "../src/index.js";

describe("registry keys", () => {
  it("bech32 of an address matches the chain's own string", () => {
    expect(bech32Encode("qor", fromHex("acf7cf8d774dd0287c76a944a669c44f89321d7f"))).toBe(
      "qor14nmulrthfhgzslrk49z2v6wyf7yny8tl5mthwu",
    );
  });

  it("the BIP-173 test vector", () => {
    expect(bech32Encode("a", new Uint8Array(0))).toBe("a12uel5l");
  });

  it("the accounts store is keyed by the bech32 string, the KEM store by the 20 raw bytes", () => {
    const hex = "0xacf7cf8d774dd0287c76a944a669c44f89321d7f";
    const acct = new TextDecoder().decode(pqcAccountKey(hex));
    expect(acct).toBe("pqc/accounts/qor14nmulrthfhgzslrk49z2v6wyf7yny8tl5mthwu");
    expect(pqcAccountKey("qor14nmulrthfhgzslrk49z2v6wyf7yny8tl5mthwu")).toEqual(pqcAccountKey(hex));
    expect(pqcKemKey(hex).length).toBe("pqc/kem/".length + 20);
  });
});
