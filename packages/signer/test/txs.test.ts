import { describe, expect, it } from "vitest";
import { MAX_SEND_UQOR, parseSend, SEND_ALLOWLIST } from "../src/personas.js";
import { grantCall, recordAccessCall, registerDocCall, revokeCall } from "../src/txs.js";

const OWNER = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
const DOC = `0x${"ab".repeat(32)}`;
const H = (c: string) => `0x${c.repeat(64)}`;

const codeOf = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (e) {
    return (e as { code?: string }).code ?? "other";
  }
  return undefined;
};

describe("send allowlist", () => {
  it("accepts only the three personas, up to the cap", () => {
    for (const [name, addr] of Object.entries(SEND_ALLOWLIST)) {
      const s = parseSend(OWNER, addr, "10000000");
      expect(s.persona).toBe(name);
      expect(s.amountUqor).toBe(10_000_000n);
    }
    expect(
      parseSend(OWNER, SEND_ALLOWLIST.alice as string, MAX_SEND_UQOR.toString()).amountUqor,
    ).toBe(MAX_SEND_UQOR);
  });

  it("rejects other addresses, self-sends, over-cap and malformed amounts", () => {
    const alice = SEND_ALLOWLIST.alice as string;
    // the faucet account, a typo'd persona address, and an uppercase form
    expect(codeOf(() => parseSend(OWNER, "qor178nscfyp0cq2ac5x7un4u98xrj4ayp6pt0kw08", "1"))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(codeOf(() => parseSend(OWNER, `${alice.slice(0, -1)}x`, "1"))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => parseSend(OWNER, alice.toUpperCase(), "1"))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => parseSend(alice, alice, "1"))).toBe("INVALID_ARGUMENT");
    for (const amt of ["0", "-5", "1.5", "1e6", "abc", "", "20000001", "0x10"]) {
      expect(codeOf(() => parseSend(OWNER, alice, amt))).toBe("INVALID_ARGUMENT");
    }
  });
});

describe("contract call builders", () => {
  it("builds registerDocument args in the contract's order", () => {
    const c = registerDocCall({
      docId: DOC,
      manifestHash: H("a"),
      bodyHash: H("b"),
      memberSetDigest: H("c"),
      epoch: "0",
      uri: "file:x.body",
    });
    expect(c.functionName).toBe("registerDocument");
    expect(c.args).toEqual([DOC, H("a"), H("b"), "file:x.body", H("c"), 0n]);
  });

  it("rejects bad hashes, empty uri and a non-integer epoch", () => {
    const ok = {
      docId: DOC,
      manifestHash: H("a"),
      bodyHash: H("b"),
      memberSetDigest: H("c"),
      epoch: "0",
      uri: "u",
    };
    expect(codeOf(() => registerDocCall({ ...ok, bodyHash: "0x12" }))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => registerDocCall({ ...ok, manifestHash: H("A") }))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => registerDocCall({ ...ok, uri: "" }))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => registerDocCall({ ...ok, epoch: "-1" }))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => registerDocCall({ ...ok, epoch: "18446744073709551616" }))).toBe(
      "INVALID_ARGUMENT",
    );
  });

  it("converts qor1 recipients to lowercase 0x for grant and revoke", () => {
    const g = grantCall(DOC, [OWNER], "0");
    expect(g.args[1]).toEqual(["0xa4e3295b61c1f40f1718d19ce37e86e5ca6d820e"]);
    expect(g.args[2]).toBe(0n);
    expect(revokeCall(DOC, OWNER).args[1]).toBe("0xa4e3295b61c1f40f1718d19ce37e86e5ca6d820e");
  });

  it("rejects an empty or duplicated recipient list, a non-qor1 address and a bad expiry", () => {
    expect(codeOf(() => grantCall(DOC, [], "0"))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => grantCall(DOC, [OWNER, OWNER], "0"))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => grantCall(DOC, ["0xa4E3295b61c1F40F1718d19ce37E86e5cA6D820E"], "0"))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(codeOf(() => grantCall(DOC, [OWNER], "soon"))).toBe("INVALID_ARGUMENT");
  });

  it("recordAccess takes only the docId", () => {
    expect(recordAccessCall(DOC).args).toEqual([DOC]);
  });
});
