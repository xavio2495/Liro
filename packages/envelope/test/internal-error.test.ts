import { describe, expect, it, vi } from "vitest";

// A non-QoreSeal exception while unwrapping is a bug or a broken environment, not a forged file.
vi.mock("@qorechain/qoreseal", async (orig) => ({
  ...(await orig<typeof import("@qorechain/qoreseal")>()),
  open: () => {
    throw new TypeError("not a QoreSeal failure");
  },
}));

import { openDocument } from "../src/document.js";
import { LiroError } from "../src/index.js";
import { openArgs, persona, sealTo } from "./fixtures.js";

describe("an unexpected exception while unwrapping", () => {
  it("is INTERNAL_ERROR (with the exception's name), not ENTRY_UNWRAP_FAILED", async () => {
    const owner = persona("owner", 0);
    const alice = persona("alice", 1);
    const sealed = await sealTo(owner, [owner, alice]);
    const e = await openDocument(openArgs(sealed, alice, owner, [owner, alice])).catch((x) => x);
    expect(e).toBeInstanceOf(LiroError);
    expect(e.code).toBe("INTERNAL_ERROR");
    expect(e.details).toEqual({ stage: "unwrap", cause: "TypeError" });
    expect(JSON.stringify(e.details)).not.toMatch(/QoreSeal failure/); // the message itself is not echoed
  });
});
