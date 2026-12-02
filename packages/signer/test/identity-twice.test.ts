import { generateMnemonic } from "@qorechain/sdk";
import { afterEach, describe, expect, it } from "vitest";
import { loadIdentity } from "../src/identity-source.js";

// The CLI scrubs QORE_MNEMONIC from the process environment after the first read (so no child inherits it), but a command
// such as `send` loads its identity twice: the second load must still find the key it already read.
describe("loadIdentity reads the process environment more than once", () => {
  afterEach(() => {
    delete process.env.QORE_MNEMONIC;
  });

  it("a second load after the scrub gets the same account, and the variable stays scrubbed", async () => {
    process.env.QORE_MNEMONIC = generateMnemonic(256);
    const first = await loadIdentity(false);
    expect(process.env.QORE_MNEMONIC).toBeUndefined();
    const second = await loadIdentity(false);
    expect(second.address).toBe(first.address);
    expect(process.env.QORE_MNEMONIC).toBeUndefined();
  });
});
