import { describe, expect, it } from "vitest";
import { readAccount } from "../src/chain.js";
import { SignerError } from "../src/config.js";
import { timing } from "../src/http.js";

// Regression: readAccount used to feed the node account_number straight to BigInt(), so "abc" threw a raw SyntaxError (fixed in bd8032b).
const NET = {
  chainId: "qorechain-diana",
  rest: "https://r.test",
  rpc: "https://p.test",
  evmRpc: "https://e.test",
};
const ADDR = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
const code = async (fn: () => unknown): Promise<string> => {
  try {
    await fn();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${(e as Error).name}`;
  }
  return "OK";
};
const f = (status: number, body: string) =>
  (async () => new Response(body, { status })) as typeof fetch;
describe("readAccount: malformed numbers", () => {
  const noWait = () => {
    timing.sleep = async () => {};
  };
  it("an account number that is not a number is a typed error, not a raw SyntaxError", async () => {
    noWait();
    for (const n of ["abc", "1.5", "-1", ""]) {
      const body = JSON.stringify({ account: { account_number: n, sequence: "1" } });
      expect(
        await code(() => readAccount(NET, ADDR, f(200, body))),
        `account_number=${JSON.stringify(n)}`,
      ).toBe("NETWORK_UNAVAILABLE");
    }
  });
});
