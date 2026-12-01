import { expect, test } from "vitest";
import { PACKAGE } from "../src/index.js";

test("signer package loads", () => {
  expect(PACKAGE).toBe("@liro/signer");
});
