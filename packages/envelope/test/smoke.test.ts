import { expect, test } from "vitest";
import { PACKAGE } from "../src/index.js";

test("envelope package loads", () => {
  expect(PACKAGE).toBe("@liro/envelope");
});
