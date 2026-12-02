import { describe, expect, it } from "vitest";
import { pgStore } from "./support/pg.js";

describe("smoke", () => {
  it("opens and migrates", async () => {
    const { store, close } = await pgStore();
    expect(await store.totalReadyBytes()).toBe(0);
    expect(await store.getBlob("x")).toBeUndefined();
    await close();
  });
});
