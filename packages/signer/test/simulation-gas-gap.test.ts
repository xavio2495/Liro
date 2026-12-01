import { describe, expect, it } from "vitest";
import { classifySimulation } from "../src/flow.js";

// Reported gap, not committed until fixed: the simulate answer sizes the tx's gas and fee, and nothing bounds it.
const J = (o: unknown) => JSON.stringify(o);
const kind = (status: number, body: string) => classifySimulation(status, body).status;

describe("classifySimulation: gas_used values that would size a bad tx", () => {
  it("a zero gas_used must not be accepted as a success (it would set a 2,000 gas limit)", () => {
    expect(kind(200, J({ gas_info: { gas_used: "0" } }))).not.toBe("ok");
  });

  it("an absurd gas_used (above the chain's per-tx cap of 50,000,000) must not be accepted", () => {
    expect(kind(200, J({ gas_info: { gas_used: "99999999999" } }))).not.toBe("ok");
  });
});
