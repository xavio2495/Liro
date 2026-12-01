import { describe, expect, it } from "vitest";
import { classifySimulation } from "../src/flow.js";

// Reviewer-written probes for how the node's answer to /cosmos/tx/v1beta1/simulate is read.
// Safe directions: `unavailable` and `refused` both stop the broadcast; only `ok` lets a tx through.

const J = (o: unknown) => JSON.stringify(o);
const kind = (status: number, body: string) => classifySimulation(status, body).status;

describe("classifySimulation: nothing but a well-formed success is ok", () => {
  it.each([
    ["200, empty object", 200, "{}"],
    ["200, null", 200, "null"],
    ["200, array", 200, "[]"],
    ["200, gas_info without gas_used", 200, J({ gas_info: {} })],
    ["200, gas_used empty string", 200, J({ gas_info: { gas_used: "" } })],
    ["200, gas_used negative", 200, J({ gas_info: { gas_used: "-5" } })],
    ["200, gas_used hex", 200, J({ gas_info: { gas_used: "0x10" } })],
    ["200, gas_used decimal", 200, J({ gas_info: { gas_used: "1.5" } })],
    ["200, gas_used with a space", 200, J({ gas_info: { gas_used: " 12" } })],
    ["200, an error object inside a 200", 200, J({ code: 3, message: "bad" })],
    ["200, truncated JSON", 200, '{"gas_info":{"gas_used":"123'],
    ["200, HTML", 200, "<html>ok</html>"],
    ["200, empty body", 200, ""],
  ])("%s -> unavailable (never ok)", (_n, status, body) => {
    expect(kind(status, body)).toBe("unavailable");
  });

  it("a normal success is ok with the exact gas", () => {
    expect(classifySimulation(200, J({ gas_info: { gas_used: "299317" } }))).toEqual({
      status: "ok",
      gasUsed: 299317n,
    });
  });
});

describe("classifySimulation: refusals and transport failures", () => {
  it("any gRPC error with a message is a refusal unless it is one of the 'not about the tx' codes", () => {
    for (const code of [2, 3, 5, 6, 7, 9, 10, 11, 16]) {
      expect(kind(500, J({ code, message: "x" })), `code ${code}`).toBe("refused");
    }
    for (const code of [1, 4, 8, 12, 13, 14, 15]) {
      expect(kind(500, J({ code, message: "x" })), `code ${code}`).toBe("unavailable");
    }
  });

  it("gateway statuses 429, 502, 503, 504 are unavailable whatever the body says", () => {
    for (const status of [429, 502, 503, 504]) {
      expect(kind(status, J({ code: 2, message: "already registered" })), String(status)).toBe(
        "unavailable",
      );
    }
  });

  it("a code that is not a number, or no message, cannot be a refusal", () => {
    expect(kind(500, J({ code: "2", message: "x" }))).toBe("unavailable");
    expect(kind(500, J({ code: 2, message: "" }))).toBe("unavailable");
    expect(kind(500, J({ code: 2 }))).toBe("unavailable");
    expect(kind(500, J({ message: "x" }))).toBe("unavailable");
  });

  it("refusal text is capped so a hostile node cannot flood the terminal", () => {
    const r = classifySimulation(500, J({ code: 2, message: "A".repeat(100_000) }));
    expect(r.status).toBe("refused");
    if (r.status === "refused") expect(r.message.length).toBeLessThanOrEqual(600);
  });

  it("a gateway or proxy that answers 401/403 with a gRPC-shaped body is about the connection, not a refusal of the TX", () => {
    // Was pinned as "refused" (safe but it blamed the tx for an auth problem); fixed: the HTTP status wins.
    expect(kind(403, J({ code: 7, message: "forbidden by waf" }))).toBe("unavailable");
    expect(kind(401, J({ code: 16, message: "no key" }))).toBe("unavailable");
  });

  it("an in-band OK status on an error HTTP code is not a success", () => {
    expect(kind(500, J({ code: 0, message: "OK" }))).not.toBe("ok");
  });
});
