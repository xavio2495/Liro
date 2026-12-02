import { describe, expect, it } from "vitest";
import { ManualClock, oneLine, RelayAlertSink, readCappedText } from "../src/index.js";

describe("oneLine", () => {
  it("makes every run of line breaks, control, bidi, zero-width and separator characters one space", () => {
    expect(oneLine("HTTP request failed.\n\nStatus: 503\r\nDetails: x")).toBe(
      "HTTP request failed. Status: 503 Details: x",
    );
    expect(oneLine("a‮b c d​e\u0007f\tg")).toBe("a b c d e f g");
    expect(oneLine("  padded  ")).toBe("padded");
  });
  it("cuts long text with an ellipsis, and leaves short text alone", () => {
    expect(oneLine("x".repeat(500), 10)).toBe(`${"x".repeat(9)}…`);
    expect(oneLine("short", 10)).toBe("short");
    expect(oneLine("", 10)).toBe("");
  });
});

describe("the alert sink sends one plain line", () => {
  it("flattens a multi-line message before it is signed", async () => {
    let body = "";
    const sink = new RelayAlertSink("https://relay.example/x", "s".repeat(40), {
      clock: new ManualClock(1),
      fetchImpl: (async (_u: string, i: RequestInit) => {
        body = String(i.body);
        return new Response(null, { status: 202 });
      }) as unknown as typeof fetch,
    });
    await sink.send({
      kind: "indexer_stopped",
      severity: "critical",
      message: "failing:\n\nStatus: 503‮",
    });
    expect(JSON.parse(body).message).toBe("failing: Status: 503");
  });
});

describe("readCappedText", () => {
  it("stops reading a body without a length once it passes the cap", async () => {
    let pulled = 0;
    const chunk = new Uint8Array(1024).fill(0x61);
    const stream = new ReadableStream<Uint8Array>({
      pull(c) {
        pulled += chunk.length;
        if (pulled > 10 * 1024 * 1024) return c.close();
        c.enqueue(chunk);
      },
    });
    const req = new Request("http://x.test/", {
      method: "POST",
      body: stream,
      duplex: "half",
    } as RequestInit);
    await expect(readCappedText(req, 4096)).rejects.toMatchObject({ code: "TOO_LARGE" });
    expect(pulled).toBeLessThan(64 * 1024);
  });
  it("returns a small body whole, and refuses a declared length over the cap", async () => {
    expect(
      await readCappedText(new Request("http://x.test/", { method: "POST", body: "hello" }), 100),
    ).toBe("hello");
    await expect(
      readCappedText(
        new Request("http://x.test/", {
          method: "POST",
          body: "x",
          headers: { "content-length": "999" },
        }),
        100,
      ),
    ).rejects.toMatchObject({ code: "TOO_LARGE" });
  });
});
