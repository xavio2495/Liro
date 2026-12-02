import { describe, expect, it } from "vitest";
import { httpGateway } from "../src/client.js";

// Regression (fixed in 0346b5d): a hostile or broken gateway/storage answer must not be read without a bound.
const MiB = 1024 * 1024;

function bigResponse(
  totalMiB: number,
  pulled: { n: number },
  init: ResponseInit = { status: 200 },
) {
  let sent = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(c) {
      if (sent >= totalMiB) return c.close();
      sent++;
      pulled.n += MiB;
      c.enqueue(new Uint8Array(MiB));
    },
  });
  return new Response(stream, init);
}

describe("bounded reads", () => {
  it("docBytes('envelope') stops reading far below 40 MiB (an envelope is at most 8 MiB)", async () => {
    const pulled = { n: 0 };
    const gw = httpGateway("https://gw.test", async () => bigResponse(40, pulled));
    const out = await gw.docBytes("a".repeat(64), "envelope").then(
      (b) => `resolved ${b.length} bytes`,
      () => "rejected",
    );
    expect(out, "a 40 MiB answer to an envelope request").toBe("rejected");
    expect(pulled.n, "bytes pulled from the answer").toBeLessThanOrEqual(10 * MiB);
  });

  it("a ranged read answered with a plain 200 and the whole blob is refused before it is all read", async () => {
    const pulled = { n: 0 };
    const gw = httpGateway(
      "https://gw.test",
      async () => new Response("{}"),
      async () => bigResponse(40, pulled),
    );
    const out = await gw
      .getBlob({ url: "https://s.test/x", method: "GET", headers: {}, expiresAt: 9e9 } as never, {
        start: 0,
        end: MiB - 1,
      })
      .then(
        (b) => `resolved ${b.length} bytes`,
        () => "rejected",
      );
    expect(out, "a 1 MiB range answered with a 40 MiB 200").toBe("rejected");
    expect(pulled.n, "bytes pulled for a 1 MiB range").toBeLessThanOrEqual(2 * MiB);
  });
});
