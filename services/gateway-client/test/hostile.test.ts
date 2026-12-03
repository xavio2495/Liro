import { describe, expect, it } from "vitest";
import { MAX_ENVELOPE_BYTES, MAX_ERROR_BYTES, MAX_ROSTER_BYTES } from "../src/bounded.js";
import { GatewayError, httpGateway } from "../src/client.js";
import { startUpload } from "../src/flows.js";
import { mockGateway } from "../src/mock.js";
import { uploadBlob } from "../src/uploader.js";

const MiB = 1024 * 1024;
const code = async (p: Promise<unknown>): Promise<string> =>
  p.then(
    () => "ok",
    (e: GatewayError) => e.code,
  );
const link = (url: string, over: Record<string, unknown> = {}) =>
  ({ method: "GET", url, headers: {}, expiresAt: 9e9, ...over }) as never;

function streamOf(totalMiB: number, pulled: { n: number }, init: ResponseInit = { status: 200 }) {
  let sent = 0;
  return new Response(
    new ReadableStream<Uint8Array>({
      pull(c) {
        if (sent >= totalMiB) return c.close();
        sent++;
        pulled.n += MiB;
        c.enqueue(new Uint8Array(MiB));
      },
    }),
    init,
  );
}

describe("answers are read within a bound", () => {
  it("caps an envelope and a roster at their own sizes, by Content-Length and by counting", async () => {
    const big =
      (extra: Record<string, string> = {}) =>
      async () =>
        new Response(new Uint8Array(MAX_ENVELOPE_BYTES + 1), { headers: extra });
    const gw = httpGateway("https://gw.test", big());
    expect(await code(gw.docBytes("a".repeat(64), "envelope"))).toBe("RESPONSE_TOO_LARGE");
    const lying = httpGateway(
      "https://gw.test",
      async () =>
        new Response(new Uint8Array(10), { headers: { "content-length": String(50 * MiB) } }),
    );
    expect(await code(lying.docBytes("a".repeat(64), "envelope"))).toBe("RESPONSE_TOO_LARGE");
    const roster = httpGateway(
      "https://gw.test",
      async () => new Response(new Uint8Array(MAX_ENVELOPE_BYTES + 5)),
    );
    expect((await roster.docBytes("a".repeat(64), "roster")).length).toBe(MAX_ENVELOPE_BYTES + 5);
    const tooBigRoster = httpGateway(
      "https://gw.test",
      async () => new Response(new Uint8Array(MAX_ROSTER_BYTES + 1)),
    );
    expect(await code(tooBigRoster.docBytes("a".repeat(64), "roster"))).toBe("RESPONSE_TOO_LARGE");
  });

  it("does not read a hostile error body or JSON answer without limit", async () => {
    const pulled = { n: 0 };
    const gw = httpGateway("https://gw.test", async () => streamOf(40, pulled, { status: 500 }));
    const e = (await gw.config().catch((x) => x)) as GatewayError;
    expect(e.status).toBe(500);
    expect(e.code).toBe("HTTP_ERROR"); // the oversized body is dropped, the status text kept
    expect(pulled.n).toBeLessThanOrEqual(MAX_ERROR_BYTES + 2 * MiB);

    const pulled2 = { n: 0 };
    const gw2 = httpGateway("https://gw.test", async () => streamOf(40, pulled2));
    expect(await code(gw2.config())).toBe("RESPONSE_TOO_LARGE");
    expect(pulled2.n).toBeLessThanOrEqual(6 * MiB);
  });

  it("keeps hostile error text short and typed", async () => {
    const gw = httpGateway(
      "https://gw.test",
      async () =>
        new Response(
          JSON.stringify({
            error: { code: "X".repeat(500), message: "m".repeat(5000), retryAfter: "soon" },
          }),
          { status: 429 },
        ),
    );
    const e = (await gw.config().catch((x) => x)) as GatewayError;
    expect(e.code.length).toBe(64);
    expect(e.message.length).toBe(300);
    expect(e.retryAfter).toBeUndefined();
  });
});

describe("ranged reads", () => {
  const range = { start: 0, end: MiB - 1 };
  it("refuses a whole-blob 200 for a range, before reading it all", async () => {
    const pulled = { n: 0 };
    const gw = httpGateway(
      "https://gw.test",
      async () => new Response("{}"),
      async () => streamOf(40, pulled),
    );
    expect(await code(gw.getBlob(link("https://s.test/x"), range))).toBe("BAD_RESPONSE");
    expect(pulled.n).toBeLessThanOrEqual(2 * MiB);
  });

  it("accepts a 200 that is exactly the range, and a 206 whose Content-Range is the range", async () => {
    const exact = httpGateway(
      "https://gw.test",
      async () => new Response("{}"),
      async () => new Response(new Uint8Array(100), { headers: { "content-length": "100" } }),
    );
    expect((await exact.getBlob(link("https://s.test/x"), { start: 0, end: 99 })).length).toBe(100);
    const part = httpGateway(
      "https://gw.test",
      async () => new Response("{}"),
      async () =>
        new Response(new Uint8Array(10), {
          status: 206,
          headers: { "content-range": "bytes 5-14/100" },
        }),
    );
    expect((await part.getBlob(link("https://s.test/x"), { start: 5, end: 14 })).length).toBe(10);
  });

  it("refuses a Content-Range for other bytes, and more bytes than asked", async () => {
    const wrong = httpGateway(
      "https://gw.test",
      async () => new Response("{}"),
      async () =>
        new Response(new Uint8Array(10), {
          status: 206,
          headers: { "content-range": "bytes 0-9/100" },
        }),
    );
    expect(await code(wrong.getBlob(link("https://s.test/x"), { start: 5, end: 14 }))).toBe(
      "BAD_RESPONSE",
    );
    const more = httpGateway(
      "https://gw.test",
      async () => new Response("{}"),
      async () =>
        new Response(new Uint8Array(500), {
          status: 206,
          headers: { "content-range": "bytes 5-14/100" },
        }),
    );
    expect(await code(more.getBlob(link("https://s.test/x"), { start: 5, end: 14 }))).toBe(
      "RESPONSE_TOO_LARGE",
    );
  });
});

describe("presigned links from the gateway are not trusted blindly", () => {
  const ok = async () => new Response(null, { status: 200, headers: { etag: '"e"' } });
  const gw = httpGateway("https://gw.test", async () => new Response("{}"), ok);

  it("requires https, no credentials, the right method and an allowed header set", async () => {
    expect(await code(gw.getBlob(link("http://evil.test/x")))).toBe("BAD_PRESIGNED_REQUEST");
    expect(await code(gw.getBlob(link("https://u:p@s.test/x")))).toBe("BAD_PRESIGNED_REQUEST");
    expect(await code(gw.getBlob(link("not a url")))).toBe("BAD_PRESIGNED_REQUEST");
    expect(await code(gw.getBlob(link("https://s.test/x", { method: "PUT" })))).toBe(
      "BAD_PRESIGNED_REQUEST",
    );
    expect(
      await code(gw.putPart(link("https://s.test/x", { method: "GET" }), new Uint8Array(1))),
    ).toBe("BAD_PRESIGNED_REQUEST");
    expect(
      await code(
        gw.getBlob(link("https://s.test/x", { headers: { authorization: "Bearer stolen" } })),
      ),
    ).toBe("BAD_PRESIGNED_REQUEST");
    expect(await code(gw.getBlob(link("https://s.test/x", { headers: { cookie: "a=b" } })))).toBe(
      "BAD_PRESIGNED_REQUEST",
    );
    const put = link("https://s.test/x", {
      method: "PUT",
      headers: {
        "if-none-match": "*",
        "x-amz-tagging": "liro-class=drop",
        "content-type": "application/octet-stream",
      },
    });
    expect(await gw.putPart(put, new Uint8Array(1))).toBe("e");
  });

  it("allows plain http only back to the gateway itself (the local filesystem adapter)", async () => {
    const dev = httpGateway("http://127.0.0.1:8787", async () => new Response("{}"), ok);
    expect(
      await dev.putPart(
        link("http://127.0.0.1:8787/v1/_fs/part?x=1", { method: "PUT" }),
        new Uint8Array(1),
      ),
    ).toBe("e");
    expect(
      await code(
        dev.putPart(link("http://127.0.0.1:9999/x", { method: "PUT" }), new Uint8Array(1)),
      ),
    ).toBe("BAD_PRESIGNED_REQUEST");
  });

  it("after config(), links may only point at the origins the gateway announced", async () => {
    const announced = httpGateway(
      "https://gw.test",
      async () =>
        new Response(JSON.stringify({ storageOrigins: ["https://gw.test", "https://bucket.eu"] }), {
          headers: { "content-type": "application/json" },
        }),
      ok,
    );
    await announced.config();
    expect(
      await announced.putPart(link("https://bucket.eu/obj", { method: "PUT" }), new Uint8Array(1)),
    ).toBe("e");
    expect(
      await code(
        announced.putPart(
          link("https://attacker.example/obj", { method: "PUT" }),
          new Uint8Array(1),
        ),
      ),
    ).toBe("BAD_PRESIGNED_REQUEST");
  });
});

describe("retries", () => {
  it("does not retry a plain 4xx (a proxy's 400 or 404 page), re-signs on 403, and does retry a 502 or 429", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const init = await startUpload(gw, {
      blobs: [{ role: "body", size: 10, deleteVerifier: "a".repeat(64) }],
    });
    const b = init.blobs[0] as (typeof init.blobs)[number];
    const tries = (status: number) => {
      let n = 0;
      const flaky = {
        ...gw,
        putPart: async () => {
          n++;
          throw new GatewayError("HTTP_ERROR", `HTTP ${status}`, status);
        },
      };
      return uploadBlob(flaky as never, init.uploadId, init.uploadCap, b, new Uint8Array(10), {
        sleep: async () => {},
      }).then(
        () => n,
        () => n,
      );
    };
    expect(await tries(403)).toBe(3); // by design: a 403 means the link ran out, so a fresh link is asked for
    expect(await tries(404)).toBe(1);
    expect(await tries(400)).toBe(1);
    expect(await tries(502)).toBe(3);
    expect(await tries(429)).toBe(3);
  });
});
