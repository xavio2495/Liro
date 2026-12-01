import { describe, expect, it } from "vitest";
import { GatewayError, httpGateway } from "../src/client.js";

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });

describe("httpGateway", () => {
  it("sends the bearer capability, JSON bodies and never follows a redirect", async () => {
    const seen: Array<{ url: string; init: RequestInit }> = [];
    const gw = httpGateway("https://gw.example/", (async (url: string, init: RequestInit) => {
      seen.push({ url, init });
      return json(200, { state: "open", expiresAt: 1, blobs: [] });
    }) as unknown as typeof fetch);
    await gw.uploadStatus("up1", "CAP");
    await gw.partUrls("up1", "CAP", "b1", [2, 3]);
    expect(seen[0]?.url).toBe("https://gw.example/v1/uploads/up1");
    expect((seen[0]?.init.headers as Record<string, string>).authorization).toBe("Bearer CAP");
    expect(seen[1]?.init.method).toBe("POST");
    expect(JSON.parse(seen[1]?.init.body as string)).toEqual({ partNumbers: [2, 3] });
    expect(seen.every((s) => s.init.redirect === "error")).toBe(true);
  });

  it("turns the gateway error body into a GatewayError with its code and retry hint", async () => {
    const gw = httpGateway("https://gw.example", (async () =>
      json(429, {
        error: { code: "DOWNLOAD_LIMIT_REACHED", message: "limit", retryAfter: 60 },
      })) as unknown as typeof fetch);
    const e = await gw.mintToken("b", { kind: "link", token: "t" }).catch((x) => x as GatewayError);
    expect(e).toBeInstanceOf(GatewayError);
    expect(e).toMatchObject({ code: "DOWNLOAD_LIMIT_REACHED", status: 429, retryAfter: 60 });
  });

  it("a non-JSON error still becomes a GatewayError with the status", async () => {
    const gw = httpGateway(
      "https://gw.example",
      (async () =>
        new Response("<html>bad gateway</html>", { status: 502 })) as unknown as typeof fetch,
    );
    await expect(gw.config()).rejects.toMatchObject({ code: "HTTP_ERROR", status: 502 });
  });

  it("putPart returns the ETag without its quotes, and says so when the bucket does not expose it", async () => {
    const orig = globalThis.fetch;
    try {
      globalThis.fetch = (async () =>
        new Response(null, { status: 200, headers: { etag: '"abc123"' } })) as typeof fetch;
      const gw = httpGateway("https://gw.example", (async () =>
        json(200, {})) as unknown as typeof fetch);
      const req = {
        method: "PUT" as const,
        url: "https://bucket.example/p",
        headers: {},
        expiresAt: 1,
      };
      expect(await gw.putPart(req, new Uint8Array(3))).toBe("abc123");
      globalThis.fetch = (async () => new Response(null, { status: 200 })) as typeof fetch;
      await expect(gw.putPart(req, new Uint8Array(3))).rejects.toMatchObject({
        code: "ETAG_NOT_EXPOSED",
      });
      for (const status of [409, 412]) {
        globalThis.fetch = (async () => new Response(null, { status })) as typeof fetch;
        await expect(gw.putPart(req, new Uint8Array(3))).rejects.toMatchObject({
          code: "ALREADY_UPLOADED",
        });
      }
      globalThis.fetch = (async () => new Response(null, { status: 403 })) as typeof fetch;
      await expect(gw.putPart(req, new Uint8Array(3))).rejects.toMatchObject({
        code: "STORAGE_PUT_FAILED",
      });
    } finally {
      globalThis.fetch = orig;
    }
  });

  it("getBlob sends a Range header for a range request and accepts 206", async () => {
    const orig = globalThis.fetch;
    let range: string | undefined;
    try {
      globalThis.fetch = (async (_u: string, init: RequestInit) => {
        range = (init.headers as Record<string, string>).range;
        return new Response(new Uint8Array([1, 2, 3]), {
          status: 206,
          headers: { "content-range": "bytes 5-7/100" },
        });
      }) as unknown as typeof fetch;
      const gw = httpGateway("https://gw.example", (async () =>
        json(200, {})) as unknown as typeof fetch);
      const out = await gw.getBlob(
        { method: "GET", url: "https://b/x", headers: {}, expiresAt: 1 },
        { start: 5, end: 7 },
      );
      expect(range).toBe("bytes=5-7");
      expect(out).toEqual(new Uint8Array([1, 2, 3]));
    } finally {
      globalThis.fetch = orig;
    }
  });
});
