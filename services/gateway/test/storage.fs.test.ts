import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ManualClock } from "@liro/service-kit";
import { expect, it } from "vitest";
import { FsStorage, loadOrCreateFsKey, parseRange } from "../src/storage/fs.js";
import { runStorageContract } from "./storage.contract.js";
import { T0 } from "./support/harness.js";

runStorageContract("fs", () => {
  const dir = mkdtempSync(join(tmpdir(), "liro-fs-"));
  const clock = new ManualClock(T0);
  const storage = new FsStorage({
    root: dir,
    baseUrl: "http://gw.test",
    signingKey: loadOrCreateFsKey(dir),
    clock,
  });
  return {
    storage,
    clock,
    part: 4096,
    send: async (req, body, extra = {}) => {
      const headers = new Headers({ ...req.headers, ...extra });
      if (body && !headers.has("content-length"))
        headers.set("content-length", String(body.length));
      return storage
        .handleRequest(new Request(req.url, { method: req.method, headers, body: body as never }))
        .catch(
          (e: { status?: number; code?: string }) =>
            new Response(null, { status: e.status ?? 500 }),
        );
    },
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
});

it("parses byte ranges the way RFC 9110 says", () => {
  expect(parseRange("bytes=0-9", 100)).toEqual({ start: 0, end: 9 });
  expect(parseRange("bytes=90-", 100)).toEqual({ start: 90, end: 99 });
  expect(parseRange("bytes=-10", 100)).toEqual({ start: 90, end: 99 });
  expect(parseRange("bytes=50-500", 100)).toEqual({ start: 50, end: 99 });
  expect(parseRange("bytes=100-", 100)).toBe("unsatisfiable");
  expect(parseRange("bytes=0-1,5-6", 100)).toBeNull();
  expect(parseRange("nonsense", 100)).toBeNull();
  expect(parseRange(null, 100)).toBeNull();
});
