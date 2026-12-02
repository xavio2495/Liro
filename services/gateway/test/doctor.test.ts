import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { parseConfig } from "../src/config.js";
import {
  configWarnings,
  probeDataDir,
  probeStorage,
  render,
  type Send,
  worst,
} from "../src/doctor.js";
import { FsStorage, loadOrCreateFsKey } from "../src/storage/fs.js";
import { S3Storage } from "../src/storage/s3.js";
import { FakeS3 } from "./support/fake-s3.js";
import { T0 } from "./support/harness.js";

const creds = {
  accessKeyId: "AKIATEST",
  secretAccessKey: "secret",
  region: "eu-test-1",
  bucket: "liro",
};
const ORIGIN = "https://app.example.eu";

function s3Rig(
  cors: { origin: string; exposeEtag: boolean } | undefined = { origin: ORIGIN, exposeEtag: true },
) {
  const clock = new ManualClock(T0);
  const fake = new FakeS3({ ...creds, clock, minPartSize: 2048, cors });
  const storage = new S3Storage({
    ...creds,
    endpoint: "http://s3.test",
    pathStyle: true,
    clock,
    fetch: fake.fetch as typeof fetch,
  });
  const send: Send = (req, body, extra = {}) => {
    const headers = new Headers({ ...req.headers, ...extra });
    if (body && !headers.has("content-length")) headers.set("content-length", String(body.length));
    return fake.fetch(new Request(req.url, { method: req.method, headers, body: body as never }));
  };
  return { storage, send, fake };
}
const status = (cs: { name: string; status: string }[], name: string) =>
  cs.find((c) => c.name === name)?.status;

describe("doctor: storage probe", () => {
  it("passes on a provider that behaves (FakeS3 with a CORS rule exposing ETag) and leaves nothing behind", async () => {
    const { storage, send, fake } = s3Rig();
    const checks = await probeStorage(storage, send, { origin: ORIGIN });
    expect(worst(checks), render(checks)).toBe("ok");
    for (const n of [
      "storage write",
      "ETag",
      "bucket CORS",
      "write-once",
      "signed size",
      "ranged read",
      "tagging",
      "delete",
    ]) {
      expect(status(checks, n), n).toBe("ok");
    }
    expect(fake.objects.size).toBe(0);
  });

  it("fails when the bucket does not expose ETag to the app origin", async () => {
    const { storage, send } = s3Rig({ origin: ORIGIN, exposeEtag: false });
    expect(status(await probeStorage(storage, send, { origin: ORIGIN }), "bucket CORS")).toBe(
      "fail",
    );
  });

  it("fails on a provider that ignores If-None-Match, accepts a wrong size, drops the ETag or ignores ranges", async () => {
    const { storage, send } = s3Rig();
    const lenient: Send = async (req, body, extra) => {
      const res = await send(req, body, extra);
      // pretend the provider ignored the write-once header and the signed size
      if (res.status === 412 || (res.status >= 400 && extra?.["content-length"] === "999"))
        return new Response(null, { status: 200, headers: { etag: '"x"' } });
      return res;
    };
    const checks = await probeStorage(storage, lenient);
    expect(status(checks, "write-once")).toBe("fail");
    expect(status(checks, "signed size")).toBe("fail");

    const noEtag: Send = async (req, body, extra) => {
      const res = await send(req, body, extra);
      const h = new Headers(res.headers);
      h.delete("etag");
      return new Response(res.body, { status: res.status, headers: h });
    };
    expect(status(await probeStorage(storage, noEtag), "ETag")).toBe("fail");

    const wholeBlob: Send = async (req, body, extra) => {
      const { range: _drop, ...rest } = extra ?? {};
      return send(req, body, rest);
    };
    expect(status(await probeStorage(storage, wholeBlob), "ranged read")).toBe("fail");
  });

  it("reports a failing write instead of throwing", async () => {
    const { storage } = s3Rig();
    const checks = await probeStorage(storage, async () => new Response(null, { status: 403 }));
    expect(checks[0]).toMatchObject({ name: "storage write", status: "fail" });
  });

  it("passes on the local filesystem adapter", async () => {
    const dir = mkdtempSync(join(tmpdir(), "liro-doc-"));
    try {
      const clock = new ManualClock(T0);
      const storage = new FsStorage({
        root: dir,
        baseUrl: "http://gw.test",
        signingKey: loadOrCreateFsKey(dir),
        clock,
      });
      const send: Send = (req, body, extra = {}) => {
        const headers = new Headers({ ...req.headers, ...extra });
        if (body && !headers.has("content-length"))
          headers.set("content-length", String(body.length));
        return storage
          .handleRequest(new Request(req.url, { method: req.method, headers, body: body as never }))
          .catch((e: { status?: number }) => new Response(null, { status: e.status ?? 500 }));
      };
      const checks = await probeStorage(storage, send);
      expect(worst(checks), render(checks)).toBe("ok");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("doctor: configuration", () => {
  const base = {
    LIRO_PROFILE: "production",
    PUBLIC_BASE_URL: "https://gw.example.eu",
    ALLOWED_ORIGINS: ORIGIN,
    STORAGE: "fs",
    ALLOW_FS_IN_PRODUCTION: "true",
    MAX_TOTAL_BYTES: "1000000000",
  };

  it("warns about weak but legal settings", () => {
    const checks = configWarnings(
      parseConfig({ ...base, POW_BITS: "0", ENFORCE_PADDED_SIZES: "false" }),
      {
        chainConfigured: false,
        hashFunction: false,
      },
    );
    expect(status(checks, "trusted proxies")).toBe("warn");
    expect(status(checks, "proof of work")).toBe("warn");
    expect(status(checks, "relay")).toBe("warn");
    expect(status(checks, "chain reader")).toBe("warn");
    expect(status(checks, "padded sizes")).toBe("warn");
    expect(status(checks, "storage")).toBe("warn");
    expect(worst(checks)).toBe("warn");
  });

  it("fails when production accepts unverified docId registrations", () => {
    const checks = configWarnings(parseConfig({ ...base, DOC_REGISTER_UNVERIFIED: "true" }), {
      chainConfigured: true,
      hashFunction: false,
    });
    expect(status(checks, "docId registration")).toBe("fail");
    const fine = configWarnings(
      parseConfig({
        ...base,
        TRUSTED_PROXIES: "10.0.0.0/8",
        RELAY_WEBHOOK_URL: "https://r.example.eu/x",
        RELAY_WEBHOOK_SECRET: "s".repeat(40),
        ENFORCE_PADDED_SIZES: "false",
      }),
      { chainConfigured: true, hashFunction: true },
    );
    expect(status(fine, "trusted proxies")).toBe("ok");
    expect(status(fine, "relay")).toBe("ok");
    expect(status(fine, "docId registration")).toBeUndefined();
  });

  it("checks that the data directory is writable", async () => {
    const dir = mkdtempSync(join(tmpdir(), "liro-doc-"));
    try {
      expect((await probeDataDir(dir)).status).toBe("ok");
      expect((await probeDataDir(join(dir, "does", "not", "exist"))).status).toBe("fail");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("the doctor on vouchers", () => {
  const env = {
    LIRO_PROFILE: "dev",
    PUBLIC_BASE_URL: "http://localhost:8787",
    ALLOWED_ORIGINS: "https://app.example.eu",
    QORE_REST: "https://rest.example",
  };
  it("says that open mode is Sybil-able, and is quiet when issuers are named", () => {
    const open = configWarnings(parseConfig(env), {
      chainConfigured: false,
      hashFunction: false,
    }).find((c) => c.name === "vouchers");
    expect(open?.status).toBe("warn");
    expect(open?.detail).toContain("Sybil");
    const named = configWarnings(
      parseConfig({ ...env, VOUCHER_ISSUERS: "qor1zqmxf2m4tfs7yayjn9le3wlwl4qrz2mq3yqdry" }),
      { chainConfigured: false, hashFunction: false },
    ).find((c) => c.name === "vouchers");
    expect(named?.status).toBe("ok");
  });
});
