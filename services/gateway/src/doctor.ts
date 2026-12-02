// `liro-gateway doctor`: checks the things a deployment must get right and that a unit test cannot see on a real
// provider: write-once PUTs, signed sizes, a readable ETag, ranged reads, tags, delete. It writes one small probe object
// and deletes it. Warnings are things that are legal but weak.
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { randomId, safeMessage } from "@liro/service-kit";
import type { PresignedRequest } from "./api.js";
import type { Config } from "./config.js";
import type { BlobStorage } from "./storage/types.js";
import { keyFor } from "./storage/types.js";

export interface Check {
  name: string;
  status: "ok" | "warn" | "fail";
  detail: string;
}

export type Send = (
  req: PresignedRequest,
  body?: Uint8Array,
  extra?: Record<string, string>,
) => Promise<Response>;

const ok = (name: string, detail = ""): Check => ({ name, status: "ok", detail });
const warn = (name: string, detail: string): Check => ({ name, status: "warn", detail });
const fail = (name: string, detail: string): Check => ({ name, status: "fail", detail });

/** Settings that are valid but weak. Pure: no I/O. */
export function configWarnings(
  c: Config,
  o: { chainConfigured: boolean; hashFunction: boolean },
): Check[] {
  const out: Check[] = [];
  const prod = c.profile === "production";
  out.push(
    prod
      ? ok("profile", "production")
      : warn("profile", "dev profile: not for a hosted deployment"),
  );
  if (c.trustedProxies.length === 0) {
    out.push(
      warn(
        "trusted proxies",
        "TRUSTED_PROXIES is empty: X-Forwarded-For is ignored, so behind a proxy every client looks like the proxy",
      ),
    );
  } else out.push(ok("trusted proxies", `${c.trustedProxies.length} entries`));
  if (c.abuse.powBits === 0)
    out.push(warn("proof of work", "off: anonymous uploads are limited by quotas only"));
  else out.push(ok("proof of work", `${c.abuse.powBits} bits at 64 MiB`));
  if (c.chainRest) {
    if (c.voucher.issuers) {
      out.push(
        ok(
          "vouchers",
          `only ${c.voucher.issuers.length} named issuer(s) are honoured, long class allowed for them`,
        ),
      );
    } else if (c.voucher.open) {
      out.push(
        warn(
          "vouchers",
          "OPEN: vouchers of any room admin or uploader are taken (short class only). Accounts and rooms are cheap to make, so open mode is Sybil-able; only the daily ceiling for all unnamed issuers bounds it. Name the issuers (VOUCHER_ISSUERS) to avoid it",
        ),
      );
    } else out.push(ok("vouchers", "off (production without named issuers or VOUCHER_OPEN=1)"));
  }
  if (c.abuse.maxTotalBytes === 0) out.push(warn("capacity", "MAX_TOTAL_BYTES is 0 (unlimited)"));
  else out.push(ok("capacity", `${c.abuse.maxTotalBytes} bytes`));
  if (!c.relayWebhook)
    out.push(warn("relay", "no RELAY_WEBHOOK_URL: no download notices or expiry reminders"));
  else out.push(ok("relay", "events are delivered to the relay"));
  if (!o.chainConfigured)
    out.push(warn("chain reader", "not configured: docId registrations never anchor"));
  if (!o.hashFunction && c.limits.allowUnverifiedDocs) {
    out.push(
      prod
        ? fail(
            "docId registration",
            "DOC_REGISTER_UNVERIFIED is on without the envelope hash function: junk can be registered under a public hash",
          )
        : warn("docId registration", "unverified registration is allowed (dev)"),
    );
  } else if (!o.hashFunction)
    out.push(warn("docId registration", "off until the envelope hash function is wired"));
  if (!c.limits.enforcePaddedSizes)
    out.push(
      warn("padded sizes", "ENFORCE_PADDED_SIZES is off: exact blob sizes are accepted and stored"),
    );
  if (prod && c.storage.kind === "fs")
    out.push(warn("storage", "local filesystem: single node only, no lifecycle backstop"));
  return out;
}

/** Writes, reads and deletes one probe object and verifies the behaviours the design relies on. */
export async function probeStorage(
  storage: BlobStorage,
  send: Send,
  o: { origin?: string } = {},
): Promise<Check[]> {
  const out: Check[] = [];
  const key = keyFor(randomId());
  const data = new Uint8Array(2048).map((_, i) => (i * 7 + 3) & 255);
  const extra: Record<string, string> = o.origin ? { origin: o.origin } : {};
  try {
    const put = await storage.presignPut(key, {
      size: data.length,
      ttlSeconds: 120,
      blobClass: "drop",
    });
    const first = await send(put, data, extra);
    if (first.status !== 200)
      return [fail("storage write", `a presigned PUT answered ${first.status}`)];
    out.push(ok("storage write", "presigned PUT works"));

    const etag = first.headers.get("etag");
    out.push(
      etag
        ? ok("ETag", "present on the PUT answer")
        : fail("ETag", "no ETag on the PUT answer: multipart upload from a browser cannot finish"),
    );
    if (o.origin) {
      const exposed = (first.headers.get("access-control-expose-headers") ?? "").toLowerCase();
      out.push(
        exposed.includes("etag")
          ? ok("bucket CORS", `ETag is exposed to ${o.origin}`)
          : fail(
              "bucket CORS",
              `Access-Control-Expose-Headers does not list ETag for origin ${o.origin}`,
            ),
      );
    }

    const head = await storage.head(key);
    out.push(
      head?.size === data.length
        ? ok("object size", "stored size matches")
        : fail("object size", "stored size differs"),
    );

    const again = await send(put, new Uint8Array(data.length).fill(9), extra);
    out.push(
      again.status === 409 || again.status === 412
        ? ok("write-once", `a second PUT is refused (${again.status})`)
        : fail(
            "write-once",
            `a second PUT to the same link answered ${again.status}: the provider ignores If-None-Match, so a leaked link can overwrite a blob`,
          ),
    );

    const wrong = await storage.presignPut(keyFor(randomId()), {
      size: 1000,
      ttlSeconds: 120,
      blobClass: "drop",
    });
    const short = await send(wrong, new Uint8Array(999), {
      ...extra,
      "content-length": "999",
    }).catch(() => new Response(null, { status: 599 }));
    out.push(
      short.status >= 400
        ? ok("signed size", "a body of another size is refused")
        : fail(
            "signed size",
            "a body of another size was accepted: content-length is not enforced",
          ),
    );

    const get = await storage.presignGet(key, { ttlSeconds: 120 });
    const slice = await send(get, undefined, { ...extra, range: "bytes=10-19" });
    const got = new Uint8Array(await slice.arrayBuffer());
    out.push(
      got.length === 10 && got.every((b, i) => b === data[10 + i])
        ? ok("ranged read", `answered ${slice.status} with exactly the range`)
        : fail(
            "ranged read",
            `a 10-byte range returned ${got.length} bytes (status ${slice.status})`,
          ),
    );

    // a multipart upload end to end (two parts: the first at the providers' common 5 MiB minimum): browsers upload big files this way
    if (storage.kind === "s3") out.push(...(await probeMultipart(storage, send, extra)));

    try {
      await storage.retag(key, "room");
      out.push(ok("tagging", "object tags can be changed"));
    } catch {
      out.push(
        fail(
          "tagging",
          "re-tagging failed: lifetime extensions cannot move an object to the long-lived class",
        ),
      );
    }
  } catch (e) {
    out.push(fail("storage probe", explain(e)));
  } finally {
    await storage.delete(key).catch(() => {});
    const gone = await storage.head(key).catch(() => ({ size: -1 }));
    if (gone === null) out.push(ok("delete", "the probe object is gone"));
    else out.push(fail("delete", "the probe object could not be deleted"));
  }
  return out;
}

/** The error in words, with what the storage provider itself said when the adapter kept it. */
function explain(e: unknown): string {
  const detail = (e as { detail?: unknown } | null)?.detail;
  const text = safeMessage(e, 120, "failed");
  return typeof detail === "string" ? `${text} (${detail})` : text;
}

async function probeMultipart(
  storage: BlobStorage,
  send: Send,
  extra: Record<string, string>,
): Promise<Check[]> {
  const key = keyFor(randomId());
  const sizes: [number, number] = [5 * 1024 * 1024, 1024];
  const total = sizes[0] + sizes[1];
  try {
    const { providerUploadId } = await storage.createMultipart(key, {
      size: total,
      blobClass: "drop",
    });
    try {
      const etags: { partNumber: number; etag: string }[] = [];
      for (const [i, size] of sizes.entries()) {
        const req = await storage.presignPart(key, providerUploadId, i + 1, {
          size,
          ttlSeconds: 120,
        });
        const r = await send(req, new Uint8Array(size).fill(i + 1), extra);
        const etag = r.headers.get("etag");
        if (r.status !== 200 || !etag)
          return [
            fail("multipart", `part ${i + 1} answered ${r.status}${etag ? "" : " with no ETag"}`),
          ];
        etags.push({ partNumber: i + 1, etag });
      }
      const listed = await storage.listParts(key, providerUploadId);
      const done = await storage.completeMultipart(key, providerUploadId, etags);
      return [
        listed.length === 2 && done.size === total
          ? ok("multipart", "two parts uploaded, listed and completed")
          : fail("multipart", `listed ${listed.length} parts, completed size ${done.size}`),
      ];
    } catch (e) {
      await storage.abortMultipart(key, providerUploadId).catch(() => {});
      return [fail("multipart", explain(e))];
    }
  } catch (e) {
    return [fail("multipart", explain(e))];
  } finally {
    await storage.delete(key).catch(() => {});
  }
}

/** The data directory must be writable (metadata lives there). */
export async function probeDataDir(dir: string): Promise<Check> {
  try {
    const d = await mkdtemp(join(dir, ".doctor-"));
    await writeFile(join(d, "probe"), "ok");
    await rm(d, { recursive: true, force: true });
    return ok("data dir", dir);
  } catch {
    return fail("data dir", `${dir} is not writable`);
  }
}

export const worst = (checks: Check[]): "ok" | "warn" | "fail" =>
  checks.some((c) => c.status === "fail")
    ? "fail"
    : checks.some((c) => c.status === "warn")
      ? "warn"
      : "ok";

export const render = (checks: Check[]): string =>
  checks
    .map(
      (c) =>
        `${c.status === "ok" ? "  ok  " : c.status === "warn" ? " warn " : " FAIL "} ${c.name}${c.detail ? `: ${c.detail}` : ""}`,
    )
    .join("\n");
