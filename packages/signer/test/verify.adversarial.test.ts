import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  bodyHash,
  encodeEnvelope,
  evmToQorAddress,
  type Manifest,
  manifestHash,
  memberSetDigest,
} from "@liro/envelope";
import { manifestSignBytes } from "@liro/envelope/internals";
import { mldsa87 } from "@qorechain/pqc";
import { seal as qoreSeal } from "@qorechain/qoreseal";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_CODE_HASH, DEFAULT_CONTRACT } from "../src/evm.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import { formatReport, verifyEnvelopeFile } from "../src/verify.js";

// Reviewer-written probes for the keyless verifier: the exit-code contract (0 authentic / 1 failed / 3 partial)
// on synthetic, hand-signed envelopes, and that every read error ends up as a FAIL line.

const NET = {
  chainId: "qorechain-diana",
  rest: "https://r.test",
  rpc: "https://p.test",
  evmRpc: "https://e.test",
};
const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);

let up: Identity;
let dir: string;
beforeAll(async () => {
  up = await deriveIdentity(generateMnemonic(256));
  ENTRY = qoreSeal({
    chainId: NET.chainId,
    purpose: "liro/v1:probe",
    recipients: [
      { mlkemPublicKey: up.seal.mlkemPublicKey, x25519PublicKey: up.seal.x25519PublicKey },
    ],
    plaintext: fill(32, 3),
    mode: "hybrid",
  });
  dir = mkdtempSync(join(tmpdir(), "liro-vf-adv-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const fill = (n: number, v: number) => new Uint8Array(n).fill(v);

/** One real hybrid QoreSeal entry (a wrapped 32-byte key to `up`): member entries must parse as these. Reused for every member. */
let ENTRY: Uint8Array;

/** A validly signed manifest with `n` members (dummy entries): the signature, anchor, set and epoch checks all hold. */
function build(n: number, name: string) {
  const addrs = Array.from({ length: n }, (_, i) =>
    evmToQorAddress(`0x${(i + 1).toString(16).padStart(40, "0")}`),
  ).sort();
  const members = addrs.map((address, i) => ({
    address,
    keyHash: fill(32, (i % 250) + 1),
    entry: ENTRY,
  }));
  const body = fill(40, 7);
  const m: Manifest = {
    version: 1,
    chainId: NET.chainId,
    appId: "liro",
    purpose: "dataroom/doc",
    docId: fill(32, 0xd1),
    epoch: 2n,
    uploader: up.address,
    memberSetDigest: memberSetDigest(members),
    members,
    body: { nonce: fill(12, 5), hash: bodyHash(body), size: body.length, uri: "liro:body/x" },
    keyCommitment: fill(32, 4),
    createdAt: BigInt(NOW / 1000),
  };
  const signature = mldsa87.sign(up.pqc.secretKey, manifestSignBytes(m));
  const file = join(dir, `${name}.envelope`);
  writeFileSync(file, encodeEnvelope({ manifest: m, signature }));
  const record = {
    uploader: up.evmAddress,
    manifestHash: manifestHash(m),
    bodyHash: m.body.hash,
    uri: m.body.uri,
    memberSetDigest: m.memberSetDigest,
    epoch: m.epoch,
  };
  return { file, record, m };
}

// These fixtures are signed by synthetic owners, so they use a self-chosen contract with its own --expect-codehash
// pin: the default contract carries the REAL owner's key pin (ownerpin), which a synthetic owner rightly fails.
const FIXTURE_CONTRACT = `0x${"11".repeat(20)}`;
const FIXTURE_PIN = `0x${"22".repeat(32)}`;
const common = (file: string) => ({
  net: NET,
  envelopeFile: file,
  contract: FIXTURE_CONTRACT,
  expectCodeHash: FIXTURE_PIN,
  codeHash: async () => FIXTURE_PIN,
  nowMs: NOW,
});
/** The uploader is registered; every other account has no keys on chain (a clean, honest "not registered"). */
const keysFor = (id: Identity) => ({
  get: async (a: string) => (a === id.address ? { mldsa: id.pqc.publicKey } : {}),
});
/** The uploader is registered; every lookup of anyone else FAILS (the registry/gateway is down): a lookup that could not be completed. */
const downKeys = (id: Identity, counter?: { calls: number }) => ({
  get: async (a: string) => {
    if (counter) counter.calls++;
    if (a === id.address) return { mldsa: id.pqc.publicKey };
    throw new Error("gateway down");
  },
});
/** Everyone is registered. */
const fullKeys = (id: Identity) => ({
  get: async (a: string) =>
    a === id.address
      ? { mldsa: id.pqc.publicKey }
      : { mldsa: id.pqc.publicKey, kem: new Uint8Array(1568) },
});

describe("exit codes: 0 authentic, 1 a check failed, 3 partial; a partial can never be 0", () => {
  it("a member lookup that cannot be completed (registry down): nothing fails, members SKIP -> exit 3, ok false, PARTIALLY VERIFIED", async () => {
    const { file, record, m } = build(65, "partial");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: downKeys(up),
      docId: m.docId,
    });
    expect(out.report.checks.filter((c) => c.status === "fail")).toEqual([]);
    expect(out.report.checks.find((c) => c.id === "members")?.status).toBe("skip");
    expect(out.report.ok).toBe(false);
    expect(out.exitCode).toBe(3);
    expect(out.verdict).toMatch(/PARTIALLY VERIFIED/);
    expect(formatReport(out)).not.toMatch(/AUTHENTIC/);
  });

  it("after repeated failed lookups the rest are not attempted (a dead registry is not hammered)", async () => {
    const { file, record } = build(200, "give-up");
    const counter = { calls: 0 };
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: downKeys(up, counter),
    });
    expect(out.exitCode).toBe(3);
    expect(counter.calls).toBeLessThan(60); // 1 uploader + at most 16 failures + the lookups already in flight
  });

  it("a room above the old 64-member ceiling is verified in full: 100 registered members -> AUTHENTIC, exit 0", async () => {
    const { file, record, m } = build(100, "hundred");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: fullKeys(up),
      docId: m.docId,
    });
    expect(out.report.checks.find((c) => c.id === "members")?.status).toBe("pass");
    expect(out.exitCode).toBe(0);
    expect(out.report.ok).toBe(true);
  });

  it("an AUTHENTIC verdict says what it did not look at: no body file and no cards are named in the verdict", async () => {
    const { file, record, m } = build(3, "unchecked");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: fullKeys(up),
      docId: m.docId,
    });
    expect(out.exitCode).toBe(0);
    expect(out.report.unchecked).toEqual(["body", "cards"]);
    expect(out.verdict).toMatch(/^AUTHENTIC \(body not checked, cards not checked\):/);
  });

  it("the default contract carries the real owner's key pin: a synthetic owner signing under it is NOT VERIFIED", async () => {
    const { file, record, m } = build(3, "ownerpin");
    const out = await verifyEnvelopeFile({
      net: NET,
      envelopeFile: file,
      contract: DEFAULT_CONTRACT,
      codeHash: async () => DEFAULT_CODE_HASH,
      nowMs: NOW,
      reader: { getDocument: async () => record },
      keys: fullKeys(up),
      docId: m.docId,
    });
    expect(out.report.checks.find((c) => c.id === "ownerpin")?.status).toBe("fail");
    expect(out.exitCode).toBe(1);
    expect(out.report.ok).toBe(false);
    expect(out.verdict).toMatch(/^NOT VERIFIED/);
  });

  it("a contract of the caller's own choosing has no owner pin: the check is listed as skipped, not passed", async () => {
    const { file, record, m } = build(3, "noownerpin");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: fullKeys(up),
      docId: m.docId,
    });
    expect(out.report.checks.find((c) => c.id === "ownerpin")?.status).toBe("skip");
  });

  it("a member with no keys on chain is a FAIL (exit 1), not a skip, at any room size", async () => {
    for (const n of [3, 64, 65, 100]) {
      const { file, record } = build(n, `nokeys-${n}`);
      const out = await verifyEnvelopeFile({
        ...common(file),
        reader: { getDocument: async () => record },
        keys: keysFor(up),
      });
      expect(out.report.checks.find((c) => c.id === "members")?.status, `n=${n}`).toBe("fail");
      expect(out.exitCode, `n=${n}`).toBe(1);
    }
  });

  it("a manifest with more than 1,024 members (QoreSeal's limit) is refused at encode time", () => {
    expect(() => build(1025, "too-many")).toThrow(/1024|recipients|members/i);
  });

  it("a matching --doc cannot upgrade a partial to authentic", async () => {
    const { file, record, m } = build(65, "partial-doc");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: downKeys(up),
      docId: m.docId,
    });
    expect(out.report.checks.find((c) => c.id === "doc")?.status).toBe("pass");
    expect(out.exitCode).not.toBe(0);
  });

  it("a partial plus one failing check is exit 1, not 3", async () => {
    const { file, record } = build(65, "partial-fail");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => ({ ...record, epoch: record.epoch + 1n }) },
      keys: downKeys(up),
    });
    expect(out.exitCode).toBe(1);
  });
});

describe("every read error is a FAIL line, never a crash and never a PASS", () => {
  const stale = (s: string) => s;
  it("the contract reader throws (503): record FAIL, the dependent checks SKIP, exit 1", async () => {
    const { file } = build(3, "reader-503");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: {
        getDocument: async () => {
          throw new Error("HTTP 503 too many concurrent requests");
        },
      },
      keys: keysFor(up),
    });
    const st = (id: string) => out.report.checks.find((c) => c.id === id)?.status;
    expect(st("record")).toBe("fail");
    for (const id of ["uploader", "signature", "anchor", "set", "epoch"]) {
      expect(st(id), id).not.toBe("pass");
    }
    expect(out.report.ok).toBe(false);
    expect(out.exitCode).toBe(1);
    expect(stale(formatReport(out))).toMatch(/NOT VERIFIED/);
  });

  it("the key registry throws for the uploader: signature FAIL, exit 1, ok false", async () => {
    const { file, record } = build(3, "keys-503");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: {
        get: async () => {
          throw new Error("HTTP 503");
        },
      },
    });
    expect(out.report.checks.find((c) => c.id === "signature")?.status).toBe("fail");
    expect(out.report.ok).toBe(false);
    expect(out.exitCode).toBe(1);
  });

  it("the registry returns another account's ML-DSA key for the uploader: signature FAIL", async () => {
    const { file, record } = build(3, "keys-wrong");
    const other = await deriveIdentity(generateMnemonic(256));
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: { get: async () => ({ mldsa: other.pqc.publicKey }) },
    });
    expect(out.report.checks.find((c) => c.id === "signature")?.status).toBe("fail");
    expect(out.exitCode).toBe(1);
  });

  it("a rate-limited code-hash read is a contract FAIL, not an abort and not a pass", async () => {
    const { file, record } = build(3, "code-503");
    const out = await verifyEnvelopeFile({
      ...common(file),
      codeHash: async () => {
        throw new Error("HTTP 503");
      },
      reader: { getDocument: async () => record },
      keys: keysFor(up),
    });
    expect(out.report.checks.find((c) => c.id === "contract")?.status).toBe("fail");
    expect(out.exitCode).toBe(1);
  });

  it("the record names another uploader than the manifest: uploader and signature FAIL", async () => {
    const { file, record } = build(3, "uploader-mismatch");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: {
        getDocument: async () => ({
          ...record,
          uploader: "0x1111111111111111111111111111111111111111",
        }),
      },
      keys: keysFor(up),
    });
    expect(out.report.checks.find((c) => c.id === "uploader")?.status).toBe("fail");
    expect(out.exitCode).toBe(1);
  });
});

describe("the contract's record must match the signed manifest (recordmatch), with no body file needed", () => {
  const st = (o: Awaited<ReturnType<typeof verifyEnvelopeFile>>, id: string) =>
    o.report.checks.find((c) => c.id === id)?.status;

  it("a record whose body hash differs from the signed one -> recordmatch FAIL, exit 1", async () => {
    const { file, record } = build(3, "rm-body");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => ({ ...record, bodyHash: fill(32, 9) }) },
      keys: keysFor(up),
    });
    expect(st(out, "recordmatch")).toBe("fail");
    expect(out.exitCode).toBe(1);
  });

  it("a record whose location (uri) differs from the signed one -> recordmatch FAIL, exit 1", async () => {
    const { file, record } = build(3, "rm-uri");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => ({ ...record, uri: "liro:body/other" }) },
      keys: keysFor(up),
    });
    expect(st(out, "recordmatch")).toBe("fail");
    expect(out.exitCode).toBe(1);
  });

  it("a consistent record passes it, and the optional checks that were not run are listed as unchecked", async () => {
    const { file, record } = build(3, "rm-ok");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: fullKeys(up),
    });
    expect(st(out, "recordmatch")).toBe("pass");
    expect(out.report.unchecked).toEqual(expect.arrayContaining(["body", "cards"]));
    expect(out.exitCode).toBe(0);
  });
});

describe("pinning", () => {
  it("a non-default contract with the right pin passes the contract check and is flagged as not the default", async () => {
    const { file, record } = build(3, "other-pinned");
    const OTHER = "0x9C2F20329750c16B215bDc50455d320De2a7Ba1c";
    const pin = `0x${"ab".repeat(32)}`;
    const out = await verifyEnvelopeFile({
      ...common(file),
      contract: OTHER,
      expectCodeHash: pin,
      codeHash: async () => pin,
      reader: { getDocument: async () => record },
      keys: keysFor(up),
    });
    const c = out.report.checks.find((x) => x.id === "contract");
    expect(c?.status).toBe("pass");
    expect(c?.detail.toLowerCase()).toContain("not the default");
  });

  it("the default address in a different letter case still gets the built-in pin (and a wrong hash still fails)", async () => {
    const { file, record } = build(3, "case");
    const out = await verifyEnvelopeFile({
      ...common(file),
      contract: DEFAULT_CONTRACT.toUpperCase().replace("0X", "0x"),
      codeHash: async () => `0x${"00".repeat(32)}`,
      reader: { getDocument: async () => record },
      keys: keysFor(up),
    });
    expect(out.report.checks.find((x) => x.id === "contract")?.status).toBe("fail");
    expect(out.exitCode).toBe(1);
  });
});
