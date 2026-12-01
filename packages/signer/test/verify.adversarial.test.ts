import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  bodyHash,
  encodeEnvelope,
  evmToQorAddress,
  type Manifest,
  manifestHash,
  manifestSignBytes,
  memberSetDigest,
} from "@liro/envelope";
import { mldsa87 } from "@qorechain/pqc";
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
  dir = mkdtempSync(join(tmpdir(), "liro-vf-adv-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const fill = (n: number, v: number) => new Uint8Array(n).fill(v);

/** A validly signed manifest with `n` members (dummy entries): the signature, anchor, set and epoch checks all hold. */
function build(n: number, name: string) {
  const addrs = Array.from({ length: n }, (_, i) =>
    evmToQorAddress(`0x${(i + 1).toString(16).padStart(40, "0")}`),
  ).sort();
  const members = addrs.map((address, i) => ({
    address,
    keyHash: fill(32, (i % 250) + 1),
    entry: fill(16, 9),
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

const common = (file: string) => ({
  net: NET,
  envelopeFile: file,
  contract: DEFAULT_CONTRACT,
  codeHash: async () => DEFAULT_CODE_HASH,
  nowMs: NOW,
});
const keysFor = (id: Identity) => ({
  get: async (a: string) => (a === id.address ? { mldsa: id.pqc.publicKey } : {}),
});

describe("exit codes: 0 authentic, 1 a check failed, 3 partial; a partial can never be 0", () => {
  it("more than 64 members: nothing fails, the member lookup is skipped -> exit 3, ok false, PARTIALLY VERIFIED", async () => {
    const { file, record, m } = build(65, "partial");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: keysFor(up),
      docId: m.docId,
    });
    expect(out.report.checks.filter((c) => c.status === "fail")).toEqual([]);
    expect(out.report.checks.find((c) => c.id === "members")?.status).toBe("skip");
    expect(out.report.ok).toBe(false);
    expect(out.exitCode).toBe(3);
    expect(out.verdict).toMatch(/PARTIALLY VERIFIED/);
    expect(formatReport(out)).not.toMatch(/AUTHENTIC/);
  });

  it("a matching --doc cannot upgrade a partial to authentic", async () => {
    const { file, record, m } = build(65, "partial-doc");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: keysFor(up),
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
      keys: keysFor(up),
    });
    expect(out.exitCode).toBe(1);
  });

  it("64 members are looked up: members without registered keys FAIL (exit 1), never skipped", async () => {
    const { file, record } = build(64, "sixty-four");
    const out = await verifyEnvelopeFile({
      ...common(file),
      reader: { getDocument: async () => record },
      keys: keysFor(up),
    });
    expect(out.report.checks.find((c) => c.id === "members")?.status).toBe("fail");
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
