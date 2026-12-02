import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { RUNTIME_CODE_HASHES } from "@liro/abi";
import { LIRO, v2 } from "@liro/envelope";
import { ChainTrustError, ProofError } from "@liro/lightproof";
import { mldsa87 } from "@qorechain/pqc";
import { recipientOf, sealKeysFromSeed } from "@qorechain/qoreseal";
import { hexToBech32 } from "@qorechain/sdk";
import { afterAll, describe, expect, it } from "vitest";
import { chainReaderV2 } from "../src/bridge/chain-v2.js";
import type { Network } from "../src/config.js";
import { v2Addresses } from "../src/v2-addresses.js";
import {
  formatDocumentReport,
  NO_PIN_SENTENCE,
  verifyDocumentFile,
} from "../src/verify-document.js";
import { fakeLightClient, SlotTable } from "./helpers/light-fake.js";

const root = mkdtempSync(join(tmpdir(), "liro-verify-doc-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const rnd = (n: number) => new Uint8Array(randomBytes(n));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const NET = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: "",
  rpc: "https://rpc.example",
  evmRpc: "",
  profile: "diana",
} as unknown as Network;
const ROOMS = v2Addresses(NET).rooms as string;
const CODE = Uint8Array.from(Buffer.from(RUNTIME_CODE_HASHES.LiroRooms.replace(/^0x/, ""), "hex"));

const uploader = { a20: rnd(20), kp: mldsa87.keygen() };
const roomId = rnd(32);

/** A real V2 document, signed by `uploader`, written to a file. */
async function document() {
  const d = await v2.sealDocumentV2({
    ctx: {
      chainId: LIRO.chainId,
      evmChainId: 9800,
      contract: Uint8Array.from(Buffer.from(ROOMS.slice(2), "hex")),
      roomId,
      appId: LIRO.appId,
      purpose: LIRO.purpose,
    },
    signer: {
      ref: { kind: 1, account: hexToBech32(hex(uploader.a20)) },
      secretKey: uploader.kp.secretKey,
    },
    privacy: 1,
    recipients: [
      {
        address: hexToBech32(hex(rnd(20))),
        recipient: recipientOf(sealKeysFromSeed(rnd(32))),
        cardHash: rnd(32),
        cardBytes: rnd(80),
        expiresAt: 0n,
      },
    ],
    bodyUris: [],
    fileIndex: true,
    bundle: {
      title: "t",
      message: "m",
      files: [
        { name: "a.txt", mime: "text/plain", mtime: 1n, data: new TextEncoder().encode("hello") },
      ],
    },
  });
  const file = join(root, `${hex(rnd(6))}.envelope`);
  writeFileSync(file, d.envelopeBytes);
  const docId = v2.docIdEpoch0(roomId, d.manifestHash);
  return { d, file, docId };
}

/** The chain as the light client sees it for that document. */
function chainFor(
  doc: Awaited<ReturnType<typeof document>>,
  o: { uploaderRole?: boolean; manifestHash?: Uint8Array } = {},
) {
  const r = `0x${hex(roomId)}`;
  const table = new SlotTable().room(r, { admin: 0x11n }).document(r, `0x${hex(doc.docId)}`, {
    epoch: 0n,
    manifestHash: `0x${hex(o.manifestHash ?? doc.d.manifestHash)}`,
    anchoredAt: 1_800_000_000n,
    anchoredBlock: 450n,
  });
  if (o.uploaderRole !== false)
    table.role(r, `0x${hex(uploader.a20)}`, { mask: 1n, grantedAt: 1n });
  return fakeLightClient({
    table,
    codeHash: CODE,
    blockTime: "2026-12-02T10:00:00Z",
    accounts: {
      [`0x${hex(uploader.a20)}`]: { publicKey: uploader.kp.publicKey, registeredHeight: 5 },
    },
  });
}

const statusOf = (o: { report: v2.VerifyReportV2 }, id: string) =>
  o.report.checks.find((c) => c.id === id)?.status;
const detailOf = (o: { report: v2.VerifyReportV2 }, id: string) =>
  o.report.checks.find((c) => c.id === id)?.detail;
type GatewayFn = NonNullable<Parameters<typeof verifyDocumentFile>[1]>["gateway"];

describe("verify-document --light", () => {
  it("a real document passes the real verifier over proven state, and the report says what was proven", async () => {
    const doc = await document();
    const out = await verifyDocumentFile(
      { net: NET, envelopeFile: doc.file, light: true },
      { createClient: () => chainFor(doc) },
    );
    for (const id of ["contract", "docid", "record", "signature", "authorised", "recordmatch"]) {
      expect(statusOf(out, id), id).toBe("pass");
    }
    expect(out.report.checks.some((c) => c.status === "fail")).toBe(false);
    expect(out.trust.level).toBe("verified-against-block-headers");
    expect(out.header?.stateHeight).toBe(1000);
    const names = out.facts.filter((f) => f.source === "proven").map((f) => f.name);
    expect(names).toEqual(
      expect.arrayContaining([
        "contract code hash",
        "document record",
        "uploader role",
        "signing key",
      ]),
    );
    const text = formatDocumentReport(out);
    expect(text).toContain("proven against block headers");
    expect(text).toContain("No independent witness"); // the open limit is never dropped
    expect(text).toContain("not post-quantum");
  });

  it("a gateway-style fact is labelled, never presented as proven", async () => {
    const doc = await document();
    const out = await verifyDocumentFile(
      { net: NET, envelopeFile: doc.file, light: true },
      { createClient: () => chainFor(doc) },
    );
    expect(out.facts.every((f) => f.source !== "gateway" || f.name !== "document record")).toBe(
      true,
    );
  });

  it("a record that does not match the signed document FAILS the check (exit 1)", async () => {
    const doc = await document();
    const out = await verifyDocumentFile(
      { net: NET, envelopeFile: doc.file, light: true },
      { createClient: () => chainFor(doc, { manifestHash: rnd(32) }) },
    );
    expect(out.exitCode).toBe(1);
    expect(out.verdict).toContain("NOT VERIFIED");
    expect(out.report.checks.some((c) => c.status === "fail")).toBe(true);
  });

  it("an uploader who held no role in the room FAILS the check (never held upload rights), through the light reader", async () => {
    const doc = await document();
    const out = await verifyDocumentFile(
      { net: NET, envelopeFile: doc.file, light: true },
      { createClient: () => chainFor(doc, { uploaderRole: false }) },
    );
    expect(statusOf(out, "authorised")).toBe("fail");
    expect(detailOf(out, "authorised")).toBe("this account never held upload rights in this room");
    expect(out.exitCode).toBe(1);
    expect(out.verdict).toContain("NOT VERIFIED");
    expect(out.verdict).not.toContain("AUTHENTIC");
  });

  it("the same through the gateway reader: a role view that succeeds with no role FAILS; one that throws is partial (exit 3)", async () => {
    const doc = await document();
    const gatewayWith =
      (role: () => Promise<unknown>): GatewayFn =>
      async () => ({
        reader: chainReaderV2({
          rooms: {
            getRoom: async () => ({
              admin: "0x11",
              delay: 0n,
              flags: 0,
              migratedTo: null,
              migratedRoomId: null,
            }),
            getDocument: async () => ({
              manifestHash: hex(doc.d.manifestHash),
              epoch: 0n,
              formatVersion: 2,
              status: 17,
              anchoredAt: 1_800_000_000n,
              anchoredBlock: 450n,
              registeredAt: 1n,
              registeredBlock: 1n,
            }),
            anchorAt: async () => ({
              manifestHash: hex(doc.d.manifestHash),
              anchoredAt: 1_800_000_000n,
              anchoredBlock: 450n,
              status: 1,
            }),
            roleIntervalOf: role,
          } as never,
          net: { rest: "http://rest.invalid" },
        }),
        keys: {
          resolve: async (ref) => (ref.kind === 3 ? ref.publicKey : uploader.kp.publicKey),
          account20: () => uploader.a20,
        },
        contract: {
          address: Uint8Array.from(Buffer.from(ROOMS.slice(2), "hex")),
          codeHash: `0x${hex(CODE)}`,
          pinnedCodeHashes: [`0x${hex(CODE)}`],
        },
        expected: {
          chainId: LIRO.chainId,
          evmChainId: 9800,
          appId: LIRO.appId,
          purpose: LIRO.purpose,
        },
      });
    const none = { mask: 0, grantedAt: 0n, revokedAt: 0n, compromisedSince: 0n, regranted: false };
    const never = await verifyDocumentFile(
      { net: NET, envelopeFile: doc.file },
      { gateway: gatewayWith(async () => none) },
    );
    expect(statusOf(never, "authorised")).toBe("fail");
    expect(detailOf(never, "authorised")).toBe(
      "this account never held upload rights in this room",
    );
    expect(never.exitCode).toBe(1);
    const down = await verifyDocumentFile(
      { net: NET, envelopeFile: doc.file },
      {
        gateway: gatewayWith(async () => {
          throw new Error("node down");
        }),
      },
    );
    expect(statusOf(down, "authorised")).toBe("skip");
    expect(detailOf(down, "authorised")).toBe("the signer's rights could not be read");
    expect(down.exitCode).toBe(3);
  });

  it("a light-client failure is a FAILED check with one sentence, and never a fall back to the gateway", async () => {
    const doc = await document();
    let gatewayCalls = 0;
    const gateway = async () => {
      gatewayCalls += 1;
      throw new Error("the gateway must not be asked");
    };
    for (const [err, expect_] of [
      [
        new ChainTrustError("EXPIRED", "the checkpoint is too old"),
        /FAILED \(EXPIRED\).*did not fall back.*refresh the network's checkpoint/s,
      ],
      [
        new ChainTrustError("FORK", "two blocks at one height"),
        /FAILED \(FORK\).*did not fall back/s,
      ],
      [
        new ProofError("the proof does not reach the app hash"),
        /proof did NOT verify.*did not fall back/s,
      ],
    ] as const) {
      const client = chainFor(doc);
      const broken = fakeLightClient({ table: new SlotTable(), codeHash: CODE, failWith: err });
      await expect(
        verifyDocumentFile(
          { net: NET, envelopeFile: doc.file, light: true },
          { createClient: () => broken, gateway },
        ),
      ).rejects.toThrow(expect_);
      expect(client).toBeDefined();
    }
    // an ordinary network error is an error too (nothing falls back), and it names itself
    const down = fakeLightClient({
      table: new SlotTable(),
      codeHash: CODE,
      failWith: new Error("ECONNRESET"),
    });
    await expect(
      verifyDocumentFile(
        { net: NET, envelopeFile: doc.file, light: true },
        { createClient: () => down, gateway },
      ),
    ).rejects.toThrow(/ECONNRESET/);
    expect(gatewayCalls).toBe(0);
  });

  it("a witness that was asked for and did not answer is a FAILURE, not a warning to read", async () => {
    const doc = await document();
    const client = fakeLightClient({
      table: new SlotTable(),
      codeHash: CODE,
      witnessCount: 1,
      warnings: [{ kind: "witness-unreachable", count: 1, height: 1001 }] as never,
    });
    await expect(
      verifyDocumentFile(
        { net: NET, envelopeFile: doc.file, light: true, witnessRpcs: ["https://witness.example"] },
        { createClient: () => client },
      ),
    ).rejects.toThrow(/WITNESS.*did not answer.*did not fall back to a single source/s);
  });

  it("with no checkpoint pinned for the network it refuses in one sentence, before reading anything", async () => {
    const net = { ...NET, profile: "nowhere" } as unknown as Network;
    await expect(
      verifyDocumentFile({ net, envelopeFile: join(root, "does-not-exist"), light: true }),
    ).rejects.toThrow(NO_PIN_SENTENCE("nowhere"));
  });

  it("a file that is not a V2 envelope is refused plainly", async () => {
    const f = join(root, "junk.envelope");
    writeFileSync(f, rnd(200));
    await expect(
      verifyDocumentFile(
        { net: NET, envelopeFile: f, light: true },
        { createClient: () => fakeLightClient({ table: new SlotTable(), codeHash: CODE }) },
      ),
    ).rejects.toMatchObject({ code: "ENVELOPE_INVALID" });
  });
});

describe("verify-document without --light", () => {
  it("uses the gateway and says so: nothing is presented as verified against headers", async () => {
    const doc = await document();
    // the same facts through the gateway slot (built here from the light reader, only to have a ChainContext to hand over)
    const { lightChainContext } = await import("../src/light-reader.js");
    const built = await lightChainContext({
      client: chainFor(doc),
      height: 1,
      roomsAddress: ROOMS,
      pinnedCodeHashes: [RUNTIME_CODE_HASHES.LiroRooms.toLowerCase()],
      expected: {
        chainId: LIRO.chainId,
        evmChainId: 9800,
        appId: LIRO.appId,
        purpose: LIRO.purpose,
      },
    });
    const out = await verifyDocumentFile(
      { net: NET, envelopeFile: doc.file, light: false },
      { gateway: async () => built.ctx },
    );
    expect(out.trust.level).toBe("trusted-the-gateway");
    expect(out.facts).toEqual([{ name: "every fact read from the chain", source: "gateway" }]);
    expect(formatDocumentReport(out)).toContain("Not verified: this is what the gateway reported");
  });
});
