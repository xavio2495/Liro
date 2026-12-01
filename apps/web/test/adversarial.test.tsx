import { evmToQorAddress, qorToEvmAddress } from "@liro/envelope";
import { manifestSignBytes } from "@liro/envelope/internals";
import { mldsa87 } from "@qorechain/pqc";
import { signRecipientCard } from "@qorechain/qoreseal";
import { deriveClassicalKey } from "@qorechain/qoresign";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { accessKey, type Loaded } from "../src/App.js";
import { Audit } from "../src/Audit.js";
import { Documents } from "../src/Documents.js";
import { Limits } from "../src/Limits.js";
import { buildRoom, type Hex, type RoomEvent } from "../src/model.js";
import { verifyEnvelope } from "../src/verify.js";
import {
  CHAIN_ID,
  keyReader,
  NOW,
  persona,
  pinnedContract,
  readerOf,
  recordFor,
  sealed,
} from "./fixtures.js";

// Reviewer-written probes for the read-only explorer: forged verification inputs, model edge cases, XSS.

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const alice = persona(0); // uploader
const bob = persona(1); // member
const carol = persona(2); // member
const everyone = [alice, bob, carol];
const expected = { chainId: CHAIN_ID, appId: "liro", purpose: "dataroom/doc" };

async function run(over: Record<string, unknown> = {}) {
  const s = await sealed(alice, [alice, bob, carol]);
  const rec = recordFor(s, qorToEvmAddress(alice.address));
  return {
    s,
    rec,
    report: await verifyEnvelope({
      envelopeBytes: s.bytes,
      reader: readerOf(rec),
      contract: pinnedContract,
      keys: keyReader(everyone),
      expected,
      nowMs: NOW,
      ...over,
    } as Parameters<typeof verifyEnvelope>[0]),
  };
}
const status = (r: Awaited<ReturnType<typeof run>>["report"], id: string) =>
  r.checks.find((c) => c.id === id)?.status;

describe("forged verification inputs never read as AUTHENTIC", () => {
  it("baseline is AUTHENTIC", async () => {
    expect((await run()).report.ok).toBe(true);
  });

  it("the registry's key for the uploader is someone else's: signature fails, never uses a key from the file", async () => {
    const wrongReg = keyReader(everyone);
    const swapped = {
      get: async (a: string) =>
        a === alice.address
          ? { mldsa: bob.pq.publicKey, kem: alice.seal.mlkemPublicKey }
          : wrongReg.get(a),
    };
    const { report } = await run({ keys: swapped });
    expect(status(report, "signature")).toBe("fail");
    expect(report.ok).toBe(false);
  });

  it("manifest names alice but bob signed it (and the contract records alice) -> signature fails", async () => {
    const s = await sealed(alice, [alice, bob, carol]);
    const forged = {
      manifest: s.envelope.manifest,
      signature: mldsa87.sign(bob.pq.secretKey, manifestSignBytes(s.envelope.manifest)),
    };
    const { encodeEnvelope } = await import("@liro/envelope");
    const report = await verifyEnvelope({
      contract: pinnedContract,
      envelopeBytes: encodeEnvelope(forged),
      reader: readerOf(recordFor(s, qorToEvmAddress(alice.address))),
      keys: keyReader(everyone),
      expected,
      nowMs: NOW,
    });
    expect(status(report, "uploader")).toBe("pass");
    expect(status(report, "signature")).toBe("fail");
    expect(report.ok).toBe(false);
  });

  it("the contract records a different uploader than the manifest names -> uploader fails and ok is false even though the file is self-consistent", async () => {
    const s = await sealed(bob, [alice, bob, carol]); // bob signs naming bob
    const report = await verifyEnvelope({
      contract: pinnedContract,
      envelopeBytes: s.bytes,
      reader: readerOf(recordFor(s, qorToEvmAddress(alice.address))),
      keys: keyReader(everyone),
      expected,
      nowMs: NOW,
    });
    expect(status(report, "uploader")).toBe("fail");
    expect(status(report, "signature")).toBe("fail");
    expect(report.ok).toBe(false);
  });

  it("a future-epoch manifest (the room is only at a lower epoch) fails the epoch check", async () => {
    const s = await sealed(alice, [alice, bob, carol], { epoch: 5n });
    const report = await verifyEnvelope({
      contract: pinnedContract,
      envelopeBytes: s.bytes,
      reader: readerOf(recordFor(s, qorToEvmAddress(alice.address), 2n)),
      keys: keyReader(everyone),
      expected,
      nowMs: NOW,
    });
    expect(status(report, "epoch")).toBe("fail");
    expect(report.ok).toBe(false);
  });

  it("a card for the right address but signed by another ML-DSA key fails the cards check", async () => {
    const forgedCard = signRecipientCard({
      chainId: CHAIN_ID,
      address: bob.address,
      keys: bob.seal,
      classicalKey: deriveClassicalKey({ mnemonic: MNEMONIC, index: 1 }),
      pqKey: carol.pq, // not bob's on-chain ML-DSA key
      issuedAt: new Date(NOW - 3_600_000),
    });
    const { report } = await run({ cards: [forgedCard] });
    expect(status(report, "cards")).toBe("fail");
    expect(report.ok).toBe(false);
  });

  it("a card whose address is changed after signing fails", async () => {
    const c = { ...bob.card, address: carol.address };
    const { report } = await run({ cards: [c] });
    expect(["fail"]).toContain(status(report, "cards"));
  });

  it("a card for another chain fails", async () => {
    const other = signRecipientCard({
      chainId: "qorechain-vladi",
      address: bob.address,
      keys: bob.seal,
      classicalKey: deriveClassicalKey({ mnemonic: MNEMONIC, index: 1 }),
      pqKey: bob.pq,
      issuedAt: new Date(NOW - 3_600_000),
    });
    const { report } = await run({ cards: [other] });
    expect(status(report, "cards")).toBe("fail");
  });

  it("a future-dated card fails; so does a garbage issuedAt", async () => {
    const future = persona(1, new Date(NOW + 3_600_000)).card;
    expect(status((await run({ cards: [future] })).report, "cards")).toBe("fail");
    const garbage = { ...bob.card, issuedAt: "not a date" };
    expect(status((await run({ cards: [garbage] })).report, "cards")).toBe("fail");
  });

  it("a body of the right hash but a wrong length (size is signed) fails the body check", async () => {
    const { s, report } = await run();
    expect(report.ok).toBe(true);
    const longer = new Uint8Array(s.bodyCiphertext.length + 1);
    longer.set(s.bodyCiphertext);
    expect(status((await run({ bodyBytes: longer })).report, "body")).toBe("fail");
  });

  it("an envelope with trailing bytes or a flipped bit is not parsed into a verdict", async () => {
    const s = await sealed(alice, [alice, bob, carol]);
    const t = new Uint8Array(s.bytes.length + 1);
    t.set(s.bytes);
    for (const bytes of [t, s.bytes.slice(0, -3), new Uint8Array(0)]) {
      const r = await verifyEnvelope({
        contract: pinnedContract,
        envelopeBytes: bytes,
        reader: readerOf(recordFor(s, qorToEvmAddress(alice.address))),
        keys: keyReader(everyone),
        expected,
        nowMs: NOW,
      });
      expect(r.ok).toBe(false);
      expect(r.checks.find((c) => c.id === "parse")?.status).toBe("fail");
    }
  });

  it("a registry returning a malformed ML-DSA key makes the signature check fail, not throw", async () => {
    const bad = { get: async () => ({ mldsa: new Uint8Array(7), kem: bob.seal.mlkemPublicKey }) };
    const { report } = await run({ keys: bad });
    expect(status(report, "signature")).toBe("fail");
    expect(report.ok).toBe(false);
  });
});

describe("model: grant expiry edge cases", () => {
  const DOC = `0x${"d0".repeat(32)}` as Hex;
  const OWNER = "0xa4E3295b61c1F40F1718d19ce37E86e5cA6D820E" as Hex;
  const H = (n: number) => `0x${n.toString(16).padStart(2, "0").repeat(32)}` as Hex;
  const ev = (expiry: bigint): RoomEvent[] => [
    {
      kind: "DocumentRegistered",
      docId: DOC,
      uploader: OWNER,
      manifestHash: H(1),
      bodyHash: H(2),
      uri: "x",
      memberSetDigest: H(3),
      epoch: 0n,
      blockNumber: 1n,
      logIndex: 0,
      txHash: H(4),
    },
    {
      kind: "GrantIssued",
      docId: DOC,
      recipient: OWNER,
      bodyHash: H(2),
      uri: "x",
      epoch: 0n,
      expiry,
      blockNumber: 2n,
      logIndex: 0,
      txHash: H(5),
    },
  ];

  it("an ordinary far-future expiry is live with a readable date", () => {
    const g = buildRoom(ev(4_000_000_000n), 1_800_000_000n).documents[0]?.grants[0];
    expect(g?.status).toBe("live");
    expect(g?.note).toContain("2096");
  });

  it("expiry exactly now is still live (contract: block.timestamp <= expiry), one second later it is expired", () => {
    expect(buildRoom(ev(1_800_000_000n), 1_800_000_000n).documents[0]?.grants[0]?.status).toBe(
      "live",
    );
    expect(buildRoom(ev(1_800_000_000n), 1_800_000_001n).documents[0]?.grants[0]?.status).toBe(
      "expired",
    );
  });
});

describe("XSS: untrusted strings render as text", () => {
  const HOSTILE = [
    `<img src=x onerror=alert(1)>`,
    `javascript:alert(1)`,
    `"><script>alert(1)</script>`,
    `<a href="javascript:alert(1)">x</a>`,
  ];
  const DOC = `0x${"d0".repeat(32)}` as Hex;
  const OWNER = "0xa4E3295b61c1F40F1718d19ce37E86e5cA6D820E" as Hex;
  const H = (n: number) => `0x${n.toString(16).padStart(2, "0").repeat(32)}` as Hex;

  function loadedWith(uri: string): Loaded {
    const events: RoomEvent[] = [
      {
        kind: "DocumentRegistered",
        docId: DOC,
        uploader: OWNER,
        manifestHash: H(1),
        bodyHash: H(2),
        uri,
        memberSetDigest: H(3),
        epoch: 0n,
        blockNumber: 1n,
        logIndex: 0,
        txHash: H(4),
      },
      {
        kind: "GrantIssued",
        docId: DOC,
        recipient: OWNER,
        bodyHash: H(2),
        uri,
        epoch: 0n,
        expiry: 0n,
        blockNumber: 2n,
        logIndex: 0,
        txHash: H(5),
      },
    ];
    const room = buildRoom(events, 1_800_000_000n);
    return {
      room,
      access: new Map([[accessKey(DOC, OWNER), true]]),
      times: new Map(),
      head: 3n,
      eventCount: 2,
    };
  }

  for (const hostile of HOSTILE) {
    it(`uri ${JSON.stringify(hostile)} is escaped in Documents and Audit`, () => {
      const loaded = loadedWith(hostile);
      const html =
        renderToStaticMarkup(<Documents loaded={loaded} contract={OWNER} />) +
        renderToStaticMarkup(<Audit loaded={loaded} />);
      expect(html).not.toMatch(/<(img|script|a|svg|iframe)[\s>]/i);
      expect(html).toContain(
        hostile
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;"),
      );
    });
  }

  it("no page renders an anchor, form, iframe or script element at all", () => {
    const html =
      renderToStaticMarkup(<Documents loaded={loadedWith("ipfs://x")} contract={OWNER} />) +
      renderToStaticMarkup(<Limits />) +
      renderToStaticMarkup(<Audit loaded={loadedWith("ipfs://x")} />);
    expect(html).not.toMatch(/<(a|form|iframe|script|object|embed)[\s>]/i);
  });

  it("the sources have no raw-HTML sink", async () => {
    const { readFileSync, readdirSync } = await import("node:fs");
    const dir = new URL("../src/", import.meta.url);
    for (const f of readdirSync(dir).filter((n) => /\.tsx?$/.test(n))) {
      const text = readFileSync(new URL(f, dir), "utf8");
      expect(text, f).not.toMatch(
        /dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|localStorage|sessionStorage|indexedDB/,
      );
    }
  });
});

describe("no secrets enter the page", () => {
  it("the only inputs are the contract address, a block number and a file picker", async () => {
    const { readFileSync, readdirSync } = await import("node:fs");
    const dir = new URL("../src/", import.meta.url);
    const count: Record<string, { text: number; file: number; other: number }> = {};
    for (const f of readdirSync(dir).filter((n) => n.endsWith(".tsx"))) {
      const text = readFileSync(new URL(f, dir), "utf8");
      expect(text, f).not.toMatch(/mnemonic|secretKey|privateKey|password|seed/i);
      expect(text, f).not.toMatch(/<(textarea|select)\b/);
      const tags = [...text.matchAll(/<input\b[^>]*>/gs)].map((m) => m[0]);
      if (tags.length === 0) continue;
      count[f] = {
        text: tags.filter((t) => /type="text"/.test(t)).length,
        file: tags.filter((t) => /type="file"/.test(t)).length,
        other: tags.filter((t) => !/type="(text|file)"/.test(t)).length,
      };
    }
    expect(count).toEqual({
      "App.tsx": { text: 2, file: 0, other: 0 },
      "Verify.tsx": { text: 0, file: 1, other: 0 },
    });
  });

  it("unrelated: evm and qor addresses convert both ways", () => {
    const evm = qorToEvmAddress(alice.address);
    expect(evmToQorAddress(evm)).toBe(alice.address);
    expect(evm).toBe(evm.toLowerCase());
  });
});
