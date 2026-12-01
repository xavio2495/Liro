import { seal as qoreSeal } from "@qorechain/qoreseal";
import { describe, expect, it } from "vitest";
import { openDocument, sealDocument } from "../src/document.js";
import {
  decodeEnvelope,
  encodeEnvelope,
  encodeManifest,
  manifestSignBytes,
  validateManifest,
} from "../src/encoding.js";
import { baseParams, openArgs, persona } from "./fixtures.js";

const owner = persona("owner", 0);
const alice = persona("alice", 1);
const all = [owner, alice];

/** A QoreSeal entry in ML-KEM-ONLY mode for `who`, wrapping a 32-byte key: what a downgrading uploader would sign. */
function kemOnlyEntry(who: typeof alice): Uint8Array {
  return qoreSeal({
    chainId: "qorechain-diana",
    purpose: "liro-downgrade-test",
    recipients: [{ mlkemPublicKey: who.seal.mlkemPublicKey }],
    plaintext: new Uint8Array(32).fill(3),
    mode: "mlkem",
  });
}

describe("a member entry must be hybrid: no downgrade to ML-KEM-only", () => {
  it("a real sealed document has hybrid entries and validates", async () => {
    const s = await sealDocument(baseParams(owner, all));
    expect(() => validateManifest(s.envelope.manifest)).not.toThrow();
  });

  it("validateManifest and encodeManifest refuse an ML-KEM-only entry", async () => {
    const s = await sealDocument(baseParams(owner, all));
    const m = structuredClone(s.envelope.manifest);
    (m.members[1] as { entry: Uint8Array }).entry = kemOnlyEntry(alice);
    expect(() => validateManifest(m)).toThrow(/not hybrid/);
    expect(() => encodeManifest(m)).toThrow(/not hybrid/);
  });

  it("refuses garbage, a truncated envelope, and an entry that wraps more than one recipient", async () => {
    const s = await sealDocument(baseParams(owner, all));
    const base = s.envelope.manifest;
    const withEntry = (entry: Uint8Array) => {
      const m = structuredClone(base);
      (m.members[0] as { entry: Uint8Array }).entry = entry;
      return m;
    };
    expect(() => validateManifest(withEntry(new Uint8Array(40).fill(9)))).toThrow(
      /not a QoreSeal envelope/,
    );
    const good = (base.members[0] as { entry: Uint8Array }).entry;
    expect(() => validateManifest(withEntry(good.slice(0, good.length - 7)))).toThrow();
    const two = qoreSeal({
      chainId: "qorechain-diana",
      purpose: "liro-downgrade-test",
      recipients: [
        { mlkemPublicKey: owner.seal.mlkemPublicKey, x25519PublicKey: owner.seal.x25519PublicKey },
        { mlkemPublicKey: alice.seal.mlkemPublicKey, x25519PublicKey: alice.seal.x25519PublicKey },
      ],
      plaintext: new Uint8Array(32),
      mode: "hybrid",
    });
    expect(() => validateManifest(withEntry(two))).toThrow(/exactly one recipient/);
  });

  it("a downgraded manifest cannot be signed, opened or turned into wire bytes through the API", async () => {
    const sealed = await sealDocument(baseParams(owner, all));
    const forged = structuredClone(sealed.envelope);
    (forged.manifest.members[1] as { entry: Uint8Array }).entry = kemOnlyEntry(alice);
    expect(() => manifestSignBytes(forged.manifest)).toThrow(/not hybrid/);
    expect(() => encodeEnvelope(forged)).toThrow(/not hybrid/);
    await expect(
      openDocument({ ...openArgs(sealed, alice, owner, all), envelope: forged }),
    ).rejects.toMatchObject({ code: "MALFORMED_MANIFEST" });
  });

  it("the genuine envelope still decodes and opens", async () => {
    const sealed = await sealDocument(baseParams(owner, all));
    expect(() => decodeEnvelope(encodeEnvelope(sealed.envelope))).not.toThrow();
    const opened = await openDocument(openArgs(sealed, alice, owner, all));
    expect(opened.plaintext.length).toBeGreaterThan(0);
  });
});
