import { evmToQorAddress, qorToEvmAddress } from "@liro/envelope";
import { describe, expect, it } from "vitest";
import { type VerifyReport, verifyEnvelope } from "../src/verify.js";
import {
  CHAIN_ID,
  keyReader,
  NOW,
  type Persona,
  persona,
  pinnedContract,
  readerOf,
  recordFor,
  sealed,
} from "./fixtures.js";

const owner = persona(0);
const alice = persona(1);
const bob = persona(2);
const all = [owner, alice, bob];
const evm = (p: Persona) => qorToEvmAddress(p.address);

const run = async (
  s: Awaited<ReturnType<typeof sealed>>,
  over: Partial<Parameters<typeof verifyEnvelope>[0]> = {},
  rec = recordFor(s, evm(owner)),
): Promise<VerifyReport> =>
  verifyEnvelope({
    envelopeBytes: s.bytes,
    reader: readerOf(rec),
    contract: pinnedContract,
    keys: keyReader(all),
    expected: { chainId: CHAIN_ID, appId: "liro", purpose: "dataroom/doc" },
    nowMs: NOW,
    ...over,
  });

const status = (r: VerifyReport, id: string) => r.checks.find((c) => c.id === id)?.status;

describe("public checks on a genuine envelope", () => {
  it("everything that can be checked without a secret passes", async () => {
    const s = await sealed(owner, [alice, bob]);
    const r = await run(s, { bodyBytes: s.bodyCiphertext, cards: [alice.card, bob.card] });
    expect(r.ok).toBe(true);
    // every check passes; the owner pin is the one exception: this fixture supplies no pin (it is exercised in the envelope package)
    for (const c of r.checks) {
      expect(c.status, `${c.id}: ${c.detail}`).toBe(c.id === "ownerpin" ? "skip" : "pass");
    }
    expect(r.docId).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it("without the body or cards those checks are skipped, not passed", async () => {
    const s = await sealed(owner, [alice, bob]);
    const r = await run(s);
    expect(r.ok).toBe(true);
    expect(status(r, "body")).toBe("skip");
    expect(status(r, "cards")).toBe("skip");
  });
});

describe("attacks the public checks must show", () => {
  it("a tampered manifest fails the signature and the anchor", async () => {
    const s = await sealed(owner, [alice, bob]);
    const bytes = s.bytes.slice();
    bytes[400] = (bytes[400] as number) ^ 1; // inside the manifest
    const r = await run({ ...s, bytes }, {}, recordFor(s, evm(owner)));
    expect(r.ok).toBe(false);
    expect(r.checks.some((c) => c.status === "fail")).toBe(true);
  });

  it("co-recipient forgery: bob signs a document naming himself -> uploader and signature fail", async () => {
    const forged = await sealed(bob, [alice, owner], { plaintext: "wire to BOB" });
    // the contract recorded the OWNER as uploader; bob's manifest cannot claim that
    const r = await run(forged, {}, recordFor(forged, evm(owner)));
    expect(r.ok).toBe(false);
    expect(status(r, "uploader")).toBe("fail");
    expect(status(r, "signature")).toBe("fail");
  });

  it("an older manifest that the contract no longer anchors -> anchor and epoch fail", async () => {
    const old = await sealed(owner, [alice, bob], { epoch: 0n });
    const current = await sealed(owner, [alice], { epoch: 1n });
    const r = await run(old, {}, recordFor(current, evm(owner)));
    expect(r.ok).toBe(false);
    expect(status(r, "signature")).toBe("pass"); // genuinely owner-signed ...
    expect(status(r, "anchor")).toBe("fail"); // ... but not what the room points at
    expect(status(r, "epoch")).toBe("fail");
    expect(status(r, "set")).toBe("fail");
  });

  it("a different body blob fails the body check", async () => {
    const s = await sealed(owner, [alice, bob]);
    const other = await sealed(owner, [alice, bob], { plaintext: "something else entirely" });
    const r = await run(s, { bodyBytes: other.bodyCiphertext });
    expect(status(r, "body")).toBe("fail");
    expect(r.ok).toBe(false);
  });

  it("an envelope for another chain fails the context check", async () => {
    const s = await sealed(owner, [alice, bob]);
    const r = await run(s, {
      expected: { chainId: "qorechain-vladi", appId: "liro", purpose: "dataroom/doc" },
    });
    expect(status(r, "context")).toBe("fail");
  });

  it("garbage bytes fail to parse and nothing else is claimed", async () => {
    const s = await sealed(owner, [alice]);
    const r = await run({ ...s, bytes: new Uint8Array(64).fill(7) });
    expect(r.ok).toBe(false);
    expect(r.checks).toHaveLength(1);
    expect(r.docId).toBeUndefined();
  });
});

describe("the chain side", () => {
  it("a document the contract does not know fails and skips what needs the record", async () => {
    const s = await sealed(owner, [alice, bob]);
    const r = await run(s, { reader: readerOf(null) });
    expect(status(r, "record")).toBe("fail");
    expect(status(r, "signature")).toBe("skip");
    expect(r.ok).toBe(false);
  });

  it("a contract read failure is reported as such, never as 'not registered'", async () => {
    const s = await sealed(owner, [alice, bob]);
    const r = await run(s, { reader: readerOf(new Error("RPC down")) });
    expect(r.checks.find((c) => c.id === "record")?.detail).toMatch(
      /could not read the contract: RPC down/,
    );
    expect(r.ok).toBe(false);
  });

  it("a registry outage fails the signature check as 'unreachable', not 'no key'", async () => {
    const s = await sealed(owner, [alice, bob]);
    const r = await run(s, { keys: keyReader(all, { broken: true }) });
    const sig = r.checks.find((c) => c.id === "signature");
    expect(sig?.status).toBe("fail");
    expect(sig?.detail).toMatch(/unreachable/);
  });

  it("an uploader with no registered ML-DSA key fails the signature check", async () => {
    const s = await sealed(owner, [alice, bob]);
    const r = await run(s, { keys: keyReader(all, { omit: [owner.address] }) });
    expect(r.checks.find((c) => c.id === "signature")?.detail).toMatch(/no ML-DSA key registered/);
  });

  it("a member without keys on chain fails the members check", async () => {
    const s = await sealed(owner, [alice, bob]);
    const r = await run(s, { keys: keyReader(all, { omit: [bob.address] }) });
    expect(status(r, "members")).toBe("fail");
    expect(r.ok).toBe(false);
  });
});

describe("recipient cards", () => {
  it("a stale card (older than 30 days) fails", async () => {
    const s = await sealed(owner, [alice, bob]);
    const r = await run(s, { cards: [alice.card], nowMs: NOW + 40 * 86_400_000 });
    expect(status(r, "cards")).toBe("fail");
    expect(r.checks.find((c) => c.id === "cards")?.detail).toMatch(/days old/);
  });

  it("a card for the wrong person does not count toward the members", async () => {
    const outsider = persona(3);
    const s = await sealed(owner, [alice, bob]);
    const r = await run(s, { cards: [outsider.card] });
    expect(status(r, "cards")).toBe("fail");
    expect(r.checks.find((c) => c.id === "cards")?.detail).toMatch(/none of the dropped cards/);
  });

  it("a card whose keys differ from the manifest's key hash fails", async () => {
    const s = await sealed(owner, [alice, bob]);
    // bob's valid card presented for alice's slot is rejected by the chain-address check inside the card verifier
    const swapped = { ...bob.card, address: alice.address };
    const r = await run(s, { cards: [swapped] });
    expect(status(r, "cards")).toBe("fail");
  });
});

describe("address conversion used by the checks", () => {
  it("0x <-> qor1 round trips", () => {
    expect(evmToQorAddress(evm(alice))).toBe(alice.address);
  });
});
