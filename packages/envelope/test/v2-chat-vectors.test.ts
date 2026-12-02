import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  chatGroupId,
  chatMailboxId,
  chatMailboxSecret,
  chatRequestMessage,
  chatSafetyNumber,
  decodeChatMessage,
  encodeChatMessage,
} from "../src/v2/chat/index.js";

// Frozen by the independent Python twin (vectors/v2/twin/gen.py); the TypeScript is the implementation under test.
const file = JSON.parse(
  readFileSync(join(import.meta.dirname, "vectors", "v2", "chat.json"), "utf8"),
) as {
  cases: { id: string; inputs: Record<string, never>; expected: Record<string, string> }[];
};
const of = (id: string) => {
  const c = file.cases.find((x) => x.id === id);
  if (!c) throw new Error(`no vector ${id}`);
  return c as { inputs: Record<string, never>; expected: Record<string, string> };
};
const b = (h: unknown) => new Uint8Array(Buffer.from(h as string, "hex"));
const hex = (u: Uint8Array) => Buffer.from(u).toString("hex");
const seeded = (label: string, n: number) =>
  new Uint8Array(
    createHash("shake256", { outputLength: n }).update(`liro-v2-vector-seed/${label}`).digest(),
  );

describe("chat vectors from the Python twin", () => {
  it("group ids", () => {
    for (const id of ["group-id-room", "group-id-document"]) {
      const c = of(id);
      const i = c.inputs as unknown as { contract: string; roomId: string; docId: string };
      const g = chatGroupId({
        chainId: "qorechain-diana",
        evmChainId: 9800,
        contract: b(i.contract),
        roomId: b(i.roomId),
        ...(i.docId ? { docId: b(i.docId) } : {}),
      });
      expect(hex(g)).toBe(c.expected.groupId);
    }
  });
  it("mailbox secrets and ids", () => {
    for (const e of [0, 7]) {
      const c = of(`mailbox-epoch-${e}`);
      const s = chatMailboxSecret(
        b((c.inputs as unknown as { exporter: string }).exporter),
        BigInt(e),
      );
      expect(hex(s)).toBe(c.expected.secret);
      expect(hex(chatMailboxId(s))).toBe(c.expected.mailboxId);
    }
  });
  it("message frames, both kinds, and they decode back", () => {
    const t = of("frame-text");
    const text = encodeChatMessage({ kind: "text", sentAt: 1_800_000_000n, text: "hello" });
    expect(hex(text)).toBe(t.expected.padded);
    const d = of("frame-doc-ref");
    const i = d.inputs as unknown as Record<string, string>;
    const ref = {
      contract: b(i.contract),
      roomId: b(i.roomId),
      docId: b(i.docId),
      epoch: 3n,
      manifestHash: b(i.manifestHash),
    };
    expect(hex(encodeChatMessage({ kind: "doc-ref", sentAt: 1_800_000_000n, ref }))).toBe(
      d.expected.padded,
    );
    expect(decodeChatMessage(b(d.expected.padded)).kind).toBe("doc-ref");
  });
  it("the relay request message", () => {
    const c = of("request-take-packages");
    const i = c.inputs as unknown as Record<string, string>;
    const msg = chatRequestMessage({
      op: "takePackages",
      chainId: 9800n,
      relay: "https://relay.example",
      deviceId: b(i.deviceId),
      cardHash: b(i.cardHash),
      ts: 1_800_000_000n,
      nonce: b(i.nonce),
      body: b(i.body),
    });
    expect(hex(msg)).toBe(c.expected.message);
  });
  it("the safety number", () => {
    const c = of("safety-number");
    const members = (
      c.inputs as unknown as { members: { account: string; keySeed: string }[] }
    ).members.map((m) => ({ account: m.account, accountKey: seeded(m.keySeed, 2592) }));
    expect(chatSafetyNumber(members)).toBe(c.expected.number);
  });
});
