// dev-4's review probes of the chat primitives. A test marked `it.fails` pins a gap: it states what should hold and does not
// yet; flip it to `it` when it is fixed. The others pin behaviour as it is, so a change is noticed.
import { mldsa87 } from "@qorechain/pqc";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { domain } from "../src/domains.js";
import {
  type ChatCredential,
  type ChatFacts,
  type ChatRequest,
  chatExpired,
  chatExpiresAt,
  chatRequestMessage,
  chatShownAt,
  checkChatCredential,
  decodeChatMessage,
  encodeChatMessage,
  signChatRequest,
  verifyChatRequest,
} from "../src/v2/chat/index.js";
import { W } from "../src/v2/codec.js";
import {
  CAPS,
  deviceCardHash,
  encodeDeviceCard,
  encodeDeviceList,
  signDeviceCard,
  signDeviceList,
} from "../src/v2/keys/device.js";
import { padme } from "../src/v2/padding.js";
import { rnd } from "./support/v2-fixtures.js";

const NOW = 1_800_000_000n;
const account = addressFromBytes(rnd(20)).bech32;
const accountKey = mldsa87.keygen();
const device = mldsa87.keygen();
const deviceId = rnd(16);

const card = encodeDeviceCard(
  signDeviceCard(accountKey.secretKey, {
    account,
    deviceId,
    sigAlg: 2,
    mlsSigKey: device.publicKey,
    receiptKey: mldsa87.keygen().publicKey,
    manifestKey: new Uint8Array(0),
    caps: CAPS.chat,
    issuedAt: NOW - 100n,
    expiresAt: NOW + 86_400n,
    seq: 1n,
    displayName: "browser",
  }),
);
const list = (seq: bigint, cards: Uint8Array[]) =>
  encodeDeviceList(
    signDeviceList(accountKey.secretKey, {
      account,
      seq,
      issuedAt: NOW - 100n,
      validUntil: NOW + 86_400n,
      cards,
    }),
  );
const withTheDevice = list(4n, [deviceCardHash(card)]);
const withoutIt = list(5n, [rnd(32)]); // the newer list: the device was removed
const credential = (l: Uint8Array): ChatCredential => ({
  account,
  deviceId,
  card,
  list: l,
  leafSignatureKey: device.publicKey,
});
const facts: ChatFacts = {
  accountKey: accountKey.publicKey,
  cardsNotBefore: 0n,
  highestListSeq: null,
  now: NOW,
  allowCompat: false,
};

describe("a removed device and the newest list", () => {
  // The caller is to keep "the highest list number ever seen". It only learns a number from a verdict that passed, so the
  // list that REMOVES a device teaches it nothing, and the older list that still names the device is accepted afterwards.
  it.fails("a refusal still reports the number of a list whose signature verified", () => {
    const v = checkChatCredential(credential(withoutIt), facts);
    expect(v.ok).toBe(false);
    expect((v as { listSeq?: bigint }).listSeq).toBe(5n);
  });
  it("without that number an older list lets the removed device back in", () => {
    expect(checkChatCredential(credential(withoutIt), facts).ok).toBe(false);
    expect(checkChatCredential(credential(withTheDevice), facts).ok).toBe(true);
    expect(
      checkChatCredential(credential(withTheDevice), { ...facts, highestListSeq: 5n }).ok,
    ).toBe(false);
  });
  it("two different lists with the same number are both taken", () => {
    const twin = list(4n, [rnd(32), deviceCardHash(card)].sort(Buffer.compare));
    for (const l of [withTheDevice, twin])
      expect(checkChatCredential(credential(l), { ...facts, highestListSeq: 4n }).ok).toBe(true);
  });
  it("the watermark cuts a card issued before it, and not one issued at it (as for documents)", () => {
    expect(
      checkChatCredential(credential(withTheDevice), { ...facts, cardsNotBefore: NOW - 100n }).ok,
    ).toBe(true);
    expect(
      checkChatCredential(credential(withTheDevice), { ...facts, cardsNotBefore: NOW - 99n }).ok,
    ).toBe(false);
  });
});

describe("the message frame is one encoding of one message", () => {
  const padded = (frame: Uint8Array) => {
    const framed = new W().bytes(frame).done();
    const out = new Uint8Array(padme(framed.length));
    out.set(framed);
    return out;
  };
  const frame = (tag: string, text: Uint8Array) =>
    padded(new W().str(tag).u8(1).u8(1).u64(NOW).bytes(text).done());

  // TextDecoder drops a leading byte-order mark unless told not to.
  it.fails("a text that starts with a byte-order mark comes back as it was sent", () => {
    const m = decodeChatMessage(encodeChatMessage({ kind: "text", sentAt: NOW, text: "﻿hi" }));
    expect(m.kind === "text" && m.text).toBe("﻿hi");
  });
  it.fails("a frame holding only a byte-order mark is not an empty message that got through", () => {
    const bytes = frame(domain("TAG_CHAT_FRAME"), new Uint8Array([0xef, 0xbb, 0xbf]));
    const m = decodeChatMessage(bytes);
    expect(m.kind === "text" && m.text.length).toBeGreaterThan(0);
  });
  it.fails("a tag with a byte-order mark before it is not the tag", () => {
    const bytes = frame(`﻿${domain("TAG_CHAT_FRAME")}`, new TextEncoder().encode("hi"));
    expect(() => decodeChatMessage(bytes)).toThrow();
  });
  it("short messages of different lengths have different sizes (Padmé is nearly exact when small)", () => {
    const size = (n: number) =>
      encodeChatMessage({ kind: "text", sentAt: NOW, text: "a".repeat(n) }).length;
    expect(new Set([2, 12, 22, 32, 42].map(size)).size).toBe(5);
  });
});

describe("the relay request", () => {
  const request: ChatRequest = {
    op: "welcomeFetch",
    chainId: 9800n,
    relay: "https://relay.example",
    deviceId,
    ts: NOW,
    nonce: rnd(16),
    body: rnd(32),
  };
  const verify = (r: ChatRequest, sig: Uint8Array, now = NOW) =>
    verifyChatRequest({ sigAlg: 2, publicKey: device.publicKey, signature: sig, request: r, now });

  it("signed for an origin written with its default port, it is refused by the relay's normalised origin", async () => {
    const dialled = { ...request, relay: "https://relay.example:443" };
    expect(() => chatRequestMessage(dialled)).not.toThrow();
    expect(await verify(request, signChatRequest(device.secretKey, dialled))).toBe(false);
  });
  it("begins with a zero byte, which as an MLS length is an empty label: MLS labels begin 'MLS 1.0 '", () => {
    expect([...chatRequestMessage(request).subarray(0, 4)]).toEqual([
      0,
      0,
      0,
      domain("CHAT_REQUEST").length,
    ]);
  });
  it("does not name the account: the same bytes are what any card holding this device id and key would sign", () => {
    const text = Buffer.from(chatRequestMessage(request)).toString("latin1");
    expect(text.includes(account)).toBe(false);
  });
});

describe("48 hours and wrong clocks", () => {
  it("a sender clock two days behind makes a message gone the moment it arrives", () => {
    const sent = NOW - 172_800n;
    expect(chatExpired(sent, NOW, NOW)).toBe(true);
  });
  it("exactly five minutes ahead is believed; one second more is shown and expired from receipt", () => {
    expect(chatShownAt(NOW + 300n, NOW)).toBe(NOW + 300n);
    expect(chatShownAt(NOW + 301n, NOW)).toBe(NOW);
    for (const ahead of [300n, 301n]) expect(chatExpiresAt(NOW + ahead, NOW)).toBe(NOW + 172_800n);
  });
});
