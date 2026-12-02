import { mldsa87 } from "@qorechain/pqc";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { domain } from "../src/domains.js";
import {
  CHAT_RETENTION_SECONDS,
  type ChatCredential,
  type ChatFacts,
  type ChatRequest,
  chatExpired,
  chatExpiresAt,
  chatGroupId,
  chatInboxId,
  chatMailboxId,
  chatMailboxSecret,
  chatRelayExpired,
  chatRequestMessage,
  chatSafetyNumber,
  chatShownAt,
  checkChatCredential,
  decodeChatMessage,
  encodeChatMessage,
  MIN_CHAT_PADDED_BYTES,
  noteChatList,
  signChatRequest,
  verifyChatRequest,
} from "../src/v2/chat/index.js";
import {
  CAPS,
  decodeDeviceList,
  deviceCardHash,
  encodeDeviceCard,
  encodeDeviceList,
  signDeviceCard,
  signDeviceList,
} from "../src/v2/keys/device.js";
import { decodeInclusion, encodeInclusion } from "../src/v2/keys/receipt.js";
import { padme } from "../src/v2/padding.js";
import { rnd } from "./support/v2-fixtures.js";

const NOW = 1_800_000_000n;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

describe("chat names", () => {
  const room = {
    chainId: "qorechain-diana",
    evmChainId: 9800,
    contract: rnd(20),
    roomId: rnd(32),
  };
  it("the group id changes with every public fact, and a document chat differs from the room chat", () => {
    const a = hex(chatGroupId(room));
    expect(hex(chatGroupId({ ...room }))).toBe(a);
    for (const other of [
      { ...room, chainId: "qorechain-vladi" },
      { ...room, evmChainId: 9801 },
      { ...room, contract: rnd(20) },
      { ...room, roomId: rnd(32) },
      { ...room, docId: rnd(32) },
    ])
      expect(hex(chatGroupId(other))).not.toBe(a);
  });
  it("a mailbox secret is per epoch, and the relay's id is its hash", () => {
    const ex = rnd(32);
    const s0 = chatMailboxSecret(ex, 0n);
    expect(hex(chatMailboxSecret(ex, 0n))).toBe(hex(s0));
    expect(hex(chatMailboxSecret(ex, 1n))).not.toBe(hex(s0));
    expect(hex(chatMailboxId(s0))).not.toBe(hex(s0));
    expect(chatInboxId(rnd(2592))).toHaveLength(32);
    expect(() => chatMailboxSecret(rnd(31), 0n)).toThrow();
  });
});

describe("the message frame", () => {
  const text = { kind: "text" as const, sentAt: NOW, text: "hello 👋" };
  const doc = {
    kind: "doc-ref" as const,
    sentAt: NOW,
    ref: { contract: rnd(20), roomId: rnd(32), docId: rnd(32), epoch: 3n, manifestHash: rnd(32) },
  };
  it("round trips, padded to a Padmé size", () => {
    for (const m of [text, doc]) {
      const p = encodeChatMessage(m);
      expect(padme(p.length)).toBe(p.length);
      expect(decodeChatMessage(p)).toEqual(m);
    }
    // every short message is the same size; longer ones of nearby lengths look alike
    for (const n of [1, 40, 500, 900])
      expect(encodeChatMessage({ ...text, text: "a".repeat(n) }).length).toBe(
        MIN_CHAT_PADDED_BYTES,
      );
    expect(encodeChatMessage({ ...text, text: "a".repeat(2000) }).length).toBe(
      encodeChatMessage({ ...text, text: "a".repeat(2001) }).length,
    );
  });
  it("refuses non-zero padding, a wrong size, trailing bytes, unknown kinds and versions, and bad text", () => {
    const p = encodeChatMessage(text);
    const tampered = Uint8Array.from(p);
    tampered[p.length - 1] = 1;
    expect(() => decodeChatMessage(tampered)).toThrow();
    expect(() => decodeChatMessage(p.slice(0, -1))).toThrow();
    const longer = new Uint8Array(p.length + 64);
    longer.set(p);
    expect(() => decodeChatMessage(longer)).toThrow();
    const frameStart = 4 + 4 + "LIRO-CHAT/1".length;
    const v = Uint8Array.from(p);
    v[frameStart] = 2;
    expect(() => decodeChatMessage(v)).toThrow(/version/);
    const k = Uint8Array.from(p);
    k[frameStart + 1] = 9;
    expect(() => decodeChatMessage(k)).toThrow(/kind/);
    expect(() => encodeChatMessage({ ...text, text: "" })).toThrow();
    expect(() => encodeChatMessage({ ...text, text: "a".repeat(16 * 1024 + 1) })).toThrow();
  });
});

describe("48-hour history", () => {
  const sent = NOW;
  it("a message is there at 47:59:59 and gone at exactly 48:00:00, on a device and on the relay", () => {
    expect(CHAT_RETENTION_SECONDS).toBe(172_800n);
    expect(chatExpired(sent, sent, sent + 172_799n)).toBe(false);
    expect(chatExpired(sent, sent, sent + 172_800n)).toBe(true);
    expect(chatRelayExpired(sent, sent + 172_799n)).toBe(false);
    expect(chatRelayExpired(sent, sent + 172_800n)).toBe(true);
  });
  it("counts from sending, not from receiving, when the receipt is late", () => {
    expect(chatExpiresAt(sent, sent + 100_000n)).toBe(sent + 172_800n);
    // received after it had already expired: gone at once
    expect(chatExpired(sent, sent + 200_000n, sent + 200_000n)).toBe(true);
  });
  it("a sender clock behind or ahead cannot keep a message longer than 48 hours from first receipt", () => {
    const received = NOW;
    expect(chatExpiresAt(received + 250n, received)).toBe(received + 172_800n);
    expect(chatShownAt(received + 250n, received)).toBe(received + 250n);
    // far in the future: shown with the receive time, expires from that
    expect(chatShownAt(received + 1_000_000n, received)).toBe(received);
    expect(chatExpiresAt(received + 1_000_000n, received)).toBe(received + 172_800n);
    expect(chatExpiresAt(received - 3600n, received)).toBe(received - 3600n + 172_800n);
  });
});

describe("the safety number", () => {
  const members = [
    { account: "qor1a", accountKey: mldsa87.keygen().publicKey },
    { account: "qor1b", accountKey: mldsa87.keygen().publicKey },
  ];
  it("is the same in any order, 12 groups of 5 digits, and changes with any key or account", () => {
    const n = chatSafetyNumber(members);
    expect(n).toMatch(/^(\d{5} ){11}\d{5}$/);
    expect(chatSafetyNumber([...members].reverse())).toBe(n);
    expect(
      chatSafetyNumber([members[0]!, { ...members[1]!, accountKey: mldsa87.keygen().publicKey }]),
    ).not.toBe(n);
    expect(chatSafetyNumber([members[0]!, { ...members[1]!, account: "qor1c" }])).not.toBe(n);
  });
  it("refuses one member, a repeated account and a wrong key", () => {
    expect(() => chatSafetyNumber([members[0]!])).toThrow();
    expect(() => chatSafetyNumber([members[0]!, members[0]!])).toThrow();
    expect(() => chatSafetyNumber([members[0]!, { account: "x", accountKey: rnd(32) }])).toThrow();
  });
});

describe("a member's credential", () => {
  const account = addressFromBytes(rnd(20)).bech32;
  const accountKey = mldsa87.keygen();
  const device = mldsa87.keygen();
  const deviceId = rnd(16);
  function make(
    over: {
      caps?: number;
      sigAlg?: 1 | 2;
      issuedAt?: bigint;
      expiresAt?: bigint;
      listSeq?: bigint;
      validUntil?: bigint;
      listed?: boolean;
      signWith?: Uint8Array;
      key?: Uint8Array;
    } = {},
  ): ChatCredential {
    const sigAlg = over.sigAlg ?? 2;
    const key = over.key ?? (sigAlg === 2 ? device.publicKey : rnd(32));
    const card = encodeDeviceCard(
      signDeviceCard(over.signWith ?? accountKey.secretKey, {
        account,
        deviceId,
        sigAlg,
        mlsSigKey: key,
        receiptKey: mldsa87.keygen().publicKey,
        manifestKey: new Uint8Array(0),
        caps: over.caps ?? CAPS.chat | CAPS.receipts,
        issuedAt: over.issuedAt ?? NOW - 100n,
        expiresAt: over.expiresAt ?? NOW + 86_400n,
        seq: 1n,
        displayName: "browser",
      }),
    );
    const list = encodeDeviceList(
      signDeviceList(over.signWith ?? accountKey.secretKey, {
        account,
        seq: over.listSeq ?? 5n,
        issuedAt: NOW - 100n,
        validUntil: over.validUntil ?? NOW + 86_400n,
        cards: [over.listed === false ? rnd(32) : deviceCardHash(card)],
      }),
    );
    return { account, deviceId, card, list, leafSignatureKey: key };
  }
  const facts: ChatFacts = {
    accountKey: accountKey.publicKey,
    cardsNotBefore: 0n,
    seenList: null,
    now: NOW,
    allowCompat: false,
  };
  const reason = (c: ChatCredential, f: Partial<ChatFacts> = {}) => {
    const v = checkChatCredential(c, { ...facts, ...f });
    return v.ok ? "ok" : v.reason;
  };

  it("passes a current ML-DSA-87 chat device on the newest list, and reports the list's number", () => {
    const v = checkChatCredential(make(), facts);
    expect(v.ok && v.suite).toBe("pq");
    expect(v.ok && v.listSeq).toBe(5n);
  });
  it("refuses each way a credential can be wrong", () => {
    expect(reason({ ...make(), card: rnd(40) })).toBe("malformed");
    expect(reason({ ...make(), account: addressFromBytes(rnd(20)).bech32 })).toBe("wrong_account");
    expect(reason({ ...make(), deviceId: rnd(16) })).toBe("wrong_device");
    expect(reason(make(), { accountKey: mldsa87.keygen().publicKey })).toBe("card_signature");
    expect(reason(make({ caps: CAPS.receipts }))).toBe("no_chat_capability");
    expect(reason(make({ expiresAt: NOW - 1n, issuedAt: NOW - 1000n }))).toBe("card_not_current");
    expect(reason(make(), { cardsNotBefore: null })).toBe("watermark_unknown");
    expect(reason(make(), { cardsNotBefore: NOW })).toBe("revoked");
    expect(reason(make(), { seenList: { seq: 6n, hash: rnd(32) } })).toBe("list_stale");
    const same = make();
    expect(reason(same, { seenList: noteChatList(null, checkChatCredential(same, facts)) })).toBe(
      "ok",
    );
    expect(reason(make({ validUntil: NOW - 1n }))).toBe("list_expired");
    expect(reason(make({ listed: false }))).toBe("not_listed");
    expect(reason({ ...make(), leafSignatureKey: mldsa87.keygen().publicKey })).toBe(
      "leaf_key_mismatch",
    );
  });
  it("a refusal by the newest list still raises the number kept, so an older list cannot bring the device back", () => {
    const old = make({ listSeq: 4n });
    const removed = { ...old, list: make({ listSeq: 5n, listed: false }).list };
    let seen = noteChatList(null, checkChatCredential(old, facts));
    expect(seen?.seq).toBe(4n);
    const v = checkChatCredential(removed, { ...facts, seenList: seen });
    expect(v.ok).toBe(false);
    seen = noteChatList(seen, v);
    expect(seen?.seq).toBe(5n);
    expect(reason(old, { seenList: seen })).toBe("list_stale");
    // a refusal for another reason still reports a list whose signature verified; an unsigned or foreign list never does
    expect(checkChatCredential(make({ caps: CAPS.receipts }), facts).listSeq).toBe(5n);
    expect(
      checkChatCredential(make(), { ...facts, accountKey: mldsa87.keygen().publicKey }).listSeq,
    ).toBeUndefined();
    expect(noteChatList(seen, checkChatCredential(make({ listSeq: 3n }), facts))?.seq).toBe(5n);
  });
  it("another list with the number already seen is refused", () => {
    const a = checkChatCredential(make({ listSeq: 7n }), facts);
    const seen = noteChatList(null, a)!;
    // the same number naming other devices is another list
    expect(reason(make({ listSeq: 7n, listed: false }), { seenList: seen })).toBe("list_conflict");
    // a fresh (hedged) signature over the same content is the same list
    const first = make({ listSeq: 7n });
    const kept = noteChatList(null, checkChatCredential(first, facts))!;
    const resigned = {
      ...first,
      list: encodeDeviceList(signDeviceList(accountKey.secretKey, decodeDeviceList(first.list))),
    };
    expect(hex(resigned.list)).not.toBe(hex(first.list));
    expect(reason(resigned, { seenList: kept })).toBe("ok");
  });
  it("accepts a classical (Ed25519) device only in a chat created with the compatibility option, and says so", () => {
    const c = make({ sigAlg: 1 });
    expect(reason(c)).toBe("compat_not_allowed");
    const v = checkChatCredential(c, { ...facts, allowCompat: true });
    expect(v.ok && v.suite).toBe("compat");
  });
});

describe("a device-signed relay request", () => {
  const device = mldsa87.keygen();
  const request: ChatRequest = {
    op: "takePackages",
    chainId: 9800n,
    relay: "https://relay.example",
    deviceId: rnd(16),
    cardHash: rnd(32),
    ts: NOW,
    nonce: rnd(16),
    body: new TextEncoder().encode('{"account":"qor1x"}'),
  };
  const verify = (sig: Uint8Array, r: ChatRequest = request, now = NOW) =>
    verifyChatRequest({ sigAlg: 2, publicKey: device.publicKey, signature: sig, request: r, now });

  it("verifies for ML-DSA-87, and not after any change of field, relay or body", async () => {
    const sig = signChatRequest(device.secretKey, request);
    expect(await verify(sig)).toBe(true);
    for (const other of [
      { ...request, op: "publishPackages" as const },
      { ...request, chainId: 9801n },
      { ...request, relay: "https://other.example" },
      { ...request, deviceId: rnd(16) },
      { ...request, cardHash: rnd(32) },
      { ...request, nonce: rnd(16) },
      { ...request, body: new TextEncoder().encode("{}") },
    ])
      expect(await verify(sig, other)).toBe(false);
  });
  it("is fresh within 300 seconds either way", async () => {
    const sig = signChatRequest(device.secretKey, request);
    expect(await verify(sig, request, NOW + 300n)).toBe(true);
    expect(await verify(sig, request, NOW - 300n)).toBe(true);
    expect(await verify(sig, request, NOW + 301n)).toBe(false);
    expect(await verify(sig, request, NOW - 301n)).toBe(false);
  });
  it("verifies an Ed25519 device key through the platform, and a key of the wrong kind never", async () => {
    const pair = async () => {
      const k = (await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"])) as {
        privateKey: never;
        publicKey: never;
      };
      return { k, pk: new Uint8Array(await crypto.subtle.exportKey("raw", k.publicKey)) };
    };
    const mine = await pair();
    const sig = new Uint8Array(
      await crypto.subtle.sign("Ed25519", mine.k.privateKey, chatRequestMessage(request)),
    );
    const v = (sigAlg: 1 | 2, publicKey: Uint8Array) =>
      verifyChatRequest({ sigAlg, publicKey, signature: sig, request, now: NOW });
    expect(await v(1, mine.pk)).toBe(true);
    expect(await v(2, mine.pk)).toBe(false);
    expect(await v(1, (await pair()).pk)).toBe(false);
  });
  it("cannot be taken for an MLS signature input: it starts with a zero byte, where MLS writes a label of 8 bytes or more", () => {
    const msg = chatRequestMessage(request);
    expect(msg[0]).toBe(0);
    // an MLS SignContent begins with the QUIC-style length of "MLS 1.0 …": never a one-byte zero
    expect("MLS 1.0 ".length).toBeGreaterThanOrEqual(8);
  });
  it("refuses a relay that is not a bare origin", () => {
    for (const relay of ["https://relay.example/", "relay.example", "https://Relay.example", ""])
      expect(() => chatRequestMessage({ ...request, relay })).toThrow();
  });
});

describe("one encoding of a signed record: a byte-order mark is never silently dropped", () => {
  it("a receipt proof with a byte-order mark before its tag is refused", () => {
    const signed = rnd(200);
    const good = encodeInclusion({ signed, index: 0, count: 1, path: [] });
    expect(decodeInclusion(good).count).toBe(1);
    const tag = new TextEncoder().encode(`﻿${domain("TAG_RECEIPT_PROOF")}`);
    const rest = good.slice(4 + domain("TAG_RECEIPT_PROOF").length);
    const bad = new Uint8Array(4 + tag.length + rest.length);
    new DataView(bad.buffer).setUint32(0, tag.length);
    bad.set(tag, 4);
    bad.set(rest, 4 + tag.length);
    expect(() => decodeInclusion(bad)).toThrow();
  });
});
