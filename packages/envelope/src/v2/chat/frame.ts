// A chat message as it goes inside MLS protection (PLAN-CHAT §3.6): a strict, length-framed record, padded to a Padmé size.
// It carries NO author: the author is only ever the verified credential of the MLS sender. `sentAt` is the sender's clock.
import { domain } from "../../domains.js";
import { equalCt } from "../bytes.js";
import { R, W } from "../codec.js";
import { V2Error } from "../errors.js";
import { padme } from "../padding.js";

export const CHAT_VERSION = 1;
export const CHAT_KIND = { text: 1, docRef: 2 } as const;
export const MAX_CHAT_TEXT_BYTES = 16 * 1024;
export const MAX_CHAT_PADDED_BYTES = 32 * 1024;
/**
 * No message is padded to less than this, so short messages all look the same size to the relay (Padmé alone is nearly exact
 * when small). Provisional until the MLS ciphertext overhead is measured: see the chat plan.
 */
export const MIN_CHAT_PADDED_BYTES = 1024;
const paddedSize = (length: number): number => Math.max(MIN_CHAT_PADDED_BYTES, padme(length));
const bad = (m: string) => new V2Error("MALFORMED", m);
const te = new TextEncoder();
// a byte-order mark is kept by the decoder and then refused: a message has one encoding
const td = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const BOM = "\uFEFF";

export interface ChatDocRef {
  contract: Uint8Array;
  roomId: Uint8Array;
  docId: Uint8Array;
  epoch: bigint;
  manifestHash: Uint8Array;
}
export type ChatMessage =
  | { kind: "text"; sentAt: bigint; text: string }
  | { kind: "doc-ref"; sentAt: bigint; ref: ChatDocRef };

function body(m: ChatMessage): { kind: number; bytes: Uint8Array } {
  if (m.kind === "text") {
    if (m.text.startsWith(BOM)) throw bad("a message does not start with a byte-order mark");
    const bytes = te.encode(m.text);
    if (bytes.length < 1 || bytes.length > MAX_CHAT_TEXT_BYTES)
      throw bad("a message is 1 byte to 16 KiB of text");
    return { kind: CHAT_KIND.text, bytes };
  }
  const r = m.ref;
  return {
    kind: CHAT_KIND.docRef,
    bytes: new W()
      .fixed(r.contract, 20, "contract")
      .fixed(r.roomId, 32, "roomId")
      .fixed(r.docId, 32, "docId")
      .u64(r.epoch)
      .fixed(r.manifestHash, 32, "manifestHash")
      .done(),
  };
}

function frame(m: ChatMessage): Uint8Array {
  const b = body(m);
  return new W()
    .str(domain("TAG_CHAT_FRAME"))
    .u8(CHAT_VERSION)
    .u8(b.kind)
    .u64(m.sentAt)
    .bytes(b.bytes)
    .done();
}

/** `bytes(frame)` then zeros up to the Padmé size of that, and never less than `MIN_CHAT_PADDED_BYTES`. */
export function encodeChatMessage(m: ChatMessage): Uint8Array {
  const framed = new W().bytes(frame(m)).done();
  const size = paddedSize(framed.length);
  if (size > MAX_CHAT_PADDED_BYTES) throw bad("the message is too large");
  const out = new Uint8Array(size);
  out.set(framed);
  return out;
}

function parseChatMessage(padded: Uint8Array): ChatMessage {
  if (padded.length > MAX_CHAT_PADDED_BYTES) throw bad("the message is too large");
  const outer = new R(padded);
  const inner = outer.bytes(MAX_CHAT_PADDED_BYTES);
  const used = 4 + inner.length;
  if (padded.length !== paddedSize(used)) throw bad("the message is not padded to its size");
  for (let i = used; i < padded.length; i++)
    if (padded[i] !== 0) throw bad("the padding is not zero");
  const r = new R(inner);
  if (r.str(32) !== domain("TAG_CHAT_FRAME")) throw bad("not a chat message");
  if (r.u8() !== CHAT_VERSION) throw bad("a chat message of a version this app does not know");
  const kind = r.u8();
  const sentAt = r.u64();
  const raw = r.bytes(MAX_CHAT_TEXT_BYTES);
  r.end();
  if (kind === CHAT_KIND.text) {
    if (raw.length === 0) throw bad("an empty message");
    let text: string;
    try {
      text = td.decode(raw);
    } catch {
      throw bad("the text is not valid UTF-8");
    }
    if (text.startsWith(BOM)) throw bad("a message does not start with a byte-order mark");
    return { kind: "text", sentAt, text };
  }
  if (kind === CHAT_KIND.docRef) {
    const b = new R(raw);
    const ref: ChatDocRef = {
      contract: b.fixed(20),
      roomId: b.fixed(32),
      docId: b.fixed(32),
      epoch: b.u64(),
      manifestHash: b.fixed(32),
    };
    b.end();
    return { kind: "doc-ref", sentAt, ref };
  }
  throw bad("a chat message of a kind this app does not know");
}

/** Strict: the exact padded size, zero padding, a known version and kind, and the one canonical encoding of what it says. */
export function decodeChatMessage(padded: Uint8Array): ChatMessage {
  const m = parseChatMessage(padded);
  if (!equalCt(encodeChatMessage(m), padded))
    throw new V2Error("NON_CANONICAL", "the message is not in its canonical form");
  return m;
}
