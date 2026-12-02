// The v2 domain and customisation strings, read from domains.json (the one registry). Code asks for a string by
// name; a test keeps this list, the JSON and every `liro/v2/...` literal in source in step.
import registry from "./domains.json" with { type: "json" };

export const DOMAIN_NAMES = [
  "DOC_ID",
  "SIGNER",
  "AUTHOR",
  "BODY_CTX",
  "CONTEXT",
  "WRAP",
  "MANIFEST",
  "MANIFEST_HASH",
  "MEMBER_KEY",
  "MEMBER",
  "CARD_HASH",
  "CHUNK",
  "CHUNK_NODE",
  "CHUNK_INDEX",
  "ROSTER_LEAF",
  "ROSTER_NODE",
  "ROSTER_KEY",
  "LINK",
  "LINK_COMMIT",
  "FETCH_HASH",
  "DUMMY",
  "BODY",
  "SIDECAR",
  "ROSTER",
  "TAG",
  "LINK_KEK",
  "LINK_NONCE",
  "MEMBER_FETCH",
  "LINK_FETCH",
  "LINK_2F",
  "MANIFEST_SIG",
  "MIGRATION_SIG",
  "HANDOVER_SIG",
  "MIGRATION",
  "HANDOVER",
  "LEAF",
  "KEYSTORE",
  "KEM_KEY_ID",
  "CARD",
  "KEY_ROTATION",
  "ROTATION_CERT",
  "DEVICE_CARD",
  "DEVICE_CARD_HASH",
  "DEVICE_LIST",
  "RECEIPT",
  "BRIDGE_PAIR_KEY",
  "BRIDGE_PAIR_KEY_LINK",
  "BRIDGE_CONFIRM",
  "BRIDGE_PROOF_PAGE",
  "BRIDGE_PROOF_BRIDGE",
  "BRIDGE_SESSION",
  "BRIDGE_REQ",
  "BRIDGE_RESP",
  "BRIDGE_ENC",
  "BRIDGE_HASH",
  "TAG_BUNDLE",
  "TAG_ROSTER",
  "TAG_CARD2",
  "TAG_DEVICE",
  "TAG_DEVLIST",
  "TAG_RECEIPT",
  "TAG_ROTATE",
  "TAG_RECEIPT_PROOF",
  "RECEIPT_LEAF",
  "VOUCHER",
  "TAG_VOUCHER",
  "DIR_EMAIL",
  "TAG_DIR_EMAIL",
  "PAY_INBOX",
  "TAG_PAY_INBOX",
  "CHAT_GROUP",
  "CHAT_MAILBOX",
  "CHAT_REQUEST",
  "TAG_CHAT_REQUEST",
  "CHAT_SAFETY",
  "TAG_CHAT_FRAME",
] as const;

export type DomainName = (typeof DOMAIN_NAMES)[number];
export type DomainUse = "hash" | "kmac" | "signature" | "statement" | "keccak" | "structure";

interface Entry {
  name: string;
  id: string;
  use: DomainUse;
  owner: string;
  purpose: string;
}

const entries = registry.domains as Entry[];
const byName = new Map(entries.map((e) => [e.name, e]));

/** The registered string for `name`. Throws on a name that is not registered (a typo must not silently hash to something). */
export function domain(name: DomainName): string {
  const e = byName.get(name);
  if (!e) throw new Error(`unregistered domain name: ${name}`);
  return e.id;
}

export const DOMAIN_ENTRIES: readonly Readonly<Entry>[] = Object.freeze(
  entries.map((e) => Object.freeze({ ...e })),
);
