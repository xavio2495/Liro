import type { ViemChainReader, ViemKeyStatusReader } from "@liro/chain-reader";
import type { v2 } from "@liro/envelope";
import { fetchKemKey } from "@qorechain/qoreseal/network";
import { type Network, SignerError } from "../config.js";
import { fetchJson, safeFetch } from "../http.js";

/**
 * The chain facts the envelope's verifier asks for (`ChainReaderV2`), composed from the contract view readers of
 * @liro/chain-reader (LiroRooms and LiroKeyStatus: same block on every endpoint, code hash pinned) and the two reads that
 * are REST, not views: an account's KEM key with the height it was registered at, and the transaction of a key rotation.
 * Every read fails closed: a node that does not answer is an error, never "nothing there".
 */
export interface ChainV2Deps {
  rooms: Pick<ViemChainReader, "getRoom" | "getDocument" | "anchorAt" | "roleIntervalOf">;
  keyStatus?: Pick<ViemKeyStatusReader, "cardsNotBefore">;
  net: Pick<Network, "rest">;
  fetchKem?: typeof fetchKemKey;
  fetchJson?: typeof fetchJson;
}

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const bytes = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, "hex"));
const evm = (account20: Uint8Array): string => `0x${hex(account20)}`;

export function chainReaderV2(d: ChainV2Deps): v2.ChainReaderV2 {
  const kem = d.fetchKem ?? fetchKemKey;
  const getJson = d.fetchJson ?? fetchJson;
  return {
    async room(roomId) {
      const r = await d.rooms.getRoom(hex(roomId));
      return r ? { flags: r.flags } : null;
    },
    async getDocument(roomId, docId) {
      const r = await d.rooms.getDocument(hex(roomId), hex(docId));
      if (r.status === 0) return null;
      return {
        manifestHash: bytes(r.manifestHash),
        epoch: r.epoch,
        formatVersion: r.formatVersion,
        status: r.status,
        anchoredAt: r.anchoredAt,
        anchoredBlock: r.anchoredBlock,
        registeredAt: r.registeredAt,
        registeredBlock: r.registeredBlock,
      };
    },
    async anchorAt(roomId, docId, epoch) {
      const r = await d.rooms.anchorAt(hex(roomId), hex(docId), epoch);
      if (!r || r.status === 0) return null;
      return {
        manifestHash: bytes(r.manifestHash),
        anchoredAt: r.anchoredAt,
        anchoredBlock: r.anchoredBlock,
        status: r.status,
      };
    },
    async uploaderInterval(roomId, account20) {
      const r = await d.rooms.roleIntervalOf(hex(roomId), evm(account20));
      // an account that never held any role here has no interval at all
      if (r.mask === 0 && r.grantedAt === 0n && r.revokedAt === 0n && r.compromisedSince === 0n)
        return null;
      return {
        grantedAt: r.grantedAt,
        revokedAt: r.revokedAt,
        compromisedSince: r.compromisedSince,
        regranted: r.regranted,
      };
    },
    async cardsNotBefore(account20) {
      if (!d.keyStatus) return null; // not configured: the verifier says "not checked", not "not raised"
      return d.keyStatus.cardsNotBefore(evm(account20));
    },
    async kemKeyOf(account20) {
      const k = await kem({ rest: d.net.rest, address: evm(account20), fetch: safeFetch });
      if (!k.registered || !k.publicKey) return null;
      if (k.registeredHeight === undefined) {
        throw new SignerError(
          "NETWORK_UNAVAILABLE",
          "the chain did not report the height of the KEM registration",
        );
      }
      return { publicKey: k.publicKey, registeredHeight: k.registeredHeight };
    },
    async rotationConfirmed(cert) {
      // the transaction named in a rotation certificate must exist, have succeeded, sit at the claimed height and be a
      // key rotation sent by the certificate's account. A node that does not have it (not found: pruned or never there)
      // cannot say either way, so that is 'unverifiable', and only a transaction it DOES return that is not this rotation is
      // 'not-confirmed'.
      const hash = hex(cert.rotationTxHash).toUpperCase();
      const r = await getJson(safeFetch, `${d.net.rest}/cosmos/tx/v1beta1/txs/${hash}`);
      if (r.status === 404) return "unverifiable";
      if (r.status !== 200)
        throw new SignerError("NETWORK_UNAVAILABLE", `transaction lookup answered ${r.status}`);
      const res = r.json as
        | {
            tx_response?: { code?: number; height?: string; txhash?: string };
            tx?: { body?: { messages?: Array<Record<string, unknown>> } };
          }
        | undefined;
      const t = res?.tx_response;
      if (!t) return "unverifiable";
      if (t.code !== 0 || t.txhash?.toUpperCase() !== hash) return "not-confirmed";
      if (t.height === undefined || BigInt(t.height) !== cert.rotationHeight)
        return "not-confirmed";
      const msgs = res?.tx?.body?.messages ?? [];
      return msgs.some(
        (m) => String(m["@type"] ?? "").endsWith("MsgRotatePQCKey") && m.sender === cert.account,
      )
        ? "confirmed"
        : "not-confirmed";
    },
  };
}
