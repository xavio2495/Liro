// When a key rotation happened, according to the chain and not to the account's own certificate: the block time of the
// transaction the certificate names. The rule is the verifier's (SPEC-ENVELOPE-V2 verifyV2, `rotationConfirmed`): the
// transaction must exist, have succeeded and sit at the height the certificate claims. It must also BE a rotation of that
// account (a MsgRotatePQCKey whose sender is the certificate's account), so a random successful transaction cannot stand in
// for one. What it adds is the block's time, so a receipt, which carries a time and not a block, can be judged against it.
const MAX_BODY_BYTES = 256 * 1024;
/** The type URL the chain's PQC module gives a rotation (read from diana's answer for a real one). */
export const ROTATE_TYPE = "/qorechain.pqc.v1.MsgRotatePQCKey";

export interface RotationRef {
  account: string;
  rotationTxHash: Uint8Array;
  rotationHeight: bigint;
}

/** The chain's confirmed time (Unix seconds) of a rotation, null when the chain does not confirm it. Throws when it cannot be asked. */
export type RotationTime = (cert: RotationRef) => Promise<bigint | null>;

export function restRotationTime(rest: string, f: typeof fetch = fetch): RotationTime {
  const known = new Map<string, bigint>();
  return async (cert) => {
    const hash = Buffer.from(cert.rotationTxHash).toString("hex").toUpperCase();
    const key = `${hash}:${cert.rotationHeight}`;
    const hit = known.get(key);
    if (hit !== undefined) return hit; // a confirmed transaction does not change
    const res = await f(`${rest.replace(/\/$/, "")}/cosmos/tx/v1beta1/txs/${hash}`, {
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    if (res.status >= 500 || res.status === 429) throw new Error("the chain could not be asked");
    if (!res.ok) return null; // no such transaction (the node answers 404 or 400)
    const text = await res.text();
    if (text.length > MAX_BODY_BYTES) throw new Error("the chain's answer is too large");
    let j: {
      tx?: { body?: { messages?: { "@type"?: string; sender?: string }[] } };
      tx_response?: { height?: string; code?: number; timestamp?: string };
    };
    try {
      j = JSON.parse(text);
    } catch {
      throw new Error("the chain's answer is not JSON");
    }
    const t = j.tx_response;
    if (!t || t.code !== 0 || !/^\d{1,18}$/.test(t.height ?? "")) return null;
    if (BigInt(t.height as string) !== cert.rotationHeight) return null;
    const rotates = (j.tx?.body?.messages ?? []).some(
      (m) => m["@type"] === ROTATE_TYPE && m.sender === cert.account,
    );
    if (!rotates) return null;
    const ms = Date.parse(t.timestamp ?? "");
    if (!Number.isFinite(ms) || ms <= 0) return null;
    const when = BigInt(Math.floor(ms / 1000));
    known.set(key, when);
    return when;
  };
}
