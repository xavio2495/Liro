import { describe, expect, it } from "vitest";
import { chainReaderV2 } from "../src/bridge/chain-v2.js";
import { SignerError } from "../src/config.js";

const ROOM = new Uint8Array(32).fill(1);
const DOC = new Uint8Array(32).fill(2);
const ACC = new Uint8Array(20).fill(3);
const ZERO_DOC = {
  manifestHash: "00".repeat(32),
  epoch: 0n,
  formatVersion: 0,
  status: 0,
  anchoredAt: 0n,
  anchoredBlock: 0n,
  registeredAt: 0n,
  registeredBlock: 0n,
};

function make(over: Record<string, unknown> = {}) {
  const calls: string[] = [];
  const rooms = {
    getRoom: async (r: string) => {
      calls.push(`room:${r.slice(0, 4)}`);
      return r === "01".repeat(32)
        ? { admin: "0xaa", delay: 0n, flags: 33, migratedTo: null, migratedRoomId: null }
        : null;
    },
    getDocument: async (_r: string, d: string) =>
      d === "02".repeat(32)
        ? {
            manifestHash: "ab".repeat(32),
            epoch: 2n,
            formatVersion: 2,
            status: 17,
            anchoredAt: 10n,
            anchoredBlock: 20n,
            registeredAt: 5n,
            registeredBlock: 6n,
          }
        : ZERO_DOC,
    anchorAt: async (_r: string, _d: string, e: number | bigint) =>
      Number(e) === 1
        ? { manifestHash: "cd".repeat(32), anchoredAt: 7n, anchoredBlock: 8n, status: 1 }
        : null,
    roleIntervalOf: async (_r: string, a: string) => {
      calls.push(`role:${a}`);
      return a === `0x${"03".repeat(20)}`
        ? { mask: 1, grantedAt: 100n, revokedAt: 0n, compromisedSince: 0n, regranted: false }
        : { mask: 0, grantedAt: 0n, revokedAt: 0n, compromisedSince: 0n, regranted: false };
    },
    ...over,
  };
  const keyStatus = { cardsNotBefore: async (a: string) => (calls.push(`wm:${a}`), 77n) };
  const reader = chainReaderV2({
    rooms: rooms as never,
    keyStatus: keyStatus as never,
    net: { rest: "http://rest.invalid" },
    fetchKem: (async () => ({ registered: false })) as never,
    fetchJson: (async () => ({ status: 404, json: undefined, text: "" })) as never,
  });
  return { reader, calls, rooms };
}

describe("ChainReaderV2 composed from the view readers", () => {
  it("maps rooms, documents and anchors to bytes and returns null for what is not there", async () => {
    const { reader } = make();
    expect(await reader.room(ROOM)).toEqual({ flags: 33 });
    expect(await reader.room(new Uint8Array(32).fill(9))).toBeNull();
    const d = await reader.getDocument(ROOM, DOC);
    expect(d).toMatchObject({
      epoch: 2n,
      formatVersion: 2,
      status: 17,
      anchoredAt: 10n,
      registeredBlock: 6n,
    });
    expect(Buffer.from(d?.manifestHash as Uint8Array).toString("hex")).toBe("ab".repeat(32));
    expect(await reader.getDocument(ROOM, new Uint8Array(32).fill(8))).toBeNull(); // unknown: status 0
    const a = await reader.anchorAt?.(ROOM, DOC, 1n);
    expect(a).toMatchObject({ anchoredAt: 7n, anchoredBlock: 8n, status: 1 });
    expect(await reader.anchorAt?.(ROOM, DOC, 5n)).toBeNull();
  });

  it("the uploader interval and the watermark are asked for the account's 0x address; an account with no role has no interval", async () => {
    const { reader, calls } = make();
    expect(await reader.uploaderInterval?.(ROOM, ACC)).toEqual({
      grantedAt: 100n,
      revokedAt: 0n,
      compromisedSince: 0n,
      regranted: false,
    });
    expect(await reader.uploaderInterval?.(ROOM, new Uint8Array(20).fill(4))).toBeNull();
    expect(await reader.cardsNotBefore?.(ACC)).toBe(77n);
    expect(calls).toContain(`role:0x${"03".repeat(20)}`);
    expect(calls).toContain(`wm:0x${"03".repeat(20)}`);
  });

  it("without a key-status reader the watermark is 'not read' (null), never zero", async () => {
    const reader = chainReaderV2({ rooms: make().rooms as never, net: { rest: "http://x" } });
    expect(await reader.cardsNotBefore?.(ACC)).toBeNull();
  });

  it("a node that fails is an error, not an empty answer", async () => {
    const { reader } = make({
      getRoom: async () => {
        throw new SignerError("NETWORK_UNAVAILABLE", "down");
      },
    });
    await expect(reader.room(ROOM)).rejects.toMatchObject({ code: "NETWORK_UNAVAILABLE" });
  });
});

describe("kemKeyOf and rotationConfirmed (REST)", () => {
  const build = (kem: unknown, json: { status: number; json?: unknown }) =>
    chainReaderV2({
      rooms: make().rooms as never,
      net: { rest: "http://rest.invalid" },
      fetchKem: (async (o: { address: string }) =>
        typeof kem === "function" ? (kem as (o: unknown) => unknown)(o) : kem) as never,
      fetchJson: (async () => ({ status: json.status, json: json.json, text: "" })) as never,
    });

  it("returns the registered key with its height, null when unregistered, and refuses a missing height", async () => {
    const seen: string[] = [];
    const ok = build(
      (o: { address: string }) => (
        seen.push(o.address),
        { registered: true, publicKey: new Uint8Array(1568).fill(5), registeredHeight: 123n }
      ),
      { status: 404 },
    );
    expect(await ok.kemKeyOf?.(ACC)).toMatchObject({ registeredHeight: 123n });
    expect(seen[0]).toBe(`0x${"03".repeat(20)}`);
    expect(await build({ registered: false }, { status: 404 }).kemKeyOf?.(ACC)).toBeNull();
    await expect(
      build({ registered: true, publicKey: new Uint8Array(1568) }, { status: 404 }).kemKeyOf?.(ACC),
    ).rejects.toMatchObject({ code: "NETWORK_UNAVAILABLE" });
  });

  const cert = {
    account: `qor1${"q".repeat(38)}`,
    rotationTxHash: new Uint8Array(32).fill(0xab),
    rotationHeight: 42n,
  };
  const tx = (over: Record<string, unknown> = {}, msg: Record<string, unknown> = {}) => ({
    status: 200,
    json: {
      tx_response: { code: 0, height: "42", txhash: "AB".repeat(32), ...over },
      tx: {
        body: {
          messages: [
            { "@type": "/qorechain.pqc.v1.MsgRotatePQCKey", sender: cert.account, ...msg },
          ],
        },
      },
    },
  });

  it("confirms only a successful rotation transaction by that account at the claimed height", async () => {
    expect(await build({}, tx()).rotationConfirmed?.(cert)).toBe("confirmed");
    expect(await build({}, tx({ height: "43" })).rotationConfirmed?.(cert)).toBe("not-confirmed"); // another height
    expect(await build({}, tx({ code: 5 })).rotationConfirmed?.(cert)).toBe("not-confirmed"); // failed in execution
    expect(await build({}, tx({ txhash: "CD".repeat(32) })).rotationConfirmed?.(cert)).toBe(
      "not-confirmed",
    ); // another transaction
    expect(
      await build({}, tx({}, { sender: `qor1${"z".repeat(38)}` })).rotationConfirmed?.(cert),
    ).toBe("not-confirmed"); // someone else's
    expect(
      await build({}, tx({}, { "@type": "/cosmos.bank.v1beta1.MsgSend" })).rotationConfirmed?.(
        cert,
      ),
    ).toBe("not-confirmed"); // not a rotation
    // the node does not have it (too old, pruned, or never there): it cannot say either way
    expect(await build({}, { status: 404 }).rotationConfirmed?.(cert)).toBe("unverifiable");
    await expect(build({}, { status: 503 }).rotationConfirmed?.(cert)).rejects.toMatchObject({
      code: "NETWORK_UNAVAILABLE",
    });
  });
});
