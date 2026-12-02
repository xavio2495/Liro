import { PassThrough } from "node:stream";
import { mldsa87 } from "@qorechain/pqc";
import { generateMnemonic } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { b64u } from "../src/bridge/crypto.js";
import type { RouteCtx } from "../src/bridge/routes.js";
import { certifyDevice, signDeviceList } from "../src/bridge/routes-device.js";
import { Terminal } from "../src/bridge/terminal.js";
import { handleFromData, newKeystoreData } from "../src/keystore/handle.js";
import type { KeystoreSession } from "../src/keystore/session.js";

const NOW = new Date("2026-12-02T10:00:00Z");
const dsa = () => mldsa87.keygen(crypto.getRandomValues(new Uint8Array(32))).publicKey;
const account = async () =>
  (
    await handleFromData(
      await newKeystoreData({
        mnemonic: generateMnemonic(256),
        network: "diana",
        sendNetworks: [],
      }),
    )
  ).identity();

/** a keystore session that keeps counters in memory and applies the real rule: strictly above the current one */
function fakeKs(start: Record<string, number> = {}) {
  const counters: Record<string, number> = { cardSeq: 0, deviceListSeq: 0, ...start };
  const ks = {
    async counter(n: string) {
      return counters[n] as number;
    },
    async advanceCounter(n: string, v: number) {
      if (v <= (counters[n] as number))
        throw Object.assign(new Error("must be above"), { code: "INVALID_ARGUMENT" });
      counters[n] = v;
      return v;
    },
    isLocked: () => false,
  } as unknown as KeystoreSession;
  return { ks, counters };
}
async function ctxOf(opts: { answers?: boolean[]; counters?: Record<string, number> } = {}) {
  const id = await account();
  const { ks, counters } = fakeKs(opts.counters);
  const shown: string[][] = [];
  let i = 0;
  const ctx: RouteCtx = {
    path: "/v2/x",
    origin: "https://app.example",
    now: () => NOW,
    ks,
    id,
    ui: {} as never,
    async confirm(op) {
      shown.push(op.lines);
      if (!(opts.answers?.[i++] ?? true))
        throw Object.assign(new Error("refused"), { code: "CONFIRM_REFUSED" });
    },
  };
  return { ctx, counters, shown, id };
}
const chat = (n: number, extra: Record<string, unknown> = {}) => ({
  deviceId: b64u(new Uint8Array(16).fill(n)),
  sigAlg: 2,
  mlsSigKey: b64u(dsa()),
  receiptKey: b64u(dsa()),
  capabilities: ["chat", "receipts"],
  ...extra,
});
const code = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return (e as { code?: string }).code ?? `other:${String(e)}`;
  }
  return "ok";
};

describe("certify-device", () => {
  it("a refusal signs nothing and uses no number; a yes uses exactly the next one", async () => {
    const r = await ctxOf({ answers: [false, true] });
    expect(await code(certifyDevice.run(r.ctx, chat(1)))).toBe("CONFIRM_REFUSED");
    expect(r.counters.cardSeq).toBe(0);
    expect(await code(certifyDevice.run(r.ctx, chat(1)))).toBe("ok");
    expect(r.counters.cardSeq).toBe(1);
  });

  it("two operations prepared at the same time cannot both sign with the same number", async () => {
    const r = await ctxOf();
    const results = await Promise.allSettled([
      certifyDevice.run(r.ctx, chat(1)),
      certifyDevice.run(r.ctx, chat(2)),
    ]);
    expect(results.filter((x) => x.status === "fulfilled")).toHaveLength(1);
    expect(r.counters.cardSeq).toBe(1);
  });

  it("malformed parameters are refused before any prompt", async () => {
    const r = await ctxOf();
    const bad: Array<Record<string, unknown>> = [
      chat(1, { sigAlg: 3 }),
      chat(1, { sigAlg: 1 }), // a 2592-byte key where an Ed25519 key belongs
      chat(1, { capabilities: [] }),
      chat(1, { capabilities: ["chat", "chat"] }),
      chat(1, { capabilities: ["admin"] }),
      chat(1, { capabilities: ["chat", "receipts", "sign-sign", "x"] }),
      chat(1, { deviceId: b64u(new Uint8Array(15)) }),
      chat(1, { expiresAt: 1800000000 }), // a number, not a decimal string
      chat(1, { expiresAt: "1e9" }),
      chat(1, { displayName: "a\u001b[2Jb" }),
      chat(1, { capabilities: ["chat", "sign-manifest"] }), // no manifest key
    ];
    for (const b of bad)
      expect(await code(certifyDevice.run(r.ctx, b)), JSON.stringify(b).slice(0, 80)).not.toBe(
        "ok",
      );
    expect(r.shown).toHaveLength(0);
    expect(r.counters.cardSeq).toBe(0);
  });

  // KNOWN GAP (reported to dev-1): the one thing a manifest-signing certificate gives away is "this key may sign as you",
  // but the terminal shows no fingerprint of that key, so a page can put its own key under a name the user expects and the
  // user cannot compare it with what the device shows.
  it.fails("the prompt for a manifest-signing device shows a fingerprint of the key being certified", async () => {
    const r = await ctxOf();
    await certifyDevice.run(
      r.ctx,
      chat(1, { capabilities: ["chat", "sign-manifest"], manifestKey: b64u(dsa()) }),
    );
    const text = (r.shown[0] ?? []).join("\n");
    const hexRuns = text.match(/[0-9a-f]{8,}/gi) ?? [];
    const deviceIdHex = "01".repeat(16);
    expect(
      hexRuns.filter(
        (h) => !deviceIdHex.includes(h.toLowerCase()) && !h.toLowerCase().startsWith("qor"),
      ),
    ).not.toHaveLength(0);
  });
});

describe("sign-device-list", () => {
  async function listWith(r: Awaited<ReturnType<typeof ctxOf>>, seq: string) {
    // two cards this account really signed, through the same route
    const a = (await certifyDevice.run(r.ctx, chat(1))) as { card: string };
    const b = (await certifyDevice.run(r.ctx, chat(2))) as { card: string };
    r.shown.length = 0;
    return signDeviceList.run(r.ctx, { seq, cards: [a.card, b.card] });
  }

  it("a list number at or below the last is refused before any prompt, and a yes records the number", async () => {
    const r = await ctxOf({ counters: { deviceListSeq: 4 } });
    expect(await code(listWith(r, "4"))).not.toBe("ok");
    expect(r.shown).toHaveLength(0);
    expect(await code(listWith(r, "5"))).toBe("ok");
    expect(r.counters.deviceListSeq).toBe(5);
  });

  // KNOWN GAP (reported to dev-1): the page chooses the list number. One yes to "list number 9007199254740991" uses up the
  // counter for good: no later list can ever be signed for this account. The signer can pick last+1 or refuse a big jump.
  it.fails("a list number that jumps far above the last one is refused", async () => {
    const r = await ctxOf({ counters: { deviceListSeq: 4 } });
    const out = await code(listWith(r, String(Number.MAX_SAFE_INTEGER - 1)));
    expect(out).not.toBe("ok");
    expect(await code(listWith(r, "5"))).toBe("ok"); // and the account can still sign lists
  });

  it("a list that names a card some other account signed is refused before any prompt", async () => {
    const mine = await ctxOf();
    const other = await ctxOf();
    const theirs = (await certifyDevice.run(other.ctx, chat(3))) as { card: string };
    expect(await code(signDeviceList.run(mine.ctx, { seq: "1", cards: [theirs.card] }))).not.toBe(
      "ok",
    );
    expect(mine.shown).toHaveLength(0);
    expect(mine.counters.deviceListSeq).toBe(0);
  });
});

describe("the terminal: back-to-back prompts", () => {
  // KNOWN GAP (reported to dev-1): prompts are queued and the next one opens the instant the previous one ends. A "y" the
  // user typed for a prompt that had just timed out is read as the answer to the NEXT one, which may be another request.
  it.fails("an answer typed right after a new prompt opens does not approve it", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const t = new Terminal({ input, output }, 60);
    const first = t.confirmOperation({
      title: "first",
      origin: "https://app.example",
      lines: ["harmless"],
    });
    const second = t.confirmOperation({
      title: "second",
      origin: "https://app.example",
      lines: ["something else"],
    });
    expect(await first).toBe(false); // nobody answered in time
    input.write("y\n"); // the user's answer for the first prompt arrives just late
    expect(await second).toBe(false);
  });
});
