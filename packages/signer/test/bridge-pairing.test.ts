import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { sealKeysFromSeed } from "@qorechain/qoreseal";
import { describe, expect, it } from "vitest";
import { b64u, unb64u } from "../src/bridge/crypto.js";
import { pageBegin, pageFinish } from "../src/bridge/page-client.js";
import { PAIRING_TTL_MS, Pairings, type PairingUi } from "../src/bridge/pairing.js";
import { normaliseCode } from "../src/bridge/transcript.js";
import { SignerError } from "../src/config.js";

const ORIGIN = "https://app.example";
const ADDRESS = `qor1${"q".repeat(38)}`;
const CODE = "abandon ability able about above absent absorb abstract";

class Terminal implements PairingUi {
  shown: Array<{ code: string; origin: string; bridgeId: string }> = [];
  notes: string[] = [];
  asked: string[] = [];
  constructor(
    public showAnswer = true,
    public acceptAnswer = true,
  ) {}
  async confirmShowCode(origin: string) {
    this.asked.push(`show:${origin}`);
    return this.showAnswer;
  }
  showCode(i: { code: string; origin: string; bridgeId: string }) {
    this.shown.push(i);
  }
  async confirmAccept(origin: string) {
    this.asked.push(`accept:${origin}`);
    return this.acceptAnswer;
  }
  note(m: string) {
    this.notes.push(m);
  }
}

const code = async (p: Promise<unknown> | (() => unknown)): Promise<string | undefined> => {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

function setup(ui = new Terminal(), fixed = false) {
  let t = 1_000_000;
  const clock = { now: () => t, advance: (ms: number) => (t += ms) };
  const p = new Pairings({
    bridgeId: "bridge-1",
    network: "diana",
    address: () => ADDRESS,
    ui,
    now: clock.now,
    ...(fixed
      ? {
          fixed: {
            nb: new Uint8Array(32).fill(2),
            kemSeed: new Uint8Array(32).fill(3),
            code: CODE,
            pairingId: "pairing-fixed",
            sessionId: "session-fixed",
          },
        }
      : {}),
  });
  return { p, ui, clock };
}

/** the page's half, run against the bridge in-process */
async function runPairing(s: ReturnType<typeof setup>, typed?: string) {
  const start = pageBegin();
  const sr = await s.p.start(ORIGIN, start.np);
  const reply = {
    pairingId: sr.pairingId,
    Nb: b64u(sr.nb),
    pk: b64u(sr.pk),
    bridgeId: sr.bridgeId,
  };
  const page = pageFinish(
    ORIGIN,
    start,
    reply,
    typed ?? (s.ui.shown[s.ui.shown.length - 1]?.code as string),
  );
  return { start, sr, reply, page };
}

describe("pairing: the happy path", () => {
  it("asks first, prints the code only after yes, and both ends derive the same session key", async () => {
    const s = setup();
    const { page, start } = await runPairing(s);
    expect(s.ui.asked[0]).toBe(`show:${ORIGIN}`);
    expect(s.ui.shown).toHaveLength(1);
    expect(s.ui.shown[0]?.code.split(" ")).toHaveLength(8);
    const fin = await s.p.finish(ORIGIN, {
      pairingId: page.body.pairingId,
      ct: unb64u(page.body.ct),
      proofP: unb64u(page.body.proofP),
    });
    const verified = page.verify({
      sessionId: fin.reply.sessionId,
      expiresAt: fin.reply.expiresAt.toString(),
      network: fin.reply.network,
      address: fin.reply.address,
      bridgeId: fin.reply.bridgeId,
      proofB: b64u(fin.proofB),
    });
    expect(Buffer.from(verified.sessionKey).equals(Buffer.from(fin.sessionKey))).toBe(true);
    expect(s.ui.asked).toEqual([`show:${ORIGIN}`, `accept:${ORIGIN}`]);
    expect(start.np.length).toBe(32);
  });

  it("a refusal at the first prompt generates and prints nothing and leaves nothing pending", async () => {
    const s = setup(new Terminal(false));
    expect(await code(s.p.start(ORIGIN, new Uint8Array(32)))).toBe("CONFIRM_REFUSED");
    expect(s.ui.shown).toHaveLength(0);
    expect(s.p.isPending).toBe(false);
  });

  it("refusing at the accept prompt closes the pairing and gives no key", async () => {
    const s = setup(new Terminal(true, false));
    const { page } = await runPairing(s);
    expect(
      await code(
        s.p.finish(ORIGIN, {
          pairingId: page.body.pairingId,
          ct: unb64u(page.body.ct),
          proofP: unb64u(page.body.proofP),
        }),
      ),
    ).toBe("CONFIRM_REFUSED");
    expect(s.p.isPending).toBe(false);
  });
});

describe("pairing: limits (adversarial 7, 16)", () => {
  it("a second start while one is pending is refused and cannot replace it", async () => {
    const s = setup();
    await runPairing(s);
    expect(await code(s.p.start(ORIGIN, new Uint8Array(32)))).toBe("PAIRING_PENDING");
    expect(s.ui.shown).toHaveLength(1);
  });

  it("starts are rate limited: one per 10 seconds, three per minute", async () => {
    const s = setup(new Terminal(false)); // refused starts still count as requests
    await code(s.p.start(ORIGIN, new Uint8Array(32)));
    expect(await code(s.p.start(ORIGIN, new Uint8Array(32)))).toBe("RATE_LIMITED");
    s.clock.advance(10_001);
    await code(s.p.start(ORIGIN, new Uint8Array(32)));
    s.clock.advance(10_001);
    await code(s.p.start(ORIGIN, new Uint8Array(32)));
    s.clock.advance(10_001);
    expect(await code(s.p.start(ORIGIN, new Uint8Array(32)))).toBe("RATE_LIMITED");
    s.clock.advance(60_000);
    expect(await code(s.p.start(ORIGIN, new Uint8Array(32)))).toBe("CONFIRM_REFUSED");
  });

  it("five wrong proofs close the pairing; the sixth, even with the right code, is refused", async () => {
    const s = setup();
    const { start, reply, page } = await runPairing(s);
    const wrong = pageFinish(
      ORIGIN,
      start,
      reply,
      "ability able about above absent absorb abstract access",
    );
    for (let i = 0; i < 5; i++) {
      expect(
        await code(
          s.p.finish(ORIGIN, {
            pairingId: wrong.body.pairingId,
            ct: unb64u(wrong.body.ct),
            proofP: unb64u(wrong.body.proofP),
          }),
        ),
      ).toBe("PAIRING_FAILED");
    }
    expect(s.ui.notes.join(" ")).toMatch(/5 wrong attempts/);
    expect(
      await code(
        s.p.finish(ORIGIN, {
          pairingId: page.body.pairingId,
          ct: unb64u(page.body.ct),
          proofP: unb64u(page.body.proofP),
        }),
      ),
    ).toBe("PAIRING_FAILED");
    expect(s.p.isPending).toBe(false);
  });

  it("the pairing expires after two minutes, and a code cannot be used twice", async () => {
    const s = setup();
    const a = await runPairing(s);
    s.clock.advance(PAIRING_TTL_MS + 1);
    expect(
      await code(
        s.p.finish(ORIGIN, {
          pairingId: a.page.body.pairingId,
          ct: unb64u(a.page.body.ct),
          proofP: unb64u(a.page.body.proofP),
        }),
      ),
    ).toBe("PAIRING_FAILED");
    s.clock.advance(11_000);
    const b = await runPairing(s);
    const body = {
      pairingId: b.page.body.pairingId,
      ct: unb64u(b.page.body.ct),
      proofP: unb64u(b.page.body.proofP),
    };
    await s.p.finish(ORIGIN, body);
    expect(await code(s.p.finish(ORIGIN, body))).toBe("PAIRING_FAILED"); // a replayed finish
  });

  it("an unknown pairing id does not burn the real pairing's attempts; another origin does count", async () => {
    const s = setup();
    const { page, start, reply } = await runPairing(s);
    for (let i = 0; i < 20; i++) {
      await code(
        s.p.finish(ORIGIN, {
          pairingId: `nope-${i}`,
          ct: new Uint8Array(1568),
          proofP: new Uint8Array(32),
        }),
      );
    }
    expect(s.p.isPending).toBe(true);
    const other = "https://other.example";
    const p2 = pageFinish(other, start, reply, s.ui.shown[0]?.code as string);
    for (let i = 0; i < 5; i++) {
      await code(
        s.p.finish(other, {
          pairingId: p2.body.pairingId,
          ct: unb64u(p2.body.ct),
          proofP: unb64u(p2.body.proofP),
        }),
      );
    }
    expect(s.p.isPending).toBe(false);
    expect(page.body.pairingId).toBe(p2.body.pairingId);
  });
});

describe("pairing: the page never trusts an impostor (adversarial 14, 15)", () => {
  async function accepted() {
    const s = setup();
    const r = await runPairing(s);
    const fin = await s.p.finish(ORIGIN, {
      pairingId: r.page.body.pairingId,
      ct: unb64u(r.page.body.ct),
      proofP: unb64u(r.page.body.proofP),
    });
    const wire = {
      sessionId: fin.reply.sessionId,
      expiresAt: fin.reply.expiresAt.toString(),
      network: fin.reply.network,
      address: fin.reply.address,
      bridgeId: fin.reply.bridgeId,
      proofB: b64u(fin.proofB),
    };
    return { ...r, fin, wire };
  }

  it("an impostor that answers every route plausibly but never knew the code is refused", async () => {
    const s = setup();
    const r = await runPairing(s);
    const bogus = {
      sessionId: "x",
      expiresAt: "9999999999",
      network: "diana",
      address: ADDRESS,
      bridgeId: "bridge-1",
      proofB: b64u(new Uint8Array(32).fill(9)),
    };
    expect(() => r.page.verify(bogus)).toThrow(/not your bridge/);
  });

  it("an impostor with the real pk and Nb but a GUESSED code cannot produce proofB", async () => {
    const real = setup();
    const r = await runPairing(real);
    // the impostor plays the bridge with its own state and its own (different) code
    const fake = setup(new Terminal(), false);
    const start2 = pageBegin(r.start.np);
    const sr2 = await fake.p.start(ORIGIN, start2.np);
    const reply2 = {
      pairingId: sr2.pairingId,
      Nb: b64u(sr2.nb),
      pk: b64u(sr2.pk),
      bridgeId: "bridge-1",
    };
    const page2 = pageFinish(ORIGIN, start2, reply2, real.ui.shown[0]?.code as string); // typed the REAL code
    await expect(
      fake.p.finish(ORIGIN, {
        pairingId: page2.body.pairingId,
        ct: unb64u(page2.body.ct),
        proofP: unb64u(page2.body.proofP),
      }),
    ).rejects.toMatchObject({ code: "PAIRING_FAILED" });
  });

  it("changing any field of the reply, or one bit of proofB, makes the page refuse", async () => {
    const a = await accepted();
    expect(() => a.page.verify(a.wire)).not.toThrow();
    const tweaks: Array<Partial<typeof a.wire>> = [
      { sessionId: `${a.wire.sessionId}x` },
      { expiresAt: (BigInt(a.wire.expiresAt) + 1n).toString() },
      { network: "vladi" },
      { address: `qor1${"z".repeat(38)}` },
      { bridgeId: "bridge-2" },
    ];
    for (const t of tweaks)
      expect(() => a.page.verify({ ...a.wire, ...t })).toThrow(/not your bridge/);
    const pb = unb64u(a.wire.proofB);
    pb[0] = (pb[0] as number) ^ 1;
    expect(() => a.page.verify({ ...a.wire, proofB: b64u(pb) })).toThrow(/not your bridge/);
  });

  it("a relay that flips one bit of ct, Nb, pk or proofP breaks the pairing; none of it benefits the relay", async () => {
    const flip = (b: Uint8Array, i = 5) => {
      const c = Uint8Array.from(b);
      c[i] = (c[i] as number) ^ 1;
      return c;
    };
    for (const field of ["Nb", "pk", "ct", "proofP"] as const) {
      const s = setup();
      const start = pageBegin();
      const sr = await s.p.start(ORIGIN, start.np);
      const reply = {
        pairingId: sr.pairingId,
        Nb: b64u(sr.nb),
        pk: b64u(sr.pk),
        bridgeId: sr.bridgeId,
      };
      const seen = { ...reply };
      if (field === "Nb") seen.Nb = b64u(flip(sr.nb));
      if (field === "pk") seen.pk = b64u(flip(sr.pk));
      let page: ReturnType<typeof pageFinish>;
      try {
        page = pageFinish(ORIGIN, start, seen, s.ui.shown[0]?.code as string);
      } catch {
        continue; // the page refused a key it could not use: also a failure of the relay
      }
      const body = {
        pairingId: page.body.pairingId,
        ct: unb64u(page.body.ct),
        proofP: unb64u(page.body.proofP),
      };
      if (field === "ct") body.ct = flip(body.ct);
      if (field === "proofP") body.proofP = flip(body.proofP);
      expect(await code(s.p.finish(ORIGIN, body)), field).toBe("PAIRING_FAILED");
    }
  });
});

describe("the pairing code", () => {
  it("normalises like the page does and refuses anything that is not eight listed words", () => {
    expect(normaliseCode(`  ${CODE.toUpperCase()}\n`)).toBe(CODE);
    expect(normaliseCode(CODE.replace(/ /g, "   "))).toBe(CODE);
    for (const bad of [
      CODE.split(" ").slice(0, 7).join(" "),
      `${CODE} able`,
      CODE.replace("abandon", "abandxn"),
      CODE.replace("abandon", "ａｂａｎｄｏｎ".normalize("NFKC") + "z"),
      "",
    ]) {
      expect(() => normaliseCode(bad), bad).toThrow(SignerError);
    }
    // a fullwidth lookalike NFKD-normalises to the ASCII word: accepted by design (NFKD), identical key
    expect(normaliseCode("ａｂａｎｄｏｎ ability able about above absent absorb abstract")).toBe(
      CODE,
    );
  });
});

describe("known-answer vectors for the page mirror", () => {
  const path = fileURLToPath(new URL("./vectors/bridge-pairing.json", import.meta.url));
  it("fixed inputs give fixed bytes (written once with UPDATE_VECTORS=1, then compared)", async () => {
    const s = setup(new Terminal(), true);
    const np = new Uint8Array(32).fill(1);
    const start = pageBegin(np);
    const sr = await s.p.start(ORIGIN, np);
    const reply = {
      pairingId: sr.pairingId,
      Nb: b64u(sr.nb),
      pk: b64u(sr.pk),
      bridgeId: sr.bridgeId,
    };
    const page = pageFinish(ORIGIN, start, reply, CODE, new Uint8Array(32).fill(4));
    const fin = await s.p.finish(ORIGIN, {
      pairingId: page.body.pairingId,
      ct: unb64u(page.body.ct),
      proofP: unb64u(page.body.proofP),
    });
    const vector = {
      note: "SPEC-BRIDGE 4.1. Inputs: Np = 32 x 0x01, Nb = 32 x 0x02, ML-KEM seed = sealKeysFromSeed(32 x 0x03), encaps m = 32 x 0x04, code, origin. Byte fields are base64url.",
      origin: ORIGIN,
      code: CODE,
      network: "diana",
      address: ADDRESS,
      bridgeId: "bridge-1",
      sessionId: "session-fixed",
      sessionTtlSeconds: 43_200,
      kemSeed: b64u(new Uint8Array(32).fill(3)),
      Np: b64u(np),
      Nb: b64u(sr.nb),
      pkSha256: "",
      pairingId: sr.pairingId,
      ct: page.body.ct,
      proofP: page.body.proofP,
      sessionKey: b64u(fin.sessionKey),
      proofB: b64u(fin.proofB),
      // expiresAt depends on the clock: the vector fixes it
      expiresAt: fin.reply.expiresAt.toString(),
    };
    const { createHash } = await import("node:crypto");
    vector.pkSha256 = createHash("sha256").update(sr.pk).digest("hex");
    expect(sealKeysFromSeed(new Uint8Array(32).fill(3)).mlkemPublicKey).toEqual(sr.pk);
    if (process.env.UPDATE_VECTORS === "1" || !existsSync(path)) {
      if (process.env.CI) throw new Error("the vector file is missing");
      writeFileSync(path, `${JSON.stringify(vector, null, 2)}\n`);
    }
    expect(vector).toEqual(JSON.parse(readFileSync(path, "utf8")));
  });
});
