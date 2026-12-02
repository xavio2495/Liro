import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { b64u } from "../src/bridge/crypto.js";
import {
  pageBegin,
  pageBeginLink,
  pageFinish,
  pageFinishLink,
  parsePairFragment,
} from "../src/bridge/page-client.js";
import {
  MAX_PAIRING_FAILURES,
  PAIRING_TTL_MS,
  Pairings,
  type PairingUi,
} from "../src/bridge/pairing.js";
import { SignerError } from "../src/config.js";

// One-click pairing (SPEC-BRIDGE §4.4): a 128-bit secret in a link, the same mutual authentication, one prompt.
const ORIGIN = "https://app.example";
const ADDRESS = `qor1${"q".repeat(38)}`;
const WORDS = "abandon ability able about above absent absorb abstract";

class Ui implements PairingUi {
  asked: string[] = [];
  confirmations: Array<string | undefined> = [];
  shown = 0;
  constructor(public accept = true) {}
  async confirmShowCode(o: string) {
    this.asked.push(`show:${o}`);
    return true;
  }
  showCode() {
    this.shown += 1;
  }
  async confirmAccept(o: string, confirmation?: string) {
    this.asked.push(`accept:${o}`);
    this.confirmations.push(confirmation);
    return this.accept;
  }
  note() {}
}

const code = async (p: Promise<unknown>): Promise<string | undefined> => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

function setup() {
  let t = 1_000_000;
  const ui = new Ui();
  const p = new Pairings({
    bridgeId: "bridge-1",
    network: "diana",
    address: () => ADDRESS,
    ui,
    now: () => t,
  });
  return { p, ui, advance: (ms: number) => (t += ms) };
}

/** what the person's browser does with the link the terminal printed */
const linkFor = (secret: Uint8Array) => parsePairFragment(`#liro-pair=${b64u(secret)}&port=41763`);

async function linkPairing(s: ReturnType<typeof setup>, secret: Uint8Array, origin = ORIGIN) {
  const start = pageBeginLink();
  const sr = await s.p.start(origin, start.np, "link");
  const reply = {
    pairingId: sr.pairingId,
    Nb: b64u(sr.nb),
    pk: b64u(sr.pk),
    bridgeId: sr.bridgeId,
  };
  const fin = pageFinishLink(origin, start, reply, secret);
  return { start, sr, reply, fin };
}

describe("one-click pairing", () => {
  it("a link pairing asks ONE question, the page's four digits match, and the bridge's proof verifies", async () => {
    const s = setup();
    const { secret } = s.p.armLink(ORIGIN);
    const { fin } = await linkPairing(s, linkFor(secret).secret);
    const f = await s.p.finish(ORIGIN, {
      pairingId: fin.body.pairingId,
      ct: Buffer.from(fin.body.ct, "base64url"),
      proofP: Buffer.from(fin.body.proofP, "base64url"),
    });
    expect(s.ui.asked).toEqual([`accept:${ORIGIN}`]); // no "show a code?", no code printed
    expect(s.ui.shown).toBe(0);
    expect(s.ui.confirmations[0]).toMatch(/^\d{4}$/);
    expect(s.ui.confirmations[0]).toBe(fin.confirmation); // both sides show the same digits
    const ok = fin.verify({
      sessionId: f.reply.sessionId,
      expiresAt: f.reply.expiresAt.toString(),
      network: f.reply.network,
      address: f.reply.address,
      bridgeId: f.reply.bridgeId,
      proofB: b64u(f.proofB),
    });
    expect(Buffer.from(ok.sessionKey).equals(Buffer.from(f.sessionKey))).toBe(true);
  });

  it("a port squatter that does not know the secret fails, and a forged bridge proof is refused by the page", async () => {
    const s = setup();
    s.p.armLink(ORIGIN);
    const guess = new Uint8Array(randomBytes(16));
    const { fin } = await linkPairing(s, guess); // the page here is the squatter's own client
    const err = await code(
      s.p.finish(ORIGIN, {
        pairingId: fin.body.pairingId,
        ct: Buffer.from(fin.body.ct, "base64url"),
        proofP: Buffer.from(fin.body.proofP, "base64url"),
      }),
    );
    expect(err).toBe("PAIRING_FAILED");
    expect(s.ui.asked).toEqual([]); // the person was never asked to accept
    // the other direction: the real page refuses a bridge that does not hold the secret
    const real = setup();
    const { secret } = real.p.armLink(ORIGIN);
    const { fin: realFin } = await linkPairing(real, secret);
    expect(() =>
      realFin.verify({
        sessionId: "s",
        expiresAt: "9999999999",
        network: "diana",
        address: ADDRESS,
        bridgeId: "bridge-1",
        proofB: b64u(randomBytes(32)),
      }),
    ).toThrow(/not your bridge/);
  });

  it("five wrong proofs close the pairing, and the right secret afterwards no longer works", async () => {
    const s = setup();
    const { secret } = s.p.armLink(ORIGIN);
    const { sr, start } = await linkPairing(s, new Uint8Array(randomBytes(16)));
    for (let i = 0; i < MAX_PAIRING_FAILURES; i++) {
      const w = pageFinishLink(
        ORIGIN,
        start,
        { pairingId: sr.pairingId, Nb: b64u(sr.nb), pk: b64u(sr.pk), bridgeId: sr.bridgeId },
        new Uint8Array(randomBytes(16)),
      );
      expect(
        await code(
          s.p.finish(ORIGIN, {
            pairingId: sr.pairingId,
            ct: Buffer.from(w.body.ct, "base64url"),
            proofP: Buffer.from(w.body.proofP, "base64url"),
          }),
        ),
      ).toBe("PAIRING_FAILED");
    }
    const right = pageFinishLink(
      ORIGIN,
      start,
      { pairingId: sr.pairingId, Nb: b64u(sr.nb), pk: b64u(sr.pk), bridgeId: sr.bridgeId },
      secret,
    );
    expect(
      await code(
        s.p.finish(ORIGIN, {
          pairingId: sr.pairingId,
          ct: Buffer.from(right.body.ct, "base64url"),
          proofP: Buffer.from(right.body.proofP, "base64url"),
        }),
      ),
    ).toBe("PAIRING_FAILED");
    expect(s.ui.asked).toEqual([]);
  });

  it("another origin cannot use the link, and does not burn it", async () => {
    const s = setup();
    const { secret } = s.p.armLink(ORIGIN);
    expect(await code(s.p.start("https://evil.example", pageBeginLink().np, "link"))).toBe(
      "PAIRING_FAILED",
    );
    s.advance(11_000); // past the gap between two starts
    const { fin } = await linkPairing(s, secret); // the real page still can
    expect(fin.confirmation).toMatch(/^\d{4}$/);
  });

  it("a link works once: a replay needs a new `p`, and a new `p` replaces a pairing nobody finished", async () => {
    const s = setup();
    const a = s.p.armLink(ORIGIN);
    await linkPairing(s, a.secret); // starts, and uses the link up
    s.advance(11_000);
    expect(await code(s.p.start(ORIGIN, pageBeginLink().np, "link"))).toBe("PAIRING_PENDING");
    // a stranger that claimed the origin and went quiet cost the person one more `p`
    const b = s.p.armLink(ORIGIN);
    s.advance(11_000);
    const { fin } = await linkPairing(s, b.secret);
    expect(fin.confirmation).toMatch(/^\d{4}$/);
    s.advance(11_000);
    expect(await code(s.p.start(ORIGIN, pageBeginLink().np, "link"))).toBe("PAIRING_PENDING"); // still one at a time
  });

  it("without a link waiting, or after two minutes, a link start is refused and nobody is asked", async () => {
    const s = setup();
    expect(await code(s.p.start(ORIGIN, pageBeginLink().np, "link"))).toBe("PAIRING_FAILED");
    s.advance(11_000);
    s.p.armLink(ORIGIN);
    s.advance(PAIRING_TTL_MS + 1);
    expect(await code(s.p.start(ORIGIN, pageBeginLink().np, "link"))).toBe("PAIRING_FAILED");
    expect(s.ui.asked).toEqual([]);
  });

  it("the two modes never answer each other: link secret vs typed words, both ways", async () => {
    // a link pairing proved with the typed words
    const a = setup();
    a.p.armLink(ORIGIN);
    const startA = pageBeginLink();
    const sa = await a.p.start(ORIGIN, startA.np, "link");
    const wa = pageFinish(
      ORIGIN,
      startA,
      { pairingId: sa.pairingId, Nb: b64u(sa.nb), pk: b64u(sa.pk), bridgeId: sa.bridgeId },
      WORDS,
    );
    expect(
      await code(
        a.p.finish(ORIGIN, {
          pairingId: sa.pairingId,
          ct: Buffer.from(wa.body.ct, "base64url"),
          proofP: Buffer.from(wa.body.proofP, "base64url"),
        }),
      ),
    ).toBe("PAIRING_FAILED");
    // a words pairing proved with a link secret
    const b = setup();
    const startB = pageBegin();
    const sb = await b.p.start(ORIGIN, startB.np);
    const wb = pageFinishLink(
      ORIGIN,
      startB,
      { pairingId: sb.pairingId, Nb: b64u(sb.nb), pk: b64u(sb.pk), bridgeId: sb.bridgeId },
      new Uint8Array(randomBytes(16)),
    );
    expect(
      await code(
        b.p.finish(ORIGIN, {
          pairingId: sb.pairingId,
          ct: Buffer.from(wb.body.ct, "base64url"),
          proofP: Buffer.from(wb.body.proofP, "base64url"),
        }),
      ),
    ).toBe("PAIRING_FAILED");
    // and a link secret typed where the words go is refused by the page before anything is sent
    expect(() =>
      pageFinish(
        ORIGIN,
        startB,
        { pairingId: sb.pairingId, Nb: b64u(sb.nb), pk: b64u(sb.pk), bridgeId: sb.bridgeId },
        b64u(randomBytes(16)),
      ),
    ).toThrow(/pairing code/);
  });

  it("the page reads the link's fragment strictly", () => {
    const secret = new Uint8Array(randomBytes(16));
    expect(
      Buffer.from(parsePairFragment(`#liro-pair=${b64u(secret)}&port=41763`).secret).equals(
        Buffer.from(secret),
      ),
    ).toBe(true);
    expect(parsePairFragment(`#liro-pair=${b64u(secret)}`).port).toBeUndefined();
    for (const bad of [
      "",
      "#",
      "#liro-pair=",
      `#liro-pair=${b64u(randomBytes(15))}`,
      `#liro-pair=${b64u(randomBytes(17))}`,
      `#liro-pair=${b64u(secret)}&port=80`,
      `#liro-pair=${b64u(secret)}&port=abc`,
      "#other=1",
    ]) {
      expect(() => parsePairFragment(bad), bad).toThrow();
    }
  });
});

describe("the page does not use a link pairing until the person types the terminal's digits (LINK-1)", () => {
  it("only the four digits the terminal showed are accepted", async () => {
    const { confirmationMatches } = await import("../src/bridge/page-client.js");
    expect(confirmationMatches("4821", "4821")).toBe(true);
    expect(confirmationMatches(" 4821 ", "4821")).toBe(true);
    for (const bad of ["", "4822", "482", "48210", "4821x", "０４８２１"]) {
      expect(confirmationMatches(bad, "4821"), bad).toBe(false);
    }
    expect(confirmationMatches("abcd", "abcd")).toBe(false); // the expected value itself must be four digits
  });
});
