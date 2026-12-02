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

/** Probes of one-click pairing (dev-tester). */
describe("the link in the address", () => {
  it("only a well-formed secret and a plain port are taken; anything else is refused before any request", () => {
    const good = b64u(randomBytes(16));
    expect(parsePairFragment(`#liro-pair=${good}&port=41763`).port).toBe(41763);
    for (const bad of [
      "",
      "#",
      "#liro-pair=",
      `#liro-pair=${b64u(randomBytes(15))}`,
      `#liro-pair=${b64u(randomBytes(17))}`,
      `#liro-pair=${good}&port=80`,
      `#liro-pair=${good}&port=65536`,
      `#liro-pair=${good}&port=4176.3`,
      `#liro-pair=${good}&port=-1`,
      "#liro-pair=%%%",
      `#liro-pair=${good}!`,
    ])
      expect(() => parsePairFragment(bad), bad).toThrow();
  });
});

describe("the port in a link", () => {
  // LINK-3: the port is read with Number(), so hexadecimal, exponent, signed and padded spellings pass as ports ("0x1000" is
  // 4096, "1e4" is 10000). A link that spells the port oddly is not one the bridge prints: refuse anything but plain digits.
  it("only plain decimal digits are a port", () => {
    const good = b64u(randomBytes(16));
    for (const odd of ["0x1000", "1e4", "+41763", "041763", "41763 "])
      expect(() => parsePairFragment(`#liro-pair=${good}&port=${odd}`), odd).toThrow();
  });
});

describe("a stranger and the link", () => {
  it("a stranger that uses the right origin burns the link and costs one more `p`, and no more than that", async () => {
    const s = setup();
    const first = s.p.armLink(ORIGIN);
    // the stranger starts before the page does: it never saw the secret, so it cannot finish
    const stranger = pageBeginLink();
    await s.p.start(ORIGIN, stranger.np, "link");
    // the real page now finds no link and a pairing in progress
    const page = pageBeginLink();
    expect(await code(s.p.start(ORIGIN, page.np, "link"))).toBe("PAIRING_PENDING");
    // the person types p again: that ends the stranger's pairing and the new link works
    s.advance(11_000);
    const second = s.p.armLink(ORIGIN);
    const { fin } = await linkPairing(s, linkFor(second.secret).secret);
    const f = await s.p.finish(ORIGIN, {
      pairingId: fin.body.pairingId,
      ct: Buffer.from(fin.body.ct, "base64url"),
      proofP: Buffer.from(fin.body.proofP, "base64url"),
    });
    expect(f.sessionKey.length).toBeGreaterThan(0);
    expect(first.secret.length).toBe(16);
  });

  it("a stranger's pairing cannot hold the slot for longer than two minutes without a proof", async () => {
    const s = setup();
    s.p.armLink(ORIGIN);
    await s.p.start(ORIGIN, pageBeginLink().np, "link");
    s.advance(PAIRING_TTL_MS + 1_000);
    const { secret } = s.p.armLink(ORIGIN);
    await expect(linkPairing(s, linkFor(secret).secret)).resolves.toBeDefined();
  });

  it("a link replaced by a newer one no longer answers", async () => {
    const s = setup();
    const old = s.p.armLink(ORIGIN);
    s.advance(11_000);
    s.p.armLink(ORIGIN);
    const { fin } = await linkPairing(s, linkFor(old.secret).secret);
    expect(
      await code(
        s.p.finish(ORIGIN, {
          pairingId: fin.body.pairingId,
          ct: Buffer.from(fin.body.ct, "base64url"),
          proofP: Buffer.from(fin.body.proofP, "base64url"),
        }),
      ),
    ).toBeDefined();
  });

  // LINK-2: a start in link mode with no link waiting is refused, but only AFTER it was counted against the three starts a
  // minute and the ten-second gap. A local process that sends one such start every few seconds keeps the budget used up, and the
  // person's real start (right after they typed `p`) is then answered "requested too often". Unlike the words mode it makes
  // no prompt, so nothing on the screen says why.
  it("starts for a link that is not waiting do not use up the budget of the person's real start", async () => {
    const s = setup();
    for (let i = 0; i < 3; i++) {
      await code(s.p.start(ORIGIN, pageBeginLink().np, "link")); // no link armed: refused
      s.advance(11_000);
    }
    const { secret } = s.p.armLink(ORIGIN);
    await expect(linkPairing(s, linkFor(secret).secret)).resolves.toBeDefined();
  });
});

describe("the digits the person types", () => {
  it("only exactly four digits that equal the expected ones count, leading zeros included", async () => {
    const { confirmationMatches } = await import("../src/bridge/page-client.js");
    expect(confirmationMatches("0042", "0042")).toBe(true);
    for (const typed of ["42", "00420", "００４２", "004a", "0043", "", "0 042", "+042"])
      expect(confirmationMatches(typed, "0042"), JSON.stringify(typed)).toBe(false);
    expect(confirmationMatches("0042", "0043")).toBe(false);
    // surrounding spaces and a newline are trimmed on purpose (a pasted or typed answer)
    expect(confirmationMatches(" 0042\n", "0042")).toBe(true);
  });
});
