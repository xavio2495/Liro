import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { mldsa87 } from "@qorechain/pqc";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { domain } from "../src/domains.js";
import { fromHex, toHex } from "../src/v2/bytes.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  type DirectoryEmailBody,
  decodeDirectoryEmailConsent,
  encodeDirectoryEmailBody,
  encodeDirectoryEmailConsent,
  MAX_EMAIL_CONSENT_LIFETIME_SECONDS,
  signDirectoryEmailConsent,
  verifyDirectoryEmailConsent,
  verifyDirectoryEmailConsentSignature,
} from "../src/v2/keys/directoryEmail.js";
import { signVoucher } from "../src/v2/keys/voucher.js";
import { rnd } from "./support/v2-fixtures.js";

const code = (f: () => unknown) => {
  try {
    f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const T0 = 1_800_000_000n;
const DAY = 86_400n;
const account = addressFromBytes(rnd(20)).bech32;
const kp = mldsa87.keygen();
const emailHash = rnd(32);
const body = (over: Partial<DirectoryEmailBody> = {}): DirectoryEmailBody => ({
  emailHash,
  account,
  chainId: "qorechain-diana",
  issuedAt: T0,
  expiresAt: T0 + 7n * DAY,
  ...over,
});

describe("the directory email consent: bytes and limits", () => {
  it("has the layout dev-3 asked for, under registered names", () => {
    expect(domain("TAG_DIR_EMAIL")).toBe("LIRO-DIREMAIL/1");
    expect(domain("DIR_EMAIL")).toBe("liro/v2/directory-email");
    const b = encodeDirectoryEmailBody(body());
    const tag = new TextEncoder().encode("LIRO-DIREMAIL/1");
    expect(toHex(b.subarray(4, 4 + tag.length))).toBe(toHex(tag));
    expect(toHex(b.subarray(4 + tag.length, 4 + tag.length + 32))).toBe(toHex(emailHash));
  });

  it("round trips, and signs to 4627 bytes", () => {
    const c = signDirectoryEmailConsent(kp.secretKey, body());
    expect(c.signature.length).toBe(4627);
    const wire = encodeDirectoryEmailConsent(c);
    expect(toHex(encodeDirectoryEmailConsent(decodeDirectoryEmailConsent(wire)))).toBe(toHex(wire));
  });

  it("refuses an email hash of the wrong size, a bad account, an empty or long chain id, and every bad time", () => {
    const refuse = (o: Partial<DirectoryEmailBody>) =>
      code(() => encodeDirectoryEmailBody(body(o)));
    expect(refuse({ emailHash: rnd(31) })).toBe("MALFORMED");
    expect(refuse({ account: "nope" })).toBe("MALFORMED");
    expect(refuse({ chainId: "" })).toBe("MALFORMED");
    expect(refuse({ chainId: "x".repeat(65) })).toBe("MALFORMED");
    expect(refuse({ expiresAt: T0 })).toBe("MALFORMED");
    expect(refuse({ issuedAt: -1n })).toBe("MALFORMED");
    expect(refuse({ expiresAt: T0 + MAX_EMAIL_CONSENT_LIFETIME_SECONDS + 1n })).toBe("MALFORMED");
    expect(refuse({ expiresAt: T0 + MAX_EMAIL_CONSENT_LIFETIME_SECONDS })).toBe("no error");
  });

  it("decodes only the canonical form", () => {
    const wire = encodeDirectoryEmailConsent(signDirectoryEmailConsent(kp.secretKey, body()));
    expect(code(() => decodeDirectoryEmailConsent(new Uint8Array([...wire, 0])))).not.toBe(
      "no error",
    );
    expect(code(() => decodeDirectoryEmailConsent(wire.subarray(0, wire.length - 1)))).not.toBe(
      "no error",
    );
    const other = Uint8Array.from(wire);
    other[8] = (other[8] as number) ^ 1;
    expect(code(() => decodeDirectoryEmailConsent(other))).toBe("MALFORMED");
  });
});

describe("checking a consent", () => {
  const c = signDirectoryEmailConsent(kp.secretKey, body());
  const wire = encodeDirectoryEmailConsent(c);
  const check = (over: Record<string, unknown> = {}) => {
    const r = verifyDirectoryEmailConsent({
      consent: wire,
      accountPublicKey: kp.publicKey,
      emailHash,
      account,
      chainId: "qorechain-diana",
      now: T0 + DAY,
      ...over,
    } as Parameters<typeof verifyDirectoryEmailConsent>[0]);
    return r.ok ? "ok" : r.reason;
  };

  it("accepts a consent inside its life for its email, account and chain", () => {
    expect(check()).toBe("ok");
    expect(check({ now: T0 })).toBe("ok");
    expect(check({ now: T0 + 7n * DAY })).toBe("ok");
  });

  it("refuses by name, in the order dev-3 listed", () => {
    expect(check({ consent: new Uint8Array([1, 2]) })).toBe("malformed");
    expect(check({ emailHash: rnd(32) })).toBe("wrong_email");
    expect(check({ account: addressFromBytes(rnd(20)).bech32 })).toBe("wrong_account");
    expect(check({ chainId: "qorechain-vladi" })).toBe("wrong_chain");
    expect(check({ now: T0 - 301n })).toBe("not_yet_valid");
    expect(check({ now: T0 - 300n })).toBe("ok");
    expect(check({ now: T0 + 7n * DAY + 1n })).toBe("expired");
    expect(check({ accountPublicKey: mldsa87.keygen().publicKey })).toBe("signature_invalid");
    expect(check({ accountPublicKey: new Uint8Array(5) })).toBe("signature_invalid");
  });

  it("a stranger cannot bind an account to their email: only the account's own key signs", () => {
    const stranger = mldsa87.keygen();
    const forged = encodeDirectoryEmailConsent(
      signDirectoryEmailConsent(stranger.secretKey, body()),
    );
    expect(check({ consent: forged })).toBe("signature_invalid");
  });

  it("every changed field breaks the signature, and the domain is its own", () => {
    for (const change of [
      { emailHash: rnd(32) },
      { account: addressFromBytes(rnd(20)).bech32 },
      { chainId: "other" },
      { issuedAt: c.issuedAt + 1n },
      { expiresAt: c.expiresAt + 1n },
    ])
      expect(verifyDirectoryEmailConsentSignature(kp.publicKey, { ...c, ...change })).toBe(false);
    const bare = mldsa87.sign(kp.secretKey, encodeDirectoryEmailBody(c), { hedged: true });
    expect(verifyDirectoryEmailConsentSignature(kp.publicKey, { ...c, signature: bare })).toBe(
      false,
    );
    const v = signVoucher(kp.secretKey, {
      voucherId: rnd(16),
      roomId: rnd(32),
      issuer: account,
      maxBytes: 1n,
      maxOps: 1,
      issuedAt: T0,
      expiresAt: T0 + DAY,
    });
    expect(
      verifyDirectoryEmailConsentSignature(kp.publicKey, { ...c, signature: v.signature }),
    ).toBe(false);
  });
});

describe("dir-email.json (the Python twin)", () => {
  interface V {
    id: string;
    inputs: Record<string, any>;
    expected?: Record<string, any>;
    reject?: string;
  }
  const cases = (
    JSON.parse(
      readFileSync(join(import.meta.dirname, "vectors", "v2", "dir-email.json"), "utf8"),
    ) as {
      cases: V[];
    }
  ).cases;
  const get = (id: string) => cases.find((c) => c.id === id) as V;
  const i = get("body").inputs;
  const base = (): DirectoryEmailBody => ({
    emailHash: fromHex(i.emailHash),
    account: i.account,
    chainId: i.chainId,
    issuedAt: BigInt(i.issuedAt),
    expiresAt: BigInt(i.expiresAt),
  });

  it("the body and the signed bytes match", () => {
    expect(toHex(encodeDirectoryEmailBody(base()))).toBe(get("body").expected?.body);
    const stand = Uint8Array.from({ length: 4627 }, (_, k) => (k * 13 + 5) & 0xff);
    const signed = encodeDirectoryEmailConsent({ ...base(), signature: stand });
    expect(signed.length).toBe(get("signed").expected?.length);
    expect(createHash("sha256").update(signed).digest("hex")).toBe(get("signed").expected?.sha256);
    expect(toHex(signed.subarray(0, 40))).toBe(get("signed").expected?.head);
  });

  it("the lifetime limits match", () => {
    for (const c of cases.filter((x) => x.id.startsWith("limit-"))) {
      const o: Partial<DirectoryEmailBody> = { expiresAt: BigInt(c.inputs.expiresAt) };
      expect(
        code(() => encodeDirectoryEmailBody({ ...base(), ...o })),
        c.id,
      ).toBe(c.reject ?? "no error");
    }
  });
});
