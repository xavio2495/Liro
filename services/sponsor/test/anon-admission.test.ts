import { type ClientId, ManualClock, solve } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { AnchorStore } from "../src/anchor.js";
import { AnonAdmission } from "../src/anon-admission.js";
import { parseSponsorConfig } from "../src/config.js";
import { createSponsor } from "../src/sponsor.js";
import { SponsorStore } from "../src/store.js";

const client = { key: "c" } as unknown as ClientId;
const clock = () => new ManualClock(1_800_000_000);

describe("admission of anonymous signers", () => {
  it("asks nothing with 0 bits (development)", () => {
    const a = new AnonAdmission(Buffer.alloc(32, 1), 0, clock());
    expect(a.required).toBe(false);
    expect(() => a.admit({}, client)).not.toThrow();
  });

  it("wants a solved challenge, once", () => {
    const c = clock();
    const a = new AnonAdmission(Buffer.alloc(32, 1), 8, c);
    expect(() => a.admit({}, client)).toThrow(/proof of work/);
    const ch = a.issue();
    expect(ch.difficulty).toBe(8);
    const x = solve(ch.challenge, ch.difficulty);
    expect(() => a.admit({ pow: { challenge: ch.challenge, x } }, client)).not.toThrow();
    expect(() => a.admit({ pow: { challenge: ch.challenge, x } }, client)).toThrow(/already used/);
  });

  it("refuses a challenge that is wrong, expired, from another secret or badly shaped", () => {
    const c = clock();
    const a = new AnonAdmission(Buffer.alloc(32, 1), 8, c);
    const other = new AnonAdmission(Buffer.alloc(32, 2), 8, c).issue();
    expect(() =>
      a.admit({ pow: { challenge: other.challenge, x: solve(other.challenge, 8) } }, client),
    ).toThrow(/bad proof/);
    const ch = a.issue();
    expect(() => a.admit({ pow: { challenge: ch.challenge, x: "0" } }, client)).toThrow();
    c.advance(400);
    expect(() =>
      a.admit({ pow: { challenge: ch.challenge, x: solve(ch.challenge, 8) } }, client),
    ).toThrow(/expired/);
    expect(() => a.admit({ pow: { challenge: 5, x: 6 } }, client)).toThrow(/pow is invalid/);
  });
});

describe("what /v1/config tells about anchoring", () => {
  it("shows the relayer, the limits and the anonymous-drop work when anchoring is on, and nothing when it is off", async () => {
    const mk = (anchoring: boolean) =>
      createSponsor({
        config: parseSponsorConfig({
          LIRO_PROFILE: "dev",
          ALLOWED_ORIGINS: "https://app.example.eu",
          ...(anchoring
            ? {
                ROOMS_ADDRESS: `0x${"11".repeat(20)}`,
                CHAIN_RPC_URLS: "http://rpc.example",
                ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
                CHAIN_ID: "9800",
              }
            : {}),
        }),
        chain: { keysOf: async () => ({ pqc: false, kem: false }), allowanceOf: async () => null },
        tx: { grant: async () => ({ txHash: "G" }), revoke: async () => ({ txHash: "R" }) },
        granterAddress: `qor1${"q".repeat(37)}qp`,
        store: new SponsorStore(":memory:"),
        clock: clock(),
        ...(anchoring
          ? {
              anchor: {
                check: { check: async () => Promise.reject(new Error("unused")) },
                tx: {
                  submit: async () => ({ txHash: "T", block: 1 }),
                  isAnchored: async () => false,
                },
                store: new AnchorStore(":memory:"),
                anon: new AnonAdmission(Buffer.alloc(32, 1), 12, clock()),
                relayerAddress: `0x${"22".repeat(20)}`,
              },
            }
          : {}),
      });
    const on = (await (await mk(true).app.request("/v1/config")).json()) as Record<string, any>;
    expect(on.anchoring).toMatchObject({
      relayerAddress: `0x${"22".repeat(20)}`,
      anonymousDrop: { powRequired: true, difficulty: 12 },
      receipts: false,
    });
    expect(typeof on.anchoring.maxOpsPerDay).toBe("number");
    const challenge = (await (await mk(true).app.request("/v1/anchor/pow")).json()) as {
      difficulty: number;
    };
    expect(challenge.difficulty).toBe(12);
    const off = (await (await mk(false).app.request("/v1/config")).json()) as Record<
      string,
      unknown
    >;
    expect(off.anchoring).toBeUndefined();
    expect((await mk(false).app.request("/v1/anchor/pow")).status).toBe(404);
  });
});
