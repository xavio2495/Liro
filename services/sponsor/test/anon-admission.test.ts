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

describe("work that bought nothing is given back", () => {
  it("a released challenge can be used again until it expires", () => {
    const c = clock();
    const a = new AnonAdmission(Buffer.alloc(32, 1), 8, c);
    const ch = a.issue();
    const body = { pow: { challenge: ch.challenge, x: solve(ch.challenge, 8) } };
    a.admit(body, client);
    expect(() => a.admit(body, client)).toThrow(/already used/);
    a.release(body);
    expect(() => a.admit(body, client)).not.toThrow();
    a.release({}); // nothing to give back: harmless
    a.release(null);
  });

  it("the anchor queue gives the work back when the request is a repeat of an op it already holds", async () => {
    const { AnchorService } = await import("../src/anchor.js");
    const released: unknown[] = [];
    const op = {
      roomId: "a".repeat(64),
      docId: "b".repeat(64),
      epoch: "0",
      manifestHash: "c".repeat(64),
      prevManifestHash: "0".repeat(64),
      formatVersion: 2,
      memberRoot: "d".repeat(64),
    };
    const svc = new AnchorService({
      store: new AnchorStore(":memory:"),
      check: { check: async () => op, release: (b) => void released.push(b) },
      tx: { submit: async () => ({ txHash: "T", block: 1 }), isAnchored: async () => false },
      clock: clock(),
    });
    const first = await svc.enqueue({ n: 1 }, client);
    expect(released).toEqual([]); // a new op: the work is spent
    const again = await svc.enqueue({ n: 2 }, client);
    expect(again.id).toBe(first.id);
    expect(released).toEqual([{ n: 2 }]); // the repeat bought nothing
  });
});

describe("which refusals give the work back", () => {
  it("only the ones that are not the sender's doing", async () => {
    const { EnvelopePrecheck } = await import("../src/precheck.js");
    const { ApiError } = await import("@liro/service-kit");
    const released: string[] = [];
    const mk = (code: "CONFLICT" | "FORBIDDEN" | "UNAVAILABLE" | "BAD_REQUEST") => {
      const p = new EnvelopePrecheck({
        chain: {} as never,
        expected: { chainId: "x", evmChainId: 1, contract: "0x" },
        relayer: "0x",
        signerKey: async () => null,
        evmOf: () => "0x",
        releaseAnonymous: () => void released.push(code),
      });
      // a request that reaches the admission and is refused afterwards, as the given code
      (p as unknown as { checkInner: unknown }).checkInner = async (
        _b: unknown,
        _c: unknown,
        ctx: { admitted: boolean },
      ) => {
        ctx.admitted = true;
        throw new ApiError(code, "refused");
      };
      return p;
    };
    for (const code of ["CONFLICT", "FORBIDDEN", "UNAVAILABLE", "BAD_REQUEST"] as const)
      await mk(code)
        .check({}, client)
        .catch(() => {});
    expect(released).toEqual(["CONFLICT", "UNAVAILABLE"]);
  });
});
