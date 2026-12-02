import { ManualClock } from "@liro/service-kit";
import { afterEach, describe, expect, it } from "vitest";
import { parseSponsorConfig } from "../src/config.js";
import { OnboardService } from "../src/onboard.js";
import type { AllowanceState, ChainPort, GrantRequest, KeyState, TxPort } from "../src/ports.js";
import { SponsorStore } from "../src/store.js";

const T0 = 1_800_000_000;
const live: (() => void)[] = [];
afterEach(() => {
  for (const f of live.splice(0)) f();
});

class Chain implements ChainPort {
  reads = 0;
  async keysOf(): Promise<KeyState> {
    this.reads++;
    return { pqc: false, kem: false };
  }
  async allowanceOf(): Promise<AllowanceState | null> {
    this.reads++;
    return null;
  }
}
class Tx implements TxPort {
  grants: GrantRequest[] = [];
  async grant(r: GrantRequest) {
    this.grants.push(r);
    return { txHash: "G" };
  }
  async revoke() {
    return { txHash: "R" };
  }
}
function mk() {
  const config = parseSponsorConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: "https://app.example.eu",
  });
  const chain = new Chain();
  const tx = new Tx();
  const store = new SponsorStore(":memory:");
  live.push(() => store.close());
  const svc = new OnboardService({ store, chain, tx, clock: new ManualClock(T0), config });
  const client = { ip: "1.2.3.4", key: "1.2.3.4", aggregate: "1.2.3" };
  return { svc, chain, tx, client };
}
const code = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return (e as { code?: string }).code ?? `other:${String(e)}`;
  }
  return "ok";
};
// a real address with a valid bech32 checksum (verified independently of the code under test)
const real = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";

describe("the address a stranger names", () => {
  it("control: a real bech32 address is granted once", async () => {
    const { svc, tx, client } = mk();
    expect(await code(svc.request(real, client, undefined))).toBe("ok");
    expect(tx.grants).toHaveLength(1);
  });

  it("uppercase, padded, newline-ended, NUL-containing, other-prefix and wrong-length addresses are refused", async () => {
    const { svc, tx, client } = mk();
    for (const a of [
      real.toUpperCase(),
      ` ${real}`,
      `${real} `,
      `${real}\n`,
      `${real}\u0000`,
      `cosmos${real.slice(3)}`,
      real.slice(0, 20),
      `${real}${real}`,
      "",
    ])
      expect(await code(svc.request(a, client, undefined)), JSON.stringify(a)).toBe("BAD_REQUEST");
    expect(tx.grants).toHaveLength(0);
  });

  // KNOWN GAP (reported to dev-3): the check is a character class and a length, not the bech32 checksum. A mistyped address
  // passes, costs two chain reads and a quota slot, and ends as "the chain cannot be read" (503), which tells the user nothing.
  it.fails("an address with a broken checksum is a 400 before any chain read", async () => {
    const { svc, chain, tx, client } = mk();
    const flipped = `${real.slice(0, -1)}${real.endsWith("q") ? "p" : "q"}`;
    expect(await code(svc.request(flipped, client, undefined))).toBe("BAD_REQUEST");
    expect(chain.reads).toBe(0);
    expect(tx.grants).toHaveLength(0);
  });
});
