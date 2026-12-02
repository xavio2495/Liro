import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { liroEscrowAbi, RUNTIME_CODE_HASHES } from "@liro/abi";
import { bech32ToHex, generateMnemonic } from "@qorechain/sdk";
import {
  type Abi,
  createPublicClient,
  encodeDeployData,
  encodeFunctionData,
  type Hex,
  http,
  parseAbi,
} from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { liveEscrowContext, resolveEscrow } from "../src/bridge/escrow-chain.js";
import type { ChainContext, KeyRoute, RouteCtx } from "../src/bridge/routes.js";
import { createPayRoutes } from "../src/bridge/routes-pay.js";
import { SealStore, SignedStore } from "../src/bridge/seal-store.js";
import type { BridgeUi } from "../src/bridge/server.js";
import { issueCardV2 } from "../src/card-v2.js";
import { type Network, SignerError } from "../src/config.js";
import { planEvmCall, sendEvmCall } from "../src/evm-call.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import { encodeKeystoreData } from "../src/keystore/data.js";
import { writeKeystoreFile } from "../src/keystore/file.js";
import { newKeystoreData } from "../src/keystore/handle.js";
import { type KeystoreSession, openKeystoreSession } from "../src/keystore/session.js";
import { checkAccessRequest, openAccessRequest } from "../src/pay-request.js";
import { viemPlanRpc } from "../src/txs.js";

/**
 * The paid-access routes against a REAL LiroEscrow on a local anvil: the real planning, simulation, signing and sending
 * code, the real views and the real masked code pin. Only the QoreChain things anvil does not have are stood in for: the
 * EVM window (a large live one) and the chain facts a seller card is judged by. Skipped where anvil or the v2 contract
 * build (`FOUNDRY_PROFILE=v2 forge build`) is missing. No key here has ever held anything on a real network.
 */
const here = fileURLToPath(new URL(".", import.meta.url));
const OUT = join(here, "../../../contracts/out-v2");
const ANVIL = [join(homedir(), ".foundry/bin/anvil"), "/usr/local/bin/anvil"].find(existsSync);
const READY =
  ANVIL !== undefined &&
  existsSync(join(OUT, "LiroEscrow.sol/LiroEscrow.json")) &&
  existsSync(join(OUT, "Mocks.sol/MockToken.json"));

const CHAIN = 31337;
const QOR = 10n ** 18n;
const PASS = "a long enough passphrase";
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;

const artifact = (path: string) =>
  JSON.parse(readFileSync(join(OUT, path), "utf8")) as { abi: Abi; bytecode: { object: Hex } };
const freePort = () =>
  new Promise<number>((resolve) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => resolve(port));
    });
  });

describe.skipIf(!READY)("paid access against a local LiroEscrow", () => {
  const root = mkdtempSync(join(tmpdir(), "liro-anvil-"));
  let anvil: ChildProcess;
  let net: Network;
  let pub: ReturnType<typeof createPublicClient>;
  let escrow: Hex;
  let token: Hex;
  const sessions: KeystoreSession[] = [];
  let seller: Person;
  let buyer: Person;
  let judge: Person;

  const rpc = (method: string, params: unknown[] = []) =>
    pub.request({ method, params } as never) as Promise<never>;
  const warp = async (seconds: number) => {
    await rpc("evm_increaseTime", [seconds]);
    await rpc("evm_mine");
  };

  /** a transaction from one of anvil's own unlocked accounts (deploy, token administration) */
  async function admin(to: Hex | null, data: Hex): Promise<Hex | null> {
    const [from] = (await rpc("eth_accounts")) as Hex[];
    const hash = (await rpc("eth_sendTransaction", [{ from, ...(to ? { to } : {}), data }])) as Hex;
    const r = await pub.waitForTransactionReceipt({ hash });
    expect(r.status).toBe("success");
    return r.contractAddress ?? null;
  }

  interface Person {
    ks: KeystoreSession;
    evm: Hex;
    said: string[];
    run(path: string, body: Record<string, unknown>): Promise<Record<string, string>>;
    card(): string;
  }

  async function person(name: string, sellerFacts: () => ChainContext): Promise<Person> {
    const dir = join(root, name);
    mkdirSync(dir);
    const path = join(dir, "keystore.json");
    const data = await newKeystoreData({
      mnemonic: generateMnemonic(256),
      network: "diana",
      sendNetworks: ["diana"],
    });
    writeKeystoreFile(
      path,
      encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
        kdf: WEAK,
        allowWeakKdf: true,
      }),
    );
    const ks = await openKeystoreSession({
      path,
      passphrase: async () => PASS,
      allowWeakKdf: true,
    });
    sessions.push(ks);
    const evm = ks.handle.evmAddress.toLowerCase() as Hex;
    await rpc("anvil_setBalance", [evm, `0x${(100n * QOR).toString(16)}`]);
    const target = resolveEscrow(net, {
      dev: true,
      env: {
        LIRO_ESCROW_ADDRESS: escrow,
        LIRO_ESCROW_CODEHASHES: RUNTIME_CODE_HASHES.LiroEscrow,
      },
    });
    if (!target) throw new Error("no escrow target");
    const live = liveEscrowContext(net, target);
    const routes = createPayRoutes({
      // anvil has no QoreChain EVM window: a large live one stands in; everything else is the real planner
      planCall: (req) =>
        planEvmCall(req, {
          rpc: {
            ...viemPlanRpc(req.net),
            window: async () =>
              ({
                found: true,
                live: true,
                nativeOnly: false,
                allowedTargets: [],
                remainingTxs: 100n,
                remainingValue: 10n ** 12n,
                remainingBlocks: 10_000n,
              }) as never,
          },
        }),
      sendCall: sendEvmCall,
      planWindow: (async () => {
        throw new Error("no window is ever opened here");
      }) as never,
      openWindow: (async () => {
        throw new Error("no window is ever opened here");
      }) as never,
    });
    const said: string[] = [];
    let issued: string | undefined; // a page keeps ONE card from prepare to request: the commitment binds its bytes
    const ctx: RouteCtx = {
      path: "/v2/pay",
      origin: "http://localhost:5173",
      now: () => new Date(),
      ks,
      id: ks.handle.identity(),
      ui: {} as BridgeUi,
      sessionId: "s",
      sessionAlive: () => true,
      seals: new SealStore(),
      signed: new SignedStore(),
      net: () => net,
      chain: async () => sellerFacts(),
      escrow: async () => {
        await live.verifyIdentity();
        return live;
      },
      sealResult: (p) => Buffer.from(p).toString("base64url"),
      confirm: async (op) => {
        said.push(`${op.title}\n${op.lines.join("\n")}`);
      },
    };
    return {
      ks,
      evm,
      said,
      run: (p, body) => (routes[p] as KeyRoute).run(ctx, body) as Promise<Record<string, string>>,
      card: () => {
        const id = ks.handle.identity();
        issued ??= Buffer.from(
          issueCardV2({
            id,
            net,
            state: {
              pqc: { registered: true, publicKey: id.pqc.publicKey },
              kem: { registered: true, publicKey: id.seal.mlkemPublicKey, registeredHeight: 1n },
            },
            seq: 1n,
          }).bytes,
        ).toString("base64url");
        return issued;
      },
    };
  }

  const account20 = (a: string) =>
    Uint8Array.from(Buffer.from(bech32ToHex(a).replace(/^0x/, ""), "hex"));
  /** the chain facts a card is judged by, for whoever is here */
  const facts = (): ChainContext => {
    const people = () => [seller, buyer, judge].filter(Boolean).map((p) => p.ks.handle.identity());
    return {
      reader: {
        kemKeyOf: async (a: Uint8Array) => {
          const id = people().find((x) => Buffer.from(account20(x.address)).equals(Buffer.from(a)));
          return id && { publicKey: id.seal.mlkemPublicKey, registeredHeight: 1n };
        },
        cardsNotBefore: async () => null,
      } as never,
      keys: {
        resolve: async (ref: { account?: string }) =>
          people().find((x) => x.address === ref.account)?.pqc.publicKey ?? null,
        account20,
      } as never,
      contract: { address: new Uint8Array(20), codeHash: null, pinnedCodeHashes: [] },
      expected: { chainId: "qorechain-diana", evmChainId: CHAIN, appId: "liro", purpose: "x" },
    };
  };

  beforeAll(async () => {
    const port = await freePort();
    anvil = spawn(
      ANVIL as string,
      ["--port", String(port), "--chain-id", String(CHAIN), "--hardfork", "cancun", "--silent"],
      { stdio: "ignore" },
    );
    const url = `http://127.0.0.1:${port}`;
    net = {
      chainId: "qorechain-diana",
      evmChainId: CHAIN,
      rest: "http://127.0.0.1:1",
      rpc: "http://127.0.0.1:1",
      evmRpc: url,
      profile: "diana",
    } as unknown as Network;
    pub = createPublicClient({ transport: http(url), pollingInterval: 50 });
    for (let i = 0; ; i++) {
      try {
        await pub.getChainId();
        break;
      } catch (e) {
        if (i > 100) throw e;
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    const [boss] = (await rpc("eth_accounts")) as Hex[];
    const e = artifact("LiroEscrow.sol/LiroEscrow.json");
    escrow = (await admin(
      null,
      encodeDeployData({
        abi: e.abi,
        bytecode: e.bytecode.object,
        args: [boss, 3600n, 10n ** 12n, 10n ** 12n, 1000n * QOR],
      }),
    )) as Hex;
    const t = artifact("Mocks.sol/MockToken.json");
    token = (await admin(
      null,
      encodeDeployData({ abi: t.abi, bytecode: t.bytecode.object }),
    )) as Hex;
    await admin(
      escrow,
      encodeFunctionData({
        abi: liroEscrowAbi as Abi,
        functionName: "proposeToken",
        args: [token, 1n, 10n ** 12n],
      }),
    );
    await warp(3601);
    await admin(
      escrow,
      encodeFunctionData({
        abi: liroEscrowAbi as Abi,
        functionName: "activateToken",
        args: [token],
      }),
    );
    seller = await person("seller", facts);
    buyer = await person("buyer", facts);
    judge = await person("judge", facts);
    await admin(
      token,
      encodeFunctionData({
        abi: parseAbi(["function mint(address,uint256)"]),
        functionName: "mint",
        args: [buyer.evm, 10_000_000n],
      }),
    );
  }, 60_000);

  afterAll(() => {
    for (const s of sessions) s.lock();
    anvil?.kill("SIGKILL");
    rmSync(root, { recursive: true, force: true });
  });

  const HOUR = 3600;
  const DAY = 86_400;
  const makeOffer = async (over: Record<string, unknown> = {}) =>
    (
      await seller.run("/v2/pay/offer/create", {
        token: "native",
        price: (2n * QOR).toString(),
        deliverWindow: HOUR,
        confirmWindow: DAY,
        disputeWindow: DAY,
        termsHash: "ab".repeat(32),
        ...over,
      })
    ).offerId as string;
  const buy = async (offerId: string) => {
    const memberCard = buyer.card();
    const p = await buyer.run("/v2/pay/prepare", { offerId, memberCard });
    const paid = await buyer.run("/v2/pay", { offerId, memberCard, secret: p.secret });
    expect(paid.reqCommit).toBe(p.reqCommit); // pay makes the same commitment from the same card and secret
    return { orderId: paid.orderId as string, secret: p.secret as string, commit: p.reqCommit };
  };
  const stateOf = async (orderId: string) => {
    const [od] = (await pub.readContract({
      address: escrow,
      abi: liroEscrowAbi,
      functionName: "order",
      args: [orderId as Hex],
    })) as unknown as [{ state: number }];
    return od.state;
  };
  const refusal = async (p: Promise<unknown>) => {
    try {
      await p;
    } catch (e) {
      return e instanceof SignerError ? e.code : `other:${String(e)}`;
    }
    return "accepted";
  };
  const hexBytes = (h: string) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));

  it("a sale in QOR: offer, pay, request, deliver, confirm, claim, withdraw", async () => {
    const offerId = await makeOffer();
    const { orderId, secret, commit } = await buy(offerId);
    expect(await stateOf(orderId)).toBe(1);
    expect(await pub.getBalance({ address: escrow })).toBe(2n * QOR);
    const req = await buyer.run("/v2/pay/request", {
      offerId,
      orderId,
      secret,
      memberCard: buyer.card(),
      ownerCard: seller.card(),
    });
    const opened = openAccessRequest({
      chainId: "qorechain-diana",
      escrow: hexBytes(escrow),
      orderId: hexBytes(orderId),
      keys: seller.ks.handle.identity().seal,
      sealed: Uint8Array.from(Buffer.from(req.sealed as string, "base64url")),
    });
    const verdict = checkAccessRequest(opened as NonNullable<typeof opened>, {
      evmChainId: CHAIN,
      escrow: hexBytes(escrow),
      offerId: hexBytes(offerId),
      orderCommit: hexBytes(commit as string),
      memberPublicKey: () => buyer.ks.handle.identity().pqc.publicKey,
    });
    expect(verdict.ok).toBe(true);
    await seller.run("/v2/pay/deliver", { orderId, deliveryRef: "ee".repeat(32) });
    // the window is the chain's to judge: an early claim is refused by the simulation and nobody is asked
    const asked = seller.said.length;
    expect(await refusal(seller.run("/v2/pay/claim", { orderId }))).toBe("WOULD_REVERT");
    expect(seller.said).toHaveLength(asked);
    await buyer.run("/v2/pay/confirm", { orderId });
    await seller.run("/v2/pay/claim", { orderId });
    expect(await stateOf(orderId)).toBe(5);
    const before = await pub.getBalance({ address: seller.evm });
    const out = await seller.run("/v2/pay/withdraw", { token: "native" });
    expect(out.amount).toBe((2n * QOR).toString());
    expect((await pub.getBalance({ address: seller.evm })) - before).toBeGreaterThan(
      19n * 10n ** 17n,
    );
    expect(await pub.getBalance({ address: escrow })).toBe(0n);
    expect(buyer.said.join("\n")).toContain("2 QOR");
  }, 60_000);

  it("a token sale with an arbiter: allow, pay, deliver, dispute, decide, both withdraw", async () => {
    const offerId = await makeOffer({ token, price: "4000000", arbiter: judge.evm });
    const memberCard = buyer.card();
    const p = await buyer.run("/v2/pay/prepare", { offerId, memberCard });
    const body = { offerId, memberCard, secret: p.secret };
    expect(await refusal(buyer.run("/v2/pay", body))).toBe("NEEDS_APPROVAL");
    await buyer.run("/v2/pay/approve", { offerId });
    const { orderId } = await buyer.run("/v2/pay", body);
    await seller.run("/v2/pay/deliver", { orderId, deliveryRef: "ee".repeat(32) });
    await buyer.run("/v2/pay/dispute", { orderId });
    expect(await refusal(seller.run("/v2/pay/resolve", { orderId, toPayerBps: 0 }))).toBe(
      "NOT_AUTHORIZED",
    );
    await judge.run("/v2/pay/resolve", { orderId, toPayerBps: 2500 });
    // the mock token has decimals but no symbol: it is shown so, with its address
    expect(judge.said.at(-1)).toContain(
      "to the payer  1 (no symbol) = 1000000 raw units (token 0x",
    );
    expect(judge.said.at(-1)?.toLowerCase()).toContain(token.toLowerCase());
    expect((await buyer.run("/v2/pay/withdraw", { token })).amount).toBe("1000000");
    expect((await seller.run("/v2/pay/withdraw", { token })).amount).toBe("3000000");
  }, 60_000);

  it("the ways out: refund after the deadline, decline, a split after an unanswered dispute, a closed offer", async () => {
    const offerId = await makeOffer();
    const late = await buy(offerId);
    expect(await refusal(seller.run("/v2/pay/refund", { orderId: late.orderId }))).toBe(
      "WOULD_REVERT",
    );
    await warp(HOUR + 1);
    await judge.run("/v2/pay/refund", { orderId: late.orderId }); // anyone may; the PAYER is credited
    const declined = await buy(offerId);
    await seller.run("/v2/pay/decline", { orderId: declined.orderId });
    const disputed = await buy(offerId);
    await seller.run("/v2/pay/deliver", {
      orderId: disputed.orderId,
      deliveryRef: "ee".repeat(32),
    });
    await buyer.run("/v2/pay/dispute", { orderId: disputed.orderId });
    await warp(DAY + 1);
    await judge.run("/v2/pay/split", { orderId: disputed.orderId });
    expect((await buyer.run("/v2/pay/withdraw", { token: "native" })).amount).toBe(
      (5n * QOR).toString(), // 2 refunded, 2 declined, half of 2
    );
    expect((await seller.run("/v2/pay/withdraw", { token: "native" })).amount).toBe(QOR.toString());
    expect(await pub.getBalance({ address: escrow })).toBe(0n);
    await seller.run("/v2/pay/offer/close", { offerId });
    expect(await refusal(buy(offerId))).toBe("OFFER_CLOSED");
  }, 60_000);

  it("another contract at the address is refused by the masked code pin before anything is read", async () => {
    const target = resolveEscrow(net, {
      dev: true,
      env: { LIRO_ESCROW_ADDRESS: token, LIRO_ESCROW_CODEHASHES: RUNTIME_CODE_HASHES.LiroEscrow },
    });
    const live = liveEscrowContext(net, target as NonNullable<typeof target>);
    expect(await refusal(live.verifyIdentity())).toBe("CODEHASH_MISMATCH");
  });
});
