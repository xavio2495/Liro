import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isLiroError, type KeyResolver } from "@liro/envelope";
import { generateMnemonic } from "@qorechain/sdk";
import { encodeAbiParameters, keccak256, toBytes } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { issueCard } from "../src/card.js";
import type { ChainState } from "../src/chain.js";
import { type Network, SignerError } from "../src/config.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import { loadCards, restResolver } from "../src/resolver.js";
import {
  type DocRecord,
  openFile,
  parseDocId,
  type RoomChain,
  sealFile,
  viemRoomChain,
} from "../src/room.js";

// Reviewer-written probes for the seal/open CLI core: the contract reader against a local mock JSON-RPC
// node (loopback only, no chain), and open's trust and file rules.

const code = async (fn: () => unknown): Promise<string> => {
  try {
    await fn();
  } catch (e) {
    return e instanceof SignerError || isLiroError(e)
      ? (e as { code: string }).code
      : `other:${(e as Error).message?.slice(0, 80)}`;
  }
  return "OK";
};

describe("viemRoomChain: only an explicit UnknownDocument revert means 'not registered'", () => {
  type Mode =
    | "http500"
    | "unknownDoc"
    | "otherRevert"
    | "emptyData"
    | "badJson"
    | "redirect"
    | "record";
  let mode: Mode = "record";
  let server: Server;
  let net: Network;
  const CONTRACT = "0x201182cf11d32f379ad340202b4130b1cd12dea0";
  const sel = (sig: string) => keccak256(toBytes(sig)).slice(0, 10);
  const docId = new Uint8Array(32).fill(7);

  beforeAll(async () => {
    server = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const rq = JSON.parse(body || "{}") as { id?: number; method?: string };
        const reply = (o: unknown, status = 200) => {
          res.writeHead(status, { "content-type": "application/json" });
          res.end(JSON.stringify(o));
        };
        const id = rq.id ?? 1;
        if (mode === "http500") return reply({ error: "boom" }, 500);
        if (mode === "badJson") {
          res.writeHead(200);
          return res.end("<html>nope</html>");
        }
        if (mode === "redirect") {
          res.writeHead(302, { location: "http://127.0.0.1:9/evil" });
          return res.end();
        }
        if (mode === "unknownDoc")
          return reply({
            jsonrpc: "2.0",
            id,
            error: { code: 3, message: "execution reverted", data: sel("UnknownDocument()") },
          });
        if (mode === "otherRevert")
          return reply({
            jsonrpc: "2.0",
            id,
            error: { code: 3, message: "execution reverted", data: sel("NotOwner()") },
          });
        if (mode === "emptyData") return reply({ jsonrpc: "2.0", id, result: "0x" });
        const result = encodeAbiParameters(
          [
            { type: "address" },
            { type: "bytes32" },
            { type: "bytes32" },
            { type: "string" },
            { type: "bytes32" },
            { type: "uint64" },
          ],
          [
            "0xa4e3295b61c1f40f1718d19ce37e86e5ca6d820e",
            `0x${"11".repeat(32)}`,
            `0x${"22".repeat(32)}`,
            "ipfs://x",
            `0x${"33".repeat(32)}`,
            4n,
          ],
        );
        return reply({ jsonrpc: "2.0", id, result });
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as AddressInfo).port;
    net = {
      chainId: "qorechain-diana",
      rest: "https://r.invalid",
      rpc: "https://p.invalid",
      evmRpc: `http://127.0.0.1:${port}`,
    };
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));

  it("unknown document revert -> null (the only 'not registered')", async () => {
    mode = "unknownDoc";
    expect(await viemRoomChain(net, CONTRACT).getDocument(docId)).toBeNull();
  });

  for (const m of ["http500", "otherRevert", "emptyData", "badJson", "redirect"] as const) {
    it(`${m} -> NETWORK_UNAVAILABLE, never null`, async () => {
      mode = m;
      expect(await code(() => viemRoomChain(net, CONTRACT).getDocument(docId))).toBe(
        "NETWORK_UNAVAILABLE",
      );
    }, 20_000);
  }

  it("a good answer decodes: uploader, anchors, epoch", async () => {
    mode = "record";
    const r = await viemRoomChain(net, CONTRACT).getDocument(docId);
    expect(r?.epoch).toBe(4n);
    expect(r?.uploader.toLowerCase()).toBe("0xa4e3295b61c1f40f1718d19ce37e86e5ca6d820e");
    expect(Buffer.from(r?.manifestHash ?? []).toString("hex")).toBe("11".repeat(32));
    expect(Buffer.from(r?.bodyHash ?? []).toString("hex")).toBe("22".repeat(32));
    expect(Buffer.from(r?.memberSetDigest ?? []).toString("hex")).toBe("33".repeat(32));
  });

  it("hasAccess failures are NETWORK_UNAVAILABLE too", async () => {
    mode = "http500";
    expect(
      await code(() =>
        viemRoomChain(net, CONTRACT).hasAccess(docId, "0xa4e3295b61c1f40f1718d19ce37e86e5ca6d820e"),
      ),
    ).toBe("NETWORK_UNAVAILABLE");
  }, 20_000);

  it("a malformed contract address is refused before any request", () => {
    for (const bad of [
      "",
      "0x1234",
      "201182cf11d32f379ad340202b4130b1cd12dea0",
      `0x${"g".repeat(40)}`,
    ]) {
      expect(() => viemRoomChain(net, bad)).toThrow(SignerError);
    }
  });
});

describe("open: file rules and anchors", () => {
  const NET: Network = {
    chainId: "qorechain-diana",
    rest: "https://r.invalid",
    rpc: "https://p.invalid",
    evmRpc: "https://e.invalid",
  };
  const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);
  let owner: Identity;
  let bob: Identity;
  let dir: string;
  const ks = (w: Identity): Pick<ChainState, "pqc" | "kem"> => ({
    pqc: { registered: true, publicKey: w.pqc.publicKey },
    kem: { registered: true, publicKey: w.seal.mlkemPublicKey },
  });
  const resolverFor = (people: Identity[]): KeyResolver =>
    restResolver({
      net: NET,
      cards: new Map(
        people.map((w) => [w.address, issueCard(w, NET.chainId, ks(w), new Date(NOW - 3_600_000))]),
      ),
      readKeys: async (_n, a) => {
        const w = people.find((x) => x.address === a);
        return w ? ks(w) : { pqc: { registered: false }, kem: { registered: false } };
      },
    });
  const hex2b = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));
  const rec = (s: Awaited<ReturnType<typeof sealFile>>, up: Identity): DocRecord => ({
    uploader: up.evmAddress,
    manifestHash: hex2b(s.manifestHash),
    bodyHash: hex2b(s.bodyHash),
    uri: s.uri,
    memberSetDigest: hex2b(s.memberSetDigest),
    epoch: BigInt(s.epoch),
  });
  const chainOf = (r: DocRecord | null, hasAccess: boolean | "throw" = true): RoomChain => ({
    getDocument: async () => r,
    hasAccess: async () => {
      if (hasAccess === "throw") throw new SignerError("NETWORK_UNAVAILABLE", "503");
      return hasAccess;
    },
  });

  beforeAll(async () => {
    owner = await deriveIdentity(generateMnemonic(256));
    bob = await deriveIdentity(generateMnemonic(256));
    dir = mkdtempSync(join(tmpdir(), "liro-room-adv-"));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  let n = 0;
  async function sealOne(label = `adv-${n++}`) {
    const out = join(dir, label);
    const file = join(dir, `${label}.txt`);
    writeFileSync(file, "SECRET-PLAINTEXT-MARKER wire $2.0M");
    const docId = parseDocId(label);
    const s = await sealFile({
      id: owner,
      net: NET,
      file,
      docId,
      members: [owner.address, bob.address],
      epoch: 0n,
      outDir: out,
      resolver: resolverFor([owner, bob]),
      now: () => NOW,
    });
    return { s, docId, out };
  }
  const openArgs = (
    s: Awaited<ReturnType<typeof sealFile>>,
    docId: Uint8Array,
    chain: RoomChain,
    who = bob,
  ) => ({
    id: who,
    net: NET,
    envelopeFile: s.envelopeFile,
    docId,
    chain,
    resolver: resolverFor([owner, bob]),
  });

  it("plaintext file is mode 600, created once, and the summary never contains the plaintext", async () => {
    const { s, docId } = await sealOne();
    const sum = await openFile(openArgs(s, docId, chainOf(rec(s, owner))));
    expect(statSync(sum.outFile).mode & 0o777).toBe(0o600);
    expect(readFileSync(sum.outFile, "utf8")).toContain("SECRET-PLAINTEXT-MARKER");
    expect(JSON.stringify(sum)).not.toContain("SECRET-PLAINTEXT-MARKER");
  });

  it("an RPC failure on the record is NETWORK_UNAVAILABLE and nothing is written", async () => {
    const { s, docId } = await sealOne();
    const chain: RoomChain = {
      getDocument: async () => {
        throw new SignerError("NETWORK_UNAVAILABLE", "503");
      },
      hasAccess: async () => true,
    };
    expect(await code(() => openFile(openArgs(s, docId, chain)))).toBe("NETWORK_UNAVAILABLE");
    expect(existsSync(s.envelopeFile.replace(/\.envelope$/, ".plaintext"))).toBe(false);
  });

  it("contract bodyHash differs from the signed one -> BODY_NOT_ANCHORED, no plaintext on disk", async () => {
    const { s, docId } = await sealOne();
    const r = rec(s, owner);
    r.bodyHash = new Uint8Array(32).fill(9);
    expect(await code(() => openFile(openArgs(s, docId, chainOf(r))))).toBe("BODY_NOT_ANCHORED");
    expect(existsSync(s.envelopeFile.replace(/\.envelope$/, ".plaintext"))).toBe(false);
  });

  it("contract memberSetDigest differs -> SET_MISMATCH (envelope-level anchor), no plaintext on disk", async () => {
    const { s, docId } = await sealOne();
    const r = rec(s, owner);
    r.memberSetDigest = new Uint8Array(32).fill(9);
    expect(await code(() => openFile(openArgs(s, docId, chainOf(r))))).toBe("SET_MISMATCH");
    expect(existsSync(s.envelopeFile.replace(/\.envelope$/, ".plaintext"))).toBe(false);
  });

  it("a flipped bit in the body file is rejected before any plaintext is written", async () => {
    const { s, docId } = await sealOne();
    const body = new Uint8Array(readFileSync(s.bodyFile));
    body[0] = (body[0] as number) ^ 1;
    writeFileSync(s.bodyFile, body);
    const c = await code(() => openFile(openArgs(s, docId, chainOf(rec(s, owner)))));
    expect(c).not.toBe("OK");
    expect(existsSync(s.envelopeFile.replace(/\.envelope$/, ".plaintext"))).toBe(false);
  });

  it("a symlink planted at the plaintext path is not followed", async () => {
    const { s, docId } = await sealOne();
    const target = join(dir, "victim.txt");
    writeFileSync(target, "keep me");
    const { symlinkSync } = await import("node:fs");
    const out = s.envelopeFile.replace(/\.envelope$/, ".plaintext");
    symlinkSync(target, out);
    expect(await code(() => openFile(openArgs(s, docId, chainOf(rec(s, owner)))))).toBe("EXISTS");
    expect(readFileSync(target, "utf8")).toBe("keep me");
  });

  it("an RPC outage on the (informational) hasAccess read warns, writes the plaintext, and reports grantLive null", async () => {
    const { s, docId } = await sealOne();
    const sum = await openFile(openArgs(s, docId, chainOf(rec(s, owner), "throw")));
    expect(sum.grantLive).toBeNull();
    expect(sum.warnings.join(" ")).toContain("could not read this account's grant status");
    expect(readFileSync(sum.outFile, "utf8")).toContain("SECRET-PLAINTEXT-MARKER");
    expect(statSync(sum.outFile).mode & 0o777).toBe(0o600);
  });

  it("hasAccess false warns but still opens (decryption does not depend on the grant)", async () => {
    const { s, docId } = await sealOne();
    const sum = await openFile(openArgs(s, docId, chainOf(rec(s, owner), false)));
    expect(sum.grantLive).toBe(false);
    expect(sum.warnings.join(" ")).toContain("no live grant");
  });

  it("seal refuses a second run into the same directory and leaves the first files intact", async () => {
    const { s, out } = await sealOne("adv-repeat");
    const before = readFileSync(s.envelopeFile);
    const code2 = await code(() =>
      sealFile({
        id: owner,
        net: NET,
        file: join(dir, "adv-repeat.txt"),
        docId: parseDocId("adv-repeat"),
        members: [owner.address, bob.address],
        epoch: 0n,
        outDir: out,
        resolver: resolverFor([owner, bob]),
        now: () => NOW,
      }),
    );
    expect(code2).toBe("EXISTS");
    expect(Buffer.compare(before, readFileSync(s.envelopeFile))).toBe(0);
  });

  it("seal refuses a directory or a missing file instead of sealing garbage", async () => {
    for (const file of [dir, join(dir, "nope.txt")]) {
      const c = await code(() =>
        sealFile({
          id: owner,
          net: NET,
          file,
          docId: parseDocId("x"),
          members: [owner.address],
          epoch: 0n,
          outDir: join(dir, "o2"),
          resolver: resolverFor([owner]),
          now: () => NOW,
        }),
      );
      expect(c).not.toBe("OK");
    }
  });
});

describe("cards directory and ids", () => {
  it("loadCards ignores non-.json files but rejects a .json that is not a card; docId parsing refuses 0X, short and uppercase hex", () => {
    const d = mkdtempSync(join(tmpdir(), "liro-cards-adv-"));
    try {
      mkdirSync(join(d, "sub"));
      writeFileSync(join(d, "notes.txt"), "not a card");
      expect(loadCards(d).size).toBe(0);
      writeFileSync(join(d, "bad.json"), "{}");
      expect(() => loadCards(d)).toThrow(SignerError);
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
    for (const bad of [
      "0X" + "a".repeat(64),
      `0x${"a".repeat(63)}`,
      `0x${"A".repeat(64)}`,
      "",
      "UPPER",
      "a".repeat(65),
    ]) {
      expect(() => parseDocId(bad), bad).toThrow(SignerError);
    }
  });
});
