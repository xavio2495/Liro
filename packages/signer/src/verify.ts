import { readFileSync, statSync } from "node:fs";
import {
  type Hex,
  type KeyReader,
  type RoomReader,
  type VerifyReport,
  verifyEnvelopePublic,
} from "@liro/envelope";
import { hexToBytes } from "viem";
import { MAX_CARD_AGE_MS } from "./card.js";
import { type Network, SignerError } from "./config.js";
import { contractCodeHash, DEFAULT_CODE_HASH, DEFAULT_CONTRACT } from "./evm.js";
import { restResolver } from "./resolver.js";
import { APP_ID, MAX_FILE_BYTES, PURPOSE, viemRoomChain } from "./room.js";

export interface VerifyArgs {
  net: Network;
  envelopeFile: string;
  bodyFile?: string;
  cards?: ReadonlyMap<string, import("@qorechain/qoreseal").RecipientCard>;
  contract: string;
  /** Required for any contract other than the default; the default has a built-in pin. */
  expectCodeHash?: string;
  /** If given, the manifest's own docId must equal it. */
  docId?: Uint8Array;
  maxAgeMs?: number;
  nowMs?: number;
  /** Test seams. */
  reader?: RoomReader;
  keys?: KeyReader;
  codeHash?: () => Promise<string>;
}

export interface VerifyOutcome {
  report: VerifyReport;
  /** 0 authentic, 1 a check failed, 3 nothing failed but a required check could not be done. */
  exitCode: 0 | 1 | 3;
  verdict: string;
}

function readCapped(file: string): Uint8Array {
  if (statSync(file).size > MAX_FILE_BYTES + 1024) {
    throw new SignerError("FILE_TOO_LARGE", `${file} is larger than ${MAX_FILE_BYTES} bytes`);
  }
  return new Uint8Array(readFileSync(file));
}

/** Everything that can be checked without a secret: signature, contract anchor, member set, epoch. No decryption. */
/** The code-hash pin to check against, or a usage error. Needs no network. */
export function resolvePin(contract: string, expectCodeHash?: string) {
  const isDefault = contract.toLowerCase() === DEFAULT_CONTRACT;
  const pinned = (expectCodeHash ?? (isDefault ? DEFAULT_CODE_HASH : undefined))?.toLowerCase();
  if (!pinned) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `${contract} is not the default contract; pass --expect-codehash <keccak256 of its runtime code>`,
    );
  }
  if (!/^0x[0-9a-f]{64}$/.test(pinned)) {
    throw new SignerError("INVALID_ARGUMENT", "--expect-codehash must be 0x + 64 hex characters");
  }
  return { pinned, isDefault };
}

export function assertMaxAge(maxAgeMs: number | undefined): void {
  if (maxAgeMs !== undefined && (!(maxAgeMs > 0) || maxAgeMs > MAX_CARD_AGE_MS)) {
    throw new SignerError("INVALID_ARGUMENT", "max card age must be above 0 and at most 365 days");
  }
}

/** A path that must be an existing regular file; anything else is a usage error, before any network. */
export function requireFile(path: string, what: string): void {
  let ok = false;
  try {
    ok = statSync(path).isFile();
  } catch {
    // falls through
  }
  if (!ok) throw new SignerError("FILE_NOT_FOUND", `${what} ${path} is not an existing file`);
}

export async function verifyEnvelopeFile(a: VerifyArgs): Promise<VerifyOutcome> {
  const { pinned, isDefault } = resolvePin(a.contract, a.expectCodeHash);
  assertMaxAge(a.maxAgeMs);

  let codeHash: string | null = null;
  let codeHashError: string | undefined;
  try {
    codeHash = await (a.codeHash ? a.codeHash() : contractCodeHash(a.net, a.contract));
  } catch (err) {
    if (err instanceof SignerError && err.code === "NO_CONTRACT") codeHash = null;
    else codeHashError = String(err instanceof Error ? err.message : err).slice(0, 200);
  }

  const chain = viemRoomChain(a.net, a.contract);
  const reader: RoomReader = a.reader ?? {
    getDocument: (docId: Hex) => chain.getDocument(hexToBytes(docId)),
  };
  const resolver = restResolver({ net: a.net });
  const keys: KeyReader = a.keys ?? {
    get: async (address) => {
      const r = await resolver.resolve(address);
      return { mldsa: r?.mldsaPublicKey, kem: r?.mlkemPublicKey };
    },
  };

  const report = await verifyEnvelopePublic({
    envelopeBytes: readCapped(a.envelopeFile),
    ...(a.bodyFile ? { bodyBytes: readCapped(a.bodyFile) } : {}),
    ...(a.cards ? { cards: [...a.cards.values()] } : {}),
    reader,
    keys,
    contract: {
      address: a.contract,
      codeHash,
      ...(codeHashError ? { codeHashError } : {}),
      pinnedCodeHash: pinned,
      isDefault,
    },
    expected: { chainId: a.net.chainId, appId: APP_ID, purpose: PURPOSE },
    nowMs: a.nowMs ?? Date.now(),
    ...(a.maxAgeMs !== undefined ? { maxCardAgeMs: a.maxAgeMs } : {}),
  });

  // --doc names the document the caller thinks they are checking: the manifest must be that one.
  let docMismatch = false;
  if (a.docId) {
    const want = `0x${Buffer.from(a.docId).toString("hex")}`;
    docMismatch = report.docId !== want;
    report.checks.unshift({
      id: "doc",
      title: "document id matches --doc",
      status: docMismatch ? "fail" : "pass",
      detail: docMismatch
        ? `the manifest is for ${report.docId ?? "an unreadable docId"}, not ${want}`
        : want,
    });
  }
  const failed = docMismatch || report.checks.some((c) => c.status === "fail");
  const ok = report.ok && !docMismatch;
  const exitCode = ok ? 0 : failed ? 1 : 3;
  const verdict = ok
    ? "AUTHENTIC: signed by the uploader on chain, anchored by the pinned contract (nobody decrypted anything)"
    : failed
      ? "NOT VERIFIED: at least one check failed"
      : "PARTIALLY VERIFIED, not authentic: no check failed, but a required check could not be completed";
  return { report: { ...report, ok }, exitCode, verdict };
}

export function formatReport(o: VerifyOutcome): string {
  const tag = { pass: "PASS", fail: "FAIL", skip: "SKIP" } as const;
  const lines = o.report.checks.map(
    (c) => `${tag[c.status]}  ${c.id.padEnd(9)} ${c.title}${c.detail ? `: ${c.detail}` : ""}`,
  );
  return [...lines, "", o.verdict].join("\n");
}
