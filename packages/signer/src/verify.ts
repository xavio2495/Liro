import { readFileSync, statSync } from "node:fs";
import {
  type Hex,
  type KeyReader,
  pinnedContractInfo,
  type RoomReader,
  type VerifyReport,
  verifyEnvelopePublic,
} from "@liro/envelope";
import { hexToBytes } from "viem";
import { MAX_CARD_AGE_MS } from "./card.js";
import { type Network, SignerError } from "./config.js";
import { contractCodeHash, resolvePin } from "./evm.js";
import { READ_LIMITS, readBounded } from "./files.js";
import { escapeControl, redactShort } from "./redact.js";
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

const readEnvelope = (file: string): Uint8Array =>
  new Uint8Array(readBounded(file, READ_LIMITS.envelope, "envelope"));
const readBody = (file: string): Uint8Array =>
  new Uint8Array(readBounded(file, READ_LIMITS.body, "body"));

export { resolvePin };

export function assertMaxAge(maxAgeMs: number | undefined): void {
  if (maxAgeMs !== undefined && (!(maxAgeMs > 0) || maxAgeMs > MAX_CARD_AGE_MS)) {
    throw new SignerError("INVALID_ARGUMENT", "max card age must be above 0 and at most 365 days");
  }
}

/** A path that must be an existing regular file; anything else is a usage error, before any network. */
export function requireFile(path: string, what: string, limit?: number): void {
  let size = -1;
  try {
    const st = statSync(path);
    if (st.isFile()) size = st.size;
  } catch {
    // falls through
  }
  if (size < 0) throw new SignerError("FILE_NOT_FOUND", `${what} ${path} is not an existing file`);
  // An oversized input is a usage error, found before any network call (readBounded enforces it again at read time).
  if (limit !== undefined && size > limit) {
    throw new SignerError(
      "FILE_TOO_LARGE",
      `${what} ${path} is ${size} bytes; the limit is ${limit}`,
    );
  }
}

export async function verifyEnvelopeFile(a: VerifyArgs): Promise<VerifyOutcome> {
  const { pinned } = resolvePin(a.contract, a.expectCodeHash);
  assertMaxAge(a.maxAgeMs);

  let codeHash: string | null = null;
  let codeHashError: string | undefined;
  try {
    codeHash = await (a.codeHash ? a.codeHash() : contractCodeHash(a.net, a.contract));
  } catch (err) {
    if (err instanceof SignerError && err.code === "NO_CONTRACT") codeHash = null;
    else codeHashError = redactShort(String(err instanceof Error ? err.message : err), 200);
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
    envelopeBytes: readEnvelope(a.envelopeFile),
    ...(a.bodyFile ? { bodyBytes: readBody(a.bodyFile) } : {}),
    ...(a.cards ? { cards: [...a.cards.values()] } : {}),
    reader,
    keys,
    // The envelope builds the contract identity: the default deployment carries the owner pin, so a gateway that
    // lies about the owner's ML-DSA key is caught; any other contract has only the caller's --expect-codehash.
    contract: {
      ...pinnedContractInfo(a.contract, codeHash, codeHashError),
      pinnedCodeHash: pinned,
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
  // An AUTHENTIC verdict says what it did not look at: no body file, or no cards, means those checks were skipped.
  const notChecked = report.unchecked.length
    ? ` (${report.unchecked.map((u) => `${u} not checked`).join(", ")})`
    : "";
  const verdict = ok
    ? `AUTHENTIC${notChecked}: signed by the uploader on chain, anchored by the pinned contract (nobody decrypted anything)`
    : failed
      ? "NOT VERIFIED: at least one check failed"
      : "PARTIALLY VERIFIED, not authentic: no check failed, but a required check could not be completed";
  return { report: { ...report, ok }, exitCode, verdict };
}

export function formatReport(o: VerifyOutcome): string {
  const tag = { pass: "PASS", fail: "FAIL", skip: "SKIP" } as const;
  // titles and details can carry text from the envelope, the cards or the gateway: made printable, one line each
  const lines = o.report.checks.map((c) =>
    escapeControl(
      `${tag[c.status]}  ${c.id.padEnd(9)} ${c.title}${c.detail ? `: ${c.detail}` : ""}`,
    ),
  );
  return [...lines, "", escapeControl(o.verdict)].join("\n");
}
