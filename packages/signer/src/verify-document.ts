import { RUNTIME_CODE_HASHES } from "@liro/abi";
import { LIRO, PROFILES, v2 } from "@liro/envelope";
import {
  ChainTrustError,
  confirmRotation,
  createLightClient,
  gatewayReport,
  type LightClient,
  ProofError,
  rpcTxSource,
  type TrustReport,
  trustReport,
} from "@liro/lightproof";
import { chainContextFrom } from "./bridge/chain-context.js";
import type { ChainContext } from "./bridge/routes.js";
import { type Network, SignerError } from "./config.js";
import { READ_LIMITS, readBounded } from "./files.js";
import { type Fact, lightChainContext } from "./light-reader.js";
import { redactShort } from "./redact.js";
import { v2Addresses } from "./v2-addresses.js";

/**
 * `verify-document <envelope> [--light]`: the keyless check of a published V2 document (nobody decrypts anything). By default
 * the chain facts come from the gateway and the answer says so. With `--light` each fact is read from chain state and checked
 * against block headers (`@liro/lightproof`) and the answer lists, fact by fact, what was PROVEN and what still came from the
 * gateway. A failure of the light client is a failure of the check: there is never a quiet fall back to the gateway.
 */
export interface VerifyDocumentArgs {
  net: Network;
  envelopeFile: string;
  light: boolean;
  /** independent nodes to cross-check every header against (`--witness`) */
  witnessRpcs?: readonly string[];
}

export interface VerifyDocumentDeps {
  createClient?: typeof createLightClient;
  /** tests: the rotation-transaction proof (default: lightproof's confirmRotation over the network's RPC) */
  rotation?: NonNullable<Parameters<typeof lightChainContext>[0]["rotation"]>;
  /** the gateway chain context (default: the one built from the environment) */
  gateway?: () => Promise<ChainContext>;
}

export interface DocumentOutcome {
  report: v2.VerifyReportV2;
  docId: string;
  signer: string | null;
  trust: TrustReport;
  facts: Fact[];
  /** the header the proven facts were checked against (light mode) */
  header?: { stateHeight: number; blockTime?: string };
  verdict: string;
  exitCode: 0 | 1 | 3;
}

export const NO_PIN_SENTENCE = (profile: string): string =>
  `no checkpoint is pinned for ${profile}, so --light cannot run: run without --light to check against the gateway (and be told that it did).`;

export async function verifyDocumentFile(
  a: VerifyDocumentArgs,
  d: VerifyDocumentDeps = {},
): Promise<DocumentOutcome> {
  const profileId = a.net.profile ?? "diana";
  const profile = PROFILES[profileId as keyof typeof PROFILES];
  if (a.light && !profile?.lightClient)
    throw new SignerError("NO_LIGHT_PIN", NO_PIN_SENTENCE(profileId));
  const addrs = v2Addresses(a.net);
  if (!addrs.rooms) {
    throw new SignerError(
      "NOT_CONFIGURED",
      "no LiroRooms address is known for this network (set LIRO_ROOMS_ADDRESS)",
    );
  }

  const gatewayCtx = (): Promise<ChainContext> => {
    if (d.gateway) return d.gateway();
    const f = chainContextFrom(a.net);
    if (!f)
      return Promise.reject(
        new SignerError("NOT_CONFIGURED", "no LiroRooms address is known for this network"),
      );
    return f();
  };

  const envelopeBytes = new Uint8Array(
    readBounded(a.envelopeFile, READ_LIMITS.envelope, "envelope"),
  );
  let docId: Uint8Array;
  let signer: string | null;
  let roomId: Uint8Array;
  try {
    const env = v2.decodeEnvelopeV2(envelopeBytes);
    const m = v2.decodeManifest(env.manifestBytes);
    roomId = m.roomId;
    docId =
      m.epoch === 0n
        ? v2.docIdEpoch0(m.roomId, v2.manifestHashOfBytes(env.manifestBytes))
        : m.docIdField;
    signer = m.signer.kind === 3 ? null : m.signer.account;
  } catch (err) {
    throw new SignerError(
      "ENVELOPE_INVALID",
      `this is not a V2 document envelope: ${redactShort(String(err instanceof Error ? err.message : err), 160)}`,
    );
  }

  let ctx: ChainContext;
  let trust: TrustReport;
  let facts: Fact[];
  let header: DocumentOutcome["header"];
  let client: LightClient | undefined;
  let lightFacts: (() => Fact[]) | undefined;

  if (a.light) {
    const lc = (profile as NonNullable<typeof profile>).lightClient as NonNullable<
      NonNullable<typeof profile>["lightClient"]
    >;
    client = (d.createClient ?? createLightClient)({
      chainId: profile.chainId,
      checkpoint: { chainId: profile.chainId, ...lc.checkpoint },
      cometRpc: a.net.rpc,
      // lets concurrent storage reads share one eth_getProof request
      ...(a.net.evmRpc ? { evmRpc: a.net.evmRpc } : {}),
      trustingPeriodSeconds: lc.trustingPeriodSeconds,
      ...(a.witnessRpcs?.length ? { witnessRpcs: a.witnessRpcs } : {}),
    });
    // what lightproof cannot prove yet is asked of the gateway, lazily, and labelled as such
    let gw: Promise<ChainContext> | undefined;
    const gateway = () => (gw ??= gatewayCtx());
    try {
      const height = await client.latestStateHeight();
      const built = await lightChainContext({
        client,
        height,
        roomsAddress: addrs.rooms,
        prefetch: { roomId, docId, ...(signer ? { signerAccount: signer } : {}) },
        pinnedCodeHashes: [RUNTIME_CODE_HASHES.LiroRooms.toLowerCase()],
        expected: {
          chainId: LIRO.chainId,
          evmChainId: a.net.evmChainId ?? LIRO.evmChainId,
          appId: LIRO.appId,
          purpose: LIRO.purpose,
        },
        ...(addrs.keyStatus ? { keyStatusAddress: addrs.keyStatus } : {}),
        rotation:
          d.rotation ??
          ((cert) =>
            confirmRotation({
              headers: (client as LightClient).chain,
              source: rpcTxSource({ cometRpc: a.net.rpc }),
              txHash: cert.rotationTxHash,
              height: Number(cert.rotationHeight),
              expectedAccount: cert.account,
            })),
        gateway: {
          cardsNotBefore: async (acc) => (await gateway()).reader.cardsNotBefore?.(acc) ?? null,
          rotationConfirmed: async (cert) =>
            (await gateway()).reader.rotationConfirmed?.(cert) ?? "unverifiable",
        },
      });
      // A witness the person configured is a cross-check they asked for. One that does not answer means the check ran against
      // a single source after all, which is exactly what asking for a witness was meant to prevent: that is a failure, not a
      // warning to read, and never a quiet downgrade.
      const silent = built.header.warnings.filter((w) => w.kind === "witness-unreachable");
      if (a.witnessRpcs?.length && silent.length > 0) {
        throw new SignerError(
          "LIGHT_CLIENT_FAILED",
          `the light client check FAILED (WITNESS): a witness you configured did not answer for block ${silent[0]?.height}, so the cross-check did not run. Nothing was verified, and this did not fall back to a single source. Check the --witness address, or run without --witness.`,
        );
      }
      ctx = built.ctx;
      header = {
        stateHeight: built.header.stateHeight,
        ...(built.header.blockTime ? { blockTime: built.header.blockTime } : {}),
      };
      trust = trustReport(built.header, client.witnessCount);
      lightFacts = () => built.provenance.list();
    } catch (err) {
      throw lightFailure(err);
    }
  } else {
    ctx = await gatewayCtx();
    trust = gatewayReport();
  }

  let report: v2.VerifyReportV2;
  try {
    report = await v2.verifyV2({
      envelopeBytes,
      docId,
      reader: ctx.reader,
      keys: ctx.keys,
      contract: ctx.contract,
      expected: ctx.expected,
    });
  } catch (err) {
    throw a.light ? lightFailure(err) : err;
  }
  facts = lightFacts
    ? lightFacts()
    : [{ name: "every fact read from the chain", source: "gateway" }];

  const failed = report.checks.some((c) => c.status === "fail");
  const exitCode = report.ok ? 0 : failed ? 1 : 3;
  const notChecked = report.unchecked.length
    ? ` (${report.unchecked.map((u) => `${u} not checked`).join(", ")})`
    : "";
  const verdict = report.ok
    ? `AUTHENTIC${notChecked}: signed by the uploader on chain and anchored by the pinned contract (nobody decrypted anything)`
    : failed
      ? "NOT VERIFIED: at least one check failed"
      : "PARTIALLY VERIFIED, not authentic: no check failed, but a required check could not be completed";
  return {
    report,
    docId: `0x${Buffer.from(docId).toString("hex")}`,
    signer,
    trust,
    facts,
    ...(header ? { header } : {}),
    verdict,
    exitCode,
  };
}

/** A light-client failure is a failed check, said in one sentence, never turned into a fall back to the gateway. */
function lightFailure(err: unknown): Error {
  if (err instanceof ChainTrustError) {
    const hint =
      err.code === "EXPIRED"
        ? " The pinned checkpoint is older than the trusting period: refresh the network's checkpoint (see ProfileLightClient in packages/envelope/src/profiles.ts)."
        : "";
    return new SignerError(
      "LIGHT_CLIENT_FAILED",
      `the light client check FAILED (${err.code}): ${redactShort(err.message, 200)}. Nothing was verified, and this did not fall back to the gateway.${hint}`,
    );
  }
  if (err instanceof ProofError) {
    return new SignerError(
      "LIGHT_CLIENT_FAILED",
      `a proof did NOT verify: ${redactShort(err.message, 200)}. Nothing was verified, and this did not fall back to the gateway.`,
    );
  }
  return err instanceof Error ? err : new Error(String(err));
}

const SOURCE_TEXT: Record<string, string> = {
  proven: "proven against block headers",
  gateway: "from the gateway (not proven)",
  // the verifier's own sentence, so the report and the check say the same thing
  unverifiable: `unverifiable: ${v2.KEY_CHANGE_UNVERIFIABLE}`,
  "not-checked": "not checked",
};

const MARK: Record<string, string> = { pass: "pass", fail: "FAIL", skip: "skip" };

/** The human report: the verdict, the checks, how the chain facts were obtained, and what that does not cover. */
export function formatDocumentReport(o: DocumentOutcome): string {
  const lines = [o.verdict, ""];
  lines.push(`document  ${o.docId}`);
  lines.push(`signer    ${o.signer ?? "a one-time sender key (the sender chose not to be named)"}`);
  if (o.report.epoch !== undefined)
    lines.push(
      `version   ${o.report.epoch}${o.report.isCurrent ? "" : " (an older one: a newer is recorded)"}`,
    );
  lines.push("", "checks:");
  for (const c of o.report.checks)
    lines.push(`  [${MARK[c.status] ?? c.status}] ${c.title}: ${redactShort(c.detail, 200)}`);
  lines.push("", `how the chain was read: ${o.trust.summary}`);
  for (const f of o.facts) {
    const how = SOURCE_TEXT[f.source];
    lines.push(`  - ${f.name}: ${how}`);
  }
  for (const w of o.trust.warnings) lines.push(`warning: ${w}`);
  if (o.trust.caveats.length) {
    lines.push("", "what this does not cover:");
    for (const c of o.trust.caveats) lines.push(`  - ${c}`);
  }
  return lines.join("\n");
}
