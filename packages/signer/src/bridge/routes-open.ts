import { v2 } from "@liro/envelope";
import { SignerError } from "../config.js";
import { b64u } from "./crypto.js";
import { type KeyRoute, reqBytes, reqString } from "./routes.js";

/**
 * `open/unwrap` (SPEC-BRIDGE §6.5): the one place a document-level secret crosses to the page, by design and limited to
 * the one document the person just confirmed. The bridge verifies the document in full against the chain, finds this
 * account's entry, checks the key commitment against the DEK, and returns ONLY the derived per-document body keys (never the
 * DEK, the room key, the seal seed or any cache). The terminal text comes from the verified manifest and report, never from
 * the request, and the keys are wiped on every path (refusal, lock, error).
 */
const DOC_ID = /^[0-9a-f]{64}$/;

function hex(b: Uint8Array): string {
  return Buffer.from(b).toString("hex");
}

type SignerRef = v2.UnwrappedForPage["manifest"]["signer"];

function describeSigner(ref: SignerRef): string {
  if (ref.kind === 1) return ref.account;
  if (ref.kind === 2) return `${ref.account} (through a device)`;
  return `an anonymous key ${hex(ref.publicKey).slice(0, 16)}`;
}

/** The V2 error codes that mean "this is not a document you can open", as the CLI names them. */
function mapOpenError(err: unknown): never {
  if (err instanceof SignerError) throw err;
  if (v2.isV2Error(err)) {
    if (err.code === "VERIFY_FAILED") {
      const failed = (err.detail as { failed?: string[] } | undefined)?.failed ?? [];
      throw new SignerError(
        "VERIFY_FAILED",
        `the document did not verify: ${failed.join(", ") || err.message}`,
      );
    }
    if (err.code === "MEMBER_BINDING_FAILED") {
      throw new SignerError("NOT_A_RECIPIENT", "this account is not a recipient of this document");
    }
    if (err.code === "KEY_COMMITMENT_MISMATCH") {
      throw new SignerError(
        "VERIFY_FAILED",
        "the document key does not match the key commitment in the manifest",
      );
    }
    throw new SignerError("VERIFY_FAILED", err.message);
  }
  throw err;
}

export const openUnwrap: KeyRoute = {
  fields: ["docId", "envelope"],
  async run(ctx, b) {
    const docIdHex = reqString(b, "docId", 64);
    if (!DOC_ID.test(docIdHex))
      throw new SignerError("BAD_PARAMS", "docId must be 64 hex characters");
    const envelope = reqBytes(b, "envelope");
    const chain = await ctx.chain();
    const handle = ctx.ks.handle;
    const verify = async (): Promise<v2.UnwrappedForPage> => {
      try {
        return await v2.unwrapForPage({
          envelopeBytes: envelope,
          docId: Uint8Array.from(Buffer.from(docIdHex, "hex")),
          reader: chain.reader,
          keys: chain.keys,
          contract: chain.contract,
          expected: chain.expected,
          address: handle.address,
          generations: handle.sealKeysToTry(),
        });
      } catch (err) {
        return mapOpenError(err);
      }
    };
    let out: v2.UnwrappedForPage | undefined;
    try {
      out = await verify();
      let done = out;
      const m = done.manifest;
      const passed = done.report.checks.filter((c) => c.status === "pass").length;
      const skipped = done.report.checks.filter((c) => c.status === "skip").map((c) => c.id);
      // every line is derived from the verified manifest and report: nothing here comes from the request
      await ctx.confirm({
        title: "open a document",
        lines: [
          `account       ${handle.address}`,
          `room          ${hex(m.roomId)}`,
          // the short id first: the page shows the same eight characters, so the person can tell WHICH document is asked for
          `document      ${docIdHex.slice(0, 8)}  (full id ${docIdHex}, version ${m.epoch})`,
          `written by    ${describeSigner(m.signer)}`,
          `checked       ${passed} checks passed${skipped.length > 0 ? `; NOT checked: ${skipped.join(", ")}` : ""}`,
          done.report.isCurrent
            ? "this is the current version"
            : "!! a NEWER version of this document exists on the chain",
          "this gives the page the key to decrypt this one document",
        ],
      });
      // the person may have taken a while: verify again NOW and use that result, so what is returned is as fresh as the yes
      const fresh = await verify();
      if (done.report.isCurrent && !fresh.report.isCurrent) {
        v2.wipePageKeys(fresh.keys);
        throw new SignerError(
          "VERIFY_FAILED",
          "a newer version of this document appeared while you were deciding: ask again",
        );
      }
      v2.wipePageKeys(done.keys);
      out = fresh;
      done = fresh;
      const k = done.keys;
      const wireSchedule = (s: { encKey: Uint8Array; noncePrefix: Uint8Array }) => ({
        encKey: b64u(s.encKey),
        noncePrefix: b64u(s.noncePrefix),
      });
      if (!k.memberFetchToken) {
        // never answer without it: a page without the token cannot download, and would not know why
        throw new SignerError(
          "INTERNAL_ERROR",
          "the envelope did not derive the member fetch token",
        );
      }
      const secret = {
        body: wireSchedule(k.body),
        ...(k.fileIndex ? { fileIndex: wireSchedule(k.fileIndex) } : {}),
        thumbs: Object.fromEntries(Object.entries(k.thumbs).map(([i, s]) => [i, wireSchedule(s)])),
        ...(k.roster ? { roster: wireSchedule(k.roster) } : {}),
        // what the page presents to the gateway to download this document as a member (its SHA-256 is the verifier
        // registered at upload); only the key holder can make it, so it is made here and handed over sealed
        memberFetchToken: b64u(k.memberFetchToken as Uint8Array),
      };
      const plain = new TextEncoder().encode(JSON.stringify(secret));
      try {
        return {
          sealed: ctx.sealResult(plain),
          bodyCtx: b64u(done.bodyCtx),
          // the manifest's own value, checked against the DEK by this bridge: the page can only compare it with the manifest
          bodyCommit: b64u(done.bodyCommit),
          // this member's own leaf in the manifest's tree, from the entry that was opened (not a secret): the gateway's chain
          // policy wants it with a member token request, and only the signer can make it (the page cannot unwrap the entry)
          memberLeaf: hex(done.memberLeaf),
          verified: {
            epoch: m.epoch.toString(),
            isCurrent: done.report.isCurrent,
            passed,
            notChecked: skipped,
            notes: done.report.notes,
          },
        };
      } finally {
        plain.fill(0);
      }
    } finally {
      if (out) v2.wipePageKeys(out.keys);
    }
  },
};

export const OPEN_ROUTES: Record<string, KeyRoute> = {
  "/v2/open/unwrap": openUnwrap,
};
