import type { RecipientCard } from "@qorechain/qoreseal";
import { useRef, useState } from "react";
import { type Client, readCodeHash, roomReader } from "./chain.js";
import { CONFIG } from "./config.js";
import type { Hex } from "./model.js";
import { planFiles } from "./plan.js";
import { restKeyReader } from "./rest.js";
import { type VerifyReport, verifyEnvelope } from "./verify.js";

interface Files {
  envelope?: { name: string; bytes: Uint8Array };
  body?: { name: string; bytes: Uint8Array };
  cards: RecipientCard[];
  ignored: string[];
  errors: string[];
}

/** Sort dropped files by what they are (see planFiles) and read only the ones that will be used. */
async function classify(list: FileList | File[]): Promise<Files> {
  const all = Array.from(list);
  const plan = planFiles(all.map((f) => ({ name: f.name, size: f.size })));
  const out: Files = { cards: [], ignored: [...plan.ignored], errors: [...plan.errors] };
  if (plan.errors.length > 0) return out;
  const read = async (i: number) => new Uint8Array(await (all[i] as File).arrayBuffer());
  if (plan.envelope !== undefined) {
    out.envelope = { name: (all[plan.envelope] as File).name, bytes: await read(plan.envelope) };
  }
  if (plan.body !== undefined) {
    out.body = { name: (all[plan.body] as File).name, bytes: await read(plan.body) };
  }
  for (const i of plan.cards) {
    const name = (all[i] as File).name;
    try {
      const card = JSON.parse(new TextDecoder().decode(await read(i))) as RecipientCard;
      if (card?.version === 1 && typeof card.address === "string") out.cards.push(card);
      else out.ignored.push(`${name} (not a recipient card)`);
    } catch {
      out.ignored.push(`${name} (not JSON)`);
    }
  }
  return out;
}

const MARK = { pass: "PASS", fail: "FAIL", skip: "SKIP" } as const;

export function Verify({ client, contract }: { client: Client; contract: Hex }) {
  const [over, setOver] = useState(false);
  const [files, setFiles] = useState<Files | null>(null);
  const [report, setReport] = useState<VerifyReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const pick = useRef<HTMLInputElement>(null);
  const isDefault = contract.toLowerCase() === CONFIG.contract.toLowerCase();

  async function run(list: FileList | File[]) {
    setErr(null);
    setReport(null);
    const f = await classify(list);
    setFiles(f);
    if (f.errors.length > 0) return setErr(f.errors.join("; "));
    if (!f.envelope)
      return setErr(
        "drop the .envelope file (optionally with its .body and member card .json files)",
      );
    setBusy(true);
    try {
      let codeHash: Hex | null = null;
      let codeHashError: string | undefined;
      try {
        codeHash = await readCodeHash(client, contract);
      } catch (e) {
        codeHashError = (e instanceof Error ? e.message : String(e)).slice(0, 200);
      }
      const contractInfo = {
        address: contract,
        codeHash,
        ...(codeHashError ? { codeHashError } : {}),
        pinnedCodeHash: CONFIG.codeHash,
        isDefault: contract.toLowerCase() === CONFIG.contract.toLowerCase(),
      };
      setReport(
        await verifyEnvelope({
          contract: contractInfo,
          envelopeBytes: f.envelope.bytes,
          ...(f.body ? { bodyBytes: f.body.bytes } : {}),
          cards: f.cards,
          reader: roomReader(client, contract),
          keys: restKeyReader(CONFIG.rest),
          expected: { chainId: CONFIG.chainId, appId: CONFIG.appId, purpose: CONFIG.purpose },
          nowMs: Date.now(),
        }),
      );
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <section className="card">
        <h2>Verify an envelope: no secret needed</h2>
        {!isDefault && (
          <div className="banner err">
            WARNING: this is not the default Liro room contract ({CONFIG.contract}). Anyone can
            deploy a contract that vouches for any file. Results below are only trustworthy if this
            contract's code is the pinned LiroDataRoom; the contract check says so.
          </div>
        )}
        <p className="note" hidden={report !== null}>
          Drop an <code>.envelope</code> file, optionally with its <code>.body</code> and members'
          card <code>.json</code> files. Everything is checked in this page against the contract and
          the on-chain key registry: who signed it, for which members, at which epoch. Nothing is
          decrypted and no key ever enters the page.
        </p>
        <div
          className={`drop${over ? " over" : ""}${report ? " compact" : ""}`}
          onDragOver={(e) => {
            e.preventDefault();
            setOver(true);
          }}
          onDragLeave={() => setOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setOver(false);
            void run(e.dataTransfer.files);
          }}
        >
          Drop files here, or{" "}
          <button type="button" onClick={() => pick.current?.click()}>
            choose files
          </button>
          <input
            ref={pick}
            type="file"
            multiple
            hidden
            onChange={(e) => e.target.files && void run(e.target.files)}
          />
        </div>
        {files && (
          <p className="note">
            envelope: {files.envelope?.name ?? "—"} · body: {files.body?.name ?? "—"} · cards:{" "}
            {files.cards.length}
            {files.ignored.length > 0 && ` · ignored: ${files.ignored.join(", ")}`}
          </p>
        )}
        {err && <div className="banner err">{err}</div>}
        {busy && <div className="banner">verifying…</div>}
      </section>

      {report && (
        <section className="card">
          <div className="verdict">
            {report.ok ? (
              <span className="badge pass">AUTHENTIC</span>
            ) : report.partial ? (
              <span className="badge skip">PARTIALLY VERIFIED</span>
            ) : (
              <span className="badge fail">NOT VERIFIED</span>
            )}{" "}
            <span className="note">
              {report.ok
                ? "signed by the recorded uploader, anchored by the contract, for the member set it records"
                : report.partial
                  ? "nothing failed, but a required check could not be completed; do not treat this as authentic"
                  : "at least one public check failed, or a required one could not be completed"}
            </span>
          </div>
          <p className="note">
            Checked against contract <code>{contract}</code>
            {isDefault ? " (the default Liro room)." : "."}
          </p>
          {report.checks.map((c) => (
            <div className="check" key={c.id}>
              <span className={`badge ${c.status}`}>{MARK[c.status]}</span>
              <span>{c.title}</span>
              <span className="detail">{c.detail}</span>
            </div>
          ))}
          <p className="note">
            Not shown here, because it needs a member's key: that your own entry unwraps and the
            body decrypts. Use <code>liro-signer open</code>.
          </p>
        </section>
      )}
    </>
  );
}
