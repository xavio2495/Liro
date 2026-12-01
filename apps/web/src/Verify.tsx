import type { RecipientCard } from "@qorechain/qoreseal";
import { useRef, useState } from "react";
import { type Client, roomReader } from "./chain.js";
import { CONFIG } from "./config.js";
import type { Hex } from "./model.js";
import { restKeyReader } from "./rest.js";
import { type VerifyReport, verifyEnvelope } from "./verify.js";

interface Files {
  envelope?: { name: string; bytes: Uint8Array };
  body?: { name: string; bytes: Uint8Array };
  cards: RecipientCard[];
  ignored: string[];
}

/** Sort dropped files by what they are: .envelope, .body, or a card (*.json). Anything else is listed, never guessed at. */
async function classify(list: FileList | File[]): Promise<Files> {
  const out: Files = { cards: [], ignored: [] };
  for (const f of Array.from(list)) {
    const bytes = new Uint8Array(await f.arrayBuffer());
    if (f.name.endsWith(".envelope")) out.envelope = { name: f.name, bytes };
    else if (f.name.endsWith(".body")) out.body = { name: f.name, bytes };
    else if (f.name.endsWith(".json")) {
      try {
        const card = JSON.parse(new TextDecoder().decode(bytes)) as RecipientCard;
        if (card?.version === 1 && typeof card.address === "string") out.cards.push(card);
        else out.ignored.push(`${f.name} (not a recipient card)`);
      } catch {
        out.ignored.push(`${f.name} (not JSON)`);
      }
    } else out.ignored.push(f.name);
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

  async function run(list: FileList | File[]) {
    setErr(null);
    setReport(null);
    const f = await classify(list);
    setFiles(f);
    if (!f.envelope)
      return setErr(
        "drop the .envelope file (optionally with its .body and member card .json files)",
      );
    setBusy(true);
    try {
      setReport(
        await verifyEnvelope({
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
            ) : (
              <span className="badge fail">NOT VERIFIED</span>
            )}{" "}
            <span className="note">
              {report.ok
                ? "signed by the recorded uploader, anchored by the contract, for the member set it records"
                : "at least one public check failed, or a required one could not be completed"}
            </span>
          </div>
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
