import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Audit } from "./Audit.js";
import { type Client, makeClient, readBlockTimes, readHasAccess, readRoomEvents } from "./chain.js";
import { CONFIG } from "./config.js";
import { Documents } from "./Documents.js";
import { Limits } from "./Limits.js";
import { buildRoom, type Hex, type RoomView } from "./model.js";
import { Verify } from "./Verify.js";

type Tab = "documents" | "audit" | "verify" | "limits";
const TABS: ReadonlyArray<[Tab, string]> = [
  ["documents", "Documents & grants"],
  ["audit", "Audit log"],
  ["verify", "Verify envelope"],
  ["limits", "Honest limits"],
];

export interface Loaded {
  room: RoomView;
  /** hasAccess(docId, recipient) straight from the contract; absent if the call failed. */
  access: ReadonlyMap<string, boolean>;
  /** Block timestamps (unix seconds) for the newest events. */
  times: ReadonlyMap<bigint, bigint>;
  head: bigint;
  eventCount: number;
}
export const accessKey = (docId: Hex, recipient: Hex) => `${docId}|${recipient.toLowerCase()}`;

const isAddr = (s: string): s is Hex => /^0x[0-9a-fA-F]{40}$/.test(s);

/** Run `fn` over `items` with at most `n` in flight. */
async function pool<T>(items: readonly T[], n: number, fn: (x: T) => Promise<void>) {
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(n, items.length) }, async () => {
      while (i < items.length) await fn(items[i++] as T);
    }),
  );
}

export function App() {
  const [tab, setTab] = useState<Tab>("documents");
  const [contract, setContract] = useState<string>(CONFIG.contract);
  const [start, setStart] = useState<string>(CONFIG.startBlock);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const client = useRef<Client | null>(null);
  client.current ??= makeClient(CONFIG.evmRpc);

  const load = useCallback(async () => {
    const c = client.current as Client;
    setError(null);
    if (!isAddr(contract)) return setError("contract must be a 0x address (20 bytes)");
    if (!/^\d+$/.test(start)) return setError("start block must be a number");
    setBusy(true);
    setProgress("reading chain head…");
    try {
      const chainId = await c.getChainId();
      if (chainId !== 9800)
        throw new Error(`RPC reports chain id ${chainId}, this explorer reads diana (9800) only`);
      const head = await c.getBlockNumber();
      const events = await readRoomEvents(c, contract, BigInt(start), head, (d, t) =>
        setProgress(`reading logs ${d}/${t}…`),
      );
      const room = buildRoom(events, BigInt(Math.floor(Date.now() / 1000)));
      setProgress("checking live access…");
      const access = new Map<string, boolean>();
      const pairs = room.documents.flatMap((d) =>
        d.grants.map((g) => [d.docId, g.recipient] as const),
      );
      await pool(pairs, 4, async ([docId, who]) => {
        try {
          access.set(accessKey(docId, who), await readHasAccess(c, contract, docId, who));
        } catch {
          // left unknown; the table says so
        }
      });
      const times = await readBlockTimes(
        c,
        events.map((e) => e.blockNumber),
      );
      setLoaded({ room, access, times, head, eventCount: events.length });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      setProgress("");
    }
  }, [contract, start]);

  // load once on open with the defaults; further loads are explicit (the Load button)
  useEffect(() => {
    void load();
  }, []);

  const body = useMemo(() => {
    switch (tab) {
      case "documents":
        return <Documents loaded={loaded} contract={contract as Hex} />;
      case "audit":
        return <Audit loaded={loaded} />;
      case "verify":
        return <Verify client={client.current as Client} contract={contract as Hex} />;
      case "limits":
        return <Limits />;
    }
  }, [tab, loaded, contract]);

  return (
    <>
      <header>
        <h1>
          Liro <small>room explorer · read-only · {CONFIG.chainId}</small>
        </h1>
        <label>
          LiroDataRoom contract
          <input
            className="contract"
            type="text"
            value={contract}
            onChange={(e) => setContract(e.target.value.trim())}
            spellCheck={false}
          />
        </label>
        <label>
          from block
          <input
            className="block"
            type="text"
            value={start}
            onChange={(e) => setStart(e.target.value.trim())}
            spellCheck={false}
          />
        </label>
        <button type="button" onClick={() => void load()} disabled={busy}>
          {busy ? "Loading…" : "Load"}
        </button>
      </header>
      <nav>
        {TABS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={tab === id ? "on" : ""}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </nav>
      <main>
        {busy && <div className="banner">{progress || "loading…"}</div>}
        {error && <div className="banner err">{error}</div>}
        {loaded && !busy && (
          <div className="banner note">
            head block {String(loaded.head)} · {loaded.eventCount} events ·{" "}
            {loaded.room.documents.length} document(s). No wallet, no keys: this page only reads.
          </div>
        )}
        {body}
      </main>
    </>
  );
}
