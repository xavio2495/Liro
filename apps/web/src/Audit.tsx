import type { Loaded } from "./App.js";
import { shortHex } from "./model.js";

export function Audit({ loaded }: { loaded: Loaded | null }) {
  if (!loaded) return <p className="note">Load a contract to see its log.</p>;
  if (loaded.room.audit.length === 0) return <p className="note">No events yet.</p>;
  return (
    <table>
      <thead>
        <tr>
          <th>When</th>
          <th>Block</th>
          <th>Event</th>
          <th>Document</th>
          <th>Account</th>
          <th>Detail</th>
          <th>Tx</th>
        </tr>
      </thead>
      <tbody>
        {loaded.room.audit.map((r) => {
          const t = loaded.times.get(r.blockNumber);
          return (
            <tr key={`${r.txHash}-${r.logIndex}`}>
              <td>{t ? new Date(Number(t) * 1000).toISOString().replace(".000Z", "Z") : "—"}</td>
              <td>{String(r.blockNumber)}</td>
              <td>{r.kind}</td>
              <td className="mono">{shortHex(r.docId, 8, 4)}</td>
              <td className="mono">{shortHex(r.actor, 10, 6)}</td>
              <td className="note">{r.detail}</td>
              <td className="mono">{shortHex(r.txHash, 8, 4)}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
