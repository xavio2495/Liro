import { accessKey, type Loaded } from "./App.js";
import { type GrantView, type Hex, shortHex } from "./model.js";

function Status({ grant, live }: { grant: GrantView; live: boolean | undefined }) {
  // The contract's hasAccess is the truth; the log-derived status explains it and flags any disagreement.
  if (live === undefined) return <span className="badge unknown">UNKNOWN</span>;
  const label = live ? "LIVE" : grant.status === "live" ? "NO ACCESS" : grant.status.toUpperCase();
  return (
    <span className={`badge ${live ? "live" : grant.status === "live" ? "fail" : grant.status}`}>
      {label}
    </span>
  );
}

export function Documents({ loaded, contract }: { loaded: Loaded | null; contract: Hex }) {
  if (!loaded) return <p className="note">Load a contract to see its documents.</p>;
  if (loaded.room.documents.length === 0) {
    return (
      <p className="note">No document has been registered on {contract} since the start block.</p>
    );
  }
  return (
    <>
      {loaded.room.documents.map((d) => (
        <section className="card" key={d.docId}>
          <h2 className="mono">{shortHex(d.docId, 12, 8)}</h2>
          <dl className="kv">
            <dt>Current epoch</dt>
            <dd>{String(d.current.epoch)}</dd>
            <dt>Uploader</dt>
            <dd className="mono">{d.current.uploader}</dd>
            <dt>Manifest hash</dt>
            <dd className="mono">{d.current.manifestHash}</dd>
            <dt>Body hash</dt>
            <dd className="mono">{d.current.bodyHash}</dd>
            <dt>Member-set digest</dt>
            <dd className="mono">{d.current.memberSetDigest}</dd>
            <dt>Body location</dt>
            <dd className="mono">{d.current.uri}</dd>
          </dl>

          <h3>Members per epoch</h3>
          <table>
            <thead>
              <tr>
                <th>Epoch</th>
                <th>Granted at this epoch</th>
                <th>Member-set digest</th>
              </tr>
            </thead>
            <tbody>
              {d.epochs.map((e) => (
                <tr key={String(e.epoch)}>
                  <td>{String(e.epoch)}</td>
                  <td className="mono">
                    {e.recipients.length
                      ? e.recipients.map((r) => shortHex(r, 10, 6)).join(", ")
                      : "—"}
                  </td>
                  <td className="mono">
                    {e.memberSetDigest ? shortHex(e.memberSetDigest, 10, 6) : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <h3>Grants (live status = the contract's hasAccess)</h3>
          <table>
            <thead>
              <tr>
                <th>Recipient</th>
                <th>Epoch</th>
                <th>Status</th>
                <th>Why</th>
              </tr>
            </thead>
            <tbody>
              {d.grants.length === 0 && (
                <tr>
                  <td colSpan={4} className="note">
                    no grants yet
                  </td>
                </tr>
              )}
              {d.grants.map((g) => {
                const live = loaded.access.get(accessKey(d.docId, g.recipient));
                const disagree = live !== undefined && live !== (g.status === "live");
                return (
                  <tr key={g.recipient}>
                    <td className="mono">{g.recipientQor}</td>
                    <td>{String(g.epoch)}</td>
                    <td>
                      <Status grant={g} live={live} />
                    </td>
                    <td className="note">
                      {g.note}
                      {disagree && " — the log and the contract disagree; trust the contract"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <p className="note">
            A grant says who may be served the ciphertext and is logged when they fetch it. It does
            not stop anyone downloading a blob, and it cannot take back a key already unwrapped.
          </p>
        </section>
      ))}
    </>
  );
}
