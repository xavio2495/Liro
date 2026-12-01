import { LIMITS } from "./limits.js";

export function Limits() {
  return (
    <section className="card">
      <h2>What Liro does not do</h2>
      <ul className="limits">
        {LIMITS.map((l) => (
          <li key={l.title}>
            <strong>{l.title}</strong>
            {l.body}
          </li>
        ))}
      </ul>
    </section>
  );
}
