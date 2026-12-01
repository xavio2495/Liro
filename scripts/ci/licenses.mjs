// Fails when a production dependency has a licence outside the allow-list (CON-CI-6). Needs a pnpm install.
import { execFileSync } from "node:child_process";

const ALLOWED = new Set([
  "MIT",
  "ISC",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "Apache-2.0",
  "0BSD",
  "BlueOak-1.0.0",
  "CC0-1.0",
  "Python-2.0",
  "Unlicense",
  "MPL-2.0",
]);
const out = execFileSync("pnpm", ["licenses", "list", "--prod", "--json"], {
  encoding: "utf8",
  maxBuffer: 64 * 1024 * 1024,
});
const byLicense = JSON.parse(out);
const bad = [];
for (const [license, pkgs] of Object.entries(byLicense)) {
  // "(MIT OR Apache-2.0)" style expressions: every alternative must be allowed for AND, any for OR
  const parts = license.replace(/[()]/g, "").split(/\s+(?:OR|AND)\s+/);
  const ok = /\sOR\s/.test(license)
    ? parts.some((p) => ALLOWED.has(p))
    : parts.every((p) => ALLOWED.has(p));
  if (!ok)
    bad.push(
      `${license}: ${pkgs
        .map((p) => p.name)
        .slice(0, 5)
        .join(", ")}${pkgs.length > 5 ? ", …" : ""}`,
    );
}
console.log(
  `licenses: ${Object.keys(byLicense).length} distinct, ${bad.length} outside the allow-list`,
);
if (bad.length) {
  for (const b of bad) console.error(`licenses: ${b}`);
  process.exit(1);
}
