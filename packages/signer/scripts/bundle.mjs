// Bundle the CLI's command code and every dependency into ONE file, dist/main.bundle.mjs. Loading ~7 MB of
// dependencies from hundreds of small files is most of the CLI's start-up (measured 0.29 s -> about 0.11 s, 90 MB).
// dist/cli.js (the tiny entry point) prefers this file and falls back to the tsc output when it is not there.

import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = fileURLToPath(new URL("../", import.meta.url));

await build({
  entryPoints: [`${root}dist/main.js`],
  outfile: `${root}dist/main.bundle.mjs`,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  // some dependencies are CommonJS and call require() for Node built-ins
  banner: {
    js: "import { createRequire as __liroRequire } from 'node:module'; const require = __liroRequire(import.meta.url);",
  },
  // keep Node built-ins as they are; everything else is inlined
  packages: "bundle",
  legalComments: "none",
  logLevel: "warning",
});
