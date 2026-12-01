#!/usr/bin/env node
// The entry point stays tiny on purpose: it imports only help.ts, so `--help` answers in a few milliseconds without
// loading viem, the QoreChain SDK or the envelope (about 0.35 s and 80 MB). Everything else is imported on demand,
// from node: built-ins only.
import { helpRequest } from "./help.js";

const argv = process.argv.slice(2);
const help = helpRequest(argv);

if (help) {
  // --help / -h anywhere prints help and nothing else: before any parsing, network or key derivation,
  // so `register-pqc --help --broadcast` can never send.
  console.log(help.text);
  if (help.exitCode !== 0) process.exitCode = help.exitCode;
} else {
  await (await import("./compile-cache.js")).enableCompileCache();
  // dist/main.bundle.mjs is the same code with every dependency inlined (scripts/bundle.mjs): about 3x faster to
  // start. Without it (a plain tsc build) the unbundled modules are used.
  // The bundle is used only while it is current: it inlines @liro/envelope too, so a rebuild of either would otherwise
  // leave the CLI running old code (old safety guards included). A stale bundle falls back to the unbundled modules.
  const { existsSync } = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const bundled = new URL("./main.bundle.mjs", import.meta.url);
  let entry = "./main.js";
  if (process.env.LIRO_NO_BUNDLE !== "1" && existsSync(bundled)) {
    const { bundleStaleReason } = await import("./bundle-fresh.js");
    const { dirname } = await import("node:path");
    const reason = bundleStaleReason(
      fileURLToPath(bundled),
      fileURLToPath(new URL("./main.js", import.meta.url)),
      dirname(fileURLToPath(import.meta.resolve("@liro/envelope"))),
    );
    if (reason) {
      console.error(
        `liro-signer: warning: the bundle is stale (${reason}); using the unbundled modules. Run pnpm build.`,
      );
    } else {
      entry = bundled.href;
    }
  }
  await ((await import(entry)) as typeof import("./main.js")).run(argv);
}
