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
  const bundled = new URL("./main.bundle.mjs", import.meta.url);
  const { existsSync } = await import("node:fs");
  const entry =
    existsSync(bundled) && process.env.LIRO_NO_BUNDLE !== "1" ? bundled.href : "./main.js";
  await ((await import(entry)) as typeof import("./main.js")).run(argv);
}
