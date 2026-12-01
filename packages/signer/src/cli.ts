#!/usr/bin/env node
// The entry point stays tiny on purpose: it imports only help.ts, so `--help` answers in a few milliseconds without
// loading viem, the QoreChain SDK or the envelope (about 0.35 s and 80 MB). Everything else is imported on demand.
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
  await (await import("./main.js")).run(argv);
}
