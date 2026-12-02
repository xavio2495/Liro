import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// Stand-alone config so these tests run without the repo-wide global setup (which rebuilds other packages).
// The shared service kit is read from source, so a stale build can never hide a change.
export default defineConfig({
  resolve: {
    alias: {
      "@liro/chain-reader": fileURLToPath(new URL("../chain-reader/src/index.ts", import.meta.url)),
      "@liro/receipt-check": fileURLToPath(
        new URL("../receipt-check/src/index.ts", import.meta.url),
      ),
      "@liro/service-kit": fileURLToPath(new URL("../service-kit/src/index.ts", import.meta.url)),
      "@liro/envelope/pure": fileURLToPath(
        new URL("../../packages/envelope/src/v2/pure.ts", import.meta.url),
      ),
      "@liro/abi": fileURLToPath(new URL("../../packages/abi/src/index.ts", import.meta.url)),
    },
  },
  test: {
    include: ["test/**/*.test.ts"],
    pool: "forks",
    maxWorkers: 1,
    fileParallelism: false,
    testTimeout: 30_000,
  },
});
