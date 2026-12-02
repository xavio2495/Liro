import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      "@liro/chain-reader": fileURLToPath(new URL("../chain-reader/src/index.ts", import.meta.url)),
      "@liro/service-kit": fileURLToPath(new URL("../service-kit/src/index.ts", import.meta.url)),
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
