import { defineConfig } from "vitest/config";

// Stand-alone config so the gateway's tests run without the repo-wide global setup (which rebuilds other packages).
export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    pool: "forks",
    maxWorkers: 1,
    fileParallelism: false,
    testTimeout: 30_000,
  },
});
