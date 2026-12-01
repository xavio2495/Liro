import { defineConfig } from "vitest/config";

// RAM budget: cap workers at 2 (shared WSL box).
export default defineConfig({
  test: {
    include: ["packages/*/test/**/*.test.ts", "apps/*/test/**/*.test.{ts,tsx}"],
    pool: "forks",
    poolOptions: { forks: { maxForks: 2, minForks: 1 } },
    fileParallelism: true,
    testTimeout: 30_000,
  },
});
