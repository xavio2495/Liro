import { defineConfig } from "vitest/config";

// RAM budget: cap workers at 2 (shared WSL box).
export default defineConfig({
  test: {
    globalSetup: ["./vitest.global-setup.ts"],
    include: [
      "packages/*/test/**/*.test.ts",
      "apps/*/test/**/*.test.{ts,tsx}",
      "web/test/**/*.test.ts",
      "web-vault/test/**/*.test.ts",
      "services/*/test/**/*.test.ts",
    ],
    pool: "forks",
    maxWorkers: 2, // vitest 4 replaced poolOptions.forks.maxForks
    fileParallelism: true,
    testTimeout: 30_000,
  },
});
