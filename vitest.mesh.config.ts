/**
 * Vitest configuration for the USB+ Agent Mesh adversarial suites (PR B).
 *
 * These suites live in `packages/mesh/tests/adversarial/` and exercise the real
 * daemon, FileStore, audit chain and MCP stdio server. They are USB+ mesh tests,
 * not the frozen AEL adversarial baseline, and they never import AEL.
 *
 * Files run one at a time (`fileParallelism: false`, `maxWorkers: 1`) because
 * every suite owns a real loopback daemon and a sandboxed temp HOME; running
 * them concurrently would only add port/scheduler noise. The JSON reporter is
 * supplied by `scripts/run-mesh-adversarial.mjs`, not configured here.
 */
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["packages/mesh/tests/adversarial/**/*.test.ts"],
    environment: "node",
    globals: false,
    fileParallelism: false,
    maxWorkers: 1,
    isolate: true,
    pool: "forks",
    testTimeout: 30000,
    hookTimeout: 30000,
  },
});
