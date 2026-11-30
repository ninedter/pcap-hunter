import { defineConfig } from "@playwright/test";

import { prepareRunner, releaseRunner } from "./e2e/runner.mjs";

const python = process.env.PCAP_HUNTER_PYTHON || "python3";
const runner = await prepareRunner();
if (runner.owned && process.env.TEST_WORKER_INDEX === undefined) {
  process.once("exit", () => releaseRunner(runner));
}

export default defineConfig({
  testDir: "e2e",
  testIgnore: ["**/.output/**"],
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  outputDir: "e2e/.output/results",
  globalTeardown: "./e2e/global-teardown.mjs",
  reporter: [
    ["list"],
    ["html", { outputFolder: "e2e/.output/html-report", open: "never" }],
  ],
  use: {
    baseURL: `http://127.0.0.1:${runner.port}`,
    // The app CSP is script-src 'self', which blocks axe from injecting.
    // This is a test-runner setting, not an application change.
    bypassCSP: true,
    viewport: { width: 1440, height: 900 },
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },
  webServer: {
    command: `${JSON.stringify(python)} scripts/serve_web_e2e.py`,
    cwd: "..",
    timeout: 120000,
    reuseExistingServer: false,
    url: `http://127.0.0.1:${runner.port}/healthz`,
    gracefulShutdown: { signal: "SIGTERM", timeout: 5_000 },
    env: {
      ...process.env,
      PCAP_HUNTER_E2E_PORT: runner.port,
      PCAP_HUNTER_E2E_ROOT: runner.root,
    },
  },
});
