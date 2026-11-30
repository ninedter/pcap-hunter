import path from "node:path";
import { defineConfig } from "@playwright/test";

const root = process.env.PCAP_HUNTER_E2E_ROOT;
const python = process.env.PCAP_HUNTER_PYTHON || "python3";
const runId = root ? path.basename(root) : "";
if (!/^pcap-hunter-e2e-[a-zA-Z0-9]{6}$/.test(runId)) {
  throw new Error("Use npm run test:e2e to start Playwright with an isolated runtime.");
}
const output = `e2e/.output/${runId}`;

export default defineConfig({
  testDir: "e2e",
  // Skip report and scratch trees during discovery, including concurrent runs.
  respectGitIgnore: true,
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  outputDir: `${output}/results`,
  reporter: [
    ["list"],
    ["html", { outputFolder: `${output}/html-report`, open: "never" }],
  ],
  use: {
    // The app CSP is script-src 'self', which blocks axe from injecting.
    // This is a test-runner setting, not an application change.
    bypassCSP: true,
    viewport: { width: 1440, height: 900 },
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },
  webServer: {
    command: process.platform === "win32"
      ? '"%PCAP_HUNTER_PYTHON%" scripts/serve_web_e2e.py'
      : 'exec "$PCAP_HUNTER_PYTHON" scripts/serve_web_e2e.py',
    cwd: "..",
    timeout: 120000,
    reuseExistingServer: false,
    // Named groups are passed to test workers by Playwright after startup.
    wait: { stderr: /PCAP Hunter smoke server listening on http:\/\/127\.0\.0\.1:(?<PCAP_HUNTER_E2E_BOUND_PORT>\d+)\b/ },
    gracefulShutdown: { signal: "SIGTERM", timeout: 5_000 },
    env: { PCAP_HUNTER_PYTHON: python },
  },
});
