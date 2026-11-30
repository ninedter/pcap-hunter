import path from "node:path";
import { defineConfig } from "@playwright/test";

const { PCAP_HUNTER_E2E_PORT: port, PCAP_HUNTER_E2E_ROOT: root } = process.env;
const python = process.env.PCAP_HUNTER_PYTHON || "python3";
const runId = root ? path.basename(root) : "";
if (!port || !/^pcap-hunter-e2e-[a-zA-Z0-9]{6}$/.test(runId)) {
  throw new Error("Use npm run test:e2e to start Playwright with an isolated runtime.");
}
const baseURL = `http://127.0.0.1:${port}`;
const output = `e2e/.output/${runId}`;

export default defineConfig({
  testDir: "e2e",
  testIgnore: ["**/.output/**"],
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  outputDir: `${output}/results`,
  reporter: [
    ["list"],
    ["html", { outputFolder: `${output}/html-report`, open: "never" }],
  ],
  use: {
    baseURL,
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
    url: `${baseURL}/healthz`,
    gracefulShutdown: { signal: "SIGTERM", timeout: 5_000 },
    env: { PCAP_HUNTER_PYTHON: python },
  },
});
