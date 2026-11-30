import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);

/**
 * Allocate a runtime owned by this invocation. Only the returned cleanup
 * function can remove it, and no runtime path is read from the caller.
 */
export function prepareRunner() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-hunter-e2e-"));
  return { root, cleanup: () => fs.rmSync(root, { recursive: true, force: true }) };
}

async function main() {
  const { root, cleanup } = prepareRunner();
  try {
    const cli = require.resolve("@playwright/test/cli");
    const env = { ...process.env, PCAP_HUNTER_E2E_ROOT: root };
    delete env.PCAP_HUNTER_E2E_BOUND_PORT;
    const playwright = spawn(process.execPath, [cli, "test", ...process.argv.slice(2)], {
      cwd: fileURLToPath(new URL("..", import.meta.url)),
      detached: process.platform !== "win32",
      stdio: "inherit",
      env,
    });
    let interruptedBy;
    // Playwright handles SIGINT by tearing down its web server. Forward TERM
    // through that same path so the server stops before scratch is removed.
    const interrupt = (signal) => {
      if (interruptedBy) return;
      interruptedBy = signal;
      playwright.kill("SIGINT");
    };
    process.on("SIGINT", interrupt);
    process.on("SIGTERM", interrupt);
    try {
      const [code, signal] = await once(playwright, "exit");
      const exitSignal = interruptedBy || signal;
      process.exitCode = exitSignal ? 128 + os.constants.signals[exitSignal] : code;
    } finally {
      process.off("SIGINT", interrupt);
      process.off("SIGTERM", interrupt);
    }
  } finally {
    cleanup();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
