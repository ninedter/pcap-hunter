import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);

/**
 * Bind an unused loopback port and release it for the server to claim.
 * A preferred port is used only when it can be bound.
 *
 * @param {string|number|undefined} preferred
 * @returns {Promise<string>}
 */
export async function allocateLoopbackPort(preferred) {
  if (preferred !== undefined && preferred !== null && String(preferred) !== "") {
    const candidate = Number(preferred);
    if (Number.isInteger(candidate) && candidate > 0 && candidate <= 65535 && (await canBind(candidate))) {
      return String(candidate);
    }
  }
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  await new Promise((resolve) => server.close(resolve));
  if (!port) throw new Error("Could not allocate a loopback port");
  return String(port);
}

/**
 * @param {number} port
 * @returns {Promise<boolean>}
 */
function canBind(port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once("error", () => resolve(false));
    server.listen(port, "127.0.0.1", () => {
      server.close(() => resolve(true));
    });
  });
}

/**
 * Allocate a runtime owned by this invocation. Only the returned cleanup
 * function can remove it, and no runtime path is read from the caller.
 *
 * @param {string|number|undefined} preferredPort
 */
export async function prepareRunner(preferredPort) {
  const port = await allocateLoopbackPort(preferredPort);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-hunter-e2e-"));
  return { port, root, cleanup: () => fs.rmSync(root, { recursive: true, force: true }) };
}

async function main() {
  const { port, root, cleanup } = await prepareRunner(process.env.PCAP_HUNTER_E2E_PORT);
  try {
    const cli = require.resolve("@playwright/test/cli");
    const playwright = spawn(process.execPath, [cli, "test", ...process.argv.slice(2)], {
      cwd: fileURLToPath(new URL("..", import.meta.url)),
      detached: process.platform !== "win32",
      stdio: "inherit",
      env: { ...process.env, PCAP_HUNTER_E2E_PORT: port, PCAP_HUNTER_E2E_ROOT: root },
    });
    let interruptedBy;
    // Playwright handles SIGINT by tearing down its web server. Forward TERM
    // through that same path so the server stops before scratch is removed.
    const interrupt = (signal) => {
      interruptedBy ??= signal;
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
