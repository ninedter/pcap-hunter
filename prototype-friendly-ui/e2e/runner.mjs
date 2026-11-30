import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

/** State file lives beside the Playwright output, not inside the cleared results dir. */
export const STATE_FILE = path.join(here, ".output", "runner-state.json");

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
    if (Number.isInteger(candidate) && candidate > 0 && (await canBind(candidate))) return String(candidate);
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
 * Choose the port and temporary root for one Playwright run.
 * An explicit port and root from the environment are not deleted afterwards.
 *
 * @param {{ env?: NodeJS.ProcessEnv, stateFile?: string }} [options]
 */
export async function prepareRunner(options = {}) {
  const env = options.env || process.env;
  const stateFile = options.stateFile || STATE_FILE;
  if (env.PCAP_HUNTER_E2E_PORT && env.PCAP_HUNTER_E2E_ROOT) {
    return { port: String(env.PCAP_HUNTER_E2E_PORT), root: env.PCAP_HUNTER_E2E_ROOT, owned: false };
  }
  fs.mkdirSync(path.dirname(stateFile), { recursive: true });
  try {
    const fd = fs.openSync(stateFile, "wx");
    try {
      const port = await allocateLoopbackPort();
      const root = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-hunter-e2e-"));
      const state = { port, root, owned: true };
      fs.writeFileSync(fd, JSON.stringify(state));
      return state;
    } finally {
      fs.closeSync(fd);
    }
  } catch (error) {
    if (error?.code !== "EEXIST") throw error;
    return JSON.parse(fs.readFileSync(stateFile, "utf8"));
  }
}

/**
 * Delete a runner-owned root. A root supplied by the caller is left in place.
 *
 * @param {{ root?: string, owned?: boolean } | undefined} state
 */
export function releaseRunner(state) {
  if (!state?.owned || !state.root) return;
  fs.rmSync(state.root, { recursive: true, force: true });
}

/**
 * Read the state file written by {@link prepareRunner}.
 *
 * @param {string} [stateFile]
 */
export function readRunnerState(stateFile = STATE_FILE) {
  if (!fs.existsSync(stateFile)) return null;
  return JSON.parse(fs.readFileSync(stateFile, "utf8"));
}
