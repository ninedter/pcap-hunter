import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { prepareRunner } from "../e2e/runner.mjs";

const exec = promisify(execFile);

function listen(port) {
  const server = net.createServer();
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve(server));
  });
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

test("independent invocations create and clean up separate roots", () => {
  const runners = [prepareRunner(), prepareRunner()];
  try {
    const [first, second] = runners;
    assert.notEqual(second.root, first.root);
    assert.deepEqual(fs.readdirSync(first.root), []);
    fs.writeFileSync(path.join(first.root, "cases.db"), "uploaded capture");
    first.cleanup();
    assert.equal(fs.existsSync(first.root), false);
    assert.deepEqual(fs.readdirSync(second.root), []);
  } finally {
    for (const runner of runners) runner.cleanup();
  }
  for (const runner of runners) assert.equal(fs.existsSync(runner.root), false);
});

test("SIGTERM during server startup closes the listener before removing scratch", {
  skip: process.platform === "win32",
  timeout: 20_000,
}, async ({ signal }) => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-hunter-interrupt-test-"));
  const serverPath = path.join(scratch, "serve.mjs");
  const script = path.join(scratch, "python");
  const signalRecord = path.join(scratch, "shutdown");
  fs.writeFileSync(script, '#!/bin/sh\nexec "$PCAP_HUNTER_TEST_NODE" "$PCAP_HUNTER_TEST_SERVER"\n', { mode: 0o700 });
  fs.writeFileSync(serverPath, `
    import fs from "node:fs";
    import net from "node:net";
    const server = net.createServer();
    process.on("SIGTERM", () => server.close(() => {
      fs.writeFileSync(process.env.PCAP_HUNTER_TEST_SHUTDOWN, String(fs.existsSync(process.env.PCAP_HUNTER_E2E_ROOT)));
    }));
    server.listen(Number(process.env.PCAP_HUNTER_E2E_PORT || 0), "127.0.0.1", () => {
      console.error("smoke test starting", process.pid, server.address().port);
    });
  `);
  const env = {
    ...process.env,
    TMPDIR: scratch,
    PCAP_HUNTER_E2E_PORT: "0",
    PCAP_HUNTER_PYTHON: script,
    PCAP_HUNTER_TEST_NODE: process.execPath,
    PCAP_HUNTER_TEST_SERVER: serverPath,
    PCAP_HUNTER_TEST_SHUTDOWN: signalRecord,
  };
  const child = spawn(process.execPath, ["e2e/runner.mjs", "--reporter=list", "--grep", "bootstrap loads"], {
    env, cwd: new URL("..", import.meta.url), stdio: ["ignore", "pipe", "pipe"],
  });
  const exited = once(child, "exit", { signal });
  let serverPid;
  try {
    const output = new Promise((resolve) => {
      let stderr = "";
      child.stderr.on("data", (chunk) => {
        stderr += chunk;
        const match = stderr.match(/smoke test starting (\d+) (\d+)/);
        if (match) resolve(match.slice(1).map(Number));
      });
    });
    const peer = await Promise.race([output, exited.then(() => null)]);
    assert.ok(peer, "the server must bind a listener before the wrapper exits");
    const [pid, port] = peer;
    serverPid = pid;
    child.kill("SIGTERM");
    assert.deepEqual(await exited, [143, null]);
    assert.equal(fs.readFileSync(signalRecord, "utf8"), "true");
    const rebound = await listen(port);
    await close(rebound);
    assert.deepEqual(fs.readdirSync(scratch).filter((name) => name.startsWith("pcap-hunter-e2e-")), []);
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    if (serverPid && !fs.existsSync(signalRecord)) {
      try { process.kill(serverPid, "SIGTERM"); } catch (error) { if (error.code !== "ESRCH") throw error; }
    }
    fs.rmSync(scratch, { recursive: true, force: true });
  }
});

test("list-only and failed server startup leave no runtime for following invocations", async () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-hunter-runner-test-"));
  const stateFile = new URL("../e2e/.output/runner-state.json", import.meta.url);
  const initialState = fs.existsSync(stateFile) ? fs.readFileSync(stateFile, "utf8") : null;
  const deployment = path.join(scratch, "deployment");
  fs.mkdirSync(deployment);
  fs.writeFileSync(path.join(deployment, "cases.db"), "keep");
  const env = {
    ...process.env,
    TEMP: scratch,
    TMP: scratch,
    TMPDIR: scratch,
    PCAP_HUNTER_E2E_ROOT: deployment,
    PCAP_HUNTER_PYTHON: path.join(scratch, "missing-python"),
  };
  delete env.PCAP_HUNTER_E2E_PORT;
  const run = (...args) => exec(process.execPath, ["e2e/runner.mjs", "--reporter=list", ...args], {
    env, cwd: new URL("..", import.meta.url), timeout: 15_000,
  });
  const assertClean = () => {
    assert.deepEqual(fs.readdirSync(scratch).filter((name) => name.startsWith("pcap-hunter-e2e-")), []);
    assert.deepEqual(fs.readdirSync(deployment), ["cases.db"]);
    assert.equal(fs.readFileSync(path.join(deployment, "cases.db"), "utf8"), "keep");
    const state = fs.existsSync(stateFile) ? fs.readFileSync(stateFile, "utf8") : null;
    assert.equal(state, initialState, "invocations must not write shared runner state");
  };
  try {
    const { stdout } = await run("--list");
    assert.match(stdout, /Total: \d+ tests/);
    assertClean();
    await assert.rejects(run("--invalid-e2e-argument"), (error) => {
      assert.match(error.stderr, /invalid-e2e-argument/);
      return true;
    });
    assertClean();
    await assert.rejects(run("--grep", "bootstrap loads"), (error) => {
      assert.match(error.stdout + error.stderr, /missing-python/);
      return true;
    });
    assertClean();
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
});
