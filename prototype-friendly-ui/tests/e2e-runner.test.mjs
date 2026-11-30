import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { allocateLoopbackPort, prepareRunner } from "../e2e/runner.mjs";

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

test("a busy preferred port is not reused", async () => {
  const held = await listen(0);
  const busy = held.address().port;
  try {
    const chosen = Number(await allocateLoopbackPort(busy));
    assert.notEqual(chosen, busy);
    const probe = await listen(chosen);
    await close(probe);
  } finally {
    await close(held);
  }
});

test("concurrent invocations create and clean up independent roots", async () => {
  const runners = await Promise.all([prepareRunner(), prepareRunner()]);
  try {
    const [first, second] = runners;
    assert.notEqual(second.root, first.root);
    assert.notEqual(second.port, first.port);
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
    await assert.rejects(run("--grep", "bootstrap loads"), (error) => {
      assert.match(error.stdout + error.stderr, /missing-python/);
      return true;
    });
    assertClean();
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
});
