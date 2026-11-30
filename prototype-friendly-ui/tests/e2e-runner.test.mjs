import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { allocateLoopbackPort, prepareRunner, releaseRunner } from "../e2e/runner.mjs";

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

test("releaseRunner deletes an owned root and keeps a borrowed one", () => {
  const owned = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-hunter-e2e-owned-"));
  fs.writeFileSync(path.join(owned, "cases.db"), "uploaded capture");
  releaseRunner({ root: owned, owned: true });
  assert.equal(fs.existsSync(owned), false);

  const borrowed = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-hunter-e2e-borrowed-"));
  fs.writeFileSync(path.join(borrowed, "cases.db"), "keep");
  try {
    releaseRunner({ root: borrowed, owned: false });
    assert.equal(fs.readFileSync(path.join(borrowed, "cases.db"), "utf8"), "keep");
  } finally {
    fs.rmSync(borrowed, { recursive: true, force: true });
  }
});

test("prepareRunner records one owned root when no port is configured", async () => {
  const stateFile = path.join(os.tmpdir(), `pcap-hunter-e2e-state-${process.pid}-${Date.now()}.json`);
  const first = await prepareRunner({ env: {}, stateFile });
  const second = await prepareRunner({ env: {}, stateFile });
  try {
    assert.equal(first.owned, true);
    assert.equal(second.root, first.root);
    assert.equal(second.port, first.port);
    assert.equal(fs.existsSync(first.root), true);
    const explicit = await prepareRunner({
      env: { PCAP_HUNTER_E2E_PORT: "9", PCAP_HUNTER_E2E_ROOT: first.root },
      stateFile: `${stateFile}.other`,
    });
    assert.equal(explicit.owned, false);
    assert.equal(explicit.port, "9");
  } finally {
    releaseRunner(first);
    fs.rmSync(stateFile, { force: true });
  }
});
