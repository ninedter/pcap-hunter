import fs from "node:fs";

import { readRunnerState, releaseRunner, STATE_FILE } from "./runner.mjs";

export default function globalTeardown() {
  const state = readRunnerState();
  releaseRunner(state);
  fs.rmSync(STATE_FILE, { force: true });
}
