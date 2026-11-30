import assert from "node:assert/strict";
import test from "node:test";

import { buildSettingsSavePayload } from "../src/workbench.js";

test("v3 settings save omits legacy parser binary overrides", () => {
  const draft = {
    cfg_zeek_bin: "/tmp/zeek",
    cfg_tshark_bin: "/tmp/tshark",
    cfg_yara_rules_dir: "/rules",
    cfg_pyshark_limit: 200000,
  };
  const payload = buildSettingsSavePayload(draft);

  assert.deepEqual(payload, { cfg_yara_rules_dir: "/rules", cfg_pyshark_limit: 200000 });
  assert.deepEqual(draft.cfg_zeek_bin, "/tmp/zeek");
});
