import assert from "node:assert/strict";
import test from "node:test";

import { describeRetentionPolicy } from "../src/lib/retention.js";

test("default retention copy separates local pipeline pruning from conditional Integrations API hourly cleanup", () => {
  const policy = describeRetentionPolicy(false);
  assert.equal(policy.badge, "Split TTL retention");
  assert.match(policy.heading, /pipeline pruning|retention windows/i);
  assert.match(policy.summary, /Integrations API/i);
  assert.match(policy.summary, /UI-only/i);

  const pipelineByLabel = Object.fromEntries(policy.pipelineWindows.map((row) => [row.label, row]));
  assert.match(pipelineByLabel["Raw per-run Zeek log directories"].value, /7 days/);
  assert.match(pipelineByLabel["Raw per-run Zeek log directories"].detail, /regardless of PCAP_HUNTER_PRESERVE_SAVED_DATA/i);
  assert.match(pipelineByLabel["Raw per-run Zeek log directories"].detail, /persisted case evidence/i);
  assert.match(pipelineByLabel["Per-run carved payload directories"].value, /30 days/);
  assert.match(pipelineByLabel["Per-run carved payload directories"].detail, /PCAP_HUNTER_CARVED_TTL_DAYS/);

  const apiByLabel = Object.fromEntries(policy.apiGcWindows.map((row) => [row.label, row]));
  assert.match(apiByLabel["Saved cases & persisted evidence"].value, /indefinitely/i);
  assert.match(apiByLabel["Saved cases & persisted evidence"].detail, /PCAP_HUNTER_CASE_TTL_DAYS/);
  assert.match(apiByLabel["Uploaded raw captures"].value, /7 days/);
  assert.match(apiByLabel["Uploaded raw captures"].detail, /PCAP_HUNTER_CAPTURE_TTL_DAYS/);
  assert.match(apiByLabel["Uploaded raw captures"].detail, /UI-only/i);
  assert.match(apiByLabel["Carved artifact files (API GC)"].value, /30 days/);
  assert.match(apiByLabel["Carved artifact files (API GC)"].detail, /PCAP_HUNTER_CARVED_TTL_DAYS/);
  assert.match(apiByLabel["Cached PDFs & finished jobs"].value, /30 days/);
  assert.match(apiByLabel["Cached PDFs & finished jobs"].detail, /PCAP_HUNTER_API_JOB_TTL_DAYS/);
  assert.match(apiByLabel["Cached PDFs & finished jobs"].detail, /UI-only/i);
});

test("preserve-saved-data copy keeps Zeek logs at 7 days and scopes the flag to the UI vs Integrations API environment", () => {
  const policy = describeRetentionPolicy(true);
  assert.doesNotMatch(policy.badge, /^Saved cases preserved$/i);
  assert.match(policy.summary, /PCAP_HUNTER_PRESERVE_SAVED_DATA=1/);
  assert.match(policy.summary, /Integrations API/i);
  assert.match(policy.summary, /workbench UI process/i);

  const pipelineByLabel = Object.fromEntries(policy.pipelineWindows.map((row) => [row.label, row]));
  // Runner always prunes raw Zeek directories after 7 days regardless of PCAP_HUNTER_PRESERVE_SAVED_DATA.
  assert.match(pipelineByLabel["Raw per-run Zeek log directories"].value, /7 days/);
  assert.doesNotMatch(pipelineByLabel["Raw per-run Zeek log directories"].value, /Preserved/i);
  assert.match(pipelineByLabel["Raw per-run Zeek log directories"].detail, /persisted case evidence/i);
  assert.match(pipelineByLabel["Per-run carved payload directories"].value, /30 days/);

  const apiByLabel = Object.fromEntries(policy.apiGcWindows.map((row) => [row.label, row]));
  assert.match(apiByLabel["Saved cases & persisted evidence"].detail, /Integrations API process/i);
  assert.match(apiByLabel["Uploaded raw captures"].value, /7 days/);
  assert.match(apiByLabel["Uploaded raw captures"].detail, /PCAP_HUNTER_PRESERVE_SAVED_DATA=1/);
  assert.match(apiByLabel["Carved artifact files (API GC)"].value, /30 days/);
  assert.match(apiByLabel["Carved artifact files (API GC)"].detail, /PCAP_HUNTER_PRESERVE_SAVED_DATA=1/);
});
