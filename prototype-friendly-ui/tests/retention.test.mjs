import assert from "node:assert/strict";
import test from "node:test";

import { describeRetentionPolicy } from "../src/lib/retention.js";

test("default retention copy reflects Phase 1 split TTLs for cases, captures, carved payloads, and Zeek logs", () => {
  const policy = describeRetentionPolicy(false);
  assert.equal(policy.badge, "Split TTL retention");
  assert.match(policy.heading, /cases, captures, and carved/i);

  const byLabel = Object.fromEntries(policy.windows.map((row) => [row.label, row]));
  assert.match(byLabel["Saved cases"].value, /indefinitely/i);
  assert.match(byLabel["Saved cases"].detail, /PCAP_HUNTER_CASE_TTL_DAYS/);
  assert.match(byLabel["Uploaded raw captures"].value, /7 days/);
  assert.match(byLabel["Uploaded raw captures"].detail, /PCAP_HUNTER_CAPTURE_TTL_DAYS/);
  assert.match(byLabel["Carved payloads"].value, /30 days/);
  assert.match(byLabel["Carved payloads"].detail, /PCAP_HUNTER_CARVED_TTL_DAYS/);
  assert.match(byLabel["Zeek run directories"].value, /7 days/);
  assert.match(byLabel["Cached PDFs & finished jobs"].value, /30 days/);
});

test("preserve-saved-data copy clarifies that saved cases and Zeek logs are preserved while captures and carved files still expire", () => {
  const policy = describeRetentionPolicy(true);
  assert.equal(policy.badge, "Saved cases preserved");
  assert.match(policy.heading, /raw captures and carved files still expire/i);
  assert.match(policy.summary, /PCAP_HUNTER_PRESERVE_SAVED_DATA=1/);
  assert.match(policy.summary, /7-day default/);
  assert.match(policy.summary, /30-day default/);

  const byLabel = Object.fromEntries(policy.windows.map((row) => [row.label, row]));
  assert.match(byLabel["Saved cases"].value, /Preserved/i);
  assert.match(byLabel["Uploaded raw captures"].value, /7 days/);
  assert.match(byLabel["Uploaded raw captures"].detail, /continues even when saved cases are preserved/i);
  assert.match(byLabel["Carved payloads"].value, /30 days/);
  assert.match(byLabel["Carved payloads"].detail, /continues even when saved cases are preserved/i);
  assert.match(byLabel["Zeek run directories"].value, /Preserved/i);
});
