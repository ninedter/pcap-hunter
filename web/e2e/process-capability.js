// Capture-host process info needs a TShark that knows frame.process or frame.darwin.process_info.
// The app probes `tshark -G fields,frame.` for them (app/pipeline/process_info.py). Some builds,
// such as Ubuntu 24.04's apt TShark 4.2.2, have neither. On those builds the app shows no process
// identities, so the smokes that need them are skipped. Every other smoke still runs.
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const PROCESS_FIELDS = ["frame.process", "frame.darwin.process_info"];

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

// The smoke server finds tshark with the app's own lookup (PATH, then common install locations).
const RESOLVE_TSHARK = [
  "import sys",
  "sys.path.insert(0, sys.argv[1])",
  "from app.utils.binary_discovery import find_bin",
  "print(find_bin('tshark') or '')",
].join("\n");

let support;

/**
 * Whether the smoke server's tshark can report capture-host process info. Probed once per worker.
 * @returns {{ supported: boolean, reason: string }}
 */
export function processInfoSupport() {
  support ??= probe();
  return support;
}

function probe() {
  const python = process.env.PCAP_HUNTER_PYTHON || "python3";
  const found = spawnSync(python, ["-I", "-c", RESOLVE_TSHARK, repoRoot], { encoding: "utf8", timeout: 60_000 });
  if (found.error || found.status !== 0) {
    throw new Error(`Could not resolve the smoke server's tshark with ${python}: ${found.error?.message ?? found.stderr}`);
  }
  const binary = found.stdout.trim();
  const fieldList = PROCESS_FIELDS.join(" and ");
  if (!binary) {
    return { supported: false, reason: `No tshark was found, so capture-host process info (${fieldList}) is unavailable` };
  }
  const version = spawnSync(binary, ["--version"], { encoding: "utf8", timeout: 30_000 });
  const versionText = /TShark \(Wireshark\) (\d[\w.~+-]*\d)/.exec(version.stdout ?? "")?.[1] ?? "of unknown version";
  const listed = spawnSync(binary, ["-G", "fields,frame."], {
    encoding: "utf8",
    timeout: 60_000,
    maxBuffer: 64 * 1024 * 1024,
  });
  // As in the app: the first three tab-separated columns name each field.
  const fields = new Set(listed.error || listed.status !== 0
    ? []
    : listed.stdout.split(/\r?\n/).flatMap((line) => line.split("\t").slice(0, 3)));
  const present = PROCESS_FIELDS.filter((name) => fields.has(name));
  if (present.length) return { supported: true, reason: `TShark ${versionText} at ${binary} lists ${present.join(" and ")}` };
  return {
    supported: false,
    reason: `TShark ${versionText} at ${binary} lists neither ${PROCESS_FIELDS.join(" nor ")}, so the app records no capture-host process info`,
  };
}
