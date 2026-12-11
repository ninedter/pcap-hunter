"""Ingest receipts: input identity, tool versions, rules and selected options."""

from __future__ import annotations

import hashlib
import importlib.metadata
import os
import shutil
import subprocess
from pathlib import Path

from app.agents.registry import digest
from app.security.egress import EgressPolicy, new_egress_receipt
from app.security.parser_exec import parser_command
from app.services.paths import DataPaths
from app.services.settings import RunSettings, run_profile
from app.utils.config_manager import get_config_manager

RECEIPT_OPTIONS = frozenset(
    {
        "osint_enabled",
        "llm_enabled",
        "do_pyshark",
        "do_zeek",
        "do_carve",
        "do_yara",
        "pre_count",
        "pyshark_packet_limit",
        "osint_top_n",
        "egress_policy",
        "detection_profile",
        "_max_wall_seconds",
    }
)


def selected_options(options):
    """Return the analysis options that belong in an ingest receipt."""
    return {key: value for key, value in options.items() if key in RECEIPT_OPTIONS}


def capture_provenance(job, options, *, input_bytes=None, staged_rules_sha256=None):
    versions = {}
    for package in ("pyshark", "scapy", "yara-python", "cryptography"):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = "unavailable"
    for name in ("tshark", "zeek"):
        binary = shutil.which(name)
        if binary:
            try:
                argv, env = parser_command([binary, "--version"])
                result = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=5, check=True)
                versions[name] = (result.stdout or result.stderr).splitlines()[0][:200]
            except (subprocess.SubprocessError, OSError, IndexError):
                versions[name] = "unavailable"
    path = Path(job.pcap_path)
    selected = selected_options(options)
    rule_hashes = []
    if options.get("do_yara", True) and input_bytes is None:
        try:
            configured = get_config_manager().load_saved().get("cfg_yara_rules_dir")
        except (OSError, ValueError):
            configured = None
        directories = (
            [Path(configured)]
            if configured
            else [Path(__file__).resolve().parents[1] / "data" / "yara", DataPaths.resolve().yara_rules]
        )
        for directory in directories:
            if directory.is_dir():
                rule_hashes.extend(
                    hashlib.sha256(rule.read_bytes()).hexdigest()
                    for rule in sorted(directory.rglob("*"))
                    if not rule.is_symlink() and rule.suffix.lower() in {".yar", ".yara"} and rule.is_file()
                )
    try:
        saved_settings = get_config_manager().load_saved()
    except (OSError, ValueError):
        saved_settings = {}
    effective = RunSettings.resolve(explicit=options, saved=saved_settings, environ=os.environ)
    rules_sha256 = staged_rules_sha256 or (digest(rule_hashes) if rule_hashes else None)
    return {
        "schema_version": "1",
        "run_id": job.id,
        "attempt_id": job.id,
        "input_bytes": path.stat().st_size if input_bytes is None else input_bytes,
        "options": selected,
        "egress": new_egress_receipt(
            options.get("egress_policy")
            or (EgressPolicy.INTEL_ONLY if options.get("osint_enabled") is True else "offline")
        ),
        "tool_versions": versions,
        "rules_sha256": rules_sha256,
        "rules_coverage": "hashed" if rules_sha256 else "none_or_unavailable",
        "run_profile": run_profile(effective, tool_versions=versions, rules_sha256=rules_sha256),
    }
