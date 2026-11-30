"""Validated, reproducible detector thresholds selected per analysis run."""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

_ROOT = Path(__file__).resolve().parents[2] / "config" / "detection-profiles"
_FIELDS: dict[str, type] = {
    "dga_score_threshold": float,
    "dga_confirmed_threshold": float,
    "dga_entropy_ratio_threshold": float,
    "dns_tunnel_score_threshold": float,
    "dns_tunnel_confirmed_threshold": float,
    "dns_tunnel_min_subdomains": int,
    "fast_flux_score_threshold": float,
    "fast_flux_confirmed_threshold": float,
    "fast_flux_unique_ips": int,
    "beacon_min_samples": int,
    "beacon_min_interval_seconds": float,
    "beacon_web_port_prior": float,
    "beacon_finding_score": float,
    "flow_asymmetry_min_bytes": int,
    "flow_asymmetry_ratio": float,
    "flow_asymmetry_elevated_ratio": float,
    "c2_ports": list,
    "http_rare_user_agent_max_uses": int,
}
_PROPORTIONS = frozenset(
    {
        "dga_score_threshold",
        "dga_confirmed_threshold",
        "dga_entropy_ratio_threshold",
        "dns_tunnel_score_threshold",
        "dns_tunnel_confirmed_threshold",
        "fast_flux_score_threshold",
        "fast_flux_confirmed_threshold",
        "beacon_web_port_prior",
        "beacon_finding_score",
    }
)


@dataclass(frozen=True)
class DetectionProfile:
    """A validated profile and its canonical content digest."""

    name: str
    thresholds: dict[str, Any]
    sha256: str
    path: Path

    def get(self, name: str) -> int | float | list[int]:
        return self.thresholds[name]


def load_detection_profile(name: str = "default", *, path: Path | None = None) -> DetectionProfile:
    """Read a named YAML profile, reject unknown or unsafe values, and hash it."""
    named_profile = path is None
    if path is None:
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name):
            raise ValueError("Invalid detection profile name")
        path = _ROOT / f"{name}.yaml"
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"Cannot load detection profile {name}: {exc}") from exc
    if not isinstance(loaded, dict) or loaded.get("schema_version") != 1:
        raise ValueError("Detection profile schema_version must be 1")
    if set(loaded) != {"schema_version", "name", "thresholds"} or not isinstance(loaded["name"], str):
        raise ValueError("Detection profile must contain only schema_version, name, thresholds")
    if named_profile and loaded["name"] != name:
        raise ValueError(f"Detection profile name must match {name}")
    thresholds = loaded["thresholds"]
    if not isinstance(thresholds, dict):
        raise ValueError("Detection profile thresholds must be a mapping")
    for field in thresholds:
        if field in _FIELDS:
            continue
        raise ValueError(f"Unknown detection threshold: {field}")
    for field, expected in _FIELDS.items():
        if field not in thresholds:
            continue
        value = thresholds[field]
        if expected is float:
            if type(value) not in {int, float}:
                raise ValueError(f"{field} must be numeric")
            value = float(value)
            if not math.isfinite(value):
                raise ValueError(f"{field} must be finite")
            if not 0 <= value <= 1 and field in _PROPORTIONS:
                raise ValueError(f"{field} must be between 0 and 1")
            if value <= 0 and field not in _PROPORTIONS:
                raise ValueError(f"{field} must be positive")
        elif expected is int:
            if type(value) is not int or value < 1:
                raise ValueError(f"{field} must be a positive integer")
        elif expected is list:
            if not isinstance(value, list) or any(type(port) is not int or not 1 <= port <= 65535 for port in value):
                raise ValueError(f"{field} must be a list of TCP/UDP ports")
            if len(value) != len(set(value)):
                raise ValueError(f"{field} contains duplicate ports")
        thresholds[field] = value
    missing = set(_FIELDS) - thresholds.keys()
    if missing:
        raise ValueError(f"Missing detection threshold: {min(missing)}")
    canonical = json.dumps(loaded, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return DetectionProfile(
        name=loaded["name"], thresholds=thresholds, sha256=hashlib.sha256(canonical).hexdigest(), path=path
    )
