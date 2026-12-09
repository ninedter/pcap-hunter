"""Provider response shapes used by enrichment and saved-analysis consumers."""

from __future__ import annotations


def provider_payload(provider: str, value: object) -> dict:
    """Preserve provider data, returning an ordinary provider error for incompatible shapes."""
    error = {"_error": "unexpected provider response shape"}
    if not isinstance(value, dict):
        return error
    if provider in ("vt", "abuseipdb"):
        data = value.get("data", {})
        if not isinstance(data, dict):
            return error
        if provider == "abuseipdb":
            score = data.get("abuseConfidenceScore", 0)
            if type(score) not in (float, int) or not 0 <= score <= 100:
                return error
        else:
            attrs = data.get("attributes", {})
            if not isinstance(attrs, dict):
                return error
            reputation = attrs.get("reputation", 0)
            stats = attrs.get("last_analysis_stats", {})
            if type(reputation) not in (int, float) or not -(2**53) <= reputation <= 2**53:
                return error
            if not isinstance(stats, dict) or any(type(n) is not int or not 0 <= n <= 2**53 for n in stats.values()):
                return error
    return value
