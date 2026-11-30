"""Presentation of stored TLS fingerprint artifacts."""

from __future__ import annotations


def ja3_artifact_contexts(artifacts: dict) -> dict[str, str]:
    """Format legacy fingerprints and handshake pairs as one evidence row per client hash."""
    clients: dict[str, set[str]] = {}
    for item in artifacts.get("ja3") or []:
        if isinstance(item, str):
            client, server = item, ""
        elif isinstance(item, dict):
            client, server = item.get("ja3") or item.get("hash"), item.get("ja3s")
        else:
            continue
        if not isinstance(client, str) or not client:
            continue
        servers = clients.setdefault(client, set())
        if isinstance(server, str) and server:
            servers.add(server)
    return {
        client: "TLS fingerprint (JA3S: " + ", ".join(sorted(servers)) + ")" if servers else "TLS fingerprint"
        for client, servers in clients.items()
    }
