"""Presentation of stored TLS fingerprint artifacts."""

from __future__ import annotations


def ja3_artifact_servers(artifacts: dict) -> dict[str, set[str]]:
    """Index client hashes and optional servers, including older inline pairs."""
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
    for client, servers in (artifacts.get("ja3s_by_client") or {}).items():
        if client in clients and isinstance(servers, list):
            clients[client].update(server for server in servers if isinstance(server, str) and server)
    return clients


def with_ja3_artifacts(artifacts: dict, servers_by_client: dict[str, set[str]]) -> dict:
    """Return a compatible copy with client hashes and a separate server index."""
    return {
        **artifacts,
        "ja3": list(servers_by_client),
        "ja3s_by_client": {client: sorted(servers) for client, servers in servers_by_client.items() if servers},
    }


def ja3_artifact_contexts(artifacts: dict) -> dict[str, str]:
    """Format one evidence row per client hash with its server fingerprint context."""
    return {
        client: "TLS fingerprint (JA3S: " + ", ".join(sorted(servers)) + ")" if servers else "TLS fingerprint"
        for client, servers in ja3_artifact_servers(artifacts).items()
    }
