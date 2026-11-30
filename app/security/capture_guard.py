"""Guard native capture parsing against Docker control access."""

from __future__ import annotations

import os
import sys
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from threading import Lock

# Retain service-level socket settings already observed by this process even
# when the operator changes its environment while it is running.
_configured_sockets: set[Path] = set()
_socket_marker_seen = False
_guard_parser_commands = False
_active_checks: Counter[bool] = Counter()
_check_lock = Lock()


def docker_socket_present() -> bool:
    """Check current filesystem state on every call, including a late socket mount."""
    global _socket_marker_seen
    sockets = [Path("/var/run/docker.sock"), Path("/run/docker.sock"), Path.home() / ".docker/run/docker.sock"]
    if hasattr(os, "getuid"):
        sockets.append(Path("/run/user") / str(os.getuid()) / "docker.sock")
    if runtime := os.environ.get("XDG_RUNTIME_DIR"):
        sockets.append(Path(runtime) / "docker.sock")
    with _check_lock:
        if os.environ.get("PCAP_HUNTER_JOB_SOCKET_MOUNTED") == "1":
            _socket_marker_seen = True
        if configured := os.environ.get("PCAP_HUNTER_DOCKER_SOCKET"):
            _configured_sockets.add(Path(configured).absolute())
        if docker_host := os.environ.get("DOCKER_HOST"):
            if not docker_host.startswith("unix://"):
                _socket_marker_seen = True
            else:
                _configured_sockets.add(Path(docker_host.removeprefix("unix://")).absolute())
        socket_declared = _socket_marker_seen
        sockets.extend(_configured_sockets)
    return socket_declared or any(os.path.lexists(path) for path in sockets)


def validate_socket_free_host(*, allow_host_socket: bool = False) -> None:
    """Allow a Docker socket only for opted-in native macOS or Windows parsing."""
    # Linux container markers and cgroup paths can be hidden by namespaces or mounts.
    if docker_socket_present() and (not allow_host_socket or sys.platform not in {"darwin", "win32"}):
        raise ValueError("In-process capture parsing is disabled when a Docker socket is configured or mounted.")


def guard_worker_parser_commands() -> None:
    """Register a trusted jobs process for checks immediately before parser execution."""
    global _guard_parser_commands
    _guard_parser_commands = True


@contextmanager
def guarded_parser_commands(*, allow_host_socket: bool = False):
    """Recheck socket access for parser commands in an active analysis."""
    validate_socket_free_host(allow_host_socket=allow_host_socket)
    with _check_lock:
        _active_checks[allow_host_socket] += 1
    try:
        yield
    finally:
        with _check_lock:
            _active_checks[allow_host_socket] -= 1


def validate_parser_command(argv: list[str]) -> None:
    # Tool-version probes read no capture and still populate provenance.
    if argv[1:] == ["--version"]:
        return
    with _check_lock:
        strict = _active_checks[False] > 0
        host_opt_in = _active_checks[True] > 0
    if _guard_parser_commands or strict or host_opt_in:
        validate_socket_free_host(allow_host_socket=host_opt_in and not strict)
