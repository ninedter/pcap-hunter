"""Keep native capture parsing out of processes with Docker control access."""

from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path
from threading import Lock

# Retain service-level socket settings already observed by this process even
# when the operator changes its environment while it is running.
_configured_sockets: set[Path] = set()
_socket_marker_seen = False
_guard_parser_commands = False
_active_checks = 0
_check_lock = Lock()


def docker_socket_present() -> bool:
    """Check current filesystem state on every call, including a late socket mount."""
    global _socket_marker_seen
    _socket_marker_seen |= os.environ.get("PCAP_HUNTER_JOB_SOCKET_MOUNTED") == "1"
    sockets = [Path("/var/run/docker.sock"), Path("/run/docker.sock"), Path.home() / ".docker/run/docker.sock"]
    if hasattr(os, "getuid"):
        sockets.append(Path("/run/user") / str(os.getuid()) / "docker.sock")
    if runtime := os.environ.get("XDG_RUNTIME_DIR"):
        sockets.append(Path(runtime) / "docker.sock")
    if configured := os.environ.get("PCAP_HUNTER_DOCKER_SOCKET"):
        _configured_sockets.add(Path(configured).absolute())
    if docker_host := os.environ.get("DOCKER_HOST"):
        if not docker_host.startswith("unix://"):
            _socket_marker_seen = True
        else:
            _configured_sockets.add(Path(docker_host.removeprefix("unix://")).absolute())
    return _socket_marker_seen or any(os.path.lexists(path) for path in (*sockets, *_configured_sockets))


def validate_socket_free_host() -> None:
    if docker_socket_present():
        raise ValueError("In-process capture parsing is disabled when a Docker socket is configured or mounted.")


def guard_worker_parser_commands() -> None:
    """Register a trusted jobs process for checks immediately before parser execution."""
    global _guard_parser_commands
    _guard_parser_commands = True


@contextmanager
def guarded_parser_commands():
    """Recheck socket access throughout a foreground or legacy parse."""
    global _active_checks
    validate_socket_free_host()
    with _check_lock:
        _active_checks += 1
    try:
        yield
    finally:
        with _check_lock:
            _active_checks -= 1


def validate_parser_command(argv: list[str]) -> None:
    # Tool-version probes read no capture and still populate provenance.
    if (_guard_parser_commands or _active_checks) and argv[1:] != ["--version"]:
        validate_socket_free_host()
