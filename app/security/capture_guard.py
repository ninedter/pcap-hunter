"""Guard native capture parsing against Docker control access."""

from __future__ import annotations

import os
import re
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from threading import Lock

# Retain service-level socket settings already observed by this process even
# when the operator changes its environment while it is running.
_configured_sockets: set[Path] = set()
_job_socket_marker_seen = False
_remote_docker_host_seen = False
_CONTAINER_MARKER_PATHS = (Path("/.dockerenv"), Path("/run/.containerenv"))
_PROC_CGROUP_PATH = Path("/proc/self/cgroup")
_CONTAINER_CGROUP = re.compile(
    r"(?:^|/)(?:docker/|containerd/|kubepods[/.]|lxc/|lxc\.payload\.|"
    r"(?:docker|cri-containerd|crio|libpod)-[^/]+\.scope(?:/|$))"
)
_guard_parser_commands = False
_active_checks: Counter[bool] = Counter()
_check_lock = Lock()


def docker_socket_present() -> bool:
    """Check current filesystem state on every call, including a late socket mount."""
    global _job_socket_marker_seen, _remote_docker_host_seen
    sockets = [Path("/var/run/docker.sock"), Path("/run/docker.sock"), Path.home() / ".docker/run/docker.sock"]
    if hasattr(os, "getuid"):
        sockets.append(Path("/run/user") / str(os.getuid()) / "docker.sock")
    if runtime := os.environ.get("XDG_RUNTIME_DIR"):
        sockets.append(Path(runtime) / "docker.sock")
    with _check_lock:
        if os.environ.get("PCAP_HUNTER_JOB_SOCKET_MOUNTED") == "1":
            _job_socket_marker_seen = True
        if configured := os.environ.get("PCAP_HUNTER_DOCKER_SOCKET"):
            _configured_sockets.add(Path(configured).absolute())
        if docker_host := os.environ.get("DOCKER_HOST"):
            if not docker_host.startswith("unix://"):
                _remote_docker_host_seen = True
            else:
                _configured_sockets.add(Path(docker_host.removeprefix("unix://")).absolute())
        socket_declared = _job_socket_marker_seen or _remote_docker_host_seen
        sockets.extend(_configured_sockets)
    return socket_declared or any(os.path.lexists(path) for path in sockets)


def _running_in_container() -> bool:
    if _job_socket_marker_seen or os.environ.get("PCAP_HUNTER_JOB_SOCKET_MOUNTED") == "1":
        return True
    if any(path.exists() for path in _CONTAINER_MARKER_PATHS):
        return True
    try:
        cgroups = _PROC_CGROUP_PATH.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return False
    except OSError:
        # A failed read cannot establish that the host exception is safe.
        return True
    return any(_CONTAINER_CGROUP.search(line.split(":", 2)[-1]) for line in cgroups.splitlines())


def validate_socket_free_host(*, allow_host_socket: bool = False) -> None:
    """Require socket-free parsing unless an operator opted in on the host."""
    if docker_socket_present() and (not allow_host_socket or _running_in_container()):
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
