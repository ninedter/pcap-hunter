"""Tiny isolated Python launcher: set resource limits, then replace itself."""

from __future__ import annotations

import argparse
import os
import sys

try:
    import resource
except ImportError:  # pragma: no cover - Windows has no POSIX rlimits
    resource = None


def _set_limit(name: str, requested: int) -> None:
    if resource is None or (name == "AS" and sys.platform == "darwin"):
        return
    kind = getattr(resource, "RLIMIT_" + name, None)
    if kind is None:
        return
    _, hard = resource.getrlimit(kind)
    ceiling = requested if hard == resource.RLIM_INFINITY else min(requested, hard)
    resource.setrlimit(kind, (ceiling, ceiling))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--as", dest="address_space", type=int, required=True)
    parser.add_argument("--fsize", type=int, required=True)
    parser.add_argument("--nofile", type=int, required=True)
    parser.add_argument("--core", type=int, required=True)
    parser.add_argument("--exec-status-fd", type=int)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    options = parser.parse_args(argv)
    command = options.command[1:] if options.command[:1] == ["--"] else options.command
    if not command:
        parser.error("missing parser command")
    if options.exec_status_fd is not None:
        # A successful exec closes the status channel before the parser runs.
        os.set_inheritable(options.exec_status_fd, False)
    for name, value in (("AS", options.address_space), ("FSIZE", options.fsize), ("NOFILE", options.nofile)):
        if value <= 0:
            parser.error(f"{name} limit must be positive")
        _set_limit(name, value)
    if options.core != 0:
        parser.error("core limit must be zero")
    _set_limit("CORE", 0)
    try:
        os.execvp(command[0], command)
    except OSError as exc:
        sys.stderr.write(f"parser exec failed: {command[0]}: {exc.strerror or exc}\n")
        if options.exec_status_fd is not None:
            os.write(options.exec_status_fd, b"1")
        raise SystemExit(127) from None


if __name__ == "__main__":
    main()
