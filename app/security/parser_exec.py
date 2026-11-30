"""Launch untrusted packet parsers with a small environment and OS limits."""

from __future__ import annotations

import atexit
import os
import shutil
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from app import config as C
from app.security.capture_guard import validate_parser_command

_SCRATCH_HOME: tuple[int, str] = (-1, "")
_ENV_KEYS = (
    "PATH",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_COLLATE",
    "LC_MESSAGES",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_MONETARY",
    "LC_PAPER",
    "LC_NAME",
    "LC_ADDRESS",
    "LC_TELEPHONE",
    "LC_MEASUREMENT",
    "LC_IDENTIFICATION",
    "TZ",
    "TMPDIR",
    "LD_LIBRARY_PATH",
    "ZEEKPATH",
    "ZEEK_PLUGIN_PATH",
)


def _scratch_home() -> str:
    """Return this process's private parser home, separate from saved credentials."""
    global _SCRATCH_HOME
    pid = os.getpid()
    if _SCRATCH_HOME[0] != pid:
        path = tempfile.mkdtemp(prefix="pcap-hunter-parser-")

        def cleanup() -> None:
            if os.getpid() == pid:
                shutil.rmtree(path, ignore_errors=True)

        atexit.register(cleanup)
        _SCRATCH_HOME = (pid, path)
    return _SCRATCH_HOME[1]


def parser_environment() -> dict[str, str]:
    """Allow only parser runtime variables; put user configuration in a scratch home."""
    env = {key: os.environ[key] for key in _ENV_KEYS if key in os.environ}
    home = _scratch_home()
    env["PATH"] = env.get("PATH") or os.defpath
    env["HOME"] = home
    env["XDG_CONFIG_HOME"] = str(Path(home) / "config")
    env["XDG_DATA_HOME"] = str(Path(home) / "data")
    env["XDG_CACHE_HOME"] = str(Path(home) / "cache")
    env["WIRESHARK_CONFIG_DIR"] = str(Path(home) / "wireshark")
    # Zeek's DNS_FAKE mode returns dummy answers instead of resolver lookups
    # (zeek(8), DNS_Mgr.h). Container networking is the hard parser boundary.
    env["ZEEK_DNS_FAKE"] = "1"
    return env


def parser_command(
    command: Sequence[str | os.PathLike[str]], *, exec_status_fd: int | None = None
) -> tuple[list[str], dict[str, str]]:
    """Wrap one parser command without ``preexec_fn`` or a shell.

    Args:
        command: Executable and arguments already resolved by the caller.
        exec_status_fd: Optional descriptor inherited by the launcher to signal exec failure.

    Returns:
        ``(argv, env)`` suitable for ``subprocess.run`` or ``Popen``.
    """
    if not command:
        raise ValueError("Parser command must not be empty")
    parser_argv = [os.fspath(part) for part in command]
    validate_parser_command(parser_argv)
    launcher = Path(__file__).with_name("rlimit_exec.py")
    argv = [
        sys.executable,
        "-I",
        str(launcher),
        "--as",
        str(C.PARSER_RLIMIT_AS_BYTES),
        "--fsize",
        str(C.PARSER_RLIMIT_FSIZE_BYTES),
        "--nofile",
        str(C.PARSER_RLIMIT_NOFILE),
        "--core",
        "0",
    ]
    if exec_status_fd is not None:
        argv.extend(("--exec-status-fd", str(exec_status_fd)))
    argv.extend(("--", *parser_argv))
    return argv, parser_environment()
