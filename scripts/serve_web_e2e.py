"""Serve the production workbench for Playwright from an isolated copy.

The server creates a fresh runtime under the runner's scratch directory and
serves the built bundle from an isolated copy of the app. It clears inherited
storage and config key overrides before importing FastAPI.

``app.config`` resolves data paths at import time and caches them, so the
environment and working directory are set before that import. The queue starts
workers with spawn or forkserver, so the server must not start at import time.
"""

from __future__ import annotations

import ast
import logging
import os
import re
import shutil
import signal
import socket
import sys
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from types import FrameType

_ENV_KEY = re.compile(r"PCAP_HUNTER_[A-Z0-9_]+\Z")
_CONFIG_KEY_OVERRIDES = ("PCAP_HUNTER_CONFIG_KEY", "PCAP_HUNTER_CONFIG_KEY_FILE")

logger = logging.getLogger("pcap_hunter.serve_web_e2e")

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DIST_INDEX = _REPO_ROOT / "prototype-friendly-ui" / "dist" / "client" / "index.html"
_PATHS_SOURCE = _REPO_ROOT / "app" / "services" / "paths.py"


def storage_override_keys(source: str) -> list[str]:
    """Return every ``PCAP_HUNTER_*`` constant in the DataPaths source.

    The list comes from the module text, not from a hand-maintained subset.
    ``DataPaths.resolve`` reads these names from the environment.

    Args:
        source: Text of ``app/services/paths.py``.

    Returns:
        Keys in source order, without duplicates.
    """
    keys: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and _ENV_KEY.fullmatch(node.value):
            if node.value not in keys:
                keys.append(node.value)
    if "PCAP_HUNTER_DATA_DIR" not in keys or "PCAP_HUNTER_API_DB_PATH" not in keys:
        raise RuntimeError("DataPaths source did not enumerate its storage overrides")
    return keys


def isolated_environment(
    runtime_root: Path,
    source: str,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Copy ``base_env`` with storage and configuration key overrides removed.

    ``PCAP_HUNTER_DATA_DIR`` is then set to ``runtime_root / data``. Home and
    the egress policy are pinned so the smoke cannot use the parent shell.

    Args:
        runtime_root: Fresh directory used by this server.
        source: Text of ``app/services/paths.py``.
        base_env: Environment to copy. Defaults to the current process.

    Returns:
        Environment mapping safe to apply before importing the application.
    """
    env = dict(os.environ if base_env is None else base_env)
    for key in (*storage_override_keys(source), *_CONFIG_KEY_OVERRIDES):
        env.pop(key, None)
    env["PCAP_HUNTER_DATA_DIR"] = str(runtime_root / "data")
    env["HOME"] = str(runtime_root / "home")
    if os.name == "nt":
        env["USERPROFILE"] = env["HOME"]
    env["PCAP_HUNTER_EGRESS_POLICY"] = "offline"
    env["PCAP_HUNTER_API_WORKERS"] = "1"
    return env


def apply_isolated_environment(runtime_root: Path, source: str | None = None) -> dict[str, str]:
    """Apply :func:`isolated_environment` to this process.

    Args:
        runtime_root: Fresh directory used by this server.
        source: DataPaths source. Defaults to the worktree file.

    Returns:
        The environment that was applied.
    """
    text = source if source is not None else _PATHS_SOURCE.read_text(encoding="utf-8")
    env = isolated_environment(runtime_root, text)
    for key in os.environ.keys() - env.keys():
        os.environ.pop(key, None)
    for key in ("PCAP_HUNTER_DATA_DIR", "HOME", "PCAP_HUNTER_EGRESS_POLICY", "PCAP_HUNTER_API_WORKERS"):
        os.environ[key] = env[key]
    if os.name == "nt":
        os.environ["USERPROFILE"] = env["USERPROFILE"]
    (runtime_root / "data").mkdir(parents=True, exist_ok=True)
    (runtime_root / "home").mkdir(parents=True, exist_ok=True)
    return env


def install_isolated_app(repo_root: Path, runtime_root: Path, dist_index: Path | None = None) -> None:
    """Copy the application and built bundle into an empty runtime.

    The copy does not include the worktree ``data`` directory. It does include
    ``config/detection-profiles``, which the isolated application loads from
    its own tree. Only the newly built bundle is installed in ``app/web/static``.

    Args:
        repo_root: Checkout that contains ``app`` and the frontend bundle.
        runtime_root: Fresh directory used by this server.
        dist_index: Built ``index.html``. Defaults to this checkout's bundle.

    Raises:
        FileExistsError: The runtime is already populated.
        SystemExit: The production bundle has not been built.
    """
    index = (
        dist_index if dist_index is not None else repo_root / "prototype-friendly-ui" / "dist" / "client" / "index.html"
    )
    if not index.is_file():
        logger.error(
            "Frontend bundle is missing at %s. Run `npm run build:web` from prototype-friendly-ui/ first.",
            index,
        )
        raise SystemExit(1)
    if any(runtime_root.iterdir()):
        raise FileExistsError(f"Smoke runtime must be empty: {runtime_root}")

    source_app = repo_root / "app"
    target_app = runtime_root / "app"
    ignore_caches = shutil.ignore_patterns("__pycache__", "*.pyc")

    def ignore_app_files(directory: str, names: list[str]) -> set[str]:
        ignored = ignore_caches(directory, names)
        if Path(directory) == source_app / "web":
            ignored.add("static")
        return ignored

    shutil.copytree(source_app, target_app, ignore=ignore_app_files)
    shutil.copytree(index.parent, target_app / "web" / "static")
    profiles = Path("config/detection-profiles")
    shutil.copytree(repo_root / profiles, runtime_root / profiles)


def assert_loaded_paths_are_isolated(runtime_root: Path) -> None:
    """Fail if the imported DataPaths module is not the isolated copy.

    Imports ``app`` after the caller has put ``runtime_root`` first on
    ``sys.path`` and made it the working directory.

    Args:
        runtime_root: Directory that contains the copied ``app`` package.

    Raises:
        SystemExit: The import resolved outside the copy, or a path escaped
            the temporary data root.
    """
    from dataclasses import fields

    import app.services.paths as paths_mod
    from app.services.paths import DataPaths

    loaded_root = Path(paths_mod.__file__).resolve().parents[2]
    expected = runtime_root.resolve()
    if loaded_root != expected:
        logger.error("Loaded DataPaths from %s instead of the isolated copy %s", loaded_root, expected)
        raise SystemExit(1)
    resolved = DataPaths.resolve()
    data_root = Path(os.environ["PCAP_HUNTER_DATA_DIR"]).resolve()
    if resolved.root != data_root or not data_root.is_relative_to(expected):
        logger.error("Data root %s is not inside %s", resolved.root, expected)
        raise SystemExit(1)
    for field in fields(resolved):
        path = Path(getattr(resolved, field.name)).resolve()
        if not path.is_relative_to(data_root):
            logger.error("%s escaped the isolated data root: %s", field.name, path)
            raise SystemExit(1)
    resolved.assert_safe_database_locations()


@contextmanager
def bind_loopback_socket(preferred: str | None) -> Iterator[socket.socket]:
    """Keep the socket bound until Uvicorn takes ownership.

    Args:
        preferred: Requested port, or None for a kernel-assigned port.

    Yields:
        The bound loopback socket. An unusable preference falls back to port 0.
    """
    try:
        port = int(preferred or "0")
    except ValueError:
        port = 0
    if not 0 <= port <= 65535:
        port = 0

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            if not port:
                raise
            sock.bind(("127.0.0.1", 0))
        yield sock


def main() -> None:
    """Start the loopback workbench used by ``npm run test:e2e``."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parent = os.environ.get("PCAP_HUNTER_E2E_ROOT")
    original_cwd = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="pcap-hunter-web-", dir=parent) as runtime:
        try:
            serve_workbench(Path(runtime).resolve())
        finally:
            os.chdir(original_cwd)


def serve_workbench(runtime_root: Path) -> None:
    """Set up and serve a workbench in the fresh scratch directory."""
    logger.info("Using isolated runtime %s", runtime_root)
    install_isolated_app(_REPO_ROOT, runtime_root, _DIST_INDEX)
    apply_isolated_environment(runtime_root)
    profile = runtime_root / "config" / "detection-profiles" / "default.yaml"
    if not profile.is_file():
        logger.error("Detection profile is missing at %s", profile)
        raise SystemExit(1)
    os.chdir(runtime_root)
    sys.path.insert(0, str(runtime_root))
    assert_loaded_paths_are_isolated(runtime_root)
    import uvicorn

    class SmokeServer(uvicorn.Server):
        async def startup(self, sockets: list[socket.socket] | None = None) -> None:
            await super().startup(sockets=sockets)
            if self.started:
                logger.info("PCAP Hunter smoke server listening on http://127.0.0.1:%s", self.config.port)

    with bind_loopback_socket(os.environ.get("PCAP_HUNTER_E2E_PORT")) as listener:
        config = uvicorn.Config(
            "app.web.app:create_app", factory=True, host="127.0.0.1", port=listener.getsockname()[1], log_level="info"
        )
        SmokeServer(config).run(sockets=[listener])


def _exit_on_term(signum: int, _frame: FrameType | None) -> None:
    # Uvicorn re-raises SIGTERM after graceful shutdown. Unwind the temporary
    # directory context when that happens, including when the helper runs alone.
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _exit_on_term)
    main()
