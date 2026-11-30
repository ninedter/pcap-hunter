"""Serve the production workbench for Playwright from an isolated copy.

The runner owns ``PCAP_HUNTER_E2E_ROOT`` and deletes it when the run ends.
This process copies ``app`` into that root, serves the built bundle from the
copy, and clears every storage override named in ``DataPaths`` before FastAPI
is imported. A developer shell that points ``PCAP_HUNTER_API_DB_PATH`` (or an
upload, artifact, or report directory) at a real deployment cannot be reused
by the smoke.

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
import sys
from collections.abc import Mapping
from pathlib import Path

_ENV_KEY = re.compile(r"PCAP_HUNTER_[A-Z0-9_]+\Z")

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
    """Copy ``base_env`` with every DataPaths storage override removed.

    ``PCAP_HUNTER_DATA_DIR`` is then set to ``runtime_root / data``. Home and
    the egress policy are pinned so the smoke cannot use the parent shell.

    Args:
        runtime_root: Directory the runner created and will delete.
        source: Text of ``app/services/paths.py``.
        base_env: Environment to copy. Defaults to the current process.

    Returns:
        Environment mapping safe to apply before importing the application.
    """
    env = dict(os.environ if base_env is None else base_env)
    for key in storage_override_keys(source):
        env.pop(key, None)
    env["PCAP_HUNTER_DATA_DIR"] = str(runtime_root / "data")
    env["HOME"] = str(runtime_root / "home")
    env["PCAP_HUNTER_EGRESS_POLICY"] = "offline"
    env["PCAP_HUNTER_API_WORKERS"] = "1"
    return env


def apply_isolated_environment(runtime_root: Path, source: str | None = None) -> dict[str, str]:
    """Apply :func:`isolated_environment` to this process.

    Args:
        runtime_root: Directory the runner created and will delete.
        source: DataPaths source. Defaults to the worktree file.

    Returns:
        The environment that was applied.
    """
    text = source if source is not None else _PATHS_SOURCE.read_text(encoding="utf-8")
    env = isolated_environment(runtime_root, text)
    for key in storage_override_keys(text):
        os.environ.pop(key, None)
    for key in ("PCAP_HUNTER_DATA_DIR", "HOME", "PCAP_HUNTER_EGRESS_POLICY", "PCAP_HUNTER_API_WORKERS"):
        os.environ[key] = env[key]
    (runtime_root / "data").mkdir(parents=True, exist_ok=True)
    (runtime_root / "home").mkdir(parents=True, exist_ok=True)
    return env


def install_isolated_app(repo_root: Path, runtime_root: Path, dist_index: Path | None = None) -> None:
    """Copy the application into ``runtime_root`` and overlay the built bundle.

    The copy does not include the worktree ``data`` directory. It does include
    ``config/detection-profiles``, which the isolated application loads from
    its own tree, and it replaces ``app/web/static`` so a developer's currently
    served files stay untouched.

    Args:
        repo_root: Checkout that contains ``app`` and the frontend bundle.
        runtime_root: Empty directory owned by the test runner.
        dist_index: Built ``index.html``. Defaults to this checkout's bundle.

    Raises:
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
    target_app = runtime_root / "app"
    if target_app.exists():
        shutil.rmtree(target_app)
    shutil.copytree(
        repo_root / "app",
        target_app,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        symlinks=False,
    )
    static_dir = target_app / "web" / "static"
    if static_dir.exists():
        shutil.rmtree(static_dir)
    shutil.copytree(index.parent, static_dir)
    _install_detection_profiles(repo_root, runtime_root)
    nested_data = runtime_root / "data"
    if nested_data.exists():
        for child in nested_data.iterdir():
            if child.is_symlink() or child.is_file():
                child.unlink()
            else:
                shutil.rmtree(child)


def _install_detection_profiles(repo_root: Path, runtime_root: Path) -> None:
    """Copy detector profiles next to the isolated application.

    ``load_detection_profile`` reads ``<app parent>/config/detection-profiles``.
    The parent of the copied package is the runtime root, so the worktree file
    is not visible after the server changes directory.

    Args:
        repo_root: Checkout that contains ``config/detection-profiles``.
        runtime_root: Directory that will contain the copied ``app`` package.
    """
    source = repo_root / "config" / "detection-profiles"
    target = runtime_root / "config" / "detection-profiles"
    if target.exists():
        shutil.rmtree(target)
    if not source.is_dir():
        return
    shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"), symlinks=False)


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


def free_loopback_port() -> int:
    """Return an unused 127.0.0.1 port.

    Returns:
        A port number the kernel just released. The caller binds it promptly.
    """
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def main() -> None:
    """Start the loopback workbench used by ``npm run test:e2e``."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    raw_root = os.environ.get("PCAP_HUNTER_E2E_ROOT")
    if not raw_root:
        logger.error("PCAP_HUNTER_E2E_ROOT is not set. The Playwright runner must own the temporary directory.")
        raise SystemExit(1)
    runtime_root = Path(raw_root).resolve()
    if not runtime_root.is_dir():
        logger.error("PCAP_HUNTER_E2E_ROOT does not exist: %s", runtime_root)
        raise SystemExit(1)
    source = _PATHS_SOURCE.read_text(encoding="utf-8")
    apply_isolated_environment(runtime_root, source)
    logger.info("Using isolated runtime %s", runtime_root)
    install_isolated_app(_REPO_ROOT, runtime_root, _DIST_INDEX)
    profile = runtime_root / "config" / "detection-profiles" / "default.yaml"
    if not profile.is_file():
        logger.error("Detection profile is missing at %s", profile)
        raise SystemExit(1)
    os.chdir(runtime_root)
    sys.path.insert(0, str(runtime_root))
    assert_loaded_paths_are_isolated(runtime_root)
    preferred = os.environ.get("PCAP_HUNTER_E2E_PORT")
    port = int(preferred) if preferred else free_loopback_port()
    logger.info("Serving PCAP Hunter workbench at http://127.0.0.1:%s/", port)
    import uvicorn

    uvicorn.run("app.web.app:create_app", factory=True, host="127.0.0.1", port=port, log_level="info")


if __name__ == "__main__":
    main()
