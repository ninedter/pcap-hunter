"""Serve the production workbench for Playwright.

Copies ``prototype-friendly-ui/dist/client`` into ``app/web/static`` and binds
the FastAPI app on loopback. The data root, home directory, and egress policy
are set before the application is imported: ``app.config`` resolves data paths
at import time and caches them.

Run ``npm run build:web`` in ``prototype-friendly-ui`` before this script.
The queue starts workers with spawn or forkserver, so the server must not
start at import time.
"""

from __future__ import annotations

import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path

logger = logging.getLogger("pcap_hunter.serve_web_e2e")

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DIST_INDEX = _REPO_ROOT / "prototype-friendly-ui" / "dist" / "client" / "index.html"
_STATIC_DIR = _REPO_ROOT / "app" / "web" / "static"


def _prepare_environment() -> tuple[str, str]:
    """Point config and data at empty directories and force offline egress.

    Returns:
        The temporary data directory and home directory.
    """
    data_dir = tempfile.mkdtemp(prefix="pcap-hunter-e2e-data-")
    home_dir = tempfile.mkdtemp(prefix="pcap-hunter-e2e-home-")
    os.environ["PCAP_HUNTER_DATA_DIR"] = data_dir
    os.environ["HOME"] = home_dir
    os.environ["PCAP_HUNTER_EGRESS_POLICY"] = "offline"
    os.environ.setdefault("PCAP_HUNTER_API_WORKERS", "1")
    return data_dir, home_dir


def _install_frontend() -> None:
    """Replace the served bundle with the current production build."""
    if not _DIST_INDEX.is_file():
        logger.error(
            "Frontend bundle is missing at %s. Run `npm run build:web` from prototype-friendly-ui/ first.",
            _DIST_INDEX,
        )
        raise SystemExit(1)
    _STATIC_DIR.mkdir(parents=True, exist_ok=True)
    for child in _STATIC_DIR.iterdir():
        if child.name == ".gitkeep":
            continue
        if child.is_symlink() or child.is_file():
            child.unlink()
        else:
            shutil.rmtree(child)
    shutil.copytree(_DIST_INDEX.parent, _STATIC_DIR, dirs_exist_ok=True)


def main() -> None:
    """Start the loopback workbench used by ``npm run test:e2e``."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    data_dir, home_dir = _prepare_environment()
    logger.info("Using temporary data directory %s", data_dir)
    logger.info("Using temporary home directory %s", home_dir)
    repo_root = str(_REPO_ROOT)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    _install_frontend()
    port = int(os.environ.get("PCAP_HUNTER_E2E_PORT") or "8765")
    logger.info("Serving PCAP Hunter workbench at http://127.0.0.1:%s/", port)
    import uvicorn

    uvicorn.run("app.web.app:create_app", factory=True, host="127.0.0.1", port=port, log_level="info")


if __name__ == "__main__":
    main()
