"""Bare make must show available targets without starting installation."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


def test_default_make_goal_is_help():
    root = Path(__file__).resolve().parents[1]
    makefile = (root / "Makefile").read_text(encoding="utf-8")
    assert makefile.splitlines()[0] == ".DEFAULT_GOAL := help"
    assert "\nhelp:\n" in makefile

    if shutil.which("make") is None:
        return
    result = subprocess.run(
        ["make", "--no-print-directory", "-n"], cwd=root, capture_output=True, text=True, check=True
    )

    assert result.stdout.splitlines()[0].startswith('echo "PCAP Hunter')
