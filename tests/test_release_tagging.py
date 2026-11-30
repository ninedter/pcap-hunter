"""SemVer channel-promotion decisions for GHCR releases."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_SCRIPT = Path(__file__).resolve().parents[1] / "scripts/release_tagging.py"
SCRIPT = Path(os.environ.get("PCAP_HUNTER_RELEASE_TAGGING", DEFAULT_SCRIPT))


def _aliases(candidate: str, published: list[str]) -> tuple[str, ...]:
    spec = importlib.util.spec_from_file_location("release_tagging", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.eligible_aliases(candidate, published)


def test_older_release_finishing_last_cannot_roll_latest_back() -> None:
    published = ["v3.2.0", "v3.3.0", "latest", "3.3", "staging-123-1"]
    assert _aliases("v3.3.0", published) == ("3.3", "latest")
    assert _aliases("v3.2.0", published) == ("3.2",)


def test_older_patch_finishing_last_cannot_roll_minor_back() -> None:
    published = ["v3.2.1", "v3.2.2", "v3.3.0"]
    assert _aliases("v3.2.1", published) == ()
    assert _aliases("v3.2.2", published) == ("3.2",)


def test_numeric_semver_order_and_prereleases() -> None:
    published = ["v3.9.9", "v3.10.0", "v3.11.0-rc.1", "staging-456-1"]
    assert _aliases("v3.10.0", published) == ("3.10", "latest")
    assert _aliases("v3.11.0-rc.1", published) == ()


def test_unpublished_candidate_fails_closed() -> None:
    try:
        _aliases("v3.2.0", ["v3.1.0"])
    except ValueError as exc:
        assert "published" in str(exc)
    else:
        raise AssertionError("an unpublished release must not move aliases")


def test_command_line_reads_registry_tag_list() -> None:
    with tempfile.TemporaryDirectory() as directory:
        tags = Path(directory) / "published-tags.txt"
        tags.write_text("staging-1-1\nv3.2.1\nv3.2.2\nv3.3.0\n", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--candidate", "v3.2.2", "--published-tags-file", str(tags)],
            check=True,
            capture_output=True,
            text=True,
        )
    assert result.stdout == "3.2\n"


if __name__ == "__main__":
    for test in (
        test_older_release_finishing_last_cannot_roll_latest_back,
        test_older_patch_finishing_last_cannot_roll_minor_back,
        test_numeric_semver_order_and_prereleases,
        test_unpublished_candidate_fails_closed,
        test_command_line_reads_registry_tag_list,
    ):
        test()
