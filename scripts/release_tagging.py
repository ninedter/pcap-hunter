"""Choose GHCR moving aliases from the versions published when promotion runs."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Iterable
from pathlib import Path

RELEASE_TAG = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*))?$"
)


def _parse(tag: str) -> tuple[int, int, int, bool] | None:
    match = RELEASE_TAG.fullmatch(tag)
    if match is None:
        return None
    major, minor, patch = (int(match.group(index)) for index in (1, 2, 3))
    return major, minor, patch, match.group(4) is not None


def eligible_aliases(candidate: str, published_tags: Iterable[str]) -> tuple[str, ...]:
    """Return stable aliases that this already-published version may move.

    Args:
        candidate: Full release tag, including the ``v`` prefix.
        published_tags: Current GHCR package tags, read inside the promotion lock.

    Returns:
        The minor-series alias, ``latest``, both, or neither.

    Raises:
        ValueError: If the candidate tag is invalid or absent from GHCR's tag list.
    """
    parsed_candidate = _parse(candidate)
    if parsed_candidate is None:
        raise ValueError(f"invalid release tag: {candidate}")

    tags = set(published_tags)
    if candidate not in tags:
        raise ValueError(f"release tag is not yet published: {candidate}")
    if parsed_candidate[3]:
        return ()

    candidate_version = parsed_candidate[:3]
    stable_versions = {parsed[:3] for tag in tags if (parsed := _parse(tag)) is not None and not parsed[3]}
    major, minor, _ = candidate_version
    same_minor = (version for version in stable_versions if version[:2] == (major, minor))

    aliases: list[str] = []
    if candidate_version == max(same_minor):
        aliases.append(f"{major}.{minor}")
    if candidate_version == max(stable_versions):
        aliases.append("latest")
    return tuple(aliases)


def main() -> int:
    """Print aliases for the GHCR tag list supplied by the release workflow."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--published-tags-file", type=Path, required=True)
    args = parser.parse_args()
    published = args.published_tags_file.read_text(encoding="utf-8").splitlines()
    try:
        aliases = eligible_aliases(args.candidate, published)
    except ValueError as exc:
        parser.error(str(exc))
    sys.stdout.write("".join(f"{alias}\n" for alias in aliases))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
