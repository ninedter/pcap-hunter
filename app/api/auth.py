"""Bearer-token auth with scope-based access control."""

from __future__ import annotations

from enum import Enum


# Preserve str() and formatting of these enum members.
class Scope(str, Enum):  # noqa: UP042
    FULL = "full"
    FEED = "feed"
