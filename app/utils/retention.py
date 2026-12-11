"""Shared retention settings for persisted pipeline artifacts."""

from __future__ import annotations

import logging
import os

from app import config as C

logger = logging.getLogger(__name__)


def carved_ttl_days() -> int:
    """Return carved-data TTL shared by API GC and pipeline run-dir pruning.

    The legacy API artifact variable remains the fallback for existing installs.
    Zero (including invalid negative values) keeps carved data indefinitely.
    """
    for name in ("PCAP_HUNTER_CARVED_TTL_DAYS", "PCAP_HUNTER_API_ARTIFACT_TTL_DAYS"):
        raw = os.environ.get(name)
        if raw is not None:
            break
    else:
        name = "PCAP_HUNTER_CARVED_TTL_DAYS"
        raw = str(C.CARVED_TTL_DAYS_DEFAULT)
    try:
        days = int(raw)
    except ValueError:
        days = -1
    if days < 0:
        logger.warning("Invalid %s; preserving carved data", name)
        return 0
    return days
