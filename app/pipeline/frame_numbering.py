"""Which TShark frame numbers held no packet, so a comparison can number raw packet blocks.

TShark numbers some records that carry no packet. TShark 4.2 numbers every pcapng Custom Block as
a frame. TShark 5.0 numbers only the Custom Blocks it does not consume, such as a generic
enterprise block, and consumes Wireshark's process-information blocks. The packet pass therefore
saves what TShark did, as ``parse_stats["frame_numbering"]``:

- ``{"records": last frame number read, "non_packet": [[first, last], ...]}``, with sorted,
  disjoint, inclusive ranges; or
- ``None`` when the numbering could not be followed (a gap, an unreadable line, or more than
  :data:`MAX_RANGES` ranges).

The key is absent when the analyzing TShark had no ``frame.encap_type`` field, and in analyses
saved before it existed.
"""

from __future__ import annotations

from typing import Any

MAX_RANGES = 4096
MAX_FRAME_NUMBER = 2**32 - 1  # TShark's frame.number is a uint32.


class FrameNumbering:
    """Follow TShark's frame numbers during the packet pass."""

    def __init__(self) -> None:
        self.records = 0
        self.ranges: list[list[int]] = []
        self.known = True

    def add(self, number: int | None, packet: bool) -> None:
        """Record the next TShark frame. Numbers must run 1, 2, 3 and so on without a gap."""
        if not self.known:
            return
        if number != self.records + 1 or number > MAX_FRAME_NUMBER:
            self.known = False
            return
        self.records = number
        if packet:
            return
        if self.ranges and self.ranges[-1][1] == number - 1:
            self.ranges[-1][1] = number
        elif len(self.ranges) < MAX_RANGES:
            self.ranges.append([number, number])
        else:
            self.known = False

    def lose(self) -> None:
        self.known = False

    def saved(self) -> dict[str, Any] | None:
        return {"records": self.records, "non_packet": self.ranges} if self.known else None


def read_saved(value: Any) -> tuple[int, list[tuple[int, int]]] | None:
    """Return ``(records, ranges)`` from a saved numbering, or ``None`` when it is unknown or invalid."""
    if not isinstance(value, dict) or value.keys() != {"records", "non_packet"}:
        return None
    records, ranges = value["records"], value["non_packet"]
    if type(records) is not int or not 0 <= records <= MAX_FRAME_NUMBER:
        return None
    if not isinstance(ranges, list) or len(ranges) > MAX_RANGES:
        return None
    out: list[tuple[int, int]] = []
    previous = 0
    for item in ranges:
        if not isinstance(item, list) or len(item) != 2 or any(type(part) is not int for part in item):
            return None
        first, last = item
        if not previous < first <= last <= records:
            return None
        out.append((first, last))
        previous = last
    return records, out


def valid_saved(value: Any) -> bool:
    """Whether ``value`` is a saved numbering: unknown (``None``) or well formed."""
    return value is None or read_saved(value) is not None
