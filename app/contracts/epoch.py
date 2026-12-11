"""Capture times on the calendar: one exact reading for validation, timelines and metrics.

Transfer validation, the narrator and capture metrics must agree on which times are real.
A time is real when its epoch seconds fall on a calendar date (years 1 to 9999), including
times before 1970, and epoch zero itself: a producer leaves a missing time unset. Text is
read as an exact decimal: as a float, the last microsecond of year 9999 rounds into year
10000 and the first time before year 1 rounds into year 1.
"""

from __future__ import annotations

import numbers
import re
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any

from app.config import MAX_EPOCH_SECONDS, MIN_EPOCH_SECONDS

# Signed decimal epoch seconds exactly as TShark and Zeek print them. Transfer validation
# accepts only this form from a parser.
TSHARK_EPOCH_TEXT = re.compile(r"-?\d{1,20}(?:\.\d{1,12})?", re.ASCII)
# Numeric text that saved and legacy records may hold: a sign, a bare decimal point and an
# exponent are also read (``+1700000000``, ``1.7e9``), with bounded lengths.
EPOCH_TEXT = re.compile(r"[+-]?(?:\d{1,20}(?:\.\d{0,20})?|\.\d{1,20})(?:[eE][+-]?\d{1,4})?", re.ASCII)

_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MICROSECOND = Decimal("0.000001")


def exact_epoch(value: Any) -> Decimal | None:
    """Epoch seconds as an exact decimal, or None unless they fall on a calendar date.

    Args:
        value: Epoch seconds as a real number (including NumPy scalars and decimals) or
            decimal text.
            Booleans, NaN, infinities and other types are not times.

    Returns:
        The exact value, or None outside years 1 to 9999.
    """
    if isinstance(value, str):
        text = value.strip()
        if EPOCH_TEXT.fullmatch(text) is None:
            return None
        seconds = Decimal(text)
    elif isinstance(value, (Decimal, numbers.Real)) and not isinstance(value, bool):
        # An integer exactly, a float as its exact binary value; NaN and infinities are not finite.
        if isinstance(value, Decimal):
            seconds = value
        else:
            seconds = Decimal(int(value)) if isinstance(value, numbers.Integral) else Decimal(float(value))
        if not seconds.is_finite():
            return None
    else:
        return None
    return seconds if MIN_EPOCH_SECONDS <= seconds < MAX_EPOCH_SECONDS else None


def epoch_datetime(value: Any) -> datetime | None:
    """Aware UTC datetime for epoch seconds, or None unless they fall on a calendar date.

    The value is rounded to the nearest microsecond, as ``datetime.fromtimestamp`` rounds,
    except that a time just before year 10000 stays in year 9999.
    """
    seconds = exact_epoch(value)
    if seconds is None:
        return None
    last = Decimal(MAX_EPOCH_SECONDS) - _MICROSECOND
    rounded = min(seconds.quantize(_MICROSECOND, rounding=ROUND_HALF_EVEN), last)
    return _UNIX_EPOCH + timedelta(microseconds=int(rounded * 1_000_000))
