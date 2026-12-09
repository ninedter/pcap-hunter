"""Read scalar values from saved reputation provider JSON."""

from __future__ import annotations

import sys


def _lookup(payload: object, path: tuple[str, ...]) -> object:
    for key in path:
        if not isinstance(payload, dict):
            return None
        payload = payload.get(key)
    return payload


def provider_number(payload: object, *path: str) -> int | float | None:
    value = _lookup(payload, path)
    # JSON booleans and values outside the response float's range are not scores.
    if type(value) in (int, float) and -sys.float_info.max <= value <= sys.float_info.max:
        return value
    return None


def provider_text(payload: object, *path: str) -> str | None:
    value = _lookup(payload, path)
    return (value.strip() or None) if isinstance(value, str) else None
