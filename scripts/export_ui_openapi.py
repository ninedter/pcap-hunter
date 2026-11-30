"""Export the deterministic local workbench OpenAPI contract."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.web.app import create_app

OUTPUT = Path(__file__).resolve().parents[1] / "docs/api/ui-openapi.json"


def render_openapi() -> bytes:
    """Return stable UTF-8 bytes for the current UI API schema."""
    return (json.dumps(create_app().openapi(), sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the checked-in snapshot differs")
    args = parser.parse_args()
    rendered = render_openapi()
    if args.check:
        return 0 if OUTPUT.is_file() and OUTPUT.read_bytes() == rendered else 1
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_bytes(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
