#!/usr/bin/env python3
"""Validate the standards mappings against the pinned catalogues (§3.4).

Run from a source check-out or from an installed skill. Exits 6 on an unknown
identifier, a duplicate ``map_id``, or a ``verified`` value the detail
contradicts.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def _bootstrap() -> None:
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "src"
        if (candidate / "security_review").is_dir():
            sys.path.insert(0, str(candidate))
            return


def main(argv: list[str] | None = None) -> int:
    _bootstrap()
    from security_review.errors import SrError
    from security_review.mappings import verify, write_verified

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--check", action="store_true", help="do not write the verified file")
    args = parser.parse_args(argv)
    try:
        rows = verify(strict=args.strict)
    except SrError as error:
        print(f"{error.code}: {error.message}", file=sys.stderr)
        return int(error.exit_code)
    if not args.check:
        target = write_verified(rows)
        print(f"wrote {target}", file=sys.stderr)
    print(f"{len(rows)} rows verified", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
