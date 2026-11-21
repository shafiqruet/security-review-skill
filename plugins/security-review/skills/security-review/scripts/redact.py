#!/usr/bin/env python3
"""Redact secret material from a file or standard input (§11.6).

The redactor is the boundary function: source text goes in, text safe to place
in an artifact or an outbound prompt comes out. The raw value is never echoed.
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
    from security_review.redact import redact_text

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default="-")
    args = parser.parse_args(argv)
    if args.path == "-":
        text = sys.stdin.read()
    else:
        text = Path(args.path).read_text(encoding="utf-8", errors="replace")
    sys.stdout.write(redact_text(text))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
