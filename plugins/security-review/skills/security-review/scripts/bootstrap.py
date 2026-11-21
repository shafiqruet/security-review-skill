#!/usr/bin/env python3
"""Report scanner readiness, and write the version lock when they are present.

Bootstrap never installs silently from an unverified source. It reports what is
missing, what version is present, and whether the version meets the v0.1 floor
of §5.4. With ``--write-lock`` it records the resolved version and the digest of
the resolved binary in ``tools/versions.lock.json``.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

FLOORS = {
    "semgrep": "1.90",
    "codeql": "2.19",
    "gitleaks": "8.24",
    "trufflehog": "3.80",
    "syft": "1.14",
    "grype": "0.85",
    "trivy": "0.57",
    "checkov": "3.2",
    "osv-scanner": "2.0",
}


def _version(binary: str) -> str | None:
    try:
        completed = subprocess.run(
            [binary, "--version"], capture_output=True, text=True, timeout=20, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    text = (completed.stdout or completed.stderr or "").strip()
    for token in text.replace("v", " ").split():
        if token[:1].isdigit() and token.count(".") >= 1:
            return token
    return text.splitlines()[0] if text else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-lock", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = []
    missing = 0
    for name, floor in FLOORS.items():
        path = shutil.which(name)
        version = _version(name) if path else None
        if path is None:
            missing += 1
        report.append(
            {
                "name": name,
                "path": path,
                "version": version,
                "min_series": floor,
                "satisfied": bool(version and version.startswith(floor)),
            }
        )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for entry in report:
            state = "ok" if entry["satisfied"] else ("missing" if not entry["path"] else "old")
            print(f"{state:>8}  {entry['name']:<14}{entry['version'] or '—':<12}>= {entry['min_series']}")
    if args.write_lock:
        if missing:
            print(
                "refusing to write a lock while a scanner is missing: a partial lock "
                "would claim a toolchain the run does not have",
                file=sys.stderr,
            )
            return 3
        import hashlib

        scanners = []
        for entry in report:
            digest = hashlib.sha256(Path(entry["path"]).read_bytes()).hexdigest()
            scanners.append(
                {
                    "name": entry["name"],
                    "min_series": entry["min_series"],
                    "version": entry["version"],
                    "sha256": digest,
                    "source_url": f"https://github.com/{entry['name']}",
                }
            )
        lock = {
            "lock_version": "1",
            "generated_by": "scripts/lock_versions.py",
            "scanners": scanners,
        }
        target = Path("tools/versions.lock.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {target}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
