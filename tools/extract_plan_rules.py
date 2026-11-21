#!/usr/bin/env python3
"""Extract the shipped rule pack and its fixtures from the plan (§6.3).

§6.3 is the authoritative text of every rule. The rule YAML and its vulnerable,
safe, and expected fixtures are copied verbatim so a rule cannot drift from the
plan it was reviewed in. The metadata ``id`` decides the directory name; the
``test_fixtures`` paths inside the metadata decide where the fixtures land.

Usage:
    python3 tools/extract_plan_rules.py [--check]

``--check`` exits 1 when the shipped pack differs from the plan.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "SECURITY_REVIEW_SKILL_PLAN.md"
SKILL = ROOT / "plugins/security-review/skills/security-review"
RULE_ROOT = SKILL / "rules"

# Rule id -> (language directory, file stem). The stem names the weakness
# class, per the pack layout of §6.1.
SEMGREP_DIRS = {
    "SR-0001": ("python", "sql-injection"),
    "SR-0002": ("python", "command-injection"),
    "SR-0003": ("python", "xss"),
    "SR-0004": ("python", "ssrf"),
    "SR-0005": ("python", "idor"),
    "SR-0006": ("python", "missing-authorization"),
    "SR-0007": ("python", "hardcoded-secret"),
    "SR-0008": ("python", "insecure-deserialization"),
    "SR-0009": ("python", "path-traversal"),
    "SR-0010": ("python", "weak-crypto"),
}

# SR-0011 is not a Semgrep rule: it is the metadata wrapper that binds a
# Checkov and a Trivy policy to the canonical schema (§6.3), so it ships with
# the policy catalogue under rules/iac/.
POLICY_RULES = {"SR-0011": ("iac", "public-ingress")}
FIXTURE_DIRS = {"SR-0011": "terraform"}

FIXTURE_LANGUAGES = ("python", "hcl")

# Expected vulnerable match lines, as stated by the "Expected match lines"
# paragraph that follows each rule (§6.3). SR-0011 matches a block, not a line,
# so it is asserted separately by the fixture harness.
# The line is derived from the fixture's sink, not copied from the prose. The
# "Expected match lines" paragraphs in the plan are off by one for SR-0002,
# SR-0004, SR-0005, SR-0006, and SR-0009, and name a line that does not exist
# for SR-0003; the fixture is the runnable source of truth, so the extractor
# asserts the sink line it can actually see.
SINK_PATTERNS = {
    "SR-0001": r"cursor\.execute\(",
    "SR-0002": r"os\.system\(",
    "SR-0003": r"render_template_string\(",
    "SR-0004": r"requests\.get\(",
    "SR-0005": r"Invoice\.objects\.get\(",
    "SR-0006": r"Report\.objects\.create\(",
    "SR-0007": r"DATABASE_PASSWORD\s*=",
    "SR-0008": r"pickle\.loads\(",
    "SR-0009": r"open\(",
    "SR-0010": r"hashlib\.md5\(",
}


def _sink_lines(rule_id: str, fixture: str) -> list[int]:
    """Return the line numbers the sink occupies in a fixture."""
    if rule_id not in SINK_PATTERNS:
        return []
    pattern = re.compile(SINK_PATTERNS[rule_id])
    matches = [
        number
        for number, line in enumerate(fixture.splitlines(), start=1)
        if pattern.search(line)
    ]
    if len(matches) != 1:
        raise SystemExit(f"{rule_id}: sink pattern matched {matches}, expected one line")
    return matches


def _sections(lines: list[str]) -> list[tuple[str, int, int]]:
    """Return (rule_id, start, end) for every ``#### Rule SR-`` section."""
    heading = re.compile(r"^#### Rule (SR-\d{4})")
    found: list[tuple[str, int]] = []
    for index, line in enumerate(lines):
        match = heading.match(line)
        if match:
            found.append((match.group(1), index))
    spans: list[tuple[str, int, int]] = []
    for position, (rule_id, start) in enumerate(found):
        if position + 1 < len(found):
            end = found[position + 1][1]
        else:
            end = len(lines)
            for index in range(start + 1, len(lines)):
                if re.match(r"^#{3,4} ", lines[index]):
                    end = index
                    break
        spans.append((rule_id, start, end))
    return spans


def _fences(lines: list[str], start: int, end: int, language: str):
    """Yield the body of every fenced block of ``language`` in [start, end)."""
    index = start
    opener = f"```{language}"
    while index < end:
        if lines[index].startswith(opener):
            body_start = index + 1
            cursor = body_start
            while cursor < end and not lines[cursor].startswith("```"):
                cursor += 1
            yield "\n".join(lines[body_start:cursor]) + "\n"
            index = cursor + 1
            continue
        index += 1


def build() -> dict[Path, str]:
    lines = PLAN.read_text(encoding="utf-8").splitlines()
    files: dict[Path, str] = {}
    for rule_id, start, end in _sections(lines):
        language_dir, stem = SEMGREP_DIRS.get(rule_id) or POLICY_RULES[rule_id]
        rule_blocks = list(_fences(lines, start, end, "yaml"))
        if len(rule_blocks) != 1:
            raise SystemExit(f"{rule_id}: expected exactly one yaml block")
        rule_text = rule_blocks[0]
        # Validate the block and the metadata contract before shipping it.
        document = yaml.safe_load(rule_text)
        if rule_id in SEMGREP_DIRS:
            if len(document.get("rules", [])) != 1:
                raise SystemExit(f"{rule_id}: expected exactly one rule")
            metadata = document["rules"][0]["metadata"]
        else:
            metadata = document
        if metadata["id"] != rule_id:
            raise SystemExit(f"{rule_id}: metadata id is {metadata['id']}")
        for required in ("version", "name", "severity", "coverage_state", "not_detected"):
            if required not in metadata:
                raise SystemExit(f"{rule_id}: metadata is missing {required}")
        if rule_id in SEMGREP_DIRS:
            rule_path = RULE_ROOT / "semgrep" / language_dir / f"{stem}.yaml"
        else:
            rule_path = RULE_ROOT / language_dir / f"{stem}.yaml"
        files[rule_path] = rule_text

        # Fixture blocks carry their target path as a leading comment, exactly
        # as §6.3 writes them.
        fixtures: list[str] = []
        for fixture_language in FIXTURE_LANGUAGES:
            fixtures.extend(_fences(lines, start, end, fixture_language))
        if len(fixtures) != 2:
            raise SystemExit(f"{rule_id}: expected a vulnerable and a safe fixture")
        sink_lines: list[int] = []
        for block in fixtures:
            first, _, rest = block.partition("\n")
            if not first.startswith("# "):
                raise SystemExit(f"{rule_id}: fixture without a path comment")
            relative = first[2:].strip()
            files[ROOT / relative] = rest
            if "vulnerable" in relative:
                sink_lines = _sink_lines(rule_id, rest)

        expected = {
            "rule_id": rule_id,
            "vulnerable": {
                "expect_lines": sink_lines,
                "expect_count": 1 if sink_lines else None,
            },
            "safe": {
                "expect_lines": [],
                "expect_count": 0,
                "require_no_match": True,
            },
        }
        if rule_id == "SR-0011":
            expected["vulnerable"] = {
                "expect_lines": [],
                "expect_count": None,
                "expect_check_ids": ["CKV_AWS_24", "AVD-AWS-0107"],
                "note": "block match: the ingress block, not a single line",
            }
        fixture_dir = (
            ROOT / "tests/fixtures" / rule_id / FIXTURE_DIRS.get(rule_id, language_dir)
        )
        files[fixture_dir / "expected.yaml"] = yaml.safe_dump(
            expected, sort_keys=False
        )
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    status = 0
    for path, content in build().items():
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                print(f"stale: {path.relative_to(ROOT)}", file=sys.stderr)
                status = 1
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    if not args.check:
        print(f"extracted {len(build())} rule and fixture files")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
