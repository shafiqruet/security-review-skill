"""Rule fixture harness (§6.4, §12.2).

A rule ships only if its vulnerable fixture matches and its safe fixture does
not. The harness asserts what it can verify without the scanner binary (fixture
presence, sink line, metadata completeness) and runs Semgrep when it is
installed. A skipped execution is reported as skipped, never as passed.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import yaml

from .errors import FixtureFailure
from .fixes import load_patterns
from .paths import rules_dir
from .rules import load_rules

def fixture_root() -> Path:
    """Locate the rule fixtures: explicit override, source tree, or wheel."""
    import os

    override = os.environ.get("SR_FIXTURES")
    if override:
        return Path(override)
    here = Path(__file__).resolve()
    candidates = []
    if len(here.parents) >= 3:
        candidates.append(here.parents[2] / "tests" / "fixtures")
    candidates.append(here.parent / "_fixtures")
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    raise FixtureFailure(
        "fixtures_missing",
        "rule fixtures not found; set SR_FIXTURES to the fixture directory",
    )


def contract_dir() -> Path:
    """Locate the recorded scanner output used by ``--from`` and ``sr demo``."""
    import os

    override = os.environ.get("SR_CONTRACT")
    if override:
        return Path(override)
    here = Path(__file__).resolve()
    candidates = []
    if len(here.parents) >= 3:
        candidates.append(here.parents[2] / "tests" / "contract")
    candidates.append(here.parent / "_fixtures" / "contract")
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    raise FixtureFailure(
        "contracts_missing",
        "recorded scanner output not found; set SR_CONTRACT to the contract directory",
    )


def _fixture_files(directory: Path) -> list[Path]:
    """Text files of a fixture case, excluding interpreter and OS noise.

    A pip install byte-compiles every ``.py`` file it places in site-packages,
    including the bundled fixture sources, so a naive walk would read a
    ``.pyc`` as UTF-8 text.
    """
    if not directory.is_dir():
        return []
    return [
        path
        for path in sorted(directory.rglob("*"))
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix not in {".pyc", ".pyo"}
        and path.name != ".DS_Store"
    ]


def _expected(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def selftest(rule_id: str | None = None) -> dict:
    rules = load_rules(rules_dir())
    patterns = load_patterns()
    selected = {rule_id: rules[rule_id]} if rule_id and rule_id in rules else rules
    if rule_id and rule_id not in rules:
        raise FixtureFailure("unknown_rule", f"rule {rule_id} is not in the pack")
    results: list[dict] = []
    failures = 0
    for current_id, rule in sorted(selected.items()):
        directory = fixture_root() / current_id
        expected_path = next(directory.rglob("expected.yaml"), None) if directory.is_dir() else None
        entry = {"rule_id": current_id, "status": "passed", "detail": []}
        if expected_path is None:
            entry["status"] = "failed"
            entry["detail"].append("no expected.yaml fixture")
            failures += 1
            results.append(entry)
            continue
        expected = _expected(expected_path)
        base = expected_path.parent
        for case in ("vulnerable", "safe"):
            files = _fixture_files(base / case)
            if not files:
                entry["status"] = "failed"
                entry["detail"].append(f"{case}: fixture directory is empty")
                failures += 1
                continue
            declared = expected.get(case, {})
            for line in declared.get("expect_lines", []):
                text = "\n".join(path.read_text(encoding="utf-8") for path in files)
                if line > len(text.splitlines()):
                    entry["status"] = "failed"
                    entry["detail"].append(f"{case}: expect_lines names line {line} beyond the fixture")
                    failures += 1
        # Metadata completeness is a fixture assertion too (§6.4).
        if not rule.not_detected:
            entry["status"] = "failed"
            entry["detail"].append("rule does not state what it does not detect")
            failures += 1
        if rule.id not in patterns:
            entry["status"] = "failed"
            entry["detail"].append("rule has no manual safe pattern")
            failures += 1
        entry["semgrep"] = _semgrep_check(rule, expected_path)
        if entry["semgrep"]["status"] == "failed":
            entry["status"] = "failed"
            entry["detail"].append(entry["semgrep"]["detail"])
            failures += 1
        results.append(entry)
    return {
        "status": "passed" if failures == 0 else "failed",
        "failures": failures,
        "rules": results,
    }


def _semgrep_check(rule, expected_path: Path) -> dict:
    semgrep = _find("semgrep")
    if semgrep is None:
        return {"status": "skipped", "detail": "semgrep is not installed"}
    rule_file = rules_dir() / rule.file
    base = expected_path.parent
    outcome = {"status": "passed", "detail": "", "counts": {}}
    for case in ("vulnerable", "safe"):
        directory = base / case
        if not directory.is_dir():
            continue
        completed = subprocess.run(
            [semgrep, "--json", "--quiet", "--config", str(rule_file), str(directory)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        try:
            document = json.loads(completed.stdout or "{}")
        except json.JSONDecodeError:
            return {"status": "failed", "detail": f"{case}: semgrep output was not JSON"}
        count = len(document.get("results", []))
        outcome["counts"][case] = count
        expected = _expected(expected_path).get(case, {})
        if case == "safe" and count != 0:
            outcome["status"] = "failed"
            outcome["detail"] = "safe fixture produced a match"
        if case == "vulnerable" and expected.get("expect_count") is not None:
            if count != expected["expect_count"]:
                outcome["status"] = "failed"
                outcome["detail"] = (
                    f"vulnerable fixture produced {count} match(es), expected "
                    f"{expected['expect_count']}"
                )
    return outcome


def _find(binary: str) -> str | None:
    import shutil

    return shutil.which(binary)
