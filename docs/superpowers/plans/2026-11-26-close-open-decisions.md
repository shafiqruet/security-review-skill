# Close the §13.5 Open Decisions — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the three open decisions of plan §13.5 — emit the §10.7 `SR-E` identifiers, commit the first §10.4 benchmark baseline record, and record the SR-0011 v0.2.0 binding decision — with the plan amended as the source of truth.

**Architecture:** The plan document is authoritative. Schema changes are made in the plan's §9.2 first, then regenerated into the shipped schemas with `tools/extract_plan_contracts.py`. Error identifiers flow from a closed mapping table in `errors.py` into `SrError.as_error()`, a shared `error_entry()` helper for the plain-dict errors in `pipeline/run.py`, and the CLI's terminal presentation. The baseline record is produced by the existing `sr benchmark` harness over the pinned fixture recordings.

**Tech Stack:** Python 3.10+ standard library, unittest, PyYAML. No new dependencies.

**Verified facts this plan builds on:**
- `src/security_review/errors.py` defines `ExitCode` 0–9 and `SrError(code, message)` with `as_error()` returning `{stage, code, message}`.
- The report schema (`plugins/security-review/skills/security-review/schemas/report.schema.json`) sets `additionalProperties: false` on `errors[]` items with `required: [stage, code, message]`.
- `pipeline/run.py` appends plain dicts to `result.errors` for `no_recorded_output`, `scanner_failed`, `scanner_lock_missing`, and (in the report phase) `diff_scoped`, `below_report_threshold`, and more.
- The §10.7 catalogue (plan) maps nine conditions `SR-E001`–`SR-E009`. Codes confirmed emitted today that match catalogue conditions: `no_scanner_available` (SR-E001), `scanner_output_shape`, `scanner_failed`, `no_recorded_output`, `findings_shape`, `findings_missing` (SR-E002), `baseline_missing`, `baseline_unreadable` (SR-E007). No code exists for SR-E003/004/005/006/008/009 yet.
- `PYTHONPATH=src python3 -m security_review benchmark --corpus tests/corpora/fixture-corpus.json --from tests/corpora/recordings --output <path>` runs offline and emits a valid record (verified: precision 1.0, recall 1.0, TP 4/4, FP 0, commit named).
- `tests/corpora/recordings/` holds per-repo recordings for both corpus repos (`vulnerable-service`, `secure-service`).

---

### Task 1: Amend the plan — §10.7 catalogue gains an "Emitted as" column, §9.2 errors items gain optional `error_id`

**Files:**
- Modify: `SECURITY_REVIEW_SKILL_PLAN.md` (§10.7 table, §9.2 errors schema block)

- [ ] **Step 1: Add the "Emitted as" column to the §10.7 table**

Replace the nine table rows (header and all) with:

```markdown
| Code | Condition | Presentation | Emitted as |
| --- | --- | --- | --- |
| `SR-E001` | A scanner binary is absent | The check is skipped, the reason is named, the coverage table lists the analyser as skipped | `no_scanner_available` |
| `SR-E002` | A scanner output shape changed | The run aborts for that scanner and continues with the rest; no partial parse is accepted (§5.4) | `scanner_output_shape`, `scanner_failed`, `no_recorded_output`, `findings_shape`, `findings_missing` |
| `SR-E003` | A database pack is older than the freshness ceiling | The run continues with a warning and the age in the report | — (condition not raised yet) |
| `SR-E004` | No package manifest was found | Dependency analysis is skipped and reported as skipped, not as clean | — (condition not raised yet) |
| `SR-E005` | The repository exceeds the size ceiling | The run covers the configured scope and states what it left out | — (condition not raised yet) |
| `SR-E006` | The budget ceiling was reached | The run ends, `counters.truncated` is true, the exit code is 1 | — (condition not raised yet) |
| `SR-E007` | The baseline was unavailable | The diff-scoped run states that no change-safety statement is possible | `baseline_missing`, `baseline_unreadable` |
| `SR-E008` | A rule-pack digest is revoked | The affected rules are skipped and listed; the rest of the pack runs | — (condition not raised yet) |
| `SR-E009` | The model provider was unreachable | The run reports the tool-only findings and marks the model-dependent phases as skipped | — (condition not raised yet) |
```

- [ ] **Step 2: Amend the §9.2 errors-item schema in the plan**

In the §9.2 report schema YAML block, find the errors item definition:

```yaml
      additionalProperties: false
      required: [stage, code, message]
      properties:
        stage: {enum: [recon, map, analyze, verify, report, remediate, bootstrap]}
        code: {type: string}
        message: {type: string}
```

Add `error_id` as an optional property (exact YAML formatting follows whatever the plan block currently uses — keep its style):

```yaml
        error_id: {type: string, pattern: "^SR-E00[1-9]$"}
```

- [ ] **Step 3: Regenerate the shipped schema and run the contract gate**

```bash
python3 tools/extract_plan_contracts.py
python3 tools/extract_plan_contracts.py --check && echo CONTRACTS-OK
```

Expected: `CONTRACTS-OK`; `git diff` shows `error_id` added to `schemas/report.schema.json` (and the skill copy).

- [ ] **Step 4: Commit**

```bash
git add SECURITY_REVIEW_SKILL_PLAN.md plugins/security-review/skills/security-review/schemas/report.schema.json
git commit -m "docs(plan): SR-E catalogue gains emitted-code column; errors[] gains optional error_id"
```

### Task 2: `errors.py` — the closed catalogue mapping and `error_id` in error payloads

**Files:**
- Modify: `src/security_review/errors.py`
- Test: `tests/test_errors.py` (new)

- [ ] **Step 1: Write the failing test**

```python
"""The §10.7 closed catalogue: every mapped code carries its SR-E identifier."""

from __future__ import annotations

import unittest

from security_review.errors import ERROR_CATALOGUE, AdapterError, SrError, error_id


class CatalogueTests(unittest.TestCase):
    def test_every_catalogue_id_is_sr_e_form(self) -> None:
        for identifier in ERROR_CATALOGUE.values():
            self.assertRegex(identifier, r"^SR-E00[1-9]$")

    def test_shape_change_maps_to_sr_e002(self) -> None:
        self.assertEqual(error_id("scanner_output_shape"), "SR-E002")

    def test_as_error_carries_the_identifier(self) -> None:
        error = AdapterError("scanner_output_shape", "semgrep: unexpected top level")
        self.assertEqual(error.as_error()["error_id"], "SR-E002")

    def test_unmapped_codes_carry_no_identifier(self) -> None:
        error = SrError("config_missing", "no config file")
        self.assertNotIn("error_id", error.as_error())


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run it to verify it fails**

```bash
PYTHONPATH=src python3 -m unittest tests.test_errors -v
```

Expected: FAIL — `ImportError: cannot import name 'ERROR_CATALOGUE'`.

- [ ] **Step 3: Implement in `errors.py`**

Below the `ExitCode` class, add:

```python
#: The §10.7 closed catalogue: snake_case code -> SR-E identifier. Conditions
#: the pipeline cannot raise yet (SR-E003..SR-E006, SR-E008, SR-E009) have no
#: row here; config and contract errors are operator input errors, not
#: degraded-run conditions, and present their plain code.
ERROR_CATALOGUE: dict[str, str] = {
    "no_scanner_available": "SR-E001",
    "scanner_output_shape": "SR-E002",
    "scanner_failed": "SR-E002",
    "no_recorded_output": "SR-E002",
    "findings_shape": "SR-E002",
    "findings_missing": "SR-E002",
    "baseline_missing": "SR-E007",
    "baseline_unreadable": "SR-E007",
}


def error_id(code: str) -> str | None:
    """The §10.7 identifier for a code, or None when the code is unmapped."""
    return ERROR_CATALOGUE.get(code)
```

Change `SrError.as_error()` to:

```python
    def as_error(self) -> dict[str, str]:
        entry = {"stage": self.stage, "code": self.code, "message": self.message}
        identifier = ERROR_CATALOGUE.get(self.code)
        if identifier is not None:
            entry["error_id"] = identifier
        return entry
```

And add the shared builder for plain-dict errors:

```python
def error_entry(stage: str, code: str, message: str) -> dict[str, str]:
    """Build an errors[] entry, attaching the §10.7 identifier when mapped."""
    entry = {"stage": stage, "code": code, "message": message}
    identifier = ERROR_CATALOGUE.get(code)
    if identifier is not None:
        entry["error_id"] = identifier
    return entry
```

- [ ] **Step 4: Run the test to verify it passes**

```bash
PYTHONPATH=src python3 -m unittest tests.test_errors -v
```

Expected: OK (4 tests).

- [ ] **Step 5: Run the full suite — no artefact shape changed yet, everything must stay green**

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py' 2>&1 | tail -3
```

Expected: OK (143 + 4 tests).

- [ ] **Step 6: Commit**

```bash
git add src/security_review/errors.py tests/test_errors.py
git commit -m "feat(errors): closed §10.7 catalogue maps codes to SR-E identifiers"
```

### Task 3: `pipeline/run.py` — every plain-dict error goes through `error_entry`

**Files:**
- Modify: `src/security_review/pipeline/run.py` (all `{"stage": ..., "code": ..., "message": ...}` literals)
- Test: `tests/test_errors.py` (extend)

- [ ] **Step 1: Write the failing test (append to `tests/test_errors.py`)**

```python
from security_review.pipeline.run import run_scan  # noqa: E402  (top of file imports)


class RunErrorPayloadTests(unittest.TestCase):
    def test_recorded_output_miss_carries_sr_e002(self) -> None:
        import tempfile
        from pathlib import Path

        ROOT = Path(__file__).resolve().parents[1]
        repo = ROOT / "tests" / "fixtures" / "repos" / "vulnerable-service"
        with tempfile.TemporaryDirectory() as empty, tempfile.TemporaryDirectory() as out:
            outcome = run_scan(
                __import__("security_review.config", fromlist=["load_config"]).load_config(
                    None, repo, None
                ),
                recorded_dir=Path(empty),
            )
            codes = {error["code"]: error for error in outcome.errors}
            self.assertIn("no_recorded_output", codes)
            self.assertEqual(codes["no_recorded_output"].get("error_id"), "SR-E002")
            del out
```

Note: `run_scan(config, recorded_dir=...)` — check the actual signature with `grep -n "def run_scan" src/security_review/pipeline/run.py` first and adapt the call (the pipeline tests in `tests/test_pipeline.py` show working invocations; mirror the simplest one).

- [ ] **Step 2: Run it to verify it fails**

```bash
PYTHONPATH=src python3 -m unittest tests.test_errors -v
```

Expected: FAIL — the `no_recorded_output` entry has no `error_id`.

- [ ] **Step 3: Implement**

In `src/security_review/pipeline/run.py`, add to the imports from the package root:

```python
from ..errors import error_entry
```

Then replace every literal of the form

```python
{
    "stage": <stage>,
    "code": <code>,
    "message": <message>,
}
```

that is appended to an errors list with

```python
error_entry(<stage>, <code>, <message>)
```

Find them all with:

```bash
grep -n '"code":' src/security_review/pipeline/run.py
```

Expected hits (as verified): `no_recorded_output`, `scanner_failed`, `scanner_lock_missing`, `no_scanner_available`, `diff_scoped`, `below_report_threshold`, and any others in the report phase — convert each. Do not change `skipped[]` entries (they are `{analyzer, reason}`).

- [ ] **Step 4: Run the tests**

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py' 2>&1 | tail -3
```

Expected: OK. If a golden-report test fails because a rendered error line changed, regenerate the golden with the project's golden tooling (`grep -rn "golden" tests/test_*.py Makefile | head` to find the regeneration path) and include it in the commit.

- [ ] **Step 5: Commit**

```bash
git add src/security_review/pipeline/run.py tests/test_errors.py
git commit -m "feat(pipeline): errors[] entries carry their §10.7 SR-E identifier"
```

### Task 4: CLI presentation — print the SR-E identifier with the message

**Files:**
- Modify: `src/security_review/cli.py` (the `SrError` presentation path in `main()`)
- Test: `tests/test_errors.py` (extend)

- [ ] **Step 1: Find the presentation path**

```bash
grep -n "SrError\|except" src/security_review/cli.py | head -10
```

Locate the `except SrError` block in `main()` and how it prints (`print`/`_echo` of `error.message` or `as_error()`).

- [ ] **Step 2: Write the failing test (append to `tests/test_errors.py`)**

Use the CLI entry point the same way `tests/test_cli.py` does (read its harness first and mirror it). The behaviour: a command that hits a mapped code prints the identifier in brackets before the message. Pick the cheapest triggering command — for example `sr verify` on a run directory whose manifest is missing prints `report_missing` (unmapped, no identifier) — so prefer the `scan --from <empty>` path that produces `no_recorded_output` → `SR-E002`:

```python
class CliPresentationTests(unittest.TestCase):
    def test_a_mapped_code_prints_its_sr_e_identifier(self) -> None:
        import tempfile
        from pathlib import Path

        from security_review.cli import main

        ROOT = Path(__file__).resolve().parents[1]
        repo = ROOT / "tests" / "fixtures" / "repos" / "vulnerable-service"
        with tempfile.TemporaryDirectory() as empty, contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                exit_code = main(["scan", "--repo", str(repo), "--from", empty])
            except SystemExit as stop:  # main() may exit via sys.exit
                exit_code = stop.code
            self.assertIn("SR-E002", out.getvalue())
            self.assertEqual(int(exit_code), 5)  # PIPELINE_ERROR
```

- [ ] **Step 3: Run it to verify it fails**

```bash
PYTHONPATH=src python3 -m unittest tests.test_errors -v
```

Expected: FAIL — output contains `no_recorded_output` but not `SR-E002`.

- [ ] **Step 4: Implement in `cli.py`**

In the `except SrError as error:` presentation, print:

```python
identifier = error_id(error.code)
prefix = f"[{identifier}] " if identifier else ""
_echo(f"{prefix}{error.message}")
```

(import `error_id` alongside the existing `errors` imports).

- [ ] **Step 5: Run the tests**

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py' 2>&1 | tail -3
```

Expected: OK.

- [ ] **Step 6: Commit**

```bash
git add src/security_review/cli.py tests/test_errors.py
git commit -m "feat(cli): terminal errors present their §10.7 SR-E identifier"
```

### Task 5: Commit the first §10.4 baseline record

**Files:**
- Create: `tests/contract/baseline-v0.1.0.json` (generated, then committed)
- Test: extend `tests/test_benchmark.py`

- [ ] **Step 1: Write the failing test (append to `tests/test_benchmark.py`)**

```python
    def test_the_committed_baseline_record_is_valid(self) -> None:
        """The committed §10.4 record parses, names its corpus commit, and is complete."""
        record = json.loads((ROOT / "tests" / "contract" / "baseline-v0.1.0.json").read_text())
        self.assertEqual(record["schema_version"], "1")
        self.assertEqual(record["kind"], "benchmark_record")
        self.assertRegex(record["corpus"]["commit"], r"^[0-9a-f]{40}$")
        self.assertIn("metrics", record)
        self.assertIn("rule_pack_digest", json.dumps(record))
```

(add `import json` at the top if missing).

- [ ] **Step 2: Run it to verify it fails**

```bash
PYTHONPATH=src python3 -m unittest tests.test_benchmark -v
```

Expected: FAIL — `FileNotFoundError: tests/contract/baseline-v0.1.0.json`.

- [ ] **Step 3: Generate the record**

```bash
PYTHONPATH=src python3 -m security_review benchmark \
  --corpus tests/corpora/fixture-corpus.json \
  --from tests/corpora/recordings \
  --output tests/contract/baseline-v0.1.0.json
```

Expected output: `benchmark shipped-rule-fixture-corpus: precision 1.0 · recall 1.0 · TP 4/4 · FP 0 · commit <sha> · record tests/contract/baseline-v0.1.0.json`, exit 0.

- [ ] **Step 4: Run the test to verify it passes, then the full suite**

```bash
PYTHONPATH=src python3 -m unittest tests.test_benchmark -v
PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py' 2>&1 | tail -3
```

Expected: OK both.

- [ ] **Step 5: Commit**

```bash
git add tests/contract/baseline-v0.1.0.json tests/test_benchmark.py
git commit -m "test(benchmark): commit the first §10.4 baseline record (fixture corpus)"
```

### Task 6: Amend the plan — revision 9, resolved status notes, §13.5 decisions closed

**Files:**
- Modify: `SECURITY_REVIEW_SKILL_PLAN.md` (front matter, §10.4 note, §10.7 note, §13.5)

- [ ] **Step 1: Front matter**

Set `revision: 9` and `last_updated: 2026-11-26` (already 2026-11-26). Append to the revision-history table:

```markdown
| 9 | Closes the §13.5 decisions: the §10.7 identifiers are emitted for the conditions the pipeline raises (SR-E001, SR-E002, SR-E007) and the catalogue table names the emitted codes; the first §10.4 baseline record is committed for the fixture corpus; SR-0011's detection binding is scheduled for v0.2.0. |
```

- [ ] **Step 2: Replace the §10.7 status note**

Current note (added in revision 7) says the identifiers are not yet emitted. Replace with:

```markdown
> **Status (v0.1.0):** the pipeline raises SR-E001, SR-E002, and SR-E007 today; the artefact `errors[]` entries and the terminal output carry the identifier, and the table's "Emitted as" column names the snake_case codes. The remaining conditions are raised by the stages that first encounter them (§13.1).
```

- [ ] **Step 3: Replace the §10.4 status note**

Current note says no baseline record is committed. Replace with:

```markdown
> **Status (v0.1.0):** the first baseline record is committed at `tests/contract/baseline-v0.1.0.json`, produced by `sr benchmark` over the shipped fixture corpus (§12.10's third source). It validates the harness and the record shape; it is not a CVEfixes or SecBench run, so the HYPOTHESIS targets above stay unvalidated until a public-corpus baseline exists (§12.12 gates a release on it).
```

- [ ] **Step 4: Update §13.5**

- "Error catalogue" row → status **Resolved**: the CLI emits the SR-E identifier for every mapped code (SR-E001, SR-E002, SR-E007 today); the catalogue table names the mapping.
- "First benchmark baseline" row → status **Resolved**: committed at `tests/contract/baseline-v0.1.0.json`; the public-corpus baseline remains a v0.2+ commitment.
- "Rule SR-0011" row → status **Decided**: the rule, its spec, and its fixtures ship in v0.1.0; its detection binding (Checkov and Trivy policies) is scheduled with the v0.2.0 policy-engine adapters (§13.1).
- Replace the "Open decisions" list with:

```markdown
No open decisions remain from the revision-7 audit. The next release gate (§12.12) requires the public-corpus baseline and the CI drift check for the scanner lock (§5.4), both scheduled in §13.1.
```

- [ ] **Step 5: Run every gate**

```bash
python3 tools/extract_plan_contracts.py --check && echo G1-OK
python3 tools/extract_plan_rules.py --check && echo G2-OK
python3 tools/extract_plan_mappings.py --check && echo G3-OK
PYTHONPATH=src python3 plugins/security-review/skills/security-review/scripts/verify_mappings.py --check && echo G4-OK
PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py' 2>&1 | tail -3
PYTHONPATH=src python3 -m security_review selftest 2>&1 | tail -2
```

Expected: all gates pass, all tests OK.

- [ ] **Step 6: Commit**

```bash
git add SECURITY_REVIEW_SKILL_PLAN.md
git commit -m "docs(plan): revision 9 closes the §13.5 open decisions"
```

---

## Self-review

- Spec coverage: SR-E emission (Tasks 1–4), first baseline (Task 5), SR-0011 decision (Task 6) — all three §13.5 decisions have tasks.
- No placeholders; every code block is complete; commands have expected outputs.
- Type consistency: `error_id(code)` and `error_entry(stage, code, message)` defined in Task 2 and used in Tasks 3–4.
- Known risk: golden reports may pin rendered error text (Task 3 step 4 covers regeneration); `run_scan` signature to be confirmed against `tests/test_pipeline.py` before writing Task 3's test.
