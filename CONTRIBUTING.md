# Contributing

The rule pack is the part that grows, so contribution is designed around it.
Everything else changes only with a test that shows the behaviour it changes.

## Rule pull requests

A rule pull request carries all six of these. CI rejects a rule without them:

1. A rule file under `rules/semgrep/<language>/` (or a binding wrapper under
   `rules/sca/` or `rules/iac/`).
2. The metadata block of §6.2: `id`, `version`, `name`, `severity`,
   `coverage_state`, `cwe`, `owasp`, `cvss_vector`, `languages`, `dialects`,
   `description`, `data_flow`, `remediation`, `references`, `test_fixtures`,
   `tags`, and `not_detected`.
3. A vulnerable fixture whose flaw is visible in one screen.
4. A safe fixture that is genuinely safe, not merely different.
5. `expected.yaml` with the exact lines the vulnerable fixture must match and
   `require_no_match: true` for the safe one.
6. A `not_detected` statement that is honest about the blind spots. A rule that
   cannot state its blind spots is not merged.

Update `rules/index.yaml` with the rule's category and dialect, and
`references/standards/mappings.yaml` (via the plan) when the rule introduces a
new weakness class.

## Changing a contract

The schemas, the rule pack, and the fixtures are extracted from the plan by
`tools/extract_plan_contracts.py`, `tools/extract_plan_rules.py`, and
`tools/extract_plan_mappings.py`. Edit the plan and re-run the extractors;
CI runs them with `--check` and fails on drift.

```bash
python3 tools/extract_plan_contracts.py
python3 tools/extract_plan_rules.py
python3 tools/extract_plan_mappings.py
sr verify-mappings
```

## Changing behaviour

- `src/security_review/` is the deterministic core. Add a test with the change.
- A change to the fusion weights, the severity rubric, or a confidence cap is a
  minor-version change with a migration note (Appendix E of the plan).
- A change to a rule's expected match count bumps that rule's version and
  appears in the changelog with the fixture that forced it.
- Never add a detector that reports a severity the rubric does not define.
- Never add an outbound network call to the static-only path.
- Never let a partial run pass a gate.

## Local checks

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
python3 tools/extract_plan_contracts.py --check
python3 tools/extract_plan_rules.py --check
python3 tools/extract_plan_mappings.py --check
sr selftest
```

## Commit messages

Conventional format: `feat(rule):`, `feat(cli):`, `fix(core):`, `test:`,
`docs:`, `chore:`. A rule change names the rule id.
