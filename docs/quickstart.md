# Quickstart

## 1. Install

```bash
pipx install git+https://github.com/shafiqruet/security-review-skill
# or: uv tool install git+https://github.com/shafiqruet/security-review-skill
# or from a clone: python3 -m pip install -e '.[cvss]'
sr version
```

The wheel carries the skill bundle, the 12-rule pack, the schemas, and the rule
fixtures, so `sr` works from any directory. `[cvss]` is optional but recommended:
it makes the primary CVSS v4.0 score exact rather than a labelled v3.1 fallback.

In a container:

```bash
docker build -t security-review .
docker run --rm -v "$PWD:/repo:ro" -v "$PWD/.security-review:/out" \
  security-review scan --repo /repo --output-dir /out
```

## 2. Check the environment

```bash
sr doctor
```

`ok` rows are ready, `warn` rows do not block a Mode 0 run, and the exit code is
`3` when a partially installed toolchain means the report would be missing
detections it could have had. With no scanner installed the run is Mode 0: it
reports coverage and says so, and it never implies the code is clean.

## 3. Configure

```bash
sr init --in-repo          # writes .security-review.yaml at the repo root
sr init                    # writes ~/.config/security-review/config.yaml
```

The default config is static-only, writes to `.security-review/`, enables every
scanner it can find, and never sends source off the machine. Unknown keys are
rejected, so a typo fails the run instead of silently disabling a detector.

## 4. Scan

```bash
sr scan --repo .
```

Artefacts:

```text
.security-review/
├── findings.json         one record per finding, schema-validated
├── report.json           the full report
├── report.md             the human report
├── report.sarif          SARIF 2.1.0
├── pr-comment.md         the pull-request comment
├── manifest.json         digests, versions, coverage, errors
├── raw/envelopes.json    normalized detector output (re-triage input)
└── triage/rejected.json  candidates the refutation pass removed
```

Add `report.html` with `--format html` (self-contained, no scripts).

Without scanner binaries, run the bundled recorded review:

```bash
sr demo                  # writes .security-review-demo
sr verify .security-review-demo
```

`sr demo` exits `1` on purpose: the shipped fixture contains a critical command
injection. It proves the pipeline end to end (normalization, refutation, scoring,
gate, manifest) on a machine with no scanner installed. From a source checkout,
`--from tests/contract` replays the same recorded output through `sr scan`.

## 5. Gate a pipeline

```bash
sr scan --repo . --fail-on critical,high --min-confidence 0.7
```

Exit `1` means the gate failed, `5` means the run was incomplete. A partial run
never passes.

## 6. Triage, re-render, explain

```bash
sr triage --from .security-review           # re-score cached detector output
sr report --from .security-review/report.json --format html
sr explain SR-F-0001
```

Re-triage reuses `raw/envelopes.json`; it does not re-run scanners and does not
reach the network.

## 7. Accepted risk and baselines

```bash
sr suppress add --rule SR-0001 --path services/api/legacy/*.py \
  --reason "Migration lands next sprint; the gateway validates the value today." \
  --owner appsec --expires-in-days 30
sr suppress list --format json

sr baseline init --output .security-review/baseline.json
sr baseline compare --baseline .security-review/baseline.json
sr scan --repo . --baseline .security-review/baseline.json
```

A suppression needs an owner, a reason of at least 20 characters, and an expiry
inside `suppressions.max_expiry_days`. A baseline state is `new`, `existing`,
`fixed`, or `unknown`; a diff-scoped run refuses to start without a baseline.

## 8. Verify what you shipped

```bash
sr verify .security-review
sr coverage .security-review   # per-file ledger: analysed, excluded, skipped
```

Every artefact digest in `manifest.json` is re-checked, so a report edited after
the run is detected. Manifests are unsigned today; Ed25519 signing and
verification are a later stage and `sr verify` does not claim them.

Then prove the findings themselves:

```bash
sr evidence .security-review
```

`sr evidence` re-opens every cited file, reads the recorded line range, and
compares the redacted source with the quote in the finding. `4/4 citation(s)
exact` means every reported issue still exists exactly where the report says it
does. A moved line, an edited file, or an invented quote prints the recorded and
actual source and exits `6`. Nothing is auto-fixed: the CLI never edits the
reviewed repository.

## Using the skill in Claude Code

```text
/plugin marketplace add <org>/security-review-skill
/plugin install security-review@security-review

security review this repo
```

The skill runs `sr scan` when the CLI is on `PATH`, then triages and refutes the
candidates. Without the CLI it falls back to the checklist review and marks every
finding model-only, capped at confidence 0.55 and severity High.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `no_scanner_available` in `errors[]` | no scanner binaries | install one, or read the Mode 0 report as a coverage statement only |
| `schema_violation` | an artefact was edited | re-run the scan |
| `config_invalid` | unknown key or wrong type | fix the named field; the message includes the path |
| `score_source: cvss_v3_1_fallback` | `cvss` library absent | `pip install cvss` |
| exit `6` from `verify` | artefact digest mismatch or missing manifest | re-run, and treat the existing report as untrusted |
| exit `6` from `evidence` | a cited line no longer matches the source | the report is stale or the repository changed; re-scan |
| `baseline_missing` | no baseline file yet | `sr baseline init`, or drop `--baseline` |
| `confirmation_required` from `clean` | `--older-than 0` deletes everything | add `--yes` when that is intended |
| `diff_without_baseline` | a diff run has nothing to compare against | provide `--baseline`; a change cannot be gated without it |
