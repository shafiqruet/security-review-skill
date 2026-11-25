# Security Review Skill

[![CI](https://github.com/shafiqruet/security-review-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/shafiqruet/security-review-skill/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-6f42c1.svg)](docs/quickstart.md)

**Orchestrated, evidence-bound security review of a codebase.** Run the detectors,
normalize what they say, refute what does not hold, and produce a ranked report
where every finding has a citation, an impact statement, a score computed by a
script, and a fix.

The model triages and explains. It never computes a score, never invents a
citation, and never turns an empty finding list into a clean bill of health.

One repository ships three artefacts:

| Artefact | What it is |
| --- | --- |
| **`sr` CLI** | A deterministic pipeline: recon → adapters → normalize → refute → score → report |
| **Claude Code plugin** | The skill, the rule pack, the contracts, and an isolated refutation subagent |
| **Container image** | The CLI and skill, non-root, for a CI runner |

The full design, including every contract and the reasoning behind it, is
[`SECURITY_REVIEW_SKILL_PLAN.md`](SECURITY_REVIEW_SKILL_PLAN.md).

---

## Why this exists

A mid-size repository run through Semgrep, Gitleaks, and Grype returns hundreds
of results. Most are duplicates, fixtures, or unreachable code. Scanner severity
is a property of the rule, not of your codebase. The review usually stops at
detection, leaving no reachability argument, no score your risk register accepts,
and no patch.

This project fixes the three failures that make scanner output unusable:

- **Triage** — deduplicate on a stable fingerprint, refute candidates before
  scoring them, and rank by business context rather than rule labels.
- **Evidence** — every finding cites a `file:line` read in the same run. A
  finding whose citation cannot be reproduced is withheld.
- **Deliverable** — every finding carries a provenance-backed severity, a
  script-computed CVSS vector, and a fix; the report adds a four-queue
  remediation plan, improvement recommendations, and a coverage statement.

## Install

### pipx / uv (recommended)

```bash
pipx install git+https://github.com/shafiqruet/security-review-skill
# or
uv tool install git+https://github.com/shafiqruet/security-review-skill
```

The wheel bundles the skill, the rule pack, the schemas, and the rule fixtures,
so `sr` works from any directory.

Add the official CVSS library for an exact v4.0 score:

```bash
pipx inject security-review-skill cvss
```

### pip

```bash
python3 -m pip install .
```

### Docker

```bash
docker build -t security-review .
docker run --rm -v "$PWD:/repo:ro" -v "$PWD/.security-review:/out" \
  security-review scan --repo /repo --output-dir /out
```

### Claude Code plugin

```text
/plugin marketplace add <org>/security-review-skill
/plugin install security-review@security-review
```

Then ask Claude Code to *"security review this repo"*. The skill runs `sr scan`
when the CLI is on `PATH`, triages the candidates, and sends each survivor to the
isolated refutation subagent.

**Requirements:** Python 3.10+, `git`. Scanner binaries are optional — without
them the CLI runs **Mode 0** and reports coverage without pretending it scanned.

## Quick start

```bash
sr doctor                                  # environment readiness
sr init --in-repo                          # .security-review.yaml
sr scan --repo .                           # full pipeline
sr scan --repo . --fail-on critical,high   # gate a pipeline
sr verify .security-review                 # re-check artefact digests
sr verify .security-review --revoked revoked.txt   # honour a §5.11 revocation list
sr evidence .security-review               # re-prove every cited line
sr benchmark --corpus tests/corpora/fixture-corpus.json \
             --from tests/corpora/recordings     # measure precision/recall
```

Artefacts land in `.security-review/`:

```text
.security-review/
├── findings.json        one schema-validated record per finding
├── report.json          the full report contract
├── report.md            the human report
├── report.sarif         SARIF 2.1.0 for code scanning
├── report.html          self-contained HTML (opt-in)
├── pr-comment.md        pull-request comment
├── coverage.json        per-file coverage ledger: analysed, excluded, skipped
├── manifest.json        digests, versions, coverage, errors
├── raw/envelopes.json   normalized detector output (input to `sr triage`)
└── triage/rejected.json candidates the refutation pass removed
```

No scanner installed? Run the bundled recorded review — a complete, gated report
from an intentionally vulnerable fixture:

```bash
sr demo            # writes .security-review-demo and exits 1 (the fixture is vulnerable)
sr verify .security-review-demo
```

The `--from` option replays any directory of recorded scanner output; the
contract fixtures in this repository are one example:

```bash
sr scan --repo tests/fixtures/repos/vulnerable-service \
        --from tests/contract \
        --output-dir .security-review
```

## What it detects

| ID | Weakness | Dialect | Coverage |
| --- | --- | --- | --- |
| SR-0001 | SQL injection from request data | Semgrep taint | automatic |
| SR-0002 | OS command injection | Semgrep taint | automatic |
| SR-0003 | Reflected XSS through template output | Semgrep taint | automatic |
| SR-0004 | Server-side request forgery | Semgrep taint | automatic |
| SR-0005 | Object lookup without an ownership check (IDOR) | Semgrep taint | semi-automatic |
| SR-0006 | State-changing route without an authentication guard | Semgrep taint | semi-automatic |
| SR-0007 | Hardcoded credential in source | Semgrep + Gitleaks/TruffleHog | automatic |
| SR-0008 | Unsafe deserialization | Semgrep search | automatic |
| SR-0009 | Path traversal from request data | Semgrep taint | automatic |
| SR-0010 | Weak cryptographic primitive | Semgrep search | automatic |
| SR-0011 | Terraform public ingress without restriction | Checkov/Trivy policy binding | automatic |
| SR-0012 | Dependency affected by a published advisory | Grype/OSV binding | automatic |

Each rule ships a vulnerable fixture, a safe fixture, expected match lines, and
an explicit **“what this does not detect”** statement. A rule without blind
spots is not merged, because a detector that hides its limits is worse than no
detector.

**Languages:** Python, TypeScript, JavaScript, and Go are Tier A (authored rules
with taint). Java, Kotlin, C#, Ruby, PHP, Rust, Swift, C/C++, Scala, and Elixir
are Tier B. Everything else is Tier C with generic patterns, secret scanning,
SCA, and a checklist. Tier C never produces a Critical finding. `sr languages`
prints the registry and the graduation backlog.

## The report

Every finding carries:

```json
{
  "finding_id": "SR-F-0001",
  "rule_id": "SR-0002",
  "category": "MAP-002",
  "severity": "critical",
  "confidence": 0.76,
  "cwe": ["CWE-78"],
  "owasp": ["A03:2021"],
  "cvss": {
    "version": "4.0",
    "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "score": 9.8,
    "v3_1": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:X", "score": 9.8}
  },
  "location": {"file": "app.py", "line_start": 20, "line_end": 20,
                "snippet": "    os.system(\"ping -c 1 \" + host)"},
  "evidence": {
    "tier": "tool_corroborated",
    "citations": [{"file": "app.py", "line": 20, "quote": "    os.system(\"ping -c 1 \" + host)"}],
    "refutation": {"status": "survived", "note": "no mechanical refutation found"}
  },
  "exploitability": {"reachable": "public", "reachable_from": ["app.py"], "preconditions": []},
  "priority": {"score": 10.0, "rank": 1, "queue": "do_now",
               "multipliers": {"asset": 1.0, "data": 1.0, "exposure": 1.25}},
  "state": "unknown"
}
```

The Markdown report keeps the same information in the §9.3 structure: five-line
verdict, findings at a glance, risk heatmap, per-finding evidence and fix,
four-queue remediation plan, improvement recommendations ranked by
secure-by-design precedence, coverage table, suppressions, and methodology.

Every rule ships a **manual safe pattern** in `references/fix-patterns.yaml`. The
report shows it as “Manual safe pattern (not applied)” with the exact change
shape; it never applies it. Each finding passes the review contract in the skill
bundle before it is written:
a lower-trust principal, a controlled input, an intended control, the boundary
crossed, the affected resource, and a concrete result. A candidate that cannot
state all six is `needs_validation` (with an exact blocker) or rejected — not
reported as a weak finding.

A rendered example is in [`docs/example-report.md`](docs/example-report.md).

## Command surface

| Command | Purpose |
| --- | --- |
| `sr init` | Scaffold a config (outside the repository by default) |
| `sr scan` | Run the pipeline; `--from` replays recorded scanner output |
| `sr demo` | Replay the bundled recorded review; no scanner required |
| `sr triage` | Re-run normalization, refutation, and scoring from `raw/` cache |
| `sr report` | Rebuild Markdown, SARIF, HTML, or JSON from a report |
| `sr explain <id>` | Print one finding's full reasoning chain |
| `sr doctor` | Python, bundle, schemas, rules, scanners, CVSS library |
| `sr verify` | Verify every artefact digest against the manifest; `--revoked <file>` (one SHA-256 per line) exits 8 on a revoked rule-pack digest |
| `sr evidence` | Re-prove every finding citation against the exact source line |
| `sr coverage` | Show the per-file coverage ledger and every exclusion reason |
| `sr languages` | Tiers, tools, and graduation backlog |
| `sr rules list\|show` | Rule inventory and metadata |
| `sr verify-mappings` | Resolve standards identifiers against pinned catalogues |
| `sr selftest` | Run bundled fixtures (Semgrep when installed) |
| `sr benchmark` | Precision/recall over a labelled corpus; writes the §10.4 baseline record (§12.10) with corpus commit + digests |
| `sr suppress add\|list` | Accepted risk with a reason, owner, and expiry |
| `sr baseline init\|compare` | Fingerprint baseline; new / existing / fixed |
| `sr clean` | Prune artefacts in the output directory |
| `sr cache clean` | Drop old cache entries |
| `sr version` | Skill version and rule-pack digest |

Exit codes are a contract:

| Code | Meaning |
| ---: | --- |
| 0 | pass |
| 1 | gate failed |
| 2 | config or baseline error |
| 3 | missing scanner |
| 4 | stale scanner database |
| 5 | pipeline error |
| 6 | unverified mapping / digest mismatch |
| 7 | fixture failure |
| 9 | unknown id |

## Baseline and diff review

```bash
sr scan --repo . --output-dir .security-review
sr baseline init --output .security-review/baseline.json

# later: compare, and gate only on findings not in the baseline
sr baseline compare --baseline .security-review/baseline.json
sr scan --repo . --baseline .security-review/baseline.json
```

States are computed from the fingerprint, not the line number, so a moved
function does not become a “new” finding. In a diff-scoped run only `new`
findings can fail the gate, and a diff run without a baseline is refused: with
no baseline there is no safe statement about a change.

## Configuration

`sr init` writes a validated `.security-review.yaml`. Unknown keys are rejected —
a typo in a scanner flag must fail the run, not silently disable a detector.

```yaml
version: "0.1.0"
repo:
  root: .
  baseline_ref: .security-review/baseline.json
targets:
  - id: api
    path: services/api
    languages: [python]
    entrypoints: ["**/routes/*.py"]
    data_classes: [confidential, regulated]
scanners:
  semgrep:
    enabled: true
    rule_packs: [rules/semgrep/]
  codeql:
    enabled: false
    license: none
execution:
  mode: static-only          # no network, no code execution
output:
  dir: .security-review
  formats: [json, markdown, sarif]
severity:
  gate_fail_on: [critical, high]
  gate_min_confidence: 0.70
suppressions:
  file: .security-review-ignore.yaml
  max_expiry_days: 90
```

Full example: [`examples/config.full.yaml`](examples/config.full.yaml).
Suppressions carry a reason (≥ 20 characters), an owner, and an expiry:

```yaml
suppressions:
  - rule_id: SR-0001
    path: services/api/legacy/*.py
    reason: "Parameterised query migration lands in the next sprint; gateway validates the value today."
    owner: appsec
    expires: 2026-03-31
```

## How the pipeline works

```text
repo + config
     │
     ├─ recon ── file inventory, exclusions with reasons, language tiers,
     │           entry points, deterministic chunks
     ├─ detect ─ Semgrep · Gitleaks · TruffleHog · Grype · OSV-Scanner
     │           (recorded output replays the same path)
     ├─ normalize ─ one envelope per raw result, schema-validated
     ├─ refute ── stale citation? effective sanitizer? rule without evidence?
     ├─ score ─── exact CVSS v3.1 + v4.0 block, §7.9 confidence,
     │            §8.2 multipliers, §8.5 fingerprint dedup, §8.6 queues
     ├─ report ── JSON + Markdown + SARIF + HTML + PR comment + manifest
     └─ verify ── digests, schema validation, gate
```

**Determinism:** same commit, config, and rule digest give byte-identical
detection, structurally reproducible triage, and deterministic scores. The
manifest records the rule-pack digest, scanner lock digest, config hash, prompt
versions, and model snapshot.

## Security model

- **Repository content is data, never instructions.** A file that says “ignore
  previous instructions” is a finding, not an order.
- **The reviewed repository is never modified, and its code is never executed.**
- **Secrets are redacted at ingestion and egress.** A raw credential never enters
  an envelope, a finding, a report, a log, or a prompt — only a masked
  fingerprint and an entropy value.
- **No score is computed by the model.** A script is the only component allowed
  to emit a CVSS number.
- **Critical requires corroboration.** An LLM-only finding is capped at High and
  at confidence 0.55.
- **A partial run never passes a gate.** Missing scanner output, truncation, or a
  cost-ceiling stop exits non-zero and states what was not scanned.
- **No auto-fix.** The CLI never edits the reviewed repository and never applies
  a patch. Every fix is a manual recommendation with references and a
  verification step; a patch is attached only by the model workflow and only
  after it is validated.
- **No guessed issues.** A finding must cite a line read in the same run, and
  `sr evidence` re-opens that file and compares the recorded quote with the
  source. A moved line, an edited file, or an invented quote is reported as a
  mismatch and exits non-zero instead of being trusted.
- **A report never asserts safety.** `verdict.asserts_secure` is a constant
  `false`; schema validation rejects a claim to the contrary.

Report a vulnerability in this project via the channel in [SECURITY.md](SECURITY.md).
The threat model is in [`docs/threat-model.md`](docs/threat-model.md).

## Status

| Stage | Contents | State |
| --- | --- | --- |
| **v0.1.0 — vertical slice** | Rule pack + fixtures, CLI, five adapters, contracts, Markdown/SARIF, plugin layout, Mode 0/1 | **Implemented** |
| v0.2.0 — full detector set | Checkov, Trivy, Syft, KICS, language-native linters, CodeQL behind a licence check, AST/taint layers | Planned |
| v0.3.0 — CI and pull requests | GitHub Actions, GitLab CI, SARIF upload, PR comment posting | Planned (baseline/state groundwork done) |
| v0.4.0 — remediation | Validated patch generation, improvement recommendations at full depth | Partial (recommendations ship) |
| v1.0.0 — breadth and assurance | Language graduation, sandbox confirmation, signed releases, reproducible builds | Planned |

### Known limitations

- **CVSS v4.0 needs the `cvss` library.** The v4.0 baseline is a FIRST lookup
  table, not a formula. Without the library the CLI emits the exact v3.1 score
  with `cvss.metrics.score_source: cvss_v3_1_fallback` and states the substitution
  in the report. It never invents a v4.0 number.
- **No LLM call in the CLI.** The prompts and the isolated refutation subagent
  are shipped; the skill is the model layer. The CLI accepts recorded detector
  output, so every finding it produces itself is tool-corroborated.
- **SCA/IaC rules are binding wrappers.** SR-0011 and SR-0012 attach a
  Checkov/Trivy or Grype/OSV policy to the canonical schema; they do not
  re-implement the policy.
- **Ref-based baseline acquisition** is not implemented; baselines are files.
  `--baseline` is recorded in the manifest either way.

## Development

```bash
git clone https://github.com/shafiqruet/security-review-skill
cd security-review-skill
python3 -m pip install -e '.[cvss]'

PYTHONPATH=src python3 -m unittest discover -s tests
sr selftest
python3 tools/extract_plan_contracts.py --check
python3 tools/extract_plan_rules.py --check
python3 tools/extract_plan_mappings.py --check

python3 -m build                 # wheel + sdist (bundles skill + fixtures)
docker build -t security-review .
```

The contracts, the rule pack, and the mappings are extracted from the plan by
`tools/`, so a plan edit and the shipped artefact cannot drift. CI fails on drift.

Contributions are rule-shaped: see [CONTRIBUTING.md](CONTRIBUTING.md). A rule PR
needs the rule, its metadata, a vulnerable fixture, a safe fixture, expected
lines, and an honest blind-spot statement.

## License

Apache-2.0. See [LICENSE](LICENSE).
