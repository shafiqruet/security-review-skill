# Changelog

All notable changes. The CLI, the plugin, and the rule pack version
independently under semver; a rule change names the rule id.

## [Unreleased]

Hardening pass over the v0.1.0 slice. Every fix is regression-tested; the
CVSS change is cross-checked against the official FIRST `cvss` library.

### Fixed

- **CVSS v3.1 environmental scores were computed and then discarded.** The
  CR/IR/AR recomputation of §8.1 left the returned score at the base value.
  Verified against the official FIRST calculator: `CR:H/IR:H/AR:H` raises
  6.5→7.5, `CR:H` alone 6.5→7.0. Threat codes (`E:F`) still apply and were
  re-ordered to compose correctly with the environmental path.
- `sr evidence` no longer reads a citation outside the reviewed repository.
  A crafted `report.json` with `../`, an absolute path, or an outward symlink
  is recorded as `missing`, never read.
- `sr verify` no longer hashes an artefact path outside the run directory.
- `sr verify` detects a report swapped in from another run: the report's
  attestation digest must match the manifest body.
- The Grype stale-database check now reads Grype's own `metadata.json`
  (`GRYPE_DB_CACHE_DIR`, XDG, `~/.cache/grype`, legacy `~/.grype`); it
  previously looked in the temp report directory and could never fire.
- A relative Semgrep rule pack resolves against the skill directory instead
  of the scan cwd, so the reviewed repository can no longer plant a pack, and
  a missing pack fails with `rule_pack_missing` instead of a misleading
  output-shape error. The `rules.packs` config is now honoured.
- An unexpected adapter exception degrades to a recorded `scanner_failed`
  error with `truncated: true` instead of crashing the run: missing coverage
  is disclosed, never invisible.
- A file that changes during the recon walk is re-read once, then excluded as
  unstable per §2.2; an unreadable file is excluded with a reason instead of
  crashing the inventory.

### Changed

- Ingestion redaction moved to the envelope choke point: every adapter's
  `message` and `snippet` are redacted in `adapters.base.envelope`, so no
  adapter can leak a matched secret by forgetting its own redaction.
- The redactor implements the §11.6 fixed-point rule: patterns are re-applied
  until the output stops changing, so nested shapes such as
  `"password": "Bearer sk-…"` cannot leave a partially redacted payload.
- New secret shapes: bearer headers, basic-auth URLs, generic GitHub
  (`ghs_/ghu_/ghr_`), GitLab `glpat-`, and npm tokens.
- Every artefact is schema-validated *before* it is written: a contract
  failure can no longer leave a consumable report with no manifest.
- `main()` catches out-of-domain failures (OSError, malformed JSON, unexpected
  exceptions): §10.7's error catalogue stays closed — one `pipeline_error:`
  line and exit 5, never a traceback.
- The HTML report escapes every interpolated field (including numbers, since
  `sr report --from` re-renders third-party JSON) and ships a
  `default-src 'none'` Content-Security-Policy.
- The SARIF export records the pipeline gate's exit code in
  `invocations[0].exitCode` (§9.4, §12.4), for both `sr scan` and a rebuilt
  `sr report`.

### Added

- `sr benchmark --corpus <dir|file> [--from <dir>]`: the §12.10 harness. It
  runs the pipeline over every labelled repo of a corpus, matches findings to
  labels with a ±2-line tolerance, and writes a §10.4 baseline record
  (precision/recall per band and language, corpus commit, rule-pack and
  scanner-lock digests, prompt-template versions). A corpus without a git
  commit is refused — §12.10 discards such results. Ships with the fixture
  corpus (`tests/corpora/fixture-corpus.json`): the bundled vulnerable and
  clean fixtures measured end to end, labelled with what the fixtures prove,
  and per-repo recorded scanner output so the measurement runs offline.
- `sr verify --revoked <file>`: a §5.11 revocation list (one SHA-256 per
  line, `#` comments allowed). A revoked rule-pack digest exits 8
  (`REVOKED_DIGEST`) instead of the generic verification-failure code.
- Baseline integrity: `baseline.json`'s recorded digest is verified on load;
  a tampered fingerprint set is refused with `baseline_digest_mismatch`.
- Offline plugin-bundle gate (`tests/test_pack.py::PluginBundleTests`): the
  §5.1/§5.8 one-string rule (skill directory == frontmatter `name` ==
  `plugin.json` == marketplace entry), the documented frontmatter field set
  with the 1,024-character description limit and string-only metadata, the
  500-line body budget, manifest completeness and version consistency, and
  the shipped refuter/validator subagents — all without a network call.
  CI runs the real `claude plugin validate` on top.

## [0.1.0] — 2026-11-20

The v0.1.0 vertical slice of §13.1: the rule pack, the CLI, five adapters, the
contracts, the Markdown report, the plugin layout, and Mode 0/Mode 1.

### Added

- `sr init`, `scan`, `doctor`, `verify`, `languages`, `rules`, `report`,
  `explain`, `verify-mappings`, `selftest`, `version`, with the §5.9 exit codes.
- The seven contracts of §5.2, §5.5, §5.9 and §9, extracted from the plan.
- The eleven authored rules of §6.3 (SR-0001..SR-0011) and their fixtures,
  including the Terraform policy binding.
- **SR-0012** `vulnerable-dependency`: the SCA binding rule that maps Grype and
  OSV-Scanner advisory matches onto the canonical schema. §6.3 ships no SCA rule,
  yet §13.1 requires both adapters and the finding schema requires an `SR-####`
  id, so the wrapper is the minimal rule that makes the contract satisfiable. It
  ships with a manifest fixture pair like any other rule.
- Adapters for Semgrep, Gitleaks, TruffleHog, Grype, and OSV-Scanner, each with
  a recorded contract fixture and a shape-change abort.
- Exact CVSS v3.1 scoring, the CVSS v4.0 block with an explicit
  `score_source`, the §7.9 confidence equation, the §8.2 multipliers, §8.5
  deduplication, and §8.6 ranking and queues.
- The Markdown report, SARIF 2.1.0 export, pull-request comment, run manifest,
  and `sr verify` digest checking.
- The skill bundle: `SKILL.md`, eight reference documents, the four prompt
  templates, the report and PR-comment assets, the bootstrap/verify/redact
  scripts, and the isolated `refuter` subagent.
- `sr demo`: replays the bundled vulnerable fixture against bundled recorded
  scanner output, so a fresh install produces a complete, gated report without a
  scanner binary.
- `sr evidence`: re-opens every cited file and compares the recorded quote with
  the current source, so a stale, moved, or invented citation fails with exit 6
  instead of being trusted. A test also proves `sr scan` leaves the reviewed
  repository byte-identical.
- A per-file `coverage.json` ledger and `sr coverage`: every analysed file,
  every exclusion reason, and every skipped analyzer, recorded rather than
  summarised away.
- A review contract for the skill (`references/review-contract.md`): the
  boundary gate (principal, input, control, boundary, resource, result),
  `needs_validation` instead of guessed deployment facts, anti-patterns, severity
  anchors, the smallest effective fix, and independent verification. The skill
  body, triage/refutation/gap-hunt prompts, report template, and a new
  `validator` subagent follow it.
- A manual safe pattern for every rule (`references/fix-patterns.yaml`), shown
  in the report as "Manual safe pattern (not applied)" with the exact change
  shape and the regression-test requirement. `sr selftest` fails if a rule
  loses its pattern.
- The marketplace and plugin manifests, the docs set, and a 113-test suite.
- Baseline states (§4.7): `sr baseline init` and `baseline compare` fingerprint
  findings so a re-run reports `new`, `existing`, `fixed`, or `unknown`. A
  diff-scoped run refuses to start without a baseline.
- Declarative suppressions (§5.2): `sr suppress add|list` with a mandatory
  reason, owner, and expiry bounded by `suppressions.max_expiry_days`; expired
  entries are rejected on load and flagged by `list`.
- Raw-output cache and re-triage (§5.9): `raw/envelopes.json` records normalized
  detector output; `sr triage` re-runs normalization, refutation, scoring,
  ranking, and the gate without re-running a scanner.
- Self-contained HTML report, `sr report --format html`, and `sr report` for
  re-rendering any format from an existing report.
- `sr clean` and `sr cache clean` with an `--older-than` age parser; pruning
  everything requires `--yes`.
- Packaging: `setup.py` syncs the skill bundle and the rule fixtures into the
  wheel, so `pipx install`/`uv tool install` yields a working `sr selftest` and
  `SKILL.md` outside a source checkout; sdist and wheel build in CI and are
  installed into a clean venv.
- `Dockerfile` (non-root, read-only repository mount), `Makefile`,
  `examples/config.full.yaml`, `examples/suppressions.yaml`, and a generated
  `docs/example-report.md`.

### Fixed in the plan (recorded because the code follows the plan)

- §5.2 `llm.local_models_only` had swallowed `redact_before_send`; the duplicate
  `description` key and the nesting are corrected in the plan so the extracted
  config schema matches the prose.
- The "Expected match lines" prose in §6.3 is off by one for SR-0002, SR-0004,
  SR-0005, SR-0006, and SR-0009, and names a line that does not exist for
  SR-0003. The fixture extractor derives each expected line from the fixture's
  sink and fails loudly if the sink is not exactly one line, because the fixture
  is the runnable source of truth.

### Known limitations

- The CVSS v4.0 baseline score needs the official lookup table. The CLI uses the
  `cvss` library when installed; otherwise it emits the exact v3.1 score with
  `cvss.metrics.score_source: cvss_v3_1_fallback` and states the substitution in
  the report. It never invents a v4.0 number.
- SARIF upload, pull-request posting, fix generation, and the LLM triage call
  are later stages (§13.1). Baseline acquisition from a git ref is v0.3.0;
  baselines are files today.
- `tools/versions.lock.json` is generated by `scripts/bootstrap.py --write-lock`
  on a machine that has the scanner binaries; a partial lock is refused.
