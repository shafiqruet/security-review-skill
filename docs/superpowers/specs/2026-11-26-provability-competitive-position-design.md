# Provability as the Competitive Wedge — Design

Date: 2026-11-26. Status: approved direction (user: "best from others", arena choice C, then "please do it").

## Decision

The product beats its competitors on one wedge: **provability**. Every run leaves
an evidence bundle that a third party re-checks with `sr verify`, offline, without
trusting the operator or the tool author. Neither ad-hoc model review nor scanner
platforms can hand over proof of review; they hand over chat logs and dashboards.

The wedge is already implemented (manifest digests, artefact re-verification,
rule-pack revocation binding in `src/security_review/manifest.py`). What is missing
is the positioning: the plan never names the bundle, and §1.6 frames only one
competitor. The deliverable of this design is a set of plan edits — no code changes.

## Competitor frame

Three arenas, one wedge:

1. Ad-hoc model review (the existing §1.6 table — kept unchanged).
2. AI-assisted review skills and agents (same mechanisms as arena 1).
3. Traditional scanner platforms — Semgrep Cloud, GHAS, Snyk (new table, mechanisms
   only: deployment, severity, cross-engine overlap, fixes, evidence).

Guardrail held from revision 7: tables state mechanisms, never measured outcomes.
Outcome claims go through the comparison protocol of §12.10 into the §10.4 baseline.

## Plan edits

1. **§0** — bump `revision` to 8; add a revision-history row.
2. **§1.2 Solution** — new headline bullet: produce proof of review, not just
   output (evidence bundle; `sr verify` works offline).
3. **§1.6** — retitle to "Competitive Position". Reframe the intro around the
   three arenas. Add a mechanisms table vs scanner platforms. Close with the
   provability wedge paragraph. Keep the existing ad-hoc table and its
   "enforced by scripts" closing sentence.
4. **§2.7** — one closing sentence binding the seven deliverables to the bundle.
   No renumbering: SC-9, the golden-report test, and Appendix C stay intact.
5. **§5.11** — new paragraph "The evidence bundle." Defines the file set
   (`findings.json`, `report.json/md/sarif`, `manifest.json`), what `sr verify`
   re-checks (artefact digests, manifest cross-binding, revocation list), and what
   a third party can confirm without the vendor. Filenames verified against
   `src/security_review/pipeline/run.py` and `maintenance.py`.
6. **§12.10** — the quantified comparison protocol §1.6 already cites but §12 never
   specified: three arms (raw scanners, fixed-prompt ad-hoc review, the skill) on
   the pinned corpus, blind scoring on the §1.4 axes, results join the §10.4
   baseline.

## Out of scope

- No new detectors, no code, no schema changes (the contract extractors must keep
  passing unchanged).
- Claimed status untouched: no mechanism is asserted that the repository lacks.

## Verification

- All § cross-references still resolve.
- `tools/extract_plan_{contracts,rules,mappings}.py --check` pass.
- `verify_mappings.py --check`, the 143-test unittest suite, and `sr selftest` pass.
