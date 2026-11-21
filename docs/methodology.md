# Methodology

The review is a six-phase pipeline. Every phase has an owning script, and a
phase that degrades records an error rather than returning a smaller result.

| Phase | Owner | Output |
| --- | --- | --- |
| Recon | `pipeline/recon.py` | file inventory, exclusions with reasons, languages with tiers, entry points, chunks |
| Map | `pipeline/findings.py` | rule and mapping metadata attached to every candidate |
| Analyze | `adapters/*`, `pipeline/findings.py` | normalized envelopes, refutation, confidence, CVSS, priority |
| Verify | `pipeline/findings.py` (refutation), `evidence.py`, `schema.py` | surviving findings, exact citations, rejected log, schema-valid artefacts |
| Report | `render/report.py`, `manifest.py` | findings.json, report.json/md/sarif, manifest |
| Remediate | `scoring/triage.py`, `render/report.py` | four queues, improvement recommendations |

## Cheap wins first

Recon costs nothing and is reported even when a later phase fails. Secrets are
fast and high-value, so a `--profile secrets` run is a useful pre-commit hook.
Code detectors follow, then dependency and infrastructure analysis, then the
model's gap hunt. An early exit still leaves a coverage statement.

## Boundary before severity

Every candidate must state the lower-trust principal, the input it controls, the
intended control, the boundary crossed, the affected resource, and a concrete
result. A checklist deviation, a missing hardening flag, or a self-impact with no
boundary violation is not a finding. When a decisive deployment or runtime fact is
absent from source, the candidate is `needs_validation` with an exact blocker —
never a guessed fact and never a severity.

## Refutation before severity

Every candidate is challenged before it is scored. A mechanical check looks for a
declared sanitizer before the sink, a stale citation, or a rule with no
surviving evidence. A finding whose exploitability cannot be argued at all is
rejected, not shipped as a weak finding. The refutation subagent (§4.6) runs in a
separate context that never sees the severity it exists to challenge. A separate
validator re-reads every citation and checks the boundary result without trusting
the hunter's prose.

## Evidence binding

A finding survives only if its citation resolves in the working tree at the
recorded line. The snippet is read in the same run, redacted, and truncated to
400 characters. A finding whose file cannot be re-read is withheld.

`sr evidence <run-dir>` is the mechanical check: it re-opens every cited file,
reads the recorded range, and compares the redacted source with the recorded
quote. A moved line, an edited file, or an invented quote is a mismatch and exits
non-zero; the tool never repairs it. The per-file `coverage.json` ledger, shown by
`sr coverage`, records every analysed file, every exclusion reason, and every
skipped analyzer so the coverage statement is auditable rather than a count.

No finding is auto-fixed. The CLI never writes to the reviewed repository, and a
test proves the tree is byte-identical after a scan.

## Determinism

For the same commit, config, and rule digest, detection is byte-identical,
triage is structurally reproducible, and every score is deterministic. Model
output is not byte-reproducible, which is why the manifest records the model
snapshot and prompt versions; the plan states the three guarantees precisely in
§5.11 rather than claiming more.

## Coverage honesty

Every exclusion is recorded with a reason, every language gets a row with its
tier and the tools that covered it, and every skipped analyzer is named. The
report's verdict is bounded: `asserts_secure` is a constant `false`, and the
coverage block states what was not examined.

## What the method refuses

- No dynamic analysis, fuzzing, or execution of the reviewed code.
- No modification of the reviewed repository.
- No severity the rubric does not define.
- No score computed by the model.
- No clean bill from an empty finding list.
