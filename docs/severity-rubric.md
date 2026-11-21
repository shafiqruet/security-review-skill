# Severity, confidence, and priority

This is the short operational reference. The full rubric, with two examples per
band and the binding rules, is in the skill at
`plugins/security-review/skills/security-review/references/severity-rubric.md`;
§8 of the plan is authoritative.

## The three numbers

| Number | Computed by | Meaning |
| --- | --- | --- |
| CVSS v4.0 (+ v3.1 companion) | `scoring/cvss.py` | intrinsic weakness severity with a published vector |
| Severity band | `scoring/rubric.py` + evidence adjustment | the rubric row the finding matches |
| Priority | CVSS × asset × data × exposure | where it ranks for this organisation |

The report prints vectors and multipliers so any number can be recomputed from
the artifact.

## Bands

| Band | Score | Gating |
| --- | --- | --- |
| Critical | 9.0–10.0 | fails by default; needs corroboration or human confirmation |
| High | 7.0–8.9 | fails by default |
| Medium | 4.0–6.9 | reported |
| Low | 0.1–3.9 | reported |
| Info | 0.0 | reported as observation |

## Confidence

```
C = min(cap, max(0, round(0.45T + 0.15P + 0.20R + 0.10S + 0.10(2M−1), 2)))
```

Tiers: `code_evidenced` 0.50, `tool_corroborated` 0.75, `exploit_confirmed`
1.00. Caps: LLM-only 0.55, Tier B 0.75, Tier C 0.55. The gate threshold defaults
to 0.70; below it a finding is reported but cannot fail a pipeline.

## Multipliers

Asset: crown jewel 1.30, business critical 1.15, standard 1.00, non-critical
0.90. Data: regulated/secret 1.25, confidential 1.15, internal 1.00, public
0.90. Exposure: internet-unauthenticated 1.25, internet-authenticated 1.10,
internal 1.00, local 0.90.

## Queues

`do_now` (Critical/High above the gate on a public or authenticated entry
point), `do_next` (remaining High/Medium), `plan` (Low and material
improvements), `backlog` (Info, below-gate, accepted risk).

## A note on the v4.0 score

The v4.0 baseline is a FIRST lookup table, not a formula. The CLI uses the
official `cvss` library when it is installed. Without it the finding records the
exact v3.1 score of the derived vector and sets
`cvss.metrics.score_source: cvss_v3_1_fallback`; the report repeats the
limitation. The tool never invents a v4.0 number.
