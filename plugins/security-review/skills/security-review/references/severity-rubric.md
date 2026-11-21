# Severity and evidence rubric

Load when: scoring, triage, or explaining why a finding is ranked where it is.
The CLI computes the numbers; this file is what a human cites when a number is
disputed.

## Score, severity, priority

Three different numbers appear in a report and they are not interchangeable:

| Number | Computed from | Answers |
| --- | --- | --- |
| CVSS v4.0 base | metric values proposed per finding, scored by the CLI | how bad is the weakness in isolation |
| Severity band | the CVSS score, then evidence-based adjustment | which rubric row the finding matches |
| Priority | CVSS × asset × data × exposure multipliers | where it ranks in this organisation |
| Rank score | severity weight × confidence × multipliers | the report's ordering |

The report prints the vectors and the multipliers, so a reader who disagrees
with an asset classification can see exactly which number moved.

## The five bands

| Band | Definition | Example 1 | Example 2 |
| --- | --- | --- | --- |
| Critical | Unauthenticated remote exploitation produces code execution, full data access, or an authentication bypass on a crown-jewel asset | Deserialised user input reaches `pickle.loads` in a public endpoint | A public route checks no credentials and returns cross-tenant records |
| High | Remote exploitation with a precondition, or authenticated exploitation with severe impact | SQL injection behind authentication on an internal service | A committed production cloud credential confirmed active |
| Medium | Exploitation requires significant conditions, or impact is bounded to one tenant or one endpoint | Reflected XSS in a low-traffic page | Missing CSRF protection on a state-changing form |
| Low | A weakness that eases a larger attack, or a hardening gap with no direct exploit | Missing security headers on an internal service | Verbose error messages revealing a framework version |
| Info | An observation, dependency hygiene, or a defence-in-depth suggestion with no known weakness | An outdated dependency with no advisory | A dependency pinned to a floating tag |

## Binding rules

1. Severity starts at what the rule or scanner proposes. It moves only with
   evidence, and every move records a rubric anchor.
2. A scanner severity is never silently upgraded. An upgrade needs a rubric
   anchor plus a corroborating detector or an exploit.
3. The escalation set is never demoted by model judgement. A Critical stays
   Critical until evidence removes it.
4. A Critical needs a corroborated evidence tier or human confirmation. An
   LLM-only finding is capped at High and at confidence 0.55.
5. A finding the refutation pass weakens is demoted, and a finding whose
   exploitability cannot be argued at all moves to the rejected log rather than
   shipping as a weak finding.
6. Tier C code never produces a Critical finding.

## Evidence tiers

| Tier | Meaning | Confidence contribution |
| --- | --- | --- |
| `code_evidenced` | a human or model read the cited line and argued the path | 0.50 |
| `tool_corroborated` | a deterministic detector produced the finding | 0.75 |
| `exploit_confirmed` | a proof of concept ran under the sandbox policy | 1.00 |

A tier states what the finding is allowed to claim. It never raises a finding
above the evidence that produced it.

## Confidence

```
C = min(cap, max(0, round(0.45T + 0.15P + 0.20R + 0.10S + 0.10(2M−1), 2)))
```

- `T` evidence tier value; `P` rule precision prior clamped to [0.30, 0.95];
  `R` reachability (1.00 public/authenticated, 0.60 internal, 0.20
  unreachable/unknown); `S` sanitizer resolution (1.00 none, 0.60 partial, 0.50
  uncertain, 0.20 effective); `M` bounded model assessment, 0.5 neutral.
- Caps: LLM-only 0.55; Tier B 0.75; Tier C 0.55.
- The default gate threshold is 0.70. Below it, a finding is reported but never
  fails a pipeline.

## Business multipliers (HYPOTHESIS; calibrate against §12)

| Dimension | Value | Multiplier |
| --- | --- | --- |
| Asset | crown jewel | 1.30 |
| | business critical | 1.15 |
| | standard | 1.00 |
| | non-critical | 0.90 |
| Data | regulated / secret | 1.25 |
| | confidential | 1.15 |
| | internal | 1.00 |
| | public | 0.90 |
| Exposure | internet, unauthenticated | 1.25 |
| | internet, authenticated | 1.10 |
| | internal | 1.00 |
| | local | 0.90 |

## Queues

| Queue | Admission |
| --- | --- |
| Do now | Critical or High, confidence at or above the gate threshold, reachable from a public or authenticated entry point |
| Do next | Remaining High and Medium findings above the report threshold |
| Plan | Low findings and material improvement recommendations |
| Backlog | Info findings, findings below the gate threshold, accepted risks |

A finding below the gate threshold is still reported. A real IDOR that neither
blocks nor disappears keeps the tool honest.
