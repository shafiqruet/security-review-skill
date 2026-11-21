# Security Review — {repo_name}

**Commit** `{commit_sha}` · **Reviewed** {finished_at} · **Mode** {mode} · **Duration** {duration}
**Scope** {files_analyzed} files analysed of {files_total} · {loc_analyzed} lines · {entrypoint_count} entry points · {language_count} languages

{verdict_headline}

**Top risk:** {top_risk}
**Do this first:** {next_action}

> This report covers what is listed under Coverage. Absence of findings is evidence of coverage, not
> proof that the codebase is free of weaknesses. {limitations_sentence}

## Findings at a glance

| Severity | Count | Gate |
| --- | ---: | --- |
| Critical | {count_critical} | Fails the pipeline |
| High | {count_high} | Fails the pipeline |
| Medium | {count_medium} | Reported |
| Low | {count_low} | Reported |
| Info | {count_info} | Reported |

## Risk heatmap

| Severity \ Exposure | Internet, unauthenticated | Authenticated | Internal | Local |
| --- | ---: | ---: | ---: | ---: |
| Critical | {cell_c1} | {cell_c2} | {cell_c3} | {cell_c4} |
| High | {cell_h1} | {cell_h2} | {cell_h3} | {cell_h4} |
| Medium | {cell_m1} | {cell_m2} | {cell_m3} | {cell_m4} |
| Low | {cell_l1} | {cell_l2} | {cell_l3} | {cell_l4} |

## Findings

| ID | Severity | Priority | Title | Location | CWE |
| --- | --- | ---: | --- | --- | --- |
| {finding_id} | {severity} | {priority_score} | {title} | `{file}:{line}` | {cwe} |

### {finding_id} · {severity} · {title}

**Location** `{file}:{line_start}-{line_end}` · **Confidence** {confidence} · **Evidence** {evidence_tier}
**CWE** {cwe} · **OWASP** {owasp} ({owasp_edition}) · **CVSS v4.0** {cvss_vector} ({cvss_score}) · **CVSS v3.1** {cvss31_vector} ({cvss31_score})
**Priority** {priority_score} ({queue}) · **Detected by** {detected_by}

**What an attacker can do**

{impact}

**How it is reachable**

{exploitability}

**Data flow**

```text
{data_flow_text}
```

**Evidence**

```{language}
{snippet}
```

**Fix (manual, not applied)**

{remediation_summary}

**Manual safe pattern (not applied)**

```{language}
{manual_pattern}
```

{remediation_notes}

> The review never edits the repository. Apply the change yourself, then run the
> regression test below.

**Verification**

- Does this finding need a human decision before it is scheduled? {needs_decision}
- What proves the fix works? {verification_hint}

---

## Remediation plan

### Do now

| Finding | Title | Effort | Owner |
| --- | --- | --- | --- |
| {finding_id} | {title} | {effort} | {owner} |

### Do next

{do_next_table}

### Plan

{plan_table}

### Backlog

{backlog_table}

## Improvement recommendations

| # | Recommendation | Strategy | Findings addressed | Effort |
| --- | --- | --- | ---: | --- |
| {improvement_id} | {improvement_title} | {strategy} | {discharges} | {effort} |

{improvement_detail}

## Coverage

| Language | Tier | Files | Lines | Analyzers applied | Notes |
| --- | --- | ---: | ---: | --- | --- |
| {language} | {tier} | {files} | {loc} | {tools} | {notes} |

**Analyzers not applied:** {analyzers_skipped}
**Files excluded:** {excluded_summary}

## Suppressions

| Rule | Path | Reason | Owner | Expires |
| --- | --- | --- | --- | --- |
| {rule_id} | {path} | {reason} | {owner} | {expires} |

## Methodology and appendix

- Pipeline: recon, map, analyze, verify, report, remediate (§4.2)
- Scanners: {scanner_versions}
- Rule pack digest: `{rule_pack_digest}`
- Scanner lock digest: `{scanner_lock_digest}`
- Model: {provider}/{model} at temperature {temperature}; templates {prompt_template_versions}
- Configuration hash: `{config_hash}`
- Suppressed and rejected findings: {rejected_count} recorded in `triage/rejected.json`
- Detection assignment: §2.8 states how each weakness class is detected
- Standards mapping: CWE and OWASP identifiers verified against pinned catalogues; {mapping_unverified_count} mappings remain unverified
- Attestation: Ed25519 signature `{key_id}` over manifest `{manifest_sha256}`
