# Standards alignment

The skill maps each weakness class to identifiers a risk process already speaks:
CWE, OWASP Top 10, ASVS objectives, PCI DSS 4.0, SOC 2, and ISO/IEC 27001:2022.
The table is `mappings.yaml` in the skill's `references/standards/`.

## Verified versus unverified

`scripts/verify_mappings.py` resolves every identifier against a pinned
catalogue and writes `mappings.verified.yaml`, the only file a report reads. A
row ships as `verified: cwe,owasp` in v0.1.0 because:

- the CWE and OWASP 2021 catalogues are shipped and complete for the identifiers
  the table uses;
- the ASVS 5.0, PCI DSS 4.0, SOC 2, and ISO 27001 catalogues are **not yet
  pinned**, so their identifiers resolve to `false` and their control-coverage
  rows are `not_assessed`.

An unverified row never inflates a coverage percentage. When a catalogue is
marked complete, an unknown identifier becomes an error (exit 6) rather than an
unverified row.

## OWASP Top 10 editions

The 2021 identifiers are the shipped default; the 2025 identifiers travel with
each rule's metadata so a report can present either edition. SSRF is the one row
that needs a human decision in 2025: it maps to A01 when the impact is
unauthorized internal access, and to A10 when the impact is an unhandled
upstream failure. The report does not renumber silently.

## Additional axes

- **OWASP LLM Top 10 2025** for repositories that call or embed a model.
- **OWASP Agentic Skills Top 10** for repositories that ship a skill; it is also
  the checklist this skill satisfies about itself (`references/agent-skills-top-10.md`).
- **NIST SSDF 1.1** as an optional process axis; the run manifest is itself
  evidence for PS.2 and RV.3.

All three axes ship `verified: false` until their pinned release is resolved.
A repository that does not contain the technology is not assessed against the
axis.

## Dual CVSS

The report emits CVSS v4.0 as primary and a v3.1 companion derived from the same
metrics, both script-computed. Both vectors appear; the report states which is
primary. See `docs/severity-rubric.md` for the fallback rule when the official
v4.0 library is absent.

## What a review does not mean

A review is evidence of coverage, not an audit opinion. It does not certify
compliance, and it does not satisfy a control on its own. An assessor decides
whether the evidence satisfies a requirement.
