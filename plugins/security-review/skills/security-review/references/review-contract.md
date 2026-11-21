# Review contract

Load before writing any finding, severity, or verdict. This is the gate the
review is held to; a claim that cannot pass it is not a finding.

## 1. The boundary gate

A candidate becomes a finding only when all six statements are true and can be
supported from source:

1. **Principal** — the lower-trust actor: unauthenticated caller, ordinary user,
   another tenant, a compromised dependency, or a local unprivileged process.
2. **Input or action** — the value, request, message, file, or state transition
   that actor controls.
3. **Intended control** — the check, binding, isolation, limit, or encoding that
   is supposed to reject, constrain, or isolate that input.
4. **Boundary** — the trust boundary the input crosses.
5. **Affected resource** — the principal or resource that suffers the effect.
6. **Result** — a concrete, owner-observable outcome: a wrong record returned,
   another tenant's data read, a command executed, a control bypassed.

If any statement is missing, do not assign a severity. Use `needs_validation`
when the missing fact is outside source (deployment, proxy, identity provider,
runtime configuration) and name the exact fact and a safe way to confirm it. Use
`rejected` when source disproves the claim. "I could not find the control" is not
proof that it is absent.

## 2. Verdicts

| Verdict | Meaning | Severity |
| --- | --- | --- |
| `confirmed` | The full path and result are established from source, and local evidence where needed. | Allowed, and never above the demonstrated impact |
| `needs_validation` | A source-grounded hypothesis is blocked on one specific fact outside source. | **None** |
| `rejected` | Source, a visible control, an impossible prerequisite, or missing impact disproves it. | None |

`needs_validation` is not a parking place for a weak idea. It needs a trace, the
exact blocker, and a non-destructive local or owner-observed plan. A
`needs_validation` item is not counted as a vulnerability and does not fail a
security gate.

## 3. Evidence standard

- Quote the exact `file:line` text read in this run. A finding without a
  reproducible citation is withheld.
- Re-read the citation before reporting. If the line moved, changed, or cannot
  be read, reject it with the reason.
- State what the code actually does. Do not infer a framework guard, a proxy
  rule, a cloud policy, or a runtime setting that is not in the repository.
- Separate observation from inference. "The route has no guard in source" is an
  observation; "the deployment has no gateway" is not.
- `sr evidence <run-dir>` re-opens every cited file and compares the recorded
  quote with the current source. A mismatch is reported, never repaired.
- A scanner result is a candidate. It is not a confirmed finding until the
  boundary gate and refutation pass.

## 4. Do not report

1. A checklist deviation with no reachable boundary violation.
2. Defence-in-depth advice presented as a vulnerability.
3. A missing header, log field, or hardening flag with no demonstrated effect.
4. Self-impact that stays within the same principal's existing authority.
5. A parser crash or denial of service stronger than the observed effect.
6. Guessed middleware, proxy, browser, identity, or deployment behaviour.
7. A test fixture, example, generated file, or commented-out code.
8. A dependency advisory without the installed version and an affected import
   path; an advisory alone is a dependency fact, not proof of exploitability.
9. Two findings for one root cause at the same sink; consolidate on the
   fingerprint.
10. A finding whose only support is model confidence.

## 5. Severity anchors

- **Critical** — an unauthenticated actor gains code execution, full data-store
  access, or takeover of arbitrary accounts.
- **High** — an actor fully defeats an explicit control with real consequences:
  authentication bypass, cross-tenant read/write, stored script execution
  affecting other users, authenticated code execution.
- **Medium** — a real boundary violation with limited blast radius, uncommon
  preconditions, or a narrow resource set.
- **Low** — disclosure of non-secret internals, or an effect requiring sustained
  effort for minimal gain.
- **Info** — a confirmed but minimal observation, useful as a prerequisite.

If you cannot state the concrete damage, the severity is lower than it feels.
CVSS is computed by the CLI; the model supplies metric values and the rubric
anchor, never a score.

## 6. The smallest effective fix

For each confirmed finding, state the invariant the code must enforce and the
narrowest change at the last trusted decision point. Prefer a repository-relative
change and a regression test over generic hardening advice. Do not reformat
unrelated code. If the correct fix needs a design decision, return
`blocked: true` and name the decision instead of guessing.

**No auto-fix.** The review may describe or propose a patch, but the CLI never
edits the reviewed repository and never applies a patch. The owner applies the
change and runs the regression test.

## 7. Coverage honesty

- The per-file ledger is `coverage.json`; inspect it with `sr coverage`.
- Every exclusion has a reason; every analyzer that did not run is recorded as
  skipped rather than omitted.
- A scoped, quick, partial, or scanner-less run states its limits in the report.
- No finding list is a clean bill of health. Absence of findings is evidence of
  coverage, not proof of safety.

## 8. Independent verification

- The refuter sees the candidate without its severity and tries to disprove it.
- The validator re-reads every citation and checks the boundary/result statement
  without trusting the hunter's prose.
- `sr evidence` is the mechanical check: it proves the quote, not the severity.
- Never mark a finding confirmed because two agents agree; mark it confirmed
  because the citation and the boundary result hold.
