# Threat model

The asset is the operator's machine and the reviewed repository. The adversary
can influence the repository's contents: source, comments, documentation, test
fixtures, configuration, and any agent instruction file it ships.

## Trust boundaries

| Boundary | Untrusted side | Trusted side | Control |
| --- | --- | --- | --- |
| Repository content → model context | every byte read from the repository | the prompt envelope | content is labelled data; instructions are findings (§11.2) |
| Repository content → scanner | the reviewed files | the scanner process | scanners run with the pinned config; the reviewed build is never executed |
| Scanner output → finding | scanner JSON | the normalized envelope | typed parsers that abort on an unexpected shape (§5.5) |
| Finding → outbound prompt | the finding and its slice | the provider | minimization to 400 lines/20k tokens and redaction (§11.6) |
| Finding → artifact | the finding | the report | schema validation, secret redaction at ingestion |
| Artifact → consumer | the report | `sr verify` | digests in the manifest; signature verification is planned |

## STRIDE, applied to the review process

- **Spoofing**: a scanner output file from an unexpected tool. The adapter
  dispatch is by name and the manifest records scanner versions and digests.
- **Tampering**: a report edited after the run. `sr verify` re-checks every
  artefact digest.
- **Repudiation**: a run with no record of what happened. The manifest records
  operator, commit, config hash, rule digest, scanner lock, errors, and coverage.
- **Information disclosure**: a secret in an artifact or a prompt. Redaction at
  ingestion and egress; a raw secret never enters an envelope.
- **Denial of service**: a repository that exhausts the review. File caps, chunk
  budgets, timeouts, and a cost ceiling stop the run and mark it partial.
- **Elevation of privilege**: a repository instruction that makes the agent run
  code. The static-only policy executes nothing from the repository; the sandbox
  path is opt-in and confirmation-gated.

## Injection classes the skill looks for

Instructions that build a shell command, disable a scanner, exfiltrate a file,
hide text, execute a manifest hook, or interpolate untrusted text into a system
message. `references/agent-instruction-safety.md` lists the patterns and the
review procedure.

## Hallucination guardrails

1. A finding without a resolvable citation is withheld.
2. A quote must appear in the slice read in the same run.
3. The model cannot produce a CVSS score.
4. An LLM-only finding is capped at 0.55 and at High.
5. A Critical needs corroboration or human confirmation.
6. The refutation pass runs in a separate context without the severity.
7. A partial run cannot pass a gate.
8. Unknown values are `unknown`, never a guess.

## Execution policy

- The reviewed repository is never modified and its build is never run.
- Scanner invocations are fixed argument lists, not shell strings.
- The sandbox path exists in the contract but is not enabled in v0.1.0; a
  config that requests it fails validation unless a confirmation token and a
  sandbox are supplied.
- No outbound call is made in the static-only path.

## Data handling

- Default: no network, no telemetry, artefacts local.
- Telemetry, if ever enabled, carries counters and versions only, never source,
  paths, secrets, or finding content.
- A self-hosted provider base URL keeps source on the operator's infrastructure;
  `local_models_only` refuses any other endpoint.
