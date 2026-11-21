# Security policy

## Reporting a vulnerability in this skill

Report privately to **security@example.com** with:

- the version and rule-pack digest (`sr version --json`),
- the command that reproduced the issue,
- the smallest input that shows it,
- whether the issue is in the CLI, a rule, a prompt, or the plugin packaging.

Do not open a public issue for a vulnerability. We acknowledge within three
business days and aim to ship a fix or a mitigation within thirty days. A rule
that produces a false negative is a security issue in this project and gets the
same channel.

## What is in scope

- The CLI and its package (`src/security_review/`).
- The rule pack, including a rule that misses a vulnerability its metadata claims
  to detect.
- The prompt templates, in so far as they can be made to follow repository
  instructions.
- The plugin and marketplace manifests, including anything executed at install.
- The redaction boundary: any path by which a secret reaches an artifact, a log,
  or an outbound payload.

## What is out of scope

- Vulnerabilities in a scanner this skill orchestrates: report them upstream.
  We will pin a fixed version through `tools/versions.lock.json`.
- The security of a repository the skill reviewed. A review is evidence, not an
  audit opinion (§3.3).
- Findings in this repository's own test fixtures: they are intentionally
  vulnerable. The fixture corpus is excluded from self-scans by configuration.

## Our own guarantees

- The default execution mode is static-only and makes no outbound network call.
- Repository content is data, never an instruction (§11.2).
- Secrets are redacted at ingestion and before egress (§11.6).
- The reviewed repository is never modified, and its code is never executed.
- A partial run never passes a gate (§5.11).

## Supply chain

Rule packs and the scanner lock carry SHA-256 digests in the run manifest.
`sr verify <run_dir>` rechecks every artefact digest, so a report edited after
the run is detected. The manifest is marked unsigned today; Ed25519 signing and
verification are planned for a later release and are not claimed as active. A
revoked rule-pack digest is refused at bootstrap.
