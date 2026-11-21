# OWASP Agentic Skills Top 10

Load when: the repository ships an agent skill. This axis covers the skill as a
supply-chain artefact rather than as documentation.

Identifiers are read from the pinned release of the project (§3.5), never from
memory. Until `scripts/verify_mappings.py` resolves them against that release,
every row is `verified: false` and the report says the axis is unverified.

## Review checklist

| Area | Question | If the answer is wrong |
| --- | --- | --- |
| Provenance | Is the skill signed, digest-pinned, and traceable to a release? | supply-chain finding; record the missing digest |
| Instruction integrity | Can repository content or a fetched file redirect the agent's behaviour? | MAP-025 / MAP-031 |
| Tool scope | Does `allowed-tools` grant more than the task needs? | least-privilege finding |
| Execution | Does anything run at install or first use, and is it declared? | MAP-031 |
| Secrets | Does the skill handle credentials, and where do they go? | MAP-008 |
| Egress | Does the skill send repository content to a remote endpoint, and is that disclosed? | data-handling finding |
| Output safety | Is model output written to a shell, SQL, template, or browser without validation? | MAP-031 |
| Autonomy | Can the skill take an irreversible action without confirmation? | excessive-agency finding |
| Reproducibility | Are the model, prompts, and rule pack versioned and recorded per run? | manifest finding |
| Disclosure | Is there a security contact and a disclosure policy? | `SECURITY.md` finding |

## Application to this skill

The security-review skill answers its own checklist, and the answers are in the
repository rather than in prose:

- provenance: rule-pack digest and scanner-lock digest per run, plus `sr verify`;
- instruction integrity: repository content is labelled as data in every prompt
  (`references/agent-instruction-safety.md`);
- tool scope: `allowed-tools` lists `sr`, `python3`, and read/write tools only;
- execution: no install-time execution, no build of the reviewed repository;
- secrets: ingestion and egress redaction (`scripts/redact.py`);
- egress: static-only by default, no outbound call;
- output safety: findings are data, and a fix is a patch, not a shell command;
- autonomy: no proof of concept runs without the sandbox opt-in;
- reproducibility: manifest, digests, and prompt versions;
- disclosure: `SECURITY.md`.

## Severity

Skill-level weaknesses are usually `medium` or `high`: the skill runs on the
operator's machine with the operator's repository. An instruction that executes
untrusted content, or a manifest that runs code at install, is `critical` when
it is unauthenticated and reachable — but the finding still needs a corroborated
detector or a human confirmation before it ships as Critical.
