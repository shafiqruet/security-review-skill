# Secret patterns and false positives

Load when: secrets, credentials, keys, or tokens are in scope. Gitleaks and
TruffleHog do the detection; this file decides what is worth reporting and what
the report must redact.

## Provider-shaped patterns

| Provider | Shape | Note |
| --- | --- | --- |
| AWS access key | `AKIA`/`ASIA` + 16 uppercase alphanumerics | `ASIA` is temporary: check for a paired session token |
| GitHub token | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + 36 | `github_pat_` is the fine-grained form |
| Slack | `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` | Bot tokens are active until revoked |
| Stripe | `sk_live_`, `sk_test_`, `rk_live_` | Live keys carry payment scope |
| OpenAI / Anthropic | `sk-`, `sk-ant-` | Check for project-scoped keys |
| Google API | `AIza` + 35 | Restrict by API and referrer |
| Google OAuth | `ya29.` | Short-lived |
| JWT | three base64url segments separated by dots | A signed token is still a credential |
| Private key | `-----BEGIN ... PRIVATE KEY-----` | Report the block, never the body |
| Basic auth in URL | `scheme://user:pass@host` | Common in config and CI |

The shipped `rules/secrets/gitleaks.toml` complements these shapes with the
generic API-key and password-assignment rules.

## Entropy

A high-entropy literal assigned to a credential-named variable is a candidate
even without a provider shape. Use Shannon entropy over the value:

- below 3.0 bits/character: almost always a placeholder or an English phrase;
- 3.0–3.5: ambiguous; require a credential-like variable name;
- above 3.5: candidate.

Entropy alone never confirms a secret. It ranks candidates.

## False-positive allowlist

Do not report a value when any of these is true:

- it is an obvious placeholder: `changeme`, `example`, `dummy`, `test`, `xxxx`,
  `your-api-key-here`;
- it is a template reference: `${VAR}`, `{{ secret }}`, `%(var)s`;
- it is a documented example in a README or a test fixture with a fake value;
- it is a public key (a public key is not a secret);
- it is a hash of a file, a lockfile integrity value, or a base64 test vector;
- it is a local development credential that cannot reach production, proven by
  its configuration source.

## Reporting rules

1. The raw value never enters an artifact, a prompt, or a log. Envelopes carry a
   masked fingerprint (`[REDACTED]:<8 hex>:<length>`) and an entropy value.
2. `verified_active` is true only when the operator has confirmed the credential
   works, under the sandbox policy of §11.7. Otherwise it is false and the
   finding says the credential's status is unconfirmed.
3. Report the file and line, the provider or detector, and the rotation step.
   The skill does not rotate, revoke, or store the credential.
4. A secret in a committed history that is not in the working tree is reported
   only when history scanning is enabled; the finding names the commit.

## Rotation handoff

The finding's remediation is a rotation, not an edit: revoke the credential at
the provider, issue a new one, move it to the secret manager, and remove the
literal. A commit that only replaces the string leaves the value valid in
history.
