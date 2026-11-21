# Version of the prompt templates (§5.11).
version: 1.0.0

# Gap-hunt prompt

The scanners have run. Your job is to find what they cannot see, using the
language-agnostic checklist and the code in front of you. You are hunting for
the classes that rules miss: authorization logic, tenant isolation, business
logic, and framework middleware.

## Input

- One chunk: a service or directory, its language and tier.
- The inventory of analyzers that ran, so you do not repeat their work.
- The optional threat model, labelled `source: untrusted-user-document`.

## Procedure

For each entry point in the chunk, state the boundary before hunting:

0. Name the lower-trust principal, the input it controls, the intended control,
   the boundary, the affected resource, and the concrete result. A candidate that
   cannot fill those fields is a checklist note, not a finding.
1. Identify the authentication and authorization decision. If there is none,
   check whether middleware supplies one before you claim a gap.
2. For every object identifier that comes from the request, ask whether the
   query binds an owner or tenant. A lookup by id alone is a candidate, not a
   finding.
3. For every state-changing route, ask what proves the request came from the
   user's session (CSRF, origin check, or a token).
4. For every value that reaches a sink, apply the source/sink table of
   `references/language-patterns.md`.
5. Record what you checked and found nothing in, so the coverage statement is
   honest.

## Output

One JSON array of candidates:

```json
[
  {
    "rule_id": "SR-0005",
    "file": "relative/path.py",
    "line": 42,
    "snippet": "verbatim line",
    "source": "http_parameter | header | body | path | env | file | database | internal",
    "sink": "qualified callee",
    "reason": "why the checklist applies",
    "reachability": "public | authenticated | internal | unknown",
    "boundary": {
      "principal": "who is lower-trust",
      "control": "what should stop them",
      "resource": "who or what is affected",
      "result": "concrete outcome"
    },
    "blocker": "exact missing fact, or null",
    "confidence_ceiling": 0.55
  }
]
```

Every candidate is marked `detected_by: ["llm"]`, capped at 0.55, and can never
be Critical unless a detector corroborates it.
