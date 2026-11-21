# Vulnerability categories

Load when: any review. This is the fallback checklist when no scanner covers a
category, and the confirmation list for every candidate.

Each category names its detection signals, the safe pattern that refutes a
candidate, and the escalation check that decides whether it is worse than it
looks. The MAP identifier is the row in `standards/mappings.yaml`.

## Injection — MAP-001, MAP-002, MAP-029, MAP-030, MAP-031

**Signals.** A request value (query, form, JSON, header, path segment) reaches a
query builder, shell, template renderer, or dynamic evaluation without
parameterisation or an allowlist.

**Safe pattern.** The value is bound as a parameter (`execute(sql, (value,))`),
passed as an argv element with no shell, escaped by an autoescaping template, or
validated against a closed set.

**Escalation.** Unauthenticated reachability, a privileged database role, a
shell that runs as the service account, or a template that can call functions.

## Cross-site scripting — MAP-003, MAP-015

**Signals.** Untrusted text is concatenated into an HTML or JavaScript response,
rendered with `|safe`, `mark_safe`, `innerHTML`, `dangerouslySetInnerHTML`, or a
redirect target comes from a request parameter.

**Safe pattern.** Context-aware autoescaping, an explicit sanitizer such as
`bleach.clean`, a constant template, or a relative-only redirect target.

**Escalation.** The page sits on the same origin as a session cookie without
`HttpOnly`; the sink can run in an authenticated context.

## Server-side request forgery — MAP-004

**Signals.** A URL, host, or protocol comes from the request and is fetched by
the server.

**Safe pattern.** A host allowlist, a fixed base URL with a validated path, or
blocking of link-local, loopback, and cloud metadata ranges.

**Escalation.** The service has cloud credentials, an internal control plane, or
a metadata endpoint reachable from the same network position.

## Access control — MAP-005, MAP-006, MAP-022, MAP-023

**Signals.** A route has no authentication guard, an object is fetched by
identifier without an owner or tenant predicate, a request body is bound
directly onto a model, or a role check trusts a client-supplied claim.

**Safe pattern.** A guard decorator or middleware on the route; a query that
binds the owner (`WHERE id = ? AND owner_id = ?`); an explicit allowlist of
assignable fields.

**Escalation.** Cross-tenant read, a state-changing route reachable
unauthenticated, or an administrator object reachable by an ordinary account.

These categories are semi-automatic: a rule can point at the lookup, but only a
human or a framework check can prove that middleware does not already guard the
route.

## Authentication and session — MAP-007, MAP-008, MAP-012, MAP-028

**Signals.** A hardcoded credential; a password hashed with MD5, SHA-1, or a
single round of SHA-256; a JWT decoded without verifying the signature; an
algorithm taken from the token header; `verify=False` on a signature check.

**Safe pattern.** A secret manager; bcrypt, scrypt, or Argon2; `jwt.decode`
with an explicit algorithm allowlist and a verified key.

**Escalation.** The credential is a production value, the token signs admin
sessions, or the bypass reaches a privileged route.

## Secrets — MAP-008, MAP-021

**Signals.** Provider-shaped strings, high-entropy literals assigned to a
credential-named variable, private keys, tokens in CI configuration, or a secret
written to a log line.

**Safe pattern.** An environment variable or secret-manager reference; a
redacted log line; a test fixture with an obviously fake value.

**Escalation.** The secret is active (verified by the operator), belongs to a
production account, or is in a public commit that cannot be rewritten.

## Deserialization — MAP-009

**Signals.** `pickle.loads`, `yaml.load` without `SafeLoader`, `marshal`,
`eval`, Java `ObjectInputStream`, PHP `unserialize`, or `JSON.parse` followed by
prototype merge.

**Safe pattern.** A type-restricted loader (`yaml.safe_load`, `json.loads`),
signed payloads, or a schema-validated structure.

**Escalation.** The payload is unauthenticated and the deserializer can execute
code on load.

## Path traversal — MAP-010

**Signals.** A request value is joined to a filesystem path; `../` is not
rejected; a download name comes from the request.

**Safe pattern.** A basename-only allowlist, `Path.resolve()` followed by a
prefix check, or a lookup in a fixed map.

**Escalation.** The path can reach configuration, credentials, or the parent of
the intended directory.

## Misconfiguration and infrastructure — MAP-019, MAP-020, MAP-026, MAP-027

**Signals.** Ingress from `0.0.0.0/0`, a container running as root or
privileged, a wildcard CORS origin with credentials, an unrestricted upload
directory served statically.

**Safe pattern.** A restricted CIDR, a non-root user, an explicit origin
allowlist, upload validation with content sniffing and a non-executable store.

**Escalation.** The resource is internet-facing, holds cardholder data, or the
upload path is inside the web root.

## Software composition — MAP-017, MAP-018

**Signals.** An installed version inside an advisory's affected range; a
floating tag or an unpinned range.

**Safe pattern.** The smallest fixed version; a lockfile committed with the
resolved version.

**Escalation.** The package is loaded on an entry-point path, or the advisory is
known-exploited. A dependency with no reachable affected function is real but
ranks lower; state the reachability rather than assuming it.
