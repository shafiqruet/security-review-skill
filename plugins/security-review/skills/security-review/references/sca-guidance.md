# Software composition: reachability, triage, and advisory interpretation

Load when: a manifest or lockfile exists. SCA reports vulnerable packages; this
file decides how much the finding should worry a reader.

## What the tool sees

`grype` and `osv-scanner` match installed versions against advisories. Their
input is the lockfile, so:

- a package in `package.json` but not in the lockfile has no resolved version;
- a transitive package absent from the lockfile is invisible;
- a version "fixed" only in a pre-release is not a fix for a stable deployment.

An empty SBOM is reported as `dependency_analysis: empty`, never as "no
vulnerable dependencies".

## Reachability

Reachability is a ranked property, not a boolean:

| State | Meaning | Effect on rank |
| --- | --- | --- |
| imported on an entry-point path | the vulnerable module is loaded by a request handler or CLI entry point | keep the rule severity |
| imported elsewhere | the package is a dependency of a used package but the vulnerable function is not obviously called | demote one band, state why |
| not imported | present in the dependency tree only | report as info, not as an exploitable issue |
| unknown | no import graph available | say unknown; do not assume reachable |

Deterministic analysis (import graph, `govulncheck` for Go) outranks a guess. If
neither is available, the finding says reachability was not established.

## Reading an advisory

1. Confirm the installed version is inside the affected range, not merely
   different from a fixed one.
2. Read the fix: the smallest fixed version is the recommendation.
3. Check the component: a dev dependency that never ships in the runtime image
   is lower risk than a runtime dependency, and the report says which it is.
4. Check the advisory's own severity. Scanner severity and advisory severity can
   disagree; the finding records both.
5. A disputed or withdrawn advisory is reported as `info` with the reason.

## Prioritisation

Order by: exploitability of the vulnerable function, then reachability, then
severity, then fix availability. A critical advisory in an unreachable dev
dependency ranks below a medium advisory in a request path, and the report shows
the reasoning rather than only the score.

## Fix guidance

- Prefer the smallest fixed version that keeps the API compatible.
- Never recommend a major upgrade as if it were a patch; state the breaking
  change.
- When no fixed version exists, name the compensating control: remove the
  dependency, disable the feature, or isolate the process.
- The skill does not open upgrade pull requests (§13.3); it reports what to
  upgrade and why.
