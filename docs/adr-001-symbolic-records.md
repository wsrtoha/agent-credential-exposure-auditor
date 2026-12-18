# ADR 001: symbolic records instead of credential material

Status: accepted for v0.1.0.

## Context

The question the lab answers is where credential evidence turned up and under which grant. A tool that read credential values to answer it would itself become a place where credentials appear, and its tests would need values that look real.

## Decision

The input carries only symbolic labels. An event says that a `reference` or a `material_marker` for `cred-NNN` was seen in a channel at a tick. The kind is an enum value, never a value of the credential. Identifiers are fixed three-digit tokens in four separate namespaces, so a credential label can never be mistaken for an agent label. The report carries counts, codes and event IDs only.

## Consequences

- Tests and demonstrations need no secret-like strings, and the repository's own credential-pattern gate stays meaningful.
- The lab cannot tell whether a recorded label matches a real event. That is stated as a limitation, not solved.
- Producing the evidence from a real system is a separate, out-of-scope step.
