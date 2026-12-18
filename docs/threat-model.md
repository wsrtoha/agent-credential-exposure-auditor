# Threat model and trust boundaries

## What is trusted

- The person who runs the command chooses its two paths and the environment it runs in. Process isolation, such as a sandbox or a container, belongs to that person. The auditor provides none.
- The policy is the reference. The auditor checks it for shape and internal consistency, not for whether it matches anything real.
- The evidence is a record that someone else made. The auditor checks its shape and compares it with the policy. It cannot tell whether an event happened, was recorded correctly or was recorded at all. `complete` is the recorder's claim.

## Boundaries the auditor enforces on itself

| Boundary | Enforcement |
| --- | --- |
| File system | Two paths only, walked one component at a time from the starting directory. A symbolic link at any component, a missing file, a directory, a named pipe or a device is refused. Reads are bounded and the descriptor is closed on every path. Nothing is written. |
| Parsing | Bounded bytes, strict UTF-8, bounded nesting checked before the parser runs, duplicate keys and non-finite numbers refused, closed schemas. |
| Output | One JSON line holding only counts, codes and event IDs. No agent, credential or grant identifier, no tick, no path, no digest of an input and no exception text. |
| Process | No network, no subprocess, no clock, no environment lookup, no retry and no background work. |

## Boundaries the auditor reports on

The policy defines two zones by channel. `material_marker` events belong only in `vault`. `reference` events belong in `vault` or `runtime`. `log`, `message` and `artifact` are outside both. Separately, a registered agent may use a registered credential only while a grant for that exact pair is active. A grant never makes a channel acceptable, and a channel never stands in for a grant.

## Out of scope

- Finding, extracting, testing, rotating or revoking credentials. The tool reads labels only.
- Any statement about current state. Every finding is about the supplied historical records.
- Adversarial evidence written to hide a problem. A record that was never written raises nothing, which is why `complete` and empty evidence are reported as uncertainties.
- Files changed between the policy and evidence reads by another process. Each file is read once, through one descriptor, but the two reads are not atomic together.
