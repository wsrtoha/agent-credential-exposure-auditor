# Agent Credential Exposure Auditor (synthetic evidence)

An offline reference lab for one question: in a set of recorded events, did any credential label turn up outside the boundary it belongs to, or get used by an agent without an active grant? The name describes boundary-evidence auditing over symbolic records. The lab never sees a credential value. It reads labels such as `material_marker` or `reference` that someone else recorded, and compares them with a policy.

It reads two JSON files, a policy and an evidence file, and prints one JSON report. It runs on the Python 3.11+ standard library on Linux, with no network, no services and no dependencies at run time.

> **Scope and maturity.** Every identifier is a symbolic token such as `agent-001` or `evt-007`, and every time is a fictional integer tick. The lab does not search for, test or handle credentials, and it observes no running system. CLEAR means only that the supplied synthetic records raised no finding under the supplied policy. It is not an approval, a sign-off or a clearance, and no exit code is one either. "Complete" is the caller's assertion about the evidence, not something the lab can measure.

## Example in action

The demonstrations run the real command against eight synthetic scenarios:

```
python3 -I demo/run_demos.py /tmp/credential-demo
```

Excerpt from the committed [`demo/results/summary.md`](demo/results/summary.md):

| scenario | result | exit | status | findings |
| --- | --- | --- | --- | --- |
| clean-vault-and-runtime | PASS | 0 | CLEAR | none |
| material-marker-in-log | PASS | 1 | VIOLATIONS | MATERIAL_OUTSIDE_BOUNDARY |
| revoked-grant | PASS | 1 | VIOLATIONS | NO_ACTIVE_GRANT |
| stale-evidence | PASS | 3 | INCONCLUSIVE | STALE_EVIDENCE |

The revoked grant was still inside its dates. The event happened at the tick of the revocation, so no grant was active. Full run: 8 PASS, 0 FAIL, 2 LIMITATION.

A walkthrough for a first look is in [`docs/demo-guide.md`](docs/demo-guide.md).

## Architecture

```mermaid
flowchart TD
  ARGS[/"two paths<br/>--policy and --events"/] --> READ[strict reader<br/>regular files only, no symbolic links, bounded]
  READ --> POLICY[policy schema<br/>agents, credentials, grants, as_of, max_age]
  POLICY --> EVENTS[evidence schema<br/>symbolic events checked against the policy]
  READ -- refused --> ERR[one error object<br/>exit 2, no report]
  POLICY -- refused --> ERR
  EVENTS -- refused --> ERR
  EVENTS --> GROUP[grouping<br/>exact duplicates counted, distinct bodies kept as variants]
  GROUP --> RULES[rules per variant<br/>boundary, identity, grant at event time, freshness]
  RULES --> REPORT[report<br/>counts and sorted findings, no input values]
  REPORT --> OUT[/"one JSON line on stdout<br/>exit 0, 1 or 3"/]
```

Source: [`architecture/components.mmd`](architecture/components.mmd).

## What is reported

Nine finding codes, in two classes:

| Class | Code | When |
| --- | --- | --- |
| violation | MATERIAL_OUTSIDE_BOUNDARY | A `material_marker` event in any channel other than `vault`. |
| violation | REFERENCE_OUTSIDE_BOUNDARY | A `reference` event in a channel other than `vault` or `runtime`. |
| violation | UNKNOWN_AGENT | The event names an agent the policy does not register. |
| violation | UNKNOWN_CREDENTIAL | The event names a credential the policy does not register. |
| violation | NO_ACTIVE_GRANT | Both are registered and no grant for that pair was active at the event's tick. |
| uncertainty | STALE_EVIDENCE | The event was observed more than `max_age` ticks before `as_of`. |
| uncertainty | CONFLICTING_EVENT | One event ID carries more than one distinct body. |
| uncertainty | INCOMPLETE_EVIDENCE | The evidence file says it is not complete. |
| uncertainty | NO_EVENTS | The evidence holds no events. |

Every distinct body of an event ID is evaluated, and nothing is picked between conflicting bodies. A stale or conflicting record still gets its boundary and grant checks. Exact repeats are counted, not reported. The full contract is in [`docs/contract.md`](docs/contract.md).

## Usage

```
python3 -B -m credential_lab --policy policy.json --events events.json
```

The `-B` flag is part of the supported command. Without it, Python itself writes bytecode cache files next to the package the first time it runs. With it, nothing is written.

| Exit | Status | Meaning |
| --- | --- | --- |
| 0 | CLEAR | No finding in the supplied records. |
| 1 | VIOLATIONS | At least one violation, with or without uncertainties. |
| 2 | (refusal) | Input or arguments refused. `{"error":"CODE"}` on stdout and nothing else. |
| 3 | INCONCLUSIVE | Uncertainties only. Empty evidence always lands here. |

## Testing

```
python3 -I -m unittest discover -s tests -v
python3 tests/privacy_scan.py
python3 tests/credential_gate.py && python3 tests/credential_gate.py --unfiltered
```

The acceptance oracle of 67 cases was prepared before implementation by a second AI provider and is run unchanged. How each requirement is tested is in [`docs/requirements-to-tests.md`](docs/requirements-to-tests.md), results and counts are in [`docs/test-coverage.md`](docs/test-coverage.md), and what the lab does not do is in [`docs/known-limitations.md`](docs/known-limitations.md).

## Authorship

The author set the direction and scope and made the review decisions. A second AI provider wrote the engineering specification and the acceptance oracle before implementation. The implementation and the additional tests were produced with AI assistance.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
