# Contract

## Command

```
python3 -B -m credential_lab --policy FILE --events FILE
python3 -B -m credential_lab --help
```

Both flags are required, each exactly once, each followed by a value, in either order. `--help` is accepted only on its own and prints usage with exit 0. Anything else is refused as `ARGUMENTS`: a repeated flag, a missing value, an unknown flag, a `--flag=value` form, a positional argument or `--help` mixed with other arguments.

The command writes one line to stdout and nothing to stderr. Run as documented, with `-B`, it never writes a file. Without `-B`, the Python interpreter writes bytecode cache files next to the package on its own. The auditor's code writes nothing either way. The command never opens a socket, starts a process, reads the clock or reads the environment. If stdout cannot be written, the process ends with exit 2 and no output.

## Reading a file

Checks run in this order, and the first failing check decides the refusal. The policy is checked completely before the evidence file is opened.

| Order | Check | Refusal |
| --- | --- | --- |
| 1 | The path is walked one component at a time with no symbolic link at any component, and the last component is a regular file. `.` and `..` are walked like any other component, so `file/.` is refused, as the operating system would refuse it. Missing, unreadable, a directory, a named pipe or a device are all refused, without blocking. | `INPUT_PATH` |
| 2 | At most 262144 bytes. | `INPUT_SIZE` |
| 3 | Strict UTF-8, with no byte order mark. | `INPUT_ENCODING` |
| 4 | Container nesting of at most 8, with the root object at depth 1. Parser recursion limits land here too. | `INPUT_LIMIT` |
| 5 | Strict JSON: no duplicate key at any depth, no NaN or Infinity, no trailing document. | `INPUT_JSON` |
| 6 | The top-level object: exact keys, `schema_version` 1, scalar types and list types. | `INPUT_SCHEMA` |
| 7 | List counts inside their bounds. | `INPUT_LIMIT` |
| 8 | Every list element against the closed schema below, including identities and tick order. | `INPUT_SCHEMA` |

A refusal prints exactly `{"error":"CODE"}` and a line feed, with exit 2. It never repeats an argument, a path, a value or an exception message. All seven codes: `ARGUMENTS`, `INPUT_PATH`, `INPUT_SIZE`, `INPUT_ENCODING`, `INPUT_JSON`, `INPUT_SCHEMA`, `INPUT_LIMIT`.

## Policy

```
{"schema_version": 1, "as_of": TICK, "max_age": TICK,
 "agents": [AGENT_ID, ...], "credentials": [CREDENTIAL_ID, ...], "grants": [GRANT, ...]}
GRANT = {"id": GRANT_ID, "agent": AGENT_ID, "credential": CREDENTIAL_ID,
         "not_before": TICK, "expires_at": TICK, "revoked_at": TICK or null}
```

- A TICK is an integer from 0 to 1000000. A boolean, a float or a string is refused. A well-formed integer outside the range is a schema fault, however many digits it has.
- Identifiers are ASCII and match exactly: `agent-NNN`, `cred-NNN`, `grant-NNN`, `evt-NNN`, with three digits. Each list holds unique values.
- 1 to 32 agents, 1 to 32 credentials, 0 to 128 grants.
- A grant names a registered agent and a registered credential, `not_before < expires_at`, and `revoked_at` is null or at least `not_before`. It may fall after expiry or after `as_of`.
- Several grants may cover one pair. One active grant is enough.
- A grant is active at tick `t` when `not_before <= t < expires_at` and it is not revoked or `t < revoked_at`.

## Evidence

```
{"schema_version": 1, "complete": BOOLEAN, "events": [EVENT, ...]}
EVENT = {"id": EVENT_ID, "agent": AGENT_ID, "credential": CREDENTIAL_ID,
         "channel": "vault" | "runtime" | "log" | "message" | "artifact",
         "kind": "reference" | "material_marker", "event_at": TICK, "observed_at": TICK}
```

- 0 to 256 events. Every key is required and no other key is allowed, at any level.
- `event_at <= observed_at <= as_of`.
- An agent or credential that is well formed but not registered is accepted here and reported as a finding.
- `material_marker` is a label. No credential value is ever carried.

## Decision table

Each distinct body of an event ID is a variant. Every variant is checked on its own, then the findings of all variants of that ID are joined, so one ID reports each code at most once.

| Code | Class | Raised when |
| --- | --- | --- |
| `MATERIAL_OUTSIDE_BOUNDARY` | violation | kind is `material_marker` and channel is not `vault` |
| `REFERENCE_OUTSIDE_BOUNDARY` | violation | kind is `reference` and channel is not `vault` or `runtime` |
| `UNKNOWN_AGENT` | violation | the agent is not registered |
| `UNKNOWN_CREDENTIAL` | violation | the credential is not registered |
| `NO_ACTIVE_GRANT` | violation | agent and credential are both registered and no grant for the pair is active at `event_at` |
| `STALE_EVIDENCE` | uncertainty | `as_of - observed_at > max_age`; equality is fresh |
| `CONFLICTING_EVENT` | uncertainty | an event ID has more than one variant |
| `INCOMPLETE_EVIDENCE` | uncertainty | `complete` is false; global, reported once |
| `NO_EVENTS` | uncertainty | the evidence holds no events; global, reported once |

Boundary and grant checks apply to every variant, whether it is stale, unregistered or in conflict. An unknown agent or credential never adds `NO_ACTIVE_GRANT`.

## Report

```
{"counts": {"duplicate_records": N, "findings": N, "raw_records": N, "uncertainties": N,
            "unique_event_ids": N, "unique_variants": N, "violations": N},
 "findings": [{"code": CODE, "event_id": EVENT_ID or null}, ...],
 "schema_version": 1, "status": "CLEAR" | "VIOLATIONS" | "INCONCLUSIVE"}
```

- Compact JSON, keys sorted at every level, ASCII, one line feed.
- `findings` is sorted with the global entries (null event ID) first, then by event ID, then by code. `findings` in counts equals the number of entries, which equals `violations + uncertainties`.
- `duplicate_records = raw_records - unique_variants`. Repeats of a conflicting variant count as duplicates too.
- The report holds no agent, credential or grant identifier, no tick, no path and no digest of an input.
- Status and exit code: any violation gives VIOLATIONS and exit 1. Otherwise any uncertainty gives INCONCLUSIVE and exit 3. Otherwise CLEAR and exit 0. Empty evidence is never CLEAR.

The input bounds keep the report small. An event ID with one body can raise at most four codes: one boundary code, two unknown identities and stale. A conflicting ID needs at least two events for its seven possible codes. So 256 events give at most 1024 findings, plus one global entry. That worst case measures 51964 bytes and is in the tests. The command also refuses to print a report over 262144 bytes, which no valid input can reach.
