"""Rules that turn validated records into findings.

Records are grouped by event ID. Records with identical typed fields are one
variant. Every variant is evaluated on its own and nothing is chosen between
conflicting variants; the findings of all variants of one ID are united, so a
pair (event ID, code) appears at most once. The result does not depend on the
order of any input array.
"""

MATERIAL_OUTSIDE_BOUNDARY = "MATERIAL_OUTSIDE_BOUNDARY"
REFERENCE_OUTSIDE_BOUNDARY = "REFERENCE_OUTSIDE_BOUNDARY"
UNKNOWN_AGENT = "UNKNOWN_AGENT"
UNKNOWN_CREDENTIAL = "UNKNOWN_CREDENTIAL"
NO_ACTIVE_GRANT = "NO_ACTIVE_GRANT"
STALE_EVIDENCE = "STALE_EVIDENCE"
CONFLICTING_EVENT = "CONFLICTING_EVENT"
INCOMPLETE_EVIDENCE = "INCOMPLETE_EVIDENCE"
NO_EVENTS = "NO_EVENTS"

VIOLATIONS = frozenset({
    MATERIAL_OUTSIDE_BOUNDARY, REFERENCE_OUTSIDE_BOUNDARY, UNKNOWN_AGENT, UNKNOWN_CREDENTIAL,
    NO_ACTIVE_GRANT,
})
UNCERTAINTIES = frozenset({STALE_EVIDENCE, CONFLICTING_EVENT, INCOMPLETE_EVIDENCE, NO_EVENTS})

MATERIAL_ZONES = frozenset({"vault"})
REFERENCE_ZONES = frozenset({"vault", "runtime"})


def _active(windows, tick):
    return any(
        not_before <= tick < expires_at and (revoked_at is None or tick < revoked_at)
        for not_before, expires_at, revoked_at in windows
    )


def _variant_findings(variant, policy):
    _event_id, agent, credential, channel, kind, event_at, observed_at = variant
    found = set()
    if kind == "material_marker" and channel not in MATERIAL_ZONES:
        found.add(MATERIAL_OUTSIDE_BOUNDARY)
    if kind == "reference" and channel not in REFERENCE_ZONES:
        found.add(REFERENCE_OUTSIDE_BOUNDARY)
    known_agent = agent in policy["agents"]
    known_credential = credential in policy["credentials"]
    if not known_agent:
        found.add(UNKNOWN_AGENT)
    if not known_credential:
        found.add(UNKNOWN_CREDENTIAL)
    if known_agent and known_credential and not _active(policy["grants"].get((agent, credential), ()), event_at):
        found.add(NO_ACTIVE_GRANT)
    if policy["as_of"] - observed_at > policy["max_age"]:
        found.add(STALE_EVIDENCE)
    return found


def evaluate(policy, complete, records):
    """Return (status, counts, findings) for validated inputs."""
    variants = {}
    for record in records:
        variants.setdefault(record[0], set()).add(record)

    pairs = set()
    for event_id, distinct in variants.items():
        if len(distinct) > 1:
            pairs.add((event_id, CONFLICTING_EVENT))
        for variant in distinct:
            pairs.update((event_id, code) for code in _variant_findings(variant, policy))
    if not complete:
        pairs.add((None, INCOMPLETE_EVIDENCE))
    if not records:
        pairs.add((None, NO_EVENTS))

    findings = sorted(pairs, key=lambda pair: (pair[0] is not None, pair[0] or "", pair[1]))
    unique_variants = sum(len(distinct) for distinct in variants.values())
    violations = sum(1 for _id, code in findings if code in VIOLATIONS)
    uncertainties = len(findings) - violations
    counts = {
        "raw_records": len(records),
        "unique_event_ids": len(variants),
        "unique_variants": unique_variants,
        "duplicate_records": len(records) - unique_variants,
        "findings": len(findings),
        "violations": violations,
        "uncertainties": uncertainties,
    }
    if violations:
        status = "VIOLATIONS"
    elif uncertainties:
        status = "INCONCLUSIVE"
    else:
        status = "CLEAR"
    return status, counts, findings
