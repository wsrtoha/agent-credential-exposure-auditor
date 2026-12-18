"""Closed schemas for the policy and the evidence file.

Inside each file the checks run in a fixed order: the top-level shape, then
the list counts, then every element. A list outside its count bounds is
INPUT_LIMIT; every other fault is INPUT_SCHEMA. The evidence file is checked
against a policy that has already passed, because an observation may not lie
after the policy's as_of tick.
"""

import re

from .errors import INPUT_LIMIT, INPUT_SCHEMA, Refusal

MAX_TICK = 1000000

AGENT_ID = re.compile(r"agent-[0-9]{3}")
CREDENTIAL_ID = re.compile(r"cred-[0-9]{3}")
GRANT_ID = re.compile(r"grant-[0-9]{3}")
EVENT_ID = re.compile(r"evt-[0-9]{3}")

CHANNELS = ("vault", "runtime", "log", "message", "artifact")
KINDS = ("reference", "material_marker")

POLICY_KEYS = {"schema_version", "as_of", "max_age", "agents", "credentials", "grants"}
GRANT_KEYS = {"id", "agent", "credential", "not_before", "expires_at", "revoked_at"}
EVIDENCE_KEYS = {"schema_version", "complete", "events"}
EVENT_KEYS = {"id", "agent", "credential", "channel", "kind", "event_at", "observed_at"}

AGENT_COUNT = (1, 32)
CREDENTIAL_COUNT = (1, 32)
GRANT_COUNT = (0, 128)
EVENT_COUNT = (0, 256)


def _fail():
    raise Refusal(INPUT_SCHEMA)


def _object(value, keys):
    if type(value) is not dict or set(value) != keys:
        _fail()
    return value


def _tick(value):
    if type(value) is not int or not 0 <= value <= MAX_TICK:
        _fail()
    return value


def _symbol(value, pattern):
    # fullmatch on a str that is pure ASCII: a trailing newline, a non-ASCII
    # digit or a lone surrogate can never pass.
    if type(value) is not str or not value.isascii() or pattern.fullmatch(value) is None:
        _fail()
    return value


def _choice(value, allowed):
    if type(value) is not str or value not in allowed:
        _fail()
    return value


def _list(value):
    if type(value) is not list:
        _fail()
    return value


def _count(items, bounds):
    low, high = bounds
    if not low <= len(items) <= high:
        raise Refusal(INPUT_LIMIT)


def _version(document):
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        _fail()


def check_policy(document):
    """Validate the policy and return it in a form the evaluator can use."""
    _object(document, POLICY_KEYS)
    _version(document)
    as_of = _tick(document["as_of"])
    max_age = _tick(document["max_age"])
    agents = _list(document["agents"])
    credentials = _list(document["credentials"])
    grants = _list(document["grants"])
    _count(agents, AGENT_COUNT)
    _count(credentials, CREDENTIAL_COUNT)
    _count(grants, GRANT_COUNT)

    agent_ids = [_symbol(item, AGENT_ID) for item in agents]
    credential_ids = [_symbol(item, CREDENTIAL_ID) for item in credentials]
    if len(set(agent_ids)) != len(agent_ids) or len(set(credential_ids)) != len(credential_ids):
        _fail()
    agent_set, credential_set = set(agent_ids), set(credential_ids)

    windows = {}
    grant_ids = set()
    for grant in grants:
        _object(grant, GRANT_KEYS)
        grant_id = _symbol(grant["id"], GRANT_ID)
        agent = _symbol(grant["agent"], AGENT_ID)
        credential = _symbol(grant["credential"], CREDENTIAL_ID)
        not_before = _tick(grant["not_before"])
        expires_at = _tick(grant["expires_at"])
        revoked_at = grant["revoked_at"]
        if revoked_at is not None:
            _tick(revoked_at)
        if grant_id in grant_ids or agent not in agent_set or credential not in credential_set:
            _fail()
        if not not_before < expires_at or (revoked_at is not None and revoked_at < not_before):
            _fail()
        grant_ids.add(grant_id)
        windows.setdefault((agent, credential), []).append((not_before, expires_at, revoked_at))

    return {
        "as_of": as_of,
        "max_age": max_age,
        "agents": agent_set,
        "credentials": credential_set,
        "grants": windows,
    }


def check_evidence(document, policy):
    """Validate the evidence and return (complete, events) with typed tuples."""
    _object(document, EVIDENCE_KEYS)
    _version(document)
    if type(document["complete"]) is not bool:
        _fail()
    events = _list(document["events"])
    _count(events, EVENT_COUNT)

    records = []
    for event in events:
        _object(event, EVENT_KEYS)
        record = (
            _symbol(event["id"], EVENT_ID),
            _symbol(event["agent"], AGENT_ID),
            _symbol(event["credential"], CREDENTIAL_ID),
            _choice(event["channel"], CHANNELS),
            _choice(event["kind"], KINDS),
            _tick(event["event_at"]),
            _tick(event["observed_at"]),
        )
        if not record[5] <= record[6] <= policy["as_of"]:
            _fail()
        records.append(record)
    return document["complete"], records
