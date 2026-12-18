"""The report and its single encoding."""

import json

MAX_OUTPUT = 262144
EXIT_CODES = {"CLEAR": 0, "VIOLATIONS": 1, "INCONCLUSIVE": 3}


def encode(value):
    """Compact JSON with sorted keys at every level, ASCII only, one LF."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def build(status, counts, findings):
    return {
        "schema_version": 1,
        "status": status,
        "counts": counts,
        "findings": [{"event_id": event_id, "code": code} for event_id, code in findings],
    }
