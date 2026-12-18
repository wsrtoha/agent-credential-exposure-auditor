"""Shared helpers for the test suite.

Tests write their inputs into a temporary directory and run the real command
as a separate process, so they exercise the entry point a reader would use.
All identifiers are symbolic and all ticks are fictional integers.
"""

import copy
import json
import os
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def grant(**overrides):
    base = {"id": "grant-001", "agent": "agent-001", "credential": "cred-001",
            "not_before": 10, "expires_at": 100, "revoked_at": None}
    base.update(overrides)
    return base


def policy(**overrides):
    base = {"schema_version": 1, "as_of": 100, "max_age": 10,
            "agents": ["agent-001", "agent-002"], "credentials": ["cred-001", "cred-002"],
            "grants": [grant()]}
    base.update(overrides)
    return base


def event(**overrides):
    base = {"id": "evt-001", "agent": "agent-001", "credential": "cred-001", "channel": "runtime",
            "kind": "reference", "event_at": 90, "observed_at": 95}
    base.update(overrides)
    return base


def evidence(events=None, complete=True, **overrides):
    base = {"schema_version": 1, "complete": complete,
            "events": [event()] if events is None else events}
    base.update(overrides)
    return base


def _payload(document):
    if isinstance(document, bytes):
        return document
    if isinstance(document, str):
        return document.encode("utf-8")
    return json.dumps(document).encode("utf-8")


def write(directory, name, document):
    path = os.path.join(directory, name)
    with open(path, "wb") as handle:
        handle.write(_payload(document))
    return path


def run_args(args, cwd=None, timeout=30):
    """Run the command with raw arguments; return (exit code, stdout, stderr) as bytes."""
    finished = subprocess.run(
        [sys.executable, "-B", "-m", "credential_lab", *args],
        capture_output=True, cwd=cwd or REPO_ROOT, timeout=timeout,
        env={"PYTHONPATH": REPO_ROOT, "PATH": os.environ.get("PATH", "")},
    )
    return finished.returncode, finished.stdout, finished.stderr


def audit(policy_document, evidence_document, cwd=None):
    """Write both documents and run one audit."""
    with tempfile.TemporaryDirectory() as directory:
        policy_path = write(directory, "policy.json", policy_document)
        events_path = write(directory, "events.json", evidence_document)
        return run_args(["--policy", policy_path, "--events", events_path], cwd=cwd)


def report(policy_document, evidence_document):
    """Run one audit and return (exit code, parsed report)."""
    code, out, err = audit(policy_document, evidence_document)
    assert err == b"", err
    return code, json.loads(out)


def finding_pairs(parsed):
    return [(item["event_id"], item["code"]) for item in parsed["findings"]]


def refusal(code):
    return ('{"error":"%s"}\n' % code).encode("ascii")


def clone(document):
    return copy.deepcopy(document)
