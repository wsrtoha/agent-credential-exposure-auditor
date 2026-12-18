"""The acceptance oracle: 40 full reports and 27 refusals, prepared before implementation.

Each case is run through the real command as a separate process and compared
byte for byte: the whole canonical report, the exit code and an empty stderr.
Cases marked for permutation are also run with every array reversed, with
every distinct order of the event array up to four records, and with object
keys reordered and extra whitespace, all through the same entry point.
The harness checks the oracle file against its recorded digest first, so a
quiet edit to any expectation fails the suite.
"""

import hashlib
import io
import itertools
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

from support import REPO_ROOT, audit, refusal

if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from credential_lab.__main__ import run  # noqa: E402

ORACLE = os.path.join(REPO_ROOT, "tests", "oracle", "acceptance-oracle-v1.0.json")
ORACLE_SHA256 = "01ea74a9fa68da4bffcfe5de7befb265bbab1b2d0eb3eee10056140858f9ff3a"


def load_oracle():
    with open(ORACLE, "rb") as handle:
        raw = handle.read()
    if hashlib.sha256(raw).hexdigest() != ORACLE_SHA256:
        raise AssertionError("oracle digest changed")
    return json.loads(raw)


def materialize(case, key):
    raw_key = "raw_policy_utf8" if key == "policy" else "raw_events_utf8"
    if raw_key in case:
        return case[raw_key].encode("utf-8")
    document = json.loads(json.dumps(case[key]))
    if key == "evidence" and "repeat_event_count" in case:
        document["events"] = document["events"] * case["repeat_event_count"]
    return document


def expected_bytes(case):
    if "expected_report" in case:
        return (json.dumps(case["expected_report"], sort_keys=True, separators=(",", ":")) + "\n").encode()
    return refusal(case["expected_error"])


def reversed_keys(value):
    if isinstance(value, dict):
        return {key: reversed_keys(value[key]) for key in reversed(list(value))}
    if isinstance(value, list):
        return [reversed_keys(item) for item in value]
    return value


def reversed_arrays(value):
    if isinstance(value, dict):
        return {key: reversed_arrays(item) for key, item in value.items()}
    if isinstance(value, list):
        return [reversed_arrays(item) for item in reversed(value)]
    return value


def in_process(directory, policy_document, evidence_document):
    paths = []
    for name, document in (("p.json", policy_document), ("e.json", evidence_document)):
        path = os.path.join(directory, name)
        with open(path, "wb") as handle:
            handle.write(document if isinstance(document, bytes) else json.dumps(document, indent=3).encode())
        paths.append(path)
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code, output = run(["--policy", paths[0], "--events", paths[1]])
    return code, output


class AcceptanceOracle(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.oracle = load_oracle()

    def test_case_totals(self):
        self.assertEqual(len(self.oracle["valid_cases"]), 40)
        self.assertEqual(len(self.oracle["refusal_cases"]), 27)
        ids = [case["id"] for case in self.oracle["valid_cases"] + self.oracle["refusal_cases"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_case_through_the_command(self):
        for case in self.oracle["valid_cases"] + self.oracle["refusal_cases"]:
            with self.subTest(case=case["id"]):
                code, out, err = audit(materialize(case, "policy"), materialize(case, "evidence"))
                self.assertEqual(code, case["expected_exit"])
                self.assertEqual(out, expected_bytes(case))
                self.assertEqual(err, b"")

    def test_marked_cases_are_order_and_layout_invariant(self):
        import tempfile
        marked = [case for case in self.oracle["valid_cases"] if case["permute_arrays"]]
        self.assertEqual(len(marked), 7)
        for case in marked:
            policy_document = materialize(case, "policy")
            evidence_document = materialize(case, "evidence")
            variants = [(policy_document, evidence_document),
                        (reversed_arrays(policy_document), reversed_arrays(evidence_document)),
                        (reversed_keys(policy_document), reversed_keys(evidence_document))]
            events = evidence_document["events"]
            if len(events) <= 4:
                seen = set()
                for order in itertools.permutations(events):
                    marker = json.dumps(order, sort_keys=True)
                    if marker not in seen:
                        seen.add(marker)
                        variants.append((policy_document, dict(evidence_document, events=list(order))))
            with tempfile.TemporaryDirectory() as directory:
                for policy_variant, evidence_variant in variants:
                    with self.subTest(case=case["id"]):
                        code, output = in_process(directory, policy_variant, evidence_variant)
                        self.assertEqual(code, case["expected_exit"])
                        self.assertEqual(output, expected_bytes(case))


if __name__ == "__main__":
    unittest.main()
