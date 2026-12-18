"""The report itself: shape, sorting, status precedence, bounds and invariance.

T10 checks the whole canonical report and what it must never contain. T11
checks that the same inputs give the same bytes however their arrays, keys and
whitespace are arranged and wherever the command is started from.
"""

import json
import os
import random
import tempfile
import unittest

from support import REPO_ROOT, audit, event, evidence, grant, policy, run_args, write

REPORT_KEYS = {"schema_version", "status", "counts", "findings"}
COUNT_KEYS = {"raw_records", "unique_event_ids", "unique_variants", "duplicate_records", "findings",
              "violations", "uncertainties"}


class ReportShape(unittest.TestCase):
    """T10: exact keys, canonical bytes, sort order and status precedence."""

    def test_canonical_encoding_and_exact_keys(self):
        code, out, err = audit(policy(), evidence([event(channel="log"), event(id="evt-002", observed_at=80,
                                                                              event_at=70)], complete=False))
        self.assertEqual(err, b"")
        parsed = json.loads(out)
        self.assertEqual(set(parsed), REPORT_KEYS)
        self.assertEqual(set(parsed["counts"]), COUNT_KEYS)
        self.assertTrue(all(set(item) == {"event_id", "code"} for item in parsed["findings"]))
        self.assertEqual(out, (json.dumps(parsed, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii"))
        self.assertTrue(out.endswith(b"\n") and out.count(b"\n") == 1)
        self.assertEqual(code, 1)
        self.assertEqual([(item["event_id"], item["code"]) for item in parsed["findings"]],
                         [(None, "INCOMPLETE_EVIDENCE"), ("evt-001", "REFERENCE_OUTSIDE_BOUNDARY"),
                          ("evt-002", "STALE_EVIDENCE")])
        counts = parsed["counts"]
        self.assertEqual(counts["violations"] + counts["uncertainties"], counts["findings"])
        self.assertEqual(counts["findings"], len(parsed["findings"]))

    def test_nothing_from_the_inputs_leaks_into_the_report(self):
        records = [event(agent="agent-417", credential="cred-583", channel="artifact", event_at=33, observed_at=44)]
        with tempfile.TemporaryDirectory() as directory:
            p = write(directory, "policy-sentinel-name.json", policy(as_of=77, max_age=66))
            e = write(directory, "events-sentinel-name.json", evidence(records))
            _code, out, _err = run_args(["--policy", p, "--events", e])
        for forbidden in (b"agent-", b"cred-", b"grant-", b"sentinel", directory.encode(), b"77", b"66", b"33",
                          b"44", b"artifact", b"reference", b"runtime", b"vault"):
            self.assertNotIn(forbidden, out)

    def test_status_precedence(self):
        self.assertEqual(audit(policy(), evidence())[0], 0)
        self.assertEqual(audit(policy(), evidence(complete=False))[0], 3)
        self.assertEqual(audit(policy(), evidence([event(channel="log")], complete=False))[0], 1)
        self.assertEqual(audit(policy(), evidence([event(channel="log", event_at=70, observed_at=80)]))[0], 1)

    def test_output_bound_under_the_largest_finding_load(self):
        records = []
        for number in range(64):
            identifier = "evt-%03d" % number
            records += [event(id=identifier, channel="message", kind="reference", agent="agent-900"),
                        event(id=identifier, channel="artifact", kind="material_marker", credential="cred-900"),
                        event(id=identifier, agent="agent-002"),
                        event(id=identifier, event_at=60, observed_at=70)]
        code, out, err = audit(policy(), evidence(records, complete=False))
        parsed = json.loads(out)
        self.assertEqual((code, err), (1, b""))
        self.assertEqual(parsed["counts"]["raw_records"], 256)
        self.assertEqual(parsed["counts"]["findings"], 64 * 7 + 1)
        self.assertLess(len(out), 262144)

    def test_worst_case_report_size(self):
        records = [event(id="evt-%03d" % n, agent="agent-900", credential="cred-900", channel="log",
                         kind="material_marker", event_at=10, observed_at=20) for n in range(256)]
        code, out, _err = audit(policy(), evidence(records, complete=False))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["counts"]["findings"], 1025)
        self.assertEqual(len(out), 51964)


class Invariance(unittest.TestCase):
    """T11: array order, key order, whitespace and working directory change nothing."""

    def test_reordered_policy_and_events_give_identical_bytes(self):
        grants = [grant(id="grant-%03d" % n, not_before=n, expires_at=n + 50) for n in range(1, 9)]
        records = [event(id="evt-%03d" % n, event_at=40 + n, observed_at=95, channel=channel)
                   for n, channel in enumerate(["vault", "runtime", "log", "message", "artifact"] * 3)]
        base = audit(policy(grants=grants), evidence(records))
        shuffler = random.Random(7)
        for _round in range(5):
            shuffled_grants = grants[:]
            shuffler.shuffle(shuffled_grants)
            shuffled_records = records[:]
            shuffler.shuffle(shuffled_records)
            document = policy(grants=shuffled_grants, agents=["agent-002", "agent-001"],
                              credentials=["cred-002", "cred-001"])
            self.assertEqual(audit(document, evidence(shuffled_records)), base)

    def test_key_order_and_whitespace(self):
        reordered = json.dumps(dict(reversed(list(policy().items()))), indent=7).replace(":", " :\t")
        events_text = "\n\n" + json.dumps(evidence(), indent=1) + "\r\n  "
        self.assertEqual(audit(reordered, events_text), audit(policy(), evidence()))

    def test_working_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            p = write(directory, "policy.json", policy())
            e = write(directory, "events.json", evidence([event(channel="log")]))
            here = run_args(["--policy", p, "--events", e])
            elsewhere = run_args(["--policy", p, "--events", e], cwd=directory)
            relative = run_args(["--policy", "policy.json", "--events", "events.json"], cwd=directory)
            root = run_args(["--policy", p, "--events", e], cwd="/")
        self.assertEqual(here, elsewhere)
        self.assertEqual(here, relative)
        self.assertEqual(here, root)
        self.assertEqual(here[0], 1)
        self.assertTrue(os.path.isdir(REPO_ROOT))


if __name__ == "__main__":
    unittest.main()
