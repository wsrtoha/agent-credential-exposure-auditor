"""Policy and evidence schemas, the boundary table, authorization and reconciliation.

Each rule is checked at its equality boundary and in combination with the
others, because the defects that matter come from two causes meeting: a stale
record that is also outside its boundary, a conflicting ID whose variants carry
different violations, an unknown agent that must not also be reported as
lacking a grant.
"""

import itertools
import json
import unittest

from support import audit, clone, event, evidence, finding_pairs, grant, policy, refusal, report


def _schema(policy_document=None, evidence_document=None):
    return audit(policy() if policy_document is None else policy_document,
                 evidence() if evidence_document is None else evidence_document)[1]


class PolicySchema(unittest.TestCase):
    """T05: registered identities, grant intervals and list bounds."""

    def test_list_bounds(self):
        agents = ["agent-%03d" % n for n in range(33)]
        credentials = ["cred-%03d" % n for n in range(33)]
        self.assertEqual(report(policy(agents=agents[:32], grants=[]), evidence())[0], 1)
        self.assertEqual(_schema(policy(agents=agents)), refusal("INPUT_LIMIT"))
        self.assertEqual(_schema(policy(credentials=credentials)), refusal("INPUT_LIMIT"))
        self.assertEqual(_schema(policy(credentials=[], grants=[])), refusal("INPUT_LIMIT"))
        self.assertEqual(report(policy(credentials=credentials[:32], grants=[]), evidence())[0], 1)
        grants = [grant(id="grant-%03d" % n) for n in range(129)]
        self.assertEqual(report(policy(grants=grants[:128]), evidence())[0], 0)
        self.assertEqual(_schema(policy(grants=grants)), refusal("INPUT_LIMIT"))

    def test_identity_and_reference_faults(self):
        faults = [
            policy(grants=[grant(credential="cred-009")]),
            policy(grants=[grant(agent="agent-009")]),
            policy(credentials=["cred-001", "cred-001"]),
            policy(agents=["agent-001", "agent-001"]),
            policy(grants=[grant(), grant()]),
            policy(grants=[grant(agent="cred-001")]),
            policy(agents=["agent-01"]),
            policy(agents=["agent-0001"]),
            policy(agents=["Agent-001"]),
            policy(agents=[1]),
            policy(grants=[dict(grant(), extra=1)]),
            policy(grants=[{key: value for key, value in grant().items() if key != "revoked_at"}]),
        ]
        for document in faults:
            with self.subTest(document=json.dumps(document)[:120]):
                self.assertEqual(_schema(document), refusal("INPUT_SCHEMA"))

    def test_tick_and_interval_bounds(self):
        faults = [
            policy(grants=[grant(not_before=100, expires_at=100)]),
            policy(grants=[grant(revoked_at=9)]),
            policy(grants=[grant(expires_at=1000001)]),
            policy(max_age=-1), policy(max_age=1000001), policy(as_of=True), policy(max_age="10"),
            policy(as_of=1e2), policy(schema_version=2), policy(schema_version=True),
        ]
        for document in faults:
            with self.subTest(document=json.dumps(document)[:120]):
                self.assertEqual(_schema(document), refusal("INPUT_SCHEMA"))
        accepted = [
            policy(grants=[grant(revoked_at=10)]),
            policy(grants=[grant(revoked_at=500)]),
            policy(grants=[grant(revoked_at=1000000)]),
            policy(grants=[grant(not_before=0, expires_at=1000000)]),
            policy(max_age=1000000),
        ]
        for document in accepted:
            with self.subTest(document=json.dumps(document)[:120]):
                self.assertEqual(audit(document, evidence())[2], b"")
                self.assertNotIn(b"error", audit(document, evidence())[1])

    def test_revocation_at_start_after_expiry_and_after_as_of(self):
        cases = [(grant(revoked_at=10), 1), (grant(revoked_at=200), 0), (grant(revoked_at=91), 0),
                 (grant(revoked_at=90), 1)]
        for item, expected in cases:
            with self.subTest(revoked_at=item["revoked_at"]):
                self.assertEqual(report(policy(grants=[item]), evidence())[0], expected)


class EvidenceSchema(unittest.TestCase):
    """T06: closed values, tick order and the age boundary."""

    def test_closed_values_and_keys(self):
        faults = [
            evidence([event(channel="disk")]), evidence([event(kind="value")]), evidence([event(channel="Vault")]),
            evidence([event(id="evt-1")]), evidence([event(id="grant-001")]), evidence([event(credential="agent-001")]),
            evidence([dict(event(), extra=None)]), evidence([{k: v for k, v in event().items() if k != "channel"}]),
            evidence(complete=1), evidence(complete=None), dict(evidence(), extra=[]),
            {"schema_version": 1, "complete": True}, evidence([event(event_at=-1)]), evidence([event(event_at=90.0)]),
            evidence([event(observed_at=None)]), evidence([event(event_at=96)]), evidence([event(observed_at=101)]),
            evidence(events={}), evidence([[]]), [],
        ]
        for document in faults:
            with self.subTest(document=json.dumps(document)[:120]):
                self.assertEqual(_schema(evidence_document=document), refusal("INPUT_SCHEMA"))
        self.assertEqual(_schema(evidence_document=evidence([event()] * 257)), refusal("INPUT_LIMIT"))

    def test_tick_order_equalities_are_accepted(self):
        for item in (event(event_at=95, observed_at=95), event(event_at=95, observed_at=100)):
            self.assertEqual(report(policy(), evidence([item]))[0], 0)

    def test_age_boundary(self):
        self.assertEqual(report(policy(max_age=5), evidence([event(observed_at=95)]))[0], 0)
        code, parsed = report(policy(max_age=4), evidence([event(observed_at=95)]))
        self.assertEqual((code, finding_pairs(parsed)), (3, [("evt-001", "STALE_EVIDENCE")]))
        self.assertEqual(report(policy(max_age=0), evidence([event(event_at=95, observed_at=100)]))[0], 0)


class Boundaries(unittest.TestCase):
    """T07: the full channel and kind table, never suppressed by other findings."""

    TABLE = {
        ("vault", "reference"): None, ("vault", "material_marker"): None,
        ("runtime", "reference"): None, ("runtime", "material_marker"): "MATERIAL_OUTSIDE_BOUNDARY",
        ("log", "reference"): "REFERENCE_OUTSIDE_BOUNDARY", ("log", "material_marker"): "MATERIAL_OUTSIDE_BOUNDARY",
        ("message", "reference"): "REFERENCE_OUTSIDE_BOUNDARY",
        ("message", "material_marker"): "MATERIAL_OUTSIDE_BOUNDARY",
        ("artifact", "reference"): "REFERENCE_OUTSIDE_BOUNDARY",
        ("artifact", "material_marker"): "MATERIAL_OUTSIDE_BOUNDARY",
    }

    def test_table_for_registered_and_unregistered_pairs_and_stale_records(self):
        for (channel, kind), code in self.TABLE.items():
            for extra in ({}, {"agent": "agent-009"}, {"credential": "cred-009"}, {"event_at": 70, "observed_at": 80},
                          {"agent": "agent-002"}):
                with self.subTest(channel=channel, kind=kind, extra=extra):
                    _code, parsed = report(policy(), evidence([event(channel=channel, kind=kind, **extra)]))
                    codes = {pair[1] for pair in finding_pairs(parsed)}
                    boundary = codes & {"MATERIAL_OUTSIDE_BOUNDARY", "REFERENCE_OUTSIDE_BOUNDARY"}
                    self.assertEqual(boundary, set() if code is None else {code})


class Authorization(unittest.TestCase):
    """T08: grants are judged at event_at, for the registered pair only."""

    def test_event_time_not_observation_time(self):
        late = policy(grants=[grant(expires_at=92)])
        self.assertEqual(report(late, evidence([event(event_at=91, observed_at=95)]))[0], 0)
        self.assertEqual(report(late, evidence([event(event_at=92, observed_at=95)]))[0], 1)

    def test_overlapping_and_inactive_grants(self):
        grants = [grant(id="grant-001", not_before=10, expires_at=50),
                  grant(id="grant-002", not_before=40, expires_at=95, revoked_at=60),
                  grant(id="grant-003", not_before=85, expires_at=200)]
        for tick, expected in ((49, 0), (55, 0), (60, 1), (84, 1), (85, 0), (90, 0)):
            with self.subTest(tick=tick):
                self.assertEqual(report(policy(as_of=100, max_age=100, grants=grants),
                                        evidence([event(event_at=tick, observed_at=95)]))[0], expected)
        swapped = [grant(agent="agent-002"), grant(id="grant-002", credential="cred-002")]
        self.assertEqual(finding_pairs(report(policy(grants=swapped), evidence())[1]),
                         [("evt-001", "NO_ACTIVE_GRANT")])

    def test_unknown_identities_never_add_a_missing_grant(self):
        for agent, credential, expected in (("agent-009", "cred-001", ["UNKNOWN_AGENT"]),
                                            ("agent-001", "cred-009", ["UNKNOWN_CREDENTIAL"]),
                                            ("agent-009", "cred-009", ["UNKNOWN_AGENT", "UNKNOWN_CREDENTIAL"])):
            with self.subTest(agent=agent, credential=credential):
                parsed = report(policy(grants=[]), evidence([event(agent=agent, credential=credential)]))[1]
                self.assertEqual([pair[1] for pair in finding_pairs(parsed)], expected)


class Reconciliation(unittest.TestCase):
    """T09: duplicates, conflicts and their combination with every other cause."""

    def test_duplicates_of_a_conflicting_variant_are_counted(self):
        first, second = event(), event(channel="vault")
        parsed = report(policy(), evidence([first, second, first, second, second]))[1]
        self.assertEqual(parsed["counts"]["raw_records"], 5)
        self.assertEqual(parsed["counts"]["unique_variants"], 2)
        self.assertEqual(parsed["counts"]["duplicate_records"], 3)
        self.assertEqual(finding_pairs(parsed), [("evt-001", "CONFLICTING_EVENT")])

    def test_pairwise_causes_on_conflicting_variants(self):
        causes = {
            "boundary": {"channel": "log"},
            "unknown_agent": {"agent": "agent-009"},
            "unknown_credential": {"credential": "cred-009"},
            "no_grant": {"agent": "agent-002"},
            "stale": {"event_at": 70, "observed_at": 80},
        }
        expected = {"boundary": "REFERENCE_OUTSIDE_BOUNDARY", "unknown_agent": "UNKNOWN_AGENT",
                    "unknown_credential": "UNKNOWN_CREDENTIAL", "no_grant": "NO_ACTIVE_GRANT",
                    "stale": "STALE_EVIDENCE"}
        for left, right in itertools.combinations(causes, 2):
            records = [event(**causes[left]), event(**causes[right])]
            with self.subTest(left=left, right=right):
                for order in (records, records[::-1]):
                    code, parsed = report(policy(), evidence(order))
                    want = sorted({expected[left], expected[right], "CONFLICTING_EVENT"})
                    self.assertEqual([pair[1] for pair in finding_pairs(parsed)], want)
                    self.assertEqual(code, 1 if set(want) - {"STALE_EVIDENCE", "CONFLICTING_EVENT"} else 3)
            combined = event(**causes[left], **causes[right]) if not set(causes[left]) & set(causes[right]) else None
            if combined is not None:
                parsed = report(policy(), evidence([combined]))[1]
                want = {expected[left], expected[right]}
                if "no_grant" in (left, right) and {"unknown_agent", "unknown_credential"} & {left, right}:
                    want.discard("NO_ACTIVE_GRANT")
                self.assertEqual({pair[1] for pair in finding_pairs(parsed)}, want)

    def test_completeness_and_empty_evidence(self):
        for complete, records, want in ((True, [], [(None, "NO_EVENTS")]),
                                        (False, [], [(None, "INCOMPLETE_EVIDENCE"), (None, "NO_EVENTS")]),
                                        (False, [event()], [(None, "INCOMPLETE_EVIDENCE")]),
                                        (False, [event(channel="log")],
                                         [(None, "INCOMPLETE_EVIDENCE"), ("evt-001", "REFERENCE_OUTSIDE_BOUNDARY")])):
            with self.subTest(complete=complete, records=len(records)):
                code, parsed = report(policy(), evidence(records, complete=complete))
                self.assertEqual(finding_pairs(parsed), want)
                self.assertEqual(code, 1 if len(want) == 2 and want[1][0] else 3)
                self.assertNotEqual(parsed["status"], "CLEAR")

    def test_typed_identity_is_per_event_id_only(self):
        records = [event(id="evt-001"), event(id="evt-002", channel="log"), event(id="evt-002", channel="log")]
        parsed = report(policy(), evidence(records))[1]
        self.assertEqual(parsed["counts"]["unique_event_ids"], 2)
        self.assertEqual(parsed["counts"]["duplicate_records"], 1)
        self.assertEqual(finding_pairs(parsed), [("evt-002", "REFERENCE_OUTSIDE_BOUNDARY")])

    def test_each_conflict_is_reported_once(self):
        base = [event(), event(event_at=91), event(event_at=92), event(id="evt-002"), event(id="evt-002", kind="material_marker")]
        parsed = report(policy(), evidence(clone(base)))[1]
        self.assertEqual(finding_pairs(parsed), [("evt-001", "CONFLICTING_EVENT"), ("evt-002", "CONFLICTING_EVENT"),
                                                 ("evt-002", "MATERIAL_OUTSIDE_BOUNDARY")])


if __name__ == "__main__":
    unittest.main()
