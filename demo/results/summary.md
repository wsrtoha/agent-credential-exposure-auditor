# Demonstration results

8 PASS, 0 FAIL, 2 LIMITATION.

| scenario | result | exit | status | findings |
| --- | --- | --- | --- | --- |
| clean-vault-and-runtime | PASS | 0 | CLEAR | none |
| conflicting-records | PASS | 3 | INCONCLUSIVE | CONFLICTING_EVENT |
| incomplete-and-empty | PASS | 3 | INCONCLUSIVE | INCOMPLETE_EVIDENCE, NO_EVENTS |
| material-marker-in-log | PASS | 1 | VIOLATIONS | MATERIAL_OUTSIDE_BOUNDARY |
| reference-in-message | PASS | 1 | VIOLATIONS | REFERENCE_OUTSIDE_BOUNDARY |
| revoked-grant | PASS | 1 | VIOLATIONS | NO_ACTIVE_GRANT |
| stale-evidence | PASS | 3 | INCONCLUSIVE | STALE_EVIDENCE |
| unknown-identities | PASS | 1 | VIOLATIONS | UNKNOWN_AGENT, UNKNOWN_CREDENTIAL |
| no-secret-discovery | LIMITATION | - | - | The auditor reads symbolic labels that someone else recorded. It never sees, searches for or tests a credential value, so CLEAR says nothing about real secrets. |
| no-live-system | LIMITATION | - | - | Ticks are fictional integers and completeness is the caller's assertion. Nothing is observed, enforced, revoked or repaired. |
