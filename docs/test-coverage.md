# Test coverage

The suite has 55 test methods in seven files.

- `tests/test_oracle.py` runs the acceptance oracle: 40 full reports and 27 refusals, prepared before implementation by a second AI provider. Each case goes through the real command and is compared byte for byte, with exit code and an empty stderr. The seven cases marked for it are also run with every array reversed, every distinct order of up to four events, and reordered keys with extra whitespace. The harness checks the oracle file against its recorded digest first, so a quiet edit to any expectation fails the suite.
- `tests/test_contract.py` covers what a fixture cannot: argument handling, real file types, symbolic links as the last or an earlier path component, and exact size and nesting bounds. An audit hook shows that a run opens no socket, starts no process and writes nothing, on success and on refusal. The file also kills runs part way and checks that the inputs are unchanged.
- `tests/test_rules.py` checks each rule at its equality boundary and in combination. It runs every pair of causes on conflicting variants, the full channel and kind table for registered, unregistered and stale records, overlapping and revoked grants, and duplicates of a conflicting variant.
- `tests/test_report.py` checks the exact report shape, sort order, status precedence, that no input value leaks into the output, the worst-case report size, and identical bytes under reordered arrays, keys, whitespace and working directory.
- `tests/test_docs.py` checks that the published text agrees with the code and the results. It covers the diagram, the demonstration excerpt and totals, the counts in this file, every code in the contract and the README, the requirements matrix and the version. It also confirms there is no web address outside the license.
- `tests/test_regressions.py` runs the cases written from the first review by a second AI provider: 23 cases in `tests/oracle/regressions-v0.1.1.json`, checked against their recorded digest first. They cover `.` and `..` path components after a regular file and inside real directories, and integer tokens of up to 5000 digits in integer fields of both input files. The no-write check reads the supported command from the README and runs it in a fresh writable copy of the package, comparing every file before and after, on success and on refusal.
- `tests/test_demos.py` regenerates the demonstration results and compares them byte for byte with the committed copies.

## Author results on v0.1.1

These are the author's own runs on the tree extracted from the candidate archive. They are not the second AI provider's review.

| Run | Methods | Passed | Skipped | ResourceWarning |
| --- | --- | --- | --- | --- |
| CPython 3.11, root | 55 | 54 | 1 | 0 |
| CPython 3.12, root | 55 | 54 | 1 | 0 |
| CPython 3.13, root | 55 | 54 | 1 | 0 |
| CPython 3.13, unprivileged, no network | 55 | 55 | 0 | 0 |

The one skip as root is `test_unreadable_file_is_refused`, because root can read a file without read permission. It runs in the unprivileged environment.
