# Review history

## v0.1.0, first candidate

The acceptance oracle was prepared before implementation and was not changed. All 67 cases passed on the first run of the implementation.

The author found four defects, all in the author's own tests and all fixed before any result was recorded:

- Two fixtures meant to show stale evidence set an observation tick before the event tick, so the command correctly refused them as schema faults and the tests could not check staleness. They now move both ticks.
- One expected value in the pairwise test dropped NO_ACTIVE_GRANT whenever the pair touched the agent field, including the boundary-plus-missing-grant pair, where the finding must stay. It now drops it only when an unknown identity is involved.
- The permutation test expected eight marked cases. The oracle marks seven, A018 and A030 to A032 and A034 to A036, and the count was corrected to match the file.
- One freshness fixture put the event at the tick the grant expired, so a grant finding hid the freshness result being tested. The event now falls inside the grant.

No product defect was found by the author. Review by a second AI provider had not happened yet.

## v0.1.1, after the first review

A second AI provider reviewed v0.1.0 and reported three contract defects. Each was reproduced on the unchanged v0.1.0 tree before any fix, and 23 regression cases were written and recorded with their digest before the code changed.

- R11-1. The documented command `python3 -m credential_lab` created seven bytecode cache files in a fresh writable checkout, so the claim that a run writes nothing was false. The author's own side-effect test had passed `-B` to the interpreter and so never saw it. The supported command is now `python3 -B -m credential_lab`, everywhere it appears, and every command line the tests and demonstrations start carries `-B`. The no-write test reads the command from the README and checks every file of a fresh copy before and after. The documents say plainly that without `-B` the interpreter, not the auditor, writes the cache.
- R11-2. A path such as `policy.json/.` was accepted, because the reader dropped every `.` component before choosing the file to open. The operating system refuses that path. Now `.` and `..` are walked like any other component, so a regular file followed by `.` or `..` is refused, while `real/./policy.json`, `./policy.json` and `real/../policy.json` still work.
- R11-3. An integer token longer than the interpreter's conversion limit, such as a 5000-digit `as_of`, was refused as `INPUT_JSON` instead of `INPUT_SCHEMA`. The parser now leaves any integer token longer than seven digits unconverted, as a value no schema field accepts. A well-formed out-of-range integer is a schema fault however long it is, and malformed syntax keeps its own code.

On v0.1.0, 12 of the 23 regression cases fail, R1101, R1102 and R1112 to R1121, and the no-write check fails. The other eleven pass on both versions and stay as controls. On v0.1.1 all pass. The acceptance oracle was not changed.
