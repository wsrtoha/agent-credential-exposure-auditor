# Known limitations

- The lab reads symbolic records that someone else made. It never sees a credential value, so CLEAR means only that the supplied records raised no finding under the supplied policy.
- Ticks are fictional integers. There is no clock, no time zone and no skew handling.
- `complete` is the caller's assertion. The lab cannot check it. Evidence that leaves out an event produces a wrong answer, not a finding, unless the evidence admits it is incomplete.
- Two zones are fixed in code: `vault` for material markers, `vault` and `runtime` for references. They are not configurable.
- A finding is reported and nothing else happens. Nothing is revoked, rotated, alerted or repaired, and no input is changed.
- Process isolation is not provided. Run the command in whatever sandbox the environment needs.
- The two input files are read one after the other. A process that changes the evidence file between the two reads is not detected.
- The supported command is `python3 -B -m credential_lab`. Without `-B`, the interpreter writes bytecode cache files next to the package. That is Python's behavior, not the auditor's, but it is a write all the same.
- Linux and POSIX only. Path handling relies on `O_NOFOLLOW`, `O_NONBLOCK`, `O_DIRECTORY` and descriptor-relative calls.
- When run as root, a file without read permission is still readable, so the unreadable-file test is skipped in that environment and runs only as an unprivileged user.
- If stdout cannot be written, the process ends with exit 2 and no output, because there is nowhere left to report the problem.
