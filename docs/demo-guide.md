# Demonstration guide

A five-minute look at what the lab does, using only the committed files.

1. Run the demonstrations into a scratch folder:

   ```
   python3 -I demo/run_demos.py /tmp/credential-demo
   ```

   The last line reads `8 PASS, 0 FAIL, 2 LIMITATION`. The full table is in `/tmp/credential-demo/summary.md` and matches the committed [`demo/results/summary.md`](../demo/results/summary.md).

2. Run one scenario by hand and look at the report:

   ```
   python3 -B -m credential_lab --policy demo/scenarios/revoked-grant/policy.json \
       --events demo/scenarios/revoked-grant/events.json; echo "exit $?"
   ```

   It prints `VIOLATIONS` with one `NO_ACTIVE_GRANT` finding and exit 1. In the policy, the grant runs from tick 10 to 100 but was revoked at tick 90, and the event happened at tick 90.

3. Compare `stale-evidence` with `clean-vault-and-runtime`. Both hold only allowed events, but one was observed too long before `as_of`, so the result is `INCONCLUSIVE` with exit 3 rather than `CLEAR`.

4. Break an input on purpose, for example by adding a key to an event, and run it again. The only output is `{"error":"INPUT_SCHEMA"}` with exit 2. The added key is not echoed.

What the demonstrations do not show is listed as the two LIMITATION rows: the lab never handles credential values, and it observes no live system.
