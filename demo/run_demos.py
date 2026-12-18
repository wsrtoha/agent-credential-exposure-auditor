"""Runs every demonstration scenario and records what happened.

Each scenario is evaluated by the real command, as a separate process, and
its exit code and status are compared with demo/expected.json. The results go
to an output directory chosen by the caller, never into the repository. Both
output files, results.json and summary.md, are byte-identical on every run,
because nothing in them depends on the clock, the machine or the order the
scenarios were read in.

Two entries are LIMITATION rather than PASS. They are not checks. They state
what this laboratory does not do, so that a reader does not take a clean
result for more than it is.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

LIMITATIONS = [
    ("no-secret-discovery",
     "The auditor reads symbolic labels that someone else recorded. It never sees, "
     "searches for or tests a credential value, so CLEAR says nothing about real secrets."),
    ("no-live-system",
     "Ticks are fictional integers and completeness is the caller's assertion. Nothing "
     "is observed, enforced, revoked or repaired."),
]


def run_scenario(entry):
    folder = os.path.join(HERE, "scenarios", entry["scenario"])
    finished = subprocess.run(
        [sys.executable, "-B", "-m", "credential_lab",
         "--policy", os.path.join(folder, "policy.json"),
         "--events", os.path.join(folder, "events.json")],
        capture_output=True, text=True, cwd=ROOT,
    )
    report = json.loads(finished.stdout)
    passed = (finished.returncode == entry["expect_exit"] and report["status"] == entry["expect_status"]
              and finished.stderr == "")
    return {
        "scenario": entry["scenario"],
        "title": entry["title"],
        "result": "PASS" if passed else "FAIL",
        "exit_code": finished.returncode,
        "expected_exit_code": entry["expect_exit"],
        "status": report["status"],
        "expected_status": entry["expect_status"],
        "finding_codes": sorted({finding["code"] for finding in report["findings"]}),
        "counts": report["counts"],
    }


def main(argv):
    if len(argv) != 1:
        sys.stderr.write("usage: python3 demo/run_demos.py OUTDIR\n")
        return 1
    outdir = argv[0]
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(HERE, "expected.json"), encoding="utf-8") as handle:
        expected = json.load(handle)

    results = [run_scenario(entry) for entry in sorted(expected["scenarios"], key=lambda e: e["scenario"])]
    for key, statement in LIMITATIONS:
        results.append({"scenario": key, "title": statement, "result": "LIMITATION"})

    counts = {label: sum(1 for item in results if item["result"] == label)
              for label in ("PASS", "FAIL", "LIMITATION")}
    with open(os.path.join(outdir, "results.json"), "w", encoding="utf-8", newline="") as handle:
        handle.write(json.dumps({"counts": counts, "results": results},
                                indent=2, sort_keys=True, ensure_ascii=False) + "\n")

    lines = ["# Demonstration results", "",
             f"{counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['LIMITATION']} LIMITATION.", "",
             "| scenario | result | exit | status | findings |", "| --- | --- | --- | --- | --- |"]
    for item in results:
        if item["result"] == "LIMITATION":
            lines.append(f"| {item['scenario']} | LIMITATION | - | - | {item['title']} |")
            continue
        shown = ", ".join(item["finding_codes"]) or "none"
        lines.append(f"| {item['scenario']} | {item['result']} | {item['exit_code']} | {item['status']} | {shown} |")
    with open(os.path.join(outdir, "summary.md"), "w", encoding="utf-8", newline="") as handle:
        handle.write("\n".join(lines) + "\n")

    sys.stdout.write(f"{counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['LIMITATION']} LIMITATION\n")
    return 0 if counts["FAIL"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
