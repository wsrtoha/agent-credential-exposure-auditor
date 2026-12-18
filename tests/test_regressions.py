"""Regression cases for the three findings of the first review by a second AI provider.

The cases were written from that review before any fix and are checked against
their recorded digest before any case runs. Path cases run in one fixed layout
in a scratch directory. Integer cases put an unquoted token into one field of
otherwise valid inputs. The no-write check runs the documented command in a
fresh writable copy of the package and compares every file before and after.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from support import REPO_ROOT, event, evidence, grant, policy, refusal, write

CASES = os.path.join(REPO_ROOT, "tests", "oracle", "regressions-v0.1.1.json")
CASES_SHA256 = "9a28972515ab71508b382942d83366bfe2b9c04fd23c2b119a88d50ce91a162d"
MARKER = "__TOKEN__"


def load_cases():
    with open(CASES, "rb") as handle:
        raw = handle.read()
    if hashlib.sha256(raw).hexdigest() != CASES_SHA256:
        raise AssertionError("regression case digest changed")
    return json.loads(raw)["cases"]


def run_command(args, cwd, root=REPO_ROOT):
    finished = subprocess.run([sys.executable, "-B", "-m", "credential_lab", *args], capture_output=True, cwd=cwd,
                              env={"PYTHONPATH": root, "PATH": os.environ.get("PATH", "")}, timeout=30)
    return finished.returncode, finished.stdout, finished.stderr


def integer_inputs(case):
    documents = {"policy": policy(), "evidence": evidence()}
    if case["target"] == "policy":
        documents["policy"][case["field"]] = MARKER
    elif case["target"] == "grant":
        documents["policy"]["grants"] = [grant(**{case["field"]: MARKER})]
    elif case["target"] == "evidence":
        documents["evidence"][case["field"]] = MARKER
    else:
        documents["evidence"]["events"] = [event(**{case["field"]: MARKER})]
    return tuple(json.dumps(documents[key]).replace(json.dumps(MARKER), case["token"]) for key in ("policy", "evidence"))


def _tree(root):
    found = {}
    for folder, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(folder, name)
            with open(path, "rb") as handle:
                found[os.path.relpath(path, root)] = hashlib.sha256(handle.read()).hexdigest()
    return found


class Regressions(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases()

    def test_case_file(self):
        self.assertEqual(len(self.cases), 23)
        self.assertEqual(len({case["id"] for case in self.cases}), 23)

    def _check(self, case, result):
        code, out, err = result
        self.assertEqual(err, b"")
        if "expected_error" in case:
            self.assertEqual((code, out), (2, refusal(case["expected_error"])))
        else:
            self.assertEqual(code, case["expected_exit"])
            self.assertEqual(set(json.loads(out)), {"schema_version", "status", "counts", "findings"})

    def test_path_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "policy.json", policy())
            write(directory, "events.json", evidence())
            os.mkdir(os.path.join(directory, "real"))
            write(os.path.join(directory, "real"), "policy.json", policy())
            for case in (item for item in self.cases if item["kind"] == "path"):
                with self.subTest(case=case["id"]):
                    self._check(case, run_command(["--policy", case["policy_path"], "--events", case["events_path"]],
                                                  cwd=directory))

    def test_integer_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in (item for item in self.cases if item["kind"] == "integer"):
                policy_text, evidence_text = integer_inputs(case)
                p = write(directory, "policy.json", policy_text)
                e = write(directory, "events.json", evidence_text)
                with self.subTest(case=case["id"]):
                    self._check(case, run_command(["--policy", p, "--events", e], cwd=directory))

    def test_documented_command_writes_nothing(self):
        with open(os.path.join(REPO_ROOT, "README.md"), encoding="utf-8") as handle:
            usage = handle.read().split("## Usage", 1)[1].split("```\n", 2)[1].splitlines()[0].split()
        self.assertEqual(usage[0], "python3")
        interpreter_flags = usage[1:usage.index("-m")]
        with tempfile.TemporaryDirectory() as directory:
            copy = os.path.join(directory, "checkout")
            shutil.copytree(os.path.join(REPO_ROOT, "credential_lab"), os.path.join(copy, "credential_lab"),
                            ignore=shutil.ignore_patterns("__pycache__"))
            p = write(copy, "policy.json", policy())
            e = write(copy, "events.json", evidence())
            bad = write(copy, "bad.json", b"{")
            if os.geteuid() == 0:
                os.chmod(copy, 0o777)
            before = _tree(copy)
            for args, expected in ((["--policy", "policy.json", "--events", "events.json"], 0),
                                   (["--policy", "bad.json", "--events", "events.json"], 2),
                                   (["--policy", "policy.json", "--events", "bad.json"], 2)):
                with self.subTest(args=args):
                    finished = subprocess.run([sys.executable, *interpreter_flags, "-m", "credential_lab", *args],
                                              capture_output=True, cwd=copy, timeout=30,
                                              env={"PATH": os.environ.get("PATH", "")})
                    code, err = finished.returncode, finished.stderr
                    self.assertEqual((code, err), (expected, b""))
                    self.assertEqual(_tree(copy), before)
            self.assertEqual(sorted(os.listdir(os.path.join(copy, "credential_lab"))),
                             sorted(name for name in os.listdir(os.path.join(REPO_ROOT, "credential_lab"))
                                    if name != "__pycache__"))
            self.assertTrue(os.path.exists(bad) and os.path.exists(p) and os.path.exists(e))


if __name__ == "__main__":
    unittest.main()
