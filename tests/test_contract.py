"""The command-line contract: arguments, file access, parsing bounds and side effects.

These are the checks a JSON fixture cannot express: real file types, symbolic
links at each path component, byte-exact size and nesting bounds, and proof
that the command neither writes, nor opens a network connection, nor starts
a process, even when it is killed in the middle of a run.
"""

import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from support import REPO_ROOT, audit, evidence, event, policy, refusal, run_args, write


def _paths(directory, policy_document=None, evidence_document=None):
    return (write(directory, "policy.json", policy() if policy_document is None else policy_document),
            write(directory, "events.json", evidence() if evidence_document is None else evidence_document))


class Arguments(unittest.TestCase):
    """T01: exact argument handling, help and refusal bytes."""

    def test_help_alone_exits_zero(self):
        code, out, err = run_args(["--help"])
        self.assertEqual((code, err), (0, b""))
        self.assertTrue(out.startswith(b"usage: python3 -B -m credential_lab --policy FILE --events FILE\n"))

    def test_malformed_argument_lists_refuse_without_echo(self):
        with tempfile.TemporaryDirectory() as directory:
            p, e = _paths(directory)
            cases = [
                [], ["--policy", p], ["--events", e], ["--policy", p, "--events"],
                ["--policy", p, "--events", e, "--policy", p], ["--policy", p, "--events", e, "extra"],
                ["--policy", p, "--events", e, "--unknown", "x"], ["--policy=" + p, "--events", e],
                ["--policy", "--events", e], ["--help", "--policy", p, "--events", e], ["--help", "--help"],
                ["-h"], [p, e],
            ]
            for args in cases:
                with self.subTest(args=args):
                    code, out, err = run_args(args)
                    self.assertEqual((code, out, err), (2, refusal("ARGUMENTS"), b""))

    def test_argument_order_does_not_matter(self):
        with tempfile.TemporaryDirectory() as directory:
            p, e = _paths(directory)
            first = run_args(["--policy", p, "--events", e])
            second = run_args(["--events", e, "--policy", p])
            self.assertEqual(first, second)
            self.assertEqual(first[0], 0)


class FileAccess(unittest.TestCase):
    """T02: only regular files reached without a symbolic link are read."""

    def _refused(self, policy_path, events_path):
        code, out, err = run_args(["--policy", policy_path, "--events", events_path], timeout=10)
        self.assertEqual((code, out, err), (2, refusal("INPUT_PATH"), b""))

    def test_missing_directory_device_and_trailing_slash(self):
        with tempfile.TemporaryDirectory() as directory:
            p, e = _paths(directory)
            for bad in (os.path.join(directory, "absent.json"), directory, os.devnull, p + "/", "",
                        os.path.join(p, "child.json")):
                with self.subTest(path=bad):
                    self._refused(bad, e)
                    self._refused(p, bad)

    def test_named_pipe_is_refused_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            p, e = _paths(directory)
            fifo = os.path.join(directory, "pipe.json")
            os.mkfifo(fifo)
            started = time.monotonic()
            self._refused(fifo, e)
            self._refused(p, fifo)
            self.assertLess(time.monotonic() - started, 10)

    def test_symbolic_link_as_leaf_or_parent_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            p, e = _paths(directory)
            leaf = os.path.join(directory, "leaf.json")
            os.symlink(p, leaf)
            real = os.path.join(directory, "real")
            os.mkdir(real)
            inner = write(real, "policy.json", policy())
            linked_dir = os.path.join(directory, "linked")
            os.symlink(real, linked_dir)
            self._refused(leaf, e)
            self._refused(os.path.join(linked_dir, "policy.json"), e)
            code, _out, _err = run_args(["--policy", inner, "--events", e])
            self.assertEqual(code, 0)

    def test_relative_path_through_parent_component(self):
        with tempfile.TemporaryDirectory() as directory:
            os.mkdir(os.path.join(directory, "a"))
            _paths(directory)
            code, _out, _err = run_args(["--policy", "a/../policy.json", "--events", "events.json"], cwd=directory)
            self.assertEqual(code, 0)

    @unittest.skipIf(os.geteuid() == 0, "root reads files regardless of permission bits")
    def test_unreadable_file_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            p, e = _paths(directory)
            os.chmod(p, 0)
            try:
                self._refused(p, e)
            finally:
                os.chmod(p, 0o600)


PROBE = r"""
import io, sys
from contextlib import redirect_stdout
events = []
def hook(name, args):
    if name in ("socket.connect", "socket.bind", "socket.__new__", "subprocess.Popen", "os.system",
                "os.exec", "os.posix_spawn", "os.fork", "os.remove", "os.rename", "os.unlink",
                "os.mkdir", "os.chmod", "os.truncate", "shutil.copyfile"):
        events.append(name)
    if name == "open" and len(args) > 1 and isinstance(args[1], str) and any(c in args[1] for c in "wax+"):
        events.append("open-write")
    if name == "open" and len(args) > 2 and isinstance(args[2], int) and args[2] & 0o3:
        events.append("open-write")
sys.addaudithook(hook)
from credential_lab.__main__ import run
with redirect_stdout(io.StringIO()):
    code, output = run(sys.argv[1:])
sys.stdout.write(repr((code, sorted(set(events)))))
"""


def _digest(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


class SideEffects(unittest.TestCase):
    """T03: no writes, network or processes; inputs unchanged even after a kill."""

    def _probe(self, args):
        finished = subprocess.run([sys.executable, "-B", "-c", PROBE, *args], capture_output=True, text=True,
                                  cwd=REPO_ROOT, timeout=30)
        self.assertEqual(finished.stderr, "")
        return eval(finished.stdout)  # noqa: S307 - our own repr of a tuple

    def test_success_and_refusal_have_no_side_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            p, e = _paths(directory)
            bad = write(directory, "bad.json", b"{")
            before = {path: _digest(path) for path in (p, e, bad)}
            listing = sorted(os.listdir(directory))
            for args, expected_code in ((["--policy", p, "--events", e], 0),
                                        (["--policy", bad, "--events", e], 2),
                                        (["--policy", p, "--events", bad], 2)):
                code, events = self._probe(args)
                self.assertEqual(code, expected_code)
                self.assertEqual(events, [])
            self.assertEqual(before, {path: _digest(path) for path in before})
            self.assertEqual(listing, sorted(os.listdir(directory)))

    def test_killed_run_leaves_inputs_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            events = [event(id="evt-%03d" % (n % 1000), event_at=n % 90, observed_at=95) for n in range(256)]
            p, e = _paths(directory, evidence_document=evidence(events))
            before = (_digest(p), _digest(e))
            for delay in (0.0, 0.02, 0.05):
                process = subprocess.Popen([sys.executable, "-B", "-m", "credential_lab", "--policy", p, "--events", e],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=REPO_ROOT)
                time.sleep(delay)
                process.send_signal(signal.SIGKILL)
                process.wait(timeout=10)
                self.assertEqual(before, (_digest(p), _digest(e)))
            self.assertEqual(sorted(os.listdir(directory)), ["events.json", "policy.json"])


class Parsing(unittest.TestCase):
    """T04: byte, encoding, JSON and nesting bounds."""

    def _policy_refusal(self, payload):
        return audit(payload, evidence())

    def test_size_bound_is_exact(self):
        body = json.dumps(policy()).encode()
        exact = body + b" " * (262144 - len(body))
        self.assertEqual(len(exact), 262144)
        self.assertEqual(self._policy_refusal(exact)[0], 0)
        self.assertEqual(self._policy_refusal(exact + b" ")[1], refusal("INPUT_SIZE"))
        events_body = json.dumps(evidence()).encode()
        self.assertEqual(audit(policy(), events_body + b" " * (262145 - len(events_body)))[1],
                         refusal("INPUT_SIZE"))

    def test_encoding_faults(self):
        for payload in (b"\xef\xbb\xbf" + json.dumps(policy()).encode(), b'{"a":"\xff"}', b'{"a":"\xc3"}',
                        b'{"a":"\xed\xa0\x80"}'):
            with self.subTest(payload=payload[:12]):
                self.assertEqual(self._policy_refusal(payload)[1], refusal("INPUT_ENCODING"))

    def test_json_faults(self):
        dup_root = json.dumps(policy())[:-1] + ', "max_age": 10}'
        dup_nested = json.dumps(policy()).replace('"revoked_at": null', '"revoked_at": null, "revoked_at": null')
        for payload in (dup_root, dup_nested, '{"as_of": Infinity}', '{"as_of": -Infinity}', '{"as_of": NaN}',
                        "{} []", "", "{", "[1,]", "{'a': 1}"):
            with self.subTest(payload=payload[:30]):
                self.assertEqual(self._policy_refusal(payload)[1], refusal("INPUT_JSON"))

    def test_nesting_bound(self):
        at_limit = '{"x":' + "[" * 7 + "0" + "]" * 7 + "}"
        over = '{"x":' + "[" * 8 + "0" + "]" * 8 + "}"
        self.assertEqual(self._policy_refusal(at_limit)[1], refusal("INPUT_SCHEMA"))
        self.assertEqual(self._policy_refusal(over)[1], refusal("INPUT_LIMIT"))
        self.assertEqual(self._policy_refusal("[" * 100000 + "]" * 100000)[1], refusal("INPUT_LIMIT"))
        quoted = '{"x":"[[[[[[[[[[[["}'
        self.assertEqual(self._policy_refusal(quoted)[1], refusal("INPUT_SCHEMA"))

    def test_control_characters_and_surrogates_are_schema_faults(self):
        for text in ('"agent-001\u0001"', '"agent-001\\u0007"', '"\\ud800"', '"agent-001\\n"', '"agent-٠٠١"'):
            payload = json.dumps(policy()).replace('"agent-002"', text)
            with self.subTest(text=text):
                self.assertEqual(self._policy_refusal(payload.encode("utf-8"))[1], refusal("INPUT_SCHEMA"))
        raw_key = json.dumps(policy())[:-1] + ', "x\u0001": 1}'
        self.assertEqual(self._policy_refusal(raw_key)[1], refusal("INPUT_SCHEMA"))

    def test_policy_is_validated_before_events(self):
        code, out, _err = audit(b"{", b"\xff")
        self.assertEqual((code, out), (2, refusal("INPUT_JSON")))
        code, out, _err = audit(policy(), b"\xff")
        self.assertEqual((code, out), (2, refusal("INPUT_ENCODING")))


if __name__ == "__main__":
    unittest.main()
