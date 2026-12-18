"""Public text must agree with the code, the oracle and the committed results.

A document can state the same fact in two places, and a correction to one copy
leaves the other stale. These checks read the published files and compare
every number and code they state with what the repository actually holds.
"""

import ast
import json
import os
import re
import sys
import unittest

from support import REPO_ROOT

if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


def _read(*parts):
    with open(os.path.join(REPO_ROOT, *parts), encoding="utf-8") as handle:
        return handle.read()


def _test_methods():
    names = []
    for name in sorted(os.listdir(os.path.join(REPO_ROOT, "tests"))):
        if name.startswith("test_") and name.endswith(".py"):
            for node in ast.walk(ast.parse(_read("tests", name))):
                if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                    names.append(node.name)
    return names


class Documents(unittest.TestCase):

    def test_readme_diagram_matches_its_source(self):
        block = _read("README.md").split("```mermaid\n", 1)[1].split("```", 1)[0]
        self.assertEqual(block, _read("architecture", "components.mmd"))

    def test_readme_excerpt_and_totals_match_the_committed_summary(self):
        readme = _read("README.md")
        summary = _read("demo", "results", "summary.md")
        excerpt = readme.split("Excerpt from the committed", 1)[1].split("\n\n", 2)[1]
        for row in excerpt.splitlines():
            if row.startswith("| ") and not row.startswith(("| ---", "| scenario")):
                self.assertIn(row, summary)
        totals = re.search(r"(\d+) PASS, (\d+) FAIL, (\d+) LIMITATION", summary).groups()
        self.assertIn(f"Full run: {totals[0]} PASS, {totals[1]} FAIL, {totals[2]} LIMITATION.", readme)
        self.assertIn(f"`{totals[0]} PASS, {totals[1]} FAIL, {totals[2]} LIMITATION`", _read("docs", "demo-guide.md"))
        scenarios = len(json.loads(_read("demo", "expected.json"))["scenarios"])
        self.assertIn(f"against {_words(scenarios)} synthetic scenarios", readme)

    def test_counts_stated_in_coverage_document(self):
        coverage = _read("docs", "test-coverage.md")
        total = len(_test_methods())
        self.assertIn(f"{total} test methods", coverage)
        rows = re.findall(r"^\| CPython [^|]+\| (\d+) \| (\d+) \| (\d+) \| (\d+) \|$", coverage, re.M)
        self.assertEqual(len(rows), 4)
        for methods, passed, skipped, warnings in rows:
            self.assertEqual((int(methods), int(passed) + int(skipped), int(warnings)), (total, total, 0))
        oracle = json.loads(_read("tests", "oracle", "acceptance-oracle-v1.0.json"))
        valid, refused = len(oracle["valid_cases"]), len(oracle["refusal_cases"])
        self.assertIn(f"{valid} full reports and {refused} refusals", coverage)
        self.assertIn(f"acceptance oracle of {valid + refused} cases", _read("README.md"))

    def test_every_refusal_and_finding_code_is_documented(self):
        from credential_lab.errors import ALL_CODES
        from credential_lab.evaluate import UNCERTAINTIES, VIOLATIONS
        contract = _read("docs", "contract.md")
        readme = _read("README.md")
        self.assertEqual(len(ALL_CODES), 7)
        self.assertEqual(len(VIOLATIONS) + len(UNCERTAINTIES), 9)
        self.assertIn("Nine finding codes", readme)
        for code in ALL_CODES:
            self.assertIn(f"`{code}`", contract)
        for code in VIOLATIONS:
            self.assertIn(f"| `{code}` | violation |", contract)
            self.assertIn(f"| violation | {code} |", readme)
        for code in UNCERTAINTIES:
            self.assertIn(f"| `{code}` | uncertainty |", contract)
            self.assertIn(f"| uncertainty | {code} |", readme)

    def test_requirements_matrix_names_only_real_tests_and_covers_every_requirement(self):
        matrix = _read("docs", "requirements-to-tests.md")
        methods = set(_test_methods())
        named = set(re.findall(r"`(test_[a-z0-9_]+)`", matrix))
        self.assertTrue(named)
        self.assertEqual(named - methods, set())
        self.assertEqual(methods - named, set())
        for number in range(1, 11):
            self.assertRegex(matrix, rf"\| R{number:02d} ")

    def test_version_and_license(self):
        from credential_lab import __version__
        self.assertEqual(__version__, "0.1.1")
        self.assertIn("Version 2.0, January 2004", _read("LICENSE"))

    def test_no_web_address_outside_the_license(self):
        for folder, _dirs, files in os.walk(REPO_ROOT):
            if ".git" in folder.split(os.sep):
                continue
            for name in files:
                path = os.path.join(folder, name)
                if os.path.relpath(path, REPO_ROOT) == "LICENSE" or not name.endswith((".md", ".py", ".mmd", ".yml", ".json")):
                    continue
                with open(path, encoding="utf-8") as handle:
                    self.assertNotRegex(handle.read(), "http" + "s?://", path)


def _words(number):
    return {8: "eight", 9: "nine", 10: "ten"}.get(number, str(number))


if __name__ == "__main__":
    unittest.main()
