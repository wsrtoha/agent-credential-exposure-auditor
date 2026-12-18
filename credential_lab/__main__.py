"""Command line: python3 -B -m credential_lab --policy FILE --events FILE

The command reads two local files and writes one JSON document to stdout. It
writes nothing else anywhere: no file, no log and nothing on stderr. The -B
flag stops the interpreter from writing bytecode cache files next to the
package, which Python would otherwise do on its own. A refusal
is {"error":"CODE"} with exit 2 and never repeats an argument, a path, a value
or an exception message.
"""

import os
import sys

from . import evaluate, inputs, report, schema
from .errors import ARGUMENTS, Refusal

HELP = """usage: python3 -B -m credential_lab --policy FILE --events FILE

Audits synthetic credential trust-boundary evidence against a policy.
Both files are local JSON documents; see docs/contract.md.

exit 0  CLEAR         no finding in the supplied records
exit 1  VIOLATIONS    at least one boundary or authorization finding
exit 2  refusal       {"error":"CODE"} on stdout, nothing else
exit 3  INCONCLUSIVE  uncertainty findings only
"""

FLAGS = ("--policy", "--events")


def parse_arguments(argv):
    if argv == ["--help"]:
        return None
    values = {}
    index = 0
    while index < len(argv):
        flag = argv[index]
        if flag not in FLAGS or flag in values or index + 1 >= len(argv):
            raise Refusal(ARGUMENTS)
        value = argv[index + 1]
        if value in FLAGS or value == "--help":
            raise Refusal(ARGUMENTS)
        values[flag] = value
        index += 2
    if set(values) != set(FLAGS):
        raise Refusal(ARGUMENTS)
    return values


def run(argv):
    """Return (exit code, stdout bytes). Never raises for bad input."""
    try:
        values = parse_arguments(argv)
        if values is None:
            return 0, HELP.encode("ascii")
        policy = schema.check_policy(inputs.load(values["--policy"]))
        complete, records = schema.check_evidence(inputs.load(values["--events"]), policy)
    except Refusal as refusal:
        return 2, report.encode({"error": refusal.code})
    status, counts, findings = evaluate.evaluate(policy, complete, records)
    output = report.encode(report.build(status, counts, findings))
    if len(output) > report.MAX_OUTPUT:
        raise AssertionError("report bound exceeded")
    return report.EXIT_CODES[status], output


def _write_all(data):
    view = memoryview(data)
    while view:
        written = os.write(1, view)
        if written <= 0:
            raise OSError("no progress")
        view = view[written:]


def main():
    code, output = run(sys.argv[1:])
    try:
        _write_all(output)
    except OSError:
        os._exit(2)
    return code


if __name__ == "__main__":
    sys.exit(main())
