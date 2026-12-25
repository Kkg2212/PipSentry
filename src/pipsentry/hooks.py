"""Entry point for the pre-commit hook."""

import sys
from collections.abc import Sequence

from pipsentry.cli import main as scan

_WITH_VALUE = {"--fail-on", "--cooldown", "--target", "--policy"}


def main(argv: Sequence[str] | None = None) -> int:
    """Scan each manifest pre-commit passes in and return the worst exit code.

    pre-commit passes options before filenames. Only parse that prefix.
    """
    arguments = sys.argv[1:] if argv is None else list(argv)
    index = 0
    while index < len(arguments) and arguments[index].startswith("-"):
        option = arguments[index]
        if option == "--" or "/" in option or "\\" in option:
            break
        index += 2 if option in _WITH_VALUE else 1
    options = arguments[:index]
    status = 0
    for filename in arguments[index:]:
        if filename == "--":
            continue
        if filename.startswith("-"):
            filename = "./" + filename
        status = max(status, scan(["scan", filename, *options]))
    return status
