"""Entry point for the pre-commit hook."""

import sys
from collections.abc import Sequence

from pipsentry.cli import main as scan


def main(argv: Sequence[str] | None = None) -> int:
    """Scan each manifest pre-commit passes in and return the worst exit code.

    pre-commit puts the hook's ``args`` before the file names, so anything that
    starts with a dash is treated as an option, e.g. ``args: [--no-download]``.
    """
    arguments = sys.argv[1:] if argv is None else list(argv)
    options = [item for item in arguments if item.startswith("-")]
    status = 0
    for filename in arguments:
        if not filename.startswith("-"):
            status = max(status, scan(["scan", filename, "--fail-on-high", *options]))
    return status
