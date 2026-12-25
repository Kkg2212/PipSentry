"""What a result means and when it fails: one table for every entry point.

``check``, ``scan``, ``audit``, ``diff``, the pre-commit hook and the pull-request
gate all return these codes. They only differ in their default threshold: the
pull-request gate fails on REVIEW, everything else on BLOCK.
"""

from collections.abc import Iterable
from enum import StrEnum

from pipsentry.scoring import is_incomplete

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_AUTH = 3
EXIT_CODES = {
    EXIT_OK: "Nothing reached the failure threshold and no required check was missed",
    EXIT_FAILED: "BLOCK, INCOMPLETE, a scan problem, or REVIEW with `--fail-on review`",
    EXIT_USAGE: "Wrong arguments, or the input or report path cannot be used",
    EXIT_AUTH: "`audit --require-auth` could not verify you",
}
# Packages looked up at the same time.
MAX_WORKERS = 8


class Verdict(StrEnum):
    PASS = "PASS"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"
    INCOMPLETE = "INCOMPLETE"


# Worst first, for one line that sums up several packages.
_ORDER = (Verdict.BLOCK, Verdict.INCOMPLETE, Verdict.REVIEW, Verdict.PASS)
# --fail-on accepts the older severity names as well.
THRESHOLDS = {"review": "review", "medium": "review", "block": "block", "high": "block"}


def verdict(report: dict) -> Verdict:
    """BLOCK wins over a gap, and a gap wins over REVIEW.

    A gap next to proof of an attack changes nothing. A gap next to a weak signal
    means the weak signal may not be the whole story.
    """
    severity = report["risk"]["severity"]
    if severity == "high":
        return Verdict.BLOCK
    if is_incomplete(report["findings"]):
        return Verdict.INCOMPLETE
    return Verdict.REVIEW if severity == "medium" else Verdict.PASS


def worst(verdicts: Iterable[Verdict]) -> Verdict:
    found = set(verdicts)
    return next((v for v in _ORDER if v in found), Verdict.PASS)


def gate_fails(
    verdicts: Iterable[Verdict], threshold: str = "block", warnings: Iterable[str] = ()
) -> bool:
    """True if the command must return EXIT_FAILED."""
    failing = {Verdict.BLOCK, Verdict.INCOMPLETE}
    if THRESHOLDS[threshold] == "review":
        failing.add(Verdict.REVIEW)
    return any(warnings) or not failing.isdisjoint(verdicts)
