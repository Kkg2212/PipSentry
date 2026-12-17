"""Values shared by the extractors, scanner and reports."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Finding:
    """Evidence for review. Only the signal type changes the score."""

    check: str
    reason: str
    file: str | None = None
    line: int | None = None
    snippet: str | None = None


@dataclass(frozen=True, slots=True)
class Target:
    """One declaration. A project can have different pins for different platforms."""

    name: str
    specifier: str = ""
    hashes: frozenset[str] = frozenset()
    public: bool = True


def named_targets(targets: Iterable[Target]) -> dict[str, Target]:
    """Preserve simple report keys, disambiguating multiple pins of the same name."""
    ordered = sorted(
        targets, key=lambda t: (t.name, t.specifier, t.public, sorted(t.hashes))
    )
    counts = Counter(t.name for t in ordered)
    result = {}
    duplicates = Counter()
    for target in ordered:
        key = target.name
        if counts[key] > 1:
            key += target.specifier
        duplicates[key] += 1
        if duplicates[key] > 1:
            key += f" #{duplicates[key]}"
        result[key] = target
    return result
