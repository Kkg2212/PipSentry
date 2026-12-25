"""Values shared by the extractors, scanner and reports."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Finding:
    """Evidence for review.

    ``severity`` is empty for checks whose severity never varies (scoring.SIGNALS).
    ``context`` says when the code runs and ``trace`` lists the calls that lead there.
    """

    check: str
    reason: str
    file: str | None = None
    line: int | None = None
    snippet: str | None = None
    severity: str = ""
    context: str = ""
    trace: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Target:
    """One declaration. A project can have different pins for different platforms.

    ``specifier`` is what the file says. ``constraints`` come from ``-c`` files as
    ``"<3"`` or ``'<3; python_version < "3.12"'`` and only narrow the choice.
    ``sources`` lists every (file, line) that declares this target and is left out
    of comparisons, so a line that only moved is not a change.
    """

    name: str
    specifier: str = ""
    hashes: frozenset[str] = frozenset()
    public: bool = True
    extras: frozenset[str] = frozenset()
    marker: str = ""
    # "" is a runtime dependency. Others: "extra:x", "group:x", "build-system".
    group: str = ""
    prereleases: bool = False
    constraints: tuple[str, ...] = ()
    # An undeclared import whose project name was guessed.
    guessed: bool = False
    sources: tuple[tuple[str, int], ...] = field(default=(), compare=False)
    # Listed by a lockfile or pip report, or chosen by the resolver.
    locked: bool = field(default=False, compare=False)
    # The version chosen for a requirement that names a range.
    resolved: str = field(default="", compare=False)
    # Packages between the project and this one, outermost first.
    via: tuple[str, ...] = field(default=(), compare=False)

    def describe(self) -> dict:
        """The declared fields that reports show, leaving out defaults."""
        shown = {
            "specifier": self.specifier,
            "extras": sorted(self.extras),
            "marker": self.marker,
            "group": self.group,
            "prereleases": self.prereleases,
            "constraints": list(self.constraints),
            "guessed": self.guessed,
        }
        if self.via:
            shown["path"] = [*self.via, self.name]
        return {key: value for key, value in shown.items() if value}


@dataclass(frozen=True, slots=True)
class Constraint:
    """One line of a ``-c`` file. It never installs anything by itself."""

    name: str
    specifier: str
    marker: str = ""
    hashes: frozenset[str] = frozenset()

    def __str__(self) -> str:
        return self.specifier + (f"; {self.marker}" if self.marker else "")


def _order(target: Target) -> tuple:
    return (
        target.name,
        target.specifier,
        target.public,
        sorted(target.hashes),
        sorted(target.extras),
        target.marker,
        target.group,
        target.prereleases,
        target.constraints,
    )


def named_targets(targets: Iterable[Target]) -> dict[str, Target]:
    """Preserve simple report keys, disambiguating multiple pins of the same name."""
    ordered = sorted(targets, key=_order)
    specifiers: dict[str, set[str]] = {}
    for target in ordered:
        specifiers.setdefault(target.name, set()).add(target.specifier)
    result = {}
    duplicates = Counter()
    for target in ordered:
        key = target.name
        if len(specifiers[key]) > 1:
            key += target.specifier
        duplicates[key] += 1
        if duplicates[key] > 1:
            key += f" #{duplicates[key]}"
        result[key] = target
    return result
