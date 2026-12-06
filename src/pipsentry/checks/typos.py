"""Compare package names with a snapshot of popular PyPI projects."""

import json
from functools import cache
from importlib.resources import files

from packaging.utils import canonicalize_name

from pipsentry.models import Finding

# Words attackers add to a real name, e.g. python-requests or requests-dev.
PREFIXES = ("python-", "python3-", "py-")
SUFFIXES = ("-dev", "-python", "-py", "-lib")
# Characters that look alike in many fonts, mapped to one representative. The
# hyphen is dropped so google-cloud-storage and googlecloudstorage compare equal.
CONFUSABLES = (("-", ""), ("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"))


@cache
def popular_packages() -> frozenset[str]:
    """Load the bundled popular-package snapshot once, as canonical names."""
    data = json.loads(
        files("pipsentry")
        .joinpath("data/top-packages.json")
        .read_text(encoding="utf-8")
    )
    return frozenset(canonicalize_name(name) for name in data["packages"])


def levenshtein(left: str, right: str) -> int:
    """Edit distance: the fewest one-letter insertions, deletions or substitutions
    that turn ``left`` into ``right``. docs/LEARNING.md works through an example.
    """
    previous = list(range(len(right) + 1))
    for i, a in enumerate(left, 1):
        current = [i]
        for j, b in enumerate(right, 1):
            current.append(
                min(current[-1] + 1, previous[j] + 1, previous[j - 1] + (a != b))
            )
        previous = current
    return previous[-1]


def swapped(a: str, b: str) -> bool:
    """True if swapping two neighbouring letters turns a into b (reqeusts)."""
    return len(a) == len(b) and any(
        a[:i] + a[i + 1] + a[i] + a[i + 2 :] == b for i in range(len(a) - 1)
    )


def skeleton(name: str) -> str:
    """Replace look-alike characters and hyphens so djang0 and django compare equal."""
    for original, replacement in CONFUSABLES:
        name = name.replace(original, replacement)
    return name


def added_word(name: str, target: str) -> bool:
    """True for python-requests, requests-dev and so on."""
    return any(name == prefix + target for prefix in PREFIXES) or any(
        name == target + suffix for suffix in SUFFIXES
    )


class TyposquatCheck:
    """Flag names that are one small change away from a popular package."""

    def __init__(self, popular: list[str] | None = None):
        self.popular = (
            popular_packages()
            if popular is None
            else frozenset(canonicalize_name(name) for name in popular)
        )

    def run(self, package: str) -> list[Finding]:
        name = canonicalize_name(package, validate=True)
        if name in self.popular:
            return []
        matches = []
        name_skeleton = skeleton(name)
        for target in sorted(self.popular):
            # Very short names are too close to everything to compare usefully.
            if len(target) < 4:
                continue
            if (
                added_word(name, target)
                or name_skeleton == skeleton(target)
                or swapped(name, target)
                or (
                    abs(len(name) - len(target)) <= 1 and levenshtein(name, target) == 1
                )
            ):
                matches.append(target)
        if matches:
            return [
                Finding(
                    "typosquat",
                    f"Similar to popular package(s): {', '.join(matches[:5])}; verify the intended name.",
                )
            ]
        return []
