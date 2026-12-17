"""Compare package names with a snapshot of popular PyPI projects."""

from functools import cache, cached_property
from importlib.resources import files

from packaging.utils import canonicalize_name

from pipsentry.models import Finding

# Words attackers add to a real name, e.g. python-requests or requests-dev.
PREFIXES = ("python-", "python3-", "py-")
SUFFIXES = ("-dev", "-python", "-py", "-lib")
# Characters that look alike in many fonts, mapped to one representative. The
# hyphen is dropped so google-cloud-storage and googlecloudstorage compare equal.
CONFUSABLES = (("-", ""), ("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"))


def ranked_names() -> list[str]:
    """Read the canonical snapshot in download order."""
    return (
        files("pipsentry")
        .joinpath("data/top-packages.txt")
        .read_text(encoding="utf-8")
        .splitlines()
    )


@cache
def popular_packages() -> frozenset[str]:
    return frozenset(ranked_names())


def _one_edit(a: str, b: str) -> bool:
    """Single edit or adjacent swap. Callers enforce a length difference <= 1."""
    if len(a) > len(b):
        a, b = b, a
    for i, char in enumerate(a):
        if char == b[i]:
            continue
        if len(a) < len(b):
            return a[i:] == b[i + 1 :]
        return a[i + 1 :] == b[i + 1 :] or (
            i + 1 < len(a)
            and char == b[i + 1]
            and a[i + 1] == b[i]
            and a[i + 2 :] == b[i + 2 :]
        )
    return len(a) != len(b)


def skeleton(name: str) -> str:
    """Replace look-alike characters and hyphens so djang0 and django compare equal."""
    for original, replacement in CONFUSABLES:
        name = name.replace(original, replacement)
    return name


def _build_index(names: frozenset[str]):
    # A single edit or adjacent swap on a target of 4+ letters leaves at
    # least one end intact. Store references, not every possible mutation.
    ends: dict[tuple[int, int, str], list[str]] = {}
    lookalikes: dict[str, list[str]] = {}
    for name in names:
        if len(name) >= 4:
            lookalikes.setdefault(skeleton(name), []).append(name)
            for pos in (0, -1):
                ends.setdefault((len(name), pos, name[pos]), []).append(name)
    return ends, lookalikes


@cache
def _default_index():
    return _build_index(popular_packages())


class TyposquatCheck:
    """Flag names that are one small change away from a popular package."""

    def __init__(self, popular: list[str] | None = None):
        self.popular = (
            popular_packages()
            if popular is None
            else frozenset(canonicalize_name(name) for name in popular)
        )

    @cached_property
    def _index(self):
        if self.popular is popular_packages():
            return _default_index()
        return _build_index(self.popular)

    def similar(self, name: str) -> list[str]:
        """Find similar targets for a canonical name, excluding the name itself."""
        ends, lookalikes = self._index
        matches = set(lookalikes.get(skeleton(name), ()))
        for prefix in PREFIXES:
            if name.startswith(prefix):
                candidate = name[len(prefix) :]
                if len(candidate) >= 4 and candidate in self.popular:
                    matches.add(candidate)
        for suffix in SUFFIXES:
            if name.endswith(suffix):
                candidate = name[: -len(suffix)]
                if len(candidate) >= 4 and candidate in self.popular:
                    matches.add(candidate)
        if len(name) >= 3:
            for length in range(len(name) - 1, len(name) + 2):
                for pos in (0, -1):
                    for target in ends.get((length, pos, name[pos]), ()):
                        if pos == -1 and name[0] == target[0]:
                            continue
                        if _one_edit(name, target):
                            matches.add(target)
        matches.discard(name)
        return sorted(matches)

    def run(self, package: str) -> list[Finding]:
        name = canonicalize_name(package, validate=True)
        if name in self.popular:
            return []
        matches = self.similar(name)
        if matches:
            return [
                Finding(
                    "typosquat",
                    f"Similar to popular package(s): {', '.join(matches[:5])}; verify the intended name.",
                )
            ]
        return []
