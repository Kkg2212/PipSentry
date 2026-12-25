"""Find every package an installation would pull in, without building anything.

Lockfiles and pip reports already list everything. For other input this runs the
resolver library that pip uses, but feeds it only metadata that PyPI publishes for
wheels, or that a source archive promises is final (PEP 643). When neither exists,
only a build could tell, so the tree is reported as incomplete.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import Version

from pipsentry.environment import Environment
from pipsentry.models import Constraint, Target
from pipsentry.pypi_client import PyPIError
from pipsentry.selection import (
    ReleaseFile,
    applies,
    installable_wheels,
    matching_versions,
    parse_files,
    release_files,
)
from pipsentry.static_analysis.facts import read_metadata

MAX_ROUNDS = 3000
MAX_PACKAGES = 2000
Metadata = Callable[[dict], dict]


@dataclass
class Tree:
    targets: list[Target] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    method: str = "resolved"
    failed: bool = False  # Some packages may be absent from ``targets``.


@dataclass(frozen=True, slots=True)
class _Need:
    """One requirement and the package that has it."""

    target: Target
    parent: str = ""


@dataclass(frozen=True, slots=True)
class _Choice:
    name: str
    version: Version | None  # None: the project is not on PyPI
    extras: frozenset[str] = frozenset()


class _Source:
    """Index and metadata lookups, each done once per run."""

    def __init__(self, client, env: Environment, sdist_metadata: Metadata | None):
        self.client, self.env, self.sdist_metadata = client, env, sdist_metadata
        self.projects: dict[str, list[ReleaseFile] | None] = {}
        self.requires: dict[tuple[str, Version], list[str]] = {}
        self.problems: dict[str, None] = {}

    def files(self, name: str) -> list[ReleaseFile] | None:
        if name not in self.projects:
            index = self.client.index(name)
            self.projects[name] = (
                None if index is None else parse_files(name, index["files"])
            )
        return self.projects[name]

    def dependencies(self, name: str, version: Version) -> list[str]:
        key = name, version
        if key not in self.requires:
            self.requires[key] = self._dependencies(name, version)
        return self.requires[key]

    def _dependencies(self, name: str, version: Version) -> list[str]:
        files = release_files(self.files(name) or [], version)
        label = f"{name} {version}"
        for wheel in installable_wheels(files, self.env):
            if wheel["metadata_sha256"]:
                text = self.client.core_metadata(wheel.data)
                return read_metadata(text.encode(), wheel=True)["requires_dist"]
        sdists = [f for f in files if not f.wheel]
        if not sdists or self.sdist_metadata is None:
            self.problems[f"Dependencies of {label} are not in its index entry"] = None
            return []
        metadata = self.sdist_metadata(sdists[0].data)
        if not metadata.get("static_dependencies"):
            self.problems[
                f"Dependencies of {label} cannot be known without building it: it has "
                "no wheel for this environment and its source archive does not "
                "declare them as final"
            ] = None
        return metadata.get("requires_dist", [])

    def children(self, choice: _Choice) -> list[Target]:
        """Requirements that apply here, for the chosen extras."""
        if choice.version is None:
            return []
        found = []
        for text in self.dependencies(choice.name, choice.version):
            try:
                requirement = Requirement(text)
                marker = str(requirement.marker or "")
                needed = applies(marker, self.env, choice.extras)
            except (InvalidRequirement, InvalidName, ValueError, RecursionError):
                self.problems[
                    f"A dependency of {choice.name} {choice.version} could not be read"
                ] = None
                continue
            if not needed:
                continue
            if requirement.url:
                self.problems[
                    f"{choice.name} {choice.version} depends on {requirement.name} "
                    "from a direct URL, which is not inspected"
                ] = None
                continue
            found.append(
                Target(
                    canonicalize_name(requirement.name),
                    str(requirement.specifier),
                    extras=frozenset(map(canonicalize_name, requirement.extras)),
                )
            )
        return found


class _Provider:
    """What resolvelib asks for. A package with extras is a separate identifier that
    requires the plain package at the same version, as in pip."""

    def __init__(self, source: _Source, constraints: Mapping[str, tuple[str, ...]]):
        self.source, self.constraints = source, constraints

    def identify(
        self, requirement_or_candidate: _Need | _Choice
    ) -> tuple[str, frozenset[str]]:
        target = requirement_or_candidate
        if isinstance(target, _Need):
            target = target.target
        return target.name, target.extras

    def get_preference(
        self, identifier, resolutions, candidates, information, backtrack_causes
    ):
        """Conflicts and pins first, like pip, so mistakes surface early."""
        causes = {self.identify(cause.requirement) for cause in backtrack_causes}
        needs = [need.requirement.target for need in information[identifier]]
        pinned = any("==" in need.specifier for need in needs)
        limited = any(need.specifier for need in needs)
        return identifier not in causes, not pinned, not limited, sorted_key(identifier)

    def find_matches(self, identifier, requirements, incompatibilities):
        name, extras = identifier
        files = self.source.files(name)
        if files is None:
            return [_Choice(name, None, extras)]
        needs = [need.target for need in requirements[identifier]]
        merged = Target(
            name,
            ",".join(sorted({n.specifier for n in needs if n.specifier})),
            frozenset.intersection(*(n.hashes for n in needs if n.hashes))
            if any(n.hashes for n in needs)
            else frozenset(),
            prereleases=any(n.prereleases for n in needs),
            constraints=tuple(
                sorted({c for n in needs for c in n.constraints})
                + list(self.constraints.get(name, ()))
            ),
        )
        bad = {choice.version for choice in incompatibilities[identifier]}
        return [
            _Choice(name, version, extras)
            for version in matching_versions(files, merged, self.source.env)
            if version not in bad
        ]

    def is_satisfied_by(self, requirement: _Need, candidate: _Choice) -> bool:
        if candidate.version is None:
            return True
        files = self.source.files(candidate.name) or []
        target = replace(
            requirement.target,
            constraints=requirement.target.constraints
            + self.constraints.get(candidate.name, ()),
        )
        if candidate.version.is_prerelease:
            target = replace(target, prereleases=True)
        same = [f for f in files if f.version == candidate.version]
        return bool(matching_versions(same, target, self.source.env))

    def get_dependencies(self, candidate: _Choice) -> list[_Need]:
        needs = [_Need(t, candidate.name) for t in self.source.children(candidate)]
        if candidate.extras and candidate.version is not None:
            base = Target(candidate.name, f"=={candidate.version}")
            needs.append(_Need(base, candidate.name))
        return needs

    def narrow_requirement_selection(
        self, identifiers, resolutions, candidates, information, backtrack_causes
    ):
        return identifiers


def sorted_key(identifier: tuple[str, frozenset[str]]) -> tuple[str, tuple[str, ...]]:
    return identifier[0], tuple(sorted(identifier[1]))


def _warm(source: _Source, roots: list[Target], provider: _Provider) -> None:
    """Fetch what the newest versions need, in parallel, before resolving in order."""
    seen: set[tuple[str, frozenset[str]]] = set()
    frontier = roots

    def visit(target: Target) -> list[Target]:
        try:
            files = source.files(target.name)
            if not files:
                return []
            limits = target.constraints + provider.constraints.get(target.name, ())
            versions = matching_versions(
                files, replace(target, constraints=limits), source.env
            )
            if not versions:
                return []
            return source.children(_Choice(target.name, versions[0], target.extras))
        except PyPIError:
            return []  # The resolver meets the same error and reports it.

    with ThreadPoolExecutor(8) as pool:
        while frontier and len(seen) < MAX_PACKAGES:
            batch = []
            for target in frontier:
                key = target.name, target.extras
                if key not in seen:
                    seen.add(key)
                    batch.append(target)
            frontier = [child for found in pool.map(visit, batch) for child in found]


def _solve(
    source: _Source, provider: _Provider, roots: list[Target]
) -> tuple[dict[str, _Choice], dict[str, set[str]]]:
    """Chosen versions, and who needs what. Raises resolvelib's errors."""
    from resolvelib import BaseReporter, Resolver

    result = Resolver(provider, BaseReporter()).resolve(
        [_Need(t) for t in roots], max_rounds=MAX_ROUNDS
    )
    chosen: dict[str, _Choice] = {}
    edges: dict[str, set[str]] = {}
    for (name, _), choice in result.mapping.items():
        if name not in chosen or choice.extras:
            chosen[name] = choice
        for child in source.children(choice):
            if child.name != name:
                edges.setdefault(name, set()).add(child.name)
    return chosen, edges


def shortest_paths(
    roots: Iterable[str], edges: Mapping[str, Iterable[str]]
) -> dict[str, tuple[str, ...]]:
    """For each package, the shortest chain of packages that leads to it."""
    paths: dict[str, tuple[str, ...]] = {name: () for name in sorted(roots)}
    waiting = deque(paths)
    while waiting:
        name = waiting.popleft()
        for child in sorted(edges.get(name, ())):
            if child not in paths:
                paths[child] = (*paths[name], name)
                waiting.append(child)
    return paths


def _locked(targets: list[Target], edges: Mapping[str, Iterable[str]]) -> list[Target]:
    """Add paths to packages from a lockfile, starting at those nobody needs."""
    names = {canonicalize_name(t.name) for t in targets}
    needed = {child for name in names for child in edges.get(name, ()) if child != name}
    # "" holds what the project itself declares, when the lockfile says so.
    roots = (set(edges.get("", ())) & names) or (names - needed)
    paths = shortest_paths(roots, edges)
    for name in sorted(names - paths.keys()):  # Only reachable through a cycle.
        paths.setdefault(name, ())
    return [replace(t, via=paths[canonicalize_name(t.name)]) for t in targets]


def resolve(
    targets: list[Target],
    constraints: list[Constraint],
    client,
    env: Environment,
    sdist_metadata: Metadata | None = None,
    *,
    edges: Mapping[str, Iterable[str]] | None = None,
) -> Tree:
    """All packages that installing ``targets`` into ``env`` would bring along."""
    locked = [t for t in targets if t.locked]
    direct = [t for t in targets if not t.locked]
    tree = Tree(_locked(locked, edges or {}), method="locked" if locked else "resolved")
    if not direct:
        return tree
    if locked:
        tree.method = "locked and resolved"
    source = _Source(client, env, sdist_metadata)
    limits: dict[str, tuple[str, ...]] = {}
    for limit in constraints:
        if limit.specifier:
            limits[limit.name] = (*limits.get(limit.name, ()), str(limit))
    provider = _Provider(source, limits)

    def usable(target: Target) -> bool:
        """Targets with a finding of their own must not stop the others."""
        if not target.public or not applies(target.marker, env):
            return False
        files = source.files(canonicalize_name(target.name))
        return bool(files and matching_versions(files, target, env))

    roots, kept = [], []
    try:
        plain = [
            replace(t, name=canonicalize_name(t.name), group="", sources=())
            for t in direct
        ]
        _warm(source, [t for t in plain if t.public], provider)
        for target, key in zip(direct, plain, strict=True):
            (roots if usable(target) else kept).append((target, key))
    except PyPIError as exc:
        tree.targets += direct
        tree.problems.append(f"Dependencies could not be resolved: {exc}")
        tree.failed = True
        return tree
    tree.targets += [target for target, _ in kept]
    found: dict[tuple[str, str], Target] = {}
    pinned: dict[int, str] = {}
    for part in _parts(source, provider, roots, tree):
        chosen, graph = part.chosen, part.edges
        paths = shortest_paths({key.name for _, key in part.roots}, graph)
        for target, key in part.roots:
            version = chosen[key.name].version
            pinned.setdefault(id(target), str(version))
        own = {key.name for _, key in part.roots}
        for name, choice in chosen.items():
            if name in own or name not in paths:
                continue
            pin = f"=={choice.version}" if choice.version else ""
            if (name, pin) not in found:
                found[name, pin] = Target(
                    name, pin, extras=choice.extras, via=paths[name], locked=True
                )
    known = {(canonicalize_name(t.name), t.resolved or t.specifier) for t in locked}
    tree.targets += [replace(t, resolved=pinned.get(id(t), "")) for t, _ in roots]
    tree.targets += [
        t for (name, pin), t in sorted(found.items()) if (name, pin) not in known
    ]
    tree.failed = bool(tree.problems)
    tree.problems += list(source.problems)
    return tree


@dataclass
class _Part:
    roots: list[tuple[Target, Target]]
    chosen: dict[str, _Choice]
    edges: dict[str, set[str]]


def _parts(source, provider, roots, tree: Tree) -> list[_Part]:
    """Resolve everything together, or each file and group apart if that conflicts.

    Two requirements files, or two dependency groups, may not be meant for the same
    environment.
    """
    from resolvelib import ResolutionImpossible, ResolutionTooDeep

    def attempt(part: list[tuple[Target, Target]]) -> _Part:
        return _Part(part, *_solve(source, provider, [key for _, key in part]))

    if not roots:
        return []
    try:
        return [attempt(roots)]
    except ResolutionImpossible as exc:
        first = exc
    except ResolutionTooDeep:
        tree.problems.append(
            "Dependencies could not be resolved: the search limit was reached"
        )
        return []
    except PyPIError as exc:
        tree.problems.append(f"Dependencies could not be resolved: {exc}")
        return []
    groups: dict[tuple[str, str], list[tuple[Target, Target]]] = {}
    for item in roots:
        place = item[0].sources[0][0] if item[0].sources else ""
        groups.setdefault((place, item[0].group), []).append(item)
    parts = []
    if len(groups) == 1:
        groups, errors = {}, [first]
    else:
        errors = []
    for (place, group), items in sorted(groups.items()):
        runtime = groups.get((place, ""), []) if group else []
        try:
            parts.append(attempt(runtime + items))
        except ResolutionImpossible as exc:
            errors.append(exc)
        except (ResolutionTooDeep, PyPIError):
            tree.problems.append(
                f"Dependencies of {group or 'the main group'} could not be resolved"
            )
    for exc in errors:
        needs = sorted(
            {
                f"{c.requirement.target.name}{c.requirement.target.specifier}"
                + (f" (from {c.requirement.parent})" if c.requirement.parent else "")
                for c in exc.causes
            }
        )
        tree.problems.append(
            f"Dependencies conflict, so pip could not install them: {', '.join(needs[:6])}"
        )
    return parts
