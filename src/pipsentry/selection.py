"""Choose the release and files that pip would install into an environment."""

from __future__ import annotations

from dataclasses import dataclass

from packaging.markers import InvalidMarker, Marker
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import (
    InvalidName,
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version

from pipsentry.environment import Environment
from pipsentry.models import Target


@dataclass(frozen=True, slots=True)
class ReleaseFile:
    """An index entry with the version and kind its file name declares."""

    version: Version
    wheel: bool
    data: dict

    def __getitem__(self, key: str):
        return self.data[key]


def parse_files(name: str, files: list[dict]) -> list[ReleaseFile]:
    """Drop files that pip would ignore: other suffixes, or another project's name."""
    name = canonicalize_name(name)
    found = []
    for item in files:
        filename = item["filename"]
        wheel = filename.endswith(".whl")
        try:
            if wheel:
                project, version, *_ = parse_wheel_filename(filename)
            else:
                project, version = parse_sdist_filename(filename)
        except (
            InvalidWheelFilename,
            InvalidSdistFilename,
            InvalidVersion,
            InvalidName,
            ValueError,
        ):
            continue
        if project == name:
            found.append(ReleaseFile(version, wheel, item))
    return found


def release_files(files: list[ReleaseFile], version: Version) -> list[ReleaseFile]:
    return [f for f in files if f.version == version]


def python_allowed(file: ReleaseFile, env: Environment) -> bool:
    """Requires-Python. pip ignores a value it cannot parse."""
    required = file["requires_python"]
    if not required:
        return True
    try:
        return SpecifierSet(required).contains(env.python, prereleases=True)
    except InvalidSpecifier:
        return True


def installable_wheels(files: list[ReleaseFile], env: Environment) -> list[ReleaseFile]:
    """Wheels pip accepts here, best tag first. Later build numbers win ties."""
    ranked = []
    for file in files:
        rank = env.wheel_rank(file["filename"]) if file.wheel else None
        if rank is not None and python_allowed(file, env):
            build = parse_wheel_filename(file["filename"])[2]
            ranked.append((rank, tuple(-b for b in build[:1]), file["filename"], file))
    ranked.sort(key=lambda item: item[:3])
    return [item[3] for item in ranked]


def applies(
    marker: str, env: Environment, extras: frozenset[str] = frozenset()
) -> bool:
    """Whether a marker holds here, for no extra or any of the requested ones."""
    if not marker:
        return True
    try:
        parsed = Marker(marker)
    except InvalidMarker:
        return True  # Unreadable conditions never hide a dependency.
    choices = sorted(extras) or [""]
    return any(parsed.evaluate({**env.markers, "extra": e}) for e in ["", *choices])


def specifiers(target: Target, env: Environment) -> SpecifierSet:
    """The target's own specifier combined with the constraints that apply here."""
    combined = SpecifierSet(target.specifier)
    for text in target.constraints:
        limit, _, marker = text.partition(";")
        if applies(marker.strip(), env):
            combined &= SpecifierSet(limit.strip())
    return combined


def is_pinned(spec: SpecifierSet) -> bool:
    return any(
        s.operator in {"==", "==="} and not s.version.endswith(".*") for s in spec
    )


def usable_files(
    files: list[ReleaseFile], target: Target, env: Environment
) -> list[ReleaseFile]:
    """Files pip may use for this target, before it looks at version numbers."""
    return [
        f
        for f in files
        if (not target.hashes or f["sha256"] in target.hashes)
        and python_allowed(f, env)
        and (not f.wheel or env.wheel_rank(f["filename"]) is not None)
    ]


def matching_versions(
    files: list[ReleaseFile], target: Target, env: Environment
) -> list[Version]:
    """Acceptable versions, newest first.

    Like pip, judge pre-releases before dropping yanked files: a yanked final
    release does not make pip fall through to a pre-release.
    """
    spec = specifiers(target, env)
    usable = usable_files(files, target, env)
    allowed = set(
        spec.filter(
            {f.version for f in usable},
            prereleases=True if target.prereleases else None,
        )
    )
    if not is_pinned(spec):
        allowed &= {f.version for f in usable if not f["yanked"]}
    return sorted(allowed, reverse=True)


def choose_version(
    files: list[ReleaseFile], target: Target, env: Environment
) -> Version | None:
    return next(iter(matching_versions(files, target, env)), None)
