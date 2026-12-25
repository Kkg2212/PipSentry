"""Select exactly the requested PyPI release and check its security metadata."""

from collections.abc import Iterable
from dataclasses import replace

from packaging.version import Version

from pipsentry.checks.advisories import advisories
from pipsentry.environment import Environment
from pipsentry.models import Finding, Target
from pipsentry.pypi_client import PyPIClient, PyPIError
from pipsentry.selection import (
    choose_version,
    parse_files,
    release_files,
)


def select_release(
    project: dict,
    index: dict | None,
    target: Target,
    client: PyPIClient,
    env: Environment,
) -> tuple[dict, list[dict]] | None:
    """The release pip would install and its files, or None if nothing matches.

    Never silently fall back to the latest version after a failed lookup.
    """
    if index is None:
        raise PyPIError("PyPI supplied no file list for this project")
    files = parse_files(target.name, index["files"])
    if target.resolved:
        target = replace(target, specifier=f"=={target.resolved}", constraints=())
    selected = choose_version(files, target, env)
    if selected is None and target.hashes:
        # Tell "wrong hash" apart from "no such version": check_release reports it.
        selected = choose_version(files, replace(target, hashes=frozenset()), env)
    if selected is None:
        return None
    latest = project["info"].get("version")
    release = project
    if not latest or Version(latest) != selected:
        release = client.get(target.name, str(selected))
        if release is None:
            raise PyPIError("PyPI lists files for a release it has no metadata for")
    return release, [
        index_entry(f.data, f.wheel) for f in release_files(files, selected)
    ]


def index_entry(file: dict, wheel: bool) -> dict:
    """An index entry in the shape of PyPI's JSON API, which the checks read."""
    return {
        "filename": file["filename"],
        "packagetype": "bdist_wheel" if wheel else "sdist",
        "url": file["url"],
        "size": file["size"],
        "digests": {"sha256": file["sha256"]},
        "yanked": file["yanked"],
        "requires_python": file["requires_python"],
        "upload_time_iso_8601": file["upload_time"],
        "provenance": file["provenance"],
    }


def check_release(
    target: Target,
    release: dict,
    files: list[dict],
    osv: list[dict] | None = None,
    available: Iterable[Version] = (),
) -> tuple[list[Finding], list[dict]]:
    """Limit archive selection to trusted hashes when the manifest supplies them."""
    findings = advisories(release, osv, available)
    if release["info"].get("yanked") or (files and all(f.get("yanked") for f in files)):
        findings.append(
            Finding(
                "yanked",
                "The publisher withdrew this release from normal installation.",
            )
        )
    if target.hashes:
        matched = set()
        allowed = []
        for file in files:
            digests = file.get("digests")
            sha = digests.get("sha256") if isinstance(digests, dict) else None
            if isinstance(sha, str) and sha.lower() in target.hashes:
                allowed.append(file)
                matched.add(sha.lower())
        if matched != target.hashes:
            findings.append(
                Finding(
                    "hash_mismatch",
                    f"{len(target.hashes - matched)} declared SHA-256 hash(es) do not match the selected PyPI release.",
                )
            )
        files = allowed
    return findings, files
