"""Find the dependencies a pull request adds and scan only those.

Used by action.yml. Files are read straight out of git, so nothing from the PR
is checked out or run.
"""

import argparse
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from packaging.utils import canonicalize_name

from pipsentry.cli import inspect_packages
from pipsentry.extract import extract_pyproject, extract_requirements, is_manifest
from pipsentry.pypi_client import PyPIClient
from pipsentry.report import render_terminal
from pipsentry.scoring import is_incomplete

MAX_MANIFEST = 2 * 1024 * 1024
MAX_SNAPSHOT = 20 * 1024 * 1024


def git(*args: str) -> bytes:
    """Run a git command and return its output. Raises if git fails."""
    return subprocess.run(
        ["git", *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ).stdout


def inventory(ref: str) -> tuple[set[str], list[tuple[str, bytes]]]:
    """Dependency names declared in the manifests at ``ref``.

    Each warning pairs a printable message with a private comparison digest.
    Manifests are copied out of git into a temp folder first. Other .txt and .in
    files are copied while there's room, because a requirements file can -r
    them, but a big unrelated data file shouldn't make every PR fail.
    """
    commit = (
        git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}")
        .decode()
        .strip()
    )
    entries = git("ls-tree", "-rz", "--long", commit).split(b"\0")
    packages, warnings = set(), []
    with tempfile.TemporaryDirectory(prefix="pipsentry-diff-") as directory:
        root = Path(directory).resolve()
        manifests, includable = [], []
        for entry in entries:
            if not entry:
                continue
            meta, raw_path = entry.split(b"\t", 1)
            mode, kind, oid, size = meta.decode().split()
            name = raw_path.decode("utf-8", errors="surrogateescape")
            path = root / name
            if path.suffix not in (".txt", ".in", ".toml"):
                continue
            manifest = is_manifest(path)
            if (
                mode not in ("100644", "100755")
                or kind != "blob"
                or not path.resolve().is_relative_to(root)
            ):
                if manifest:
                    warnings.append((f"{name}: unsupported manifest entry", b""))
                continue
            (manifests if manifest else includable).append((path, oid, int(size)))
        total = 0
        for path, oid, size in manifests + includable:
            name = path.relative_to(root).as_posix()
            if size > MAX_MANIFEST or total + size > MAX_SNAPSHOT:
                if is_manifest(path):
                    warnings.append((f"{name}: manifest size limit exceeded", b""))
                continue
            total += size
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(git("cat-file", "blob", oid))
        for path, _, _ in manifests:
            if not path.exists():
                continue
            result = (
                extract_pyproject(path, compare_warnings=True)
                if path.name == "pyproject.toml"
                else extract_requirements(path, boundary=root, compare_warnings=True)
            )
            packages.update(canonicalize_name(name) for name in result.packages)
            # Show repository paths, not the temporary folder.
            digests = result.warning_digests or {}
            for index, warning in enumerate(result.warnings):
                message = warning.replace(f"{root}/", "")
                warnings.append((message, digests.get(index, b"")))
    return packages, warnings


def _without_lines(warning: str) -> str:
    """Drop the line number so a warning that only moved still matches."""
    return re.sub(r":\d+:", ":", warning)


def main(argv: list[str] | None = None) -> int:
    """Exit 1 if the PR adds something high risk, a new warning, or anything we
    couldn't fully check.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("base", help="Base commit")
    parser.add_argument("head", help="Head commit")
    args = parser.parse_args(argv)
    try:
        before, before_warnings = inventory(args.base)
        after, after_warnings = inventory(args.head)
    except (subprocess.CalledProcessError, OSError, ValueError) as exc:
        render_terminal({}, [f"Could not compare Git trees: {exc}"])
        return 1
    # Match each old warning once. Different private URLs can have identical
    # public messages, and adding a second copy should still fail review.
    known = Counter((_without_lines(w), digest) for w, digest in before_warnings)
    new_warnings = []
    for warning, digest in after_warnings:
        key = (_without_lines(warning), digest)
        if known[key]:
            known[key] -= 1
        else:
            new_warnings.append(warning)
    reports, errors = inspect_packages(after - before, PyPIClient())
    warnings = new_warnings + errors
    render_terminal(reports, warnings)
    incomplete = any(is_incomplete(report["findings"]) for report in reports.values())
    high = any(report["risk"]["severity"] == "high" for report in reports.values())
    return int(bool(warnings or incomplete or high))


if __name__ == "__main__":
    raise SystemExit(main())
