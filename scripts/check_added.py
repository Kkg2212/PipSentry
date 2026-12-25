"""Find the dependencies a pull request adds and scan only those.

Used by action.yml. Files are read straight out of git, so nothing from the PR
is checked out or run.
"""

import argparse
import io
import os
import re
import subprocess
import tempfile
from collections import Counter
from dataclasses import replace
from pathlib import Path

from packaging.utils import canonicalize_name

from pipsentry.cli import inspect_packages
from pipsentry.extract import extract_manifest, is_manifest
from pipsentry.locks import MAX_LOCK, is_lock
from pipsentry.models import Target, named_targets
from pipsentry.policy import EXIT_FAILED, gate_fails, verdict
from pipsentry.pypi_client import PyPIClient
from pipsentry.report import render_terminal

MAX_MANIFEST = 2 * 1024 * 1024
MAX_SNAPSHOT = 20 * 1024 * 1024


def git(*args: str, data: bytes | None = None) -> bytes:
    """Run a git command and return its output. Raises if git fails."""
    return subprocess.run(
        ["git", *args], input=data, check=True, capture_output=True
    ).stdout


def _copy_blobs(entries: list[tuple[Path, str, int]]) -> None:
    """Read bounded blobs in one Git process. Never pass untrusted paths to Git."""
    if not entries:
        return
    ids = "".join(f"{oid}\n" for _, oid, _ in entries).encode()
    stream = io.BytesIO(git("cat-file", "--batch", data=ids))
    for path, oid, size in entries:
        if stream.readline() != f"{oid} blob {size}\n".encode():
            raise ValueError("Unexpected Git blob header")
        content = stream.read(size)
        if len(content) != size or stream.read(1) != b"\n":
            raise ValueError("Truncated Git blob")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def inventory(ref: str) -> tuple[set[Target], list[tuple[str, bytes]]]:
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
            manifest = is_manifest(path)
            # Requirements and dynamic dependency files may name other .txt or .in
            # files, and "-e ." installs what a setup.py declares.
            if not manifest and path.suffix not in (".txt", ".in", ".py"):
                continue
            if path.suffix == ".py" and path.name != "setup.py":
                continue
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
        selected = []
        for path, oid, size in manifests + includable:
            name = path.relative_to(root).as_posix()
            if (
                size > (MAX_LOCK if is_lock(path) else MAX_MANIFEST)
                or total + size > MAX_SNAPSHOT
            ):
                if is_manifest(path):
                    warnings.append((f"{name}: manifest size limit exceeded", b""))
                continue
            total += size
            selected.append((path, oid, size))
        _copy_blobs(selected)
        for path, _, _ in manifests:
            if not path.exists():
                continue
            result = extract_manifest(path, root, compare_warnings=True)
            packages.update(
                replace(t, name=canonicalize_name(t.name)) for t in result.declarations
            )
            # Show repository paths, not the temporary folder.
            digests = result.warning_digests or {}
            for index, warning in enumerate(result.warnings):
                message = warning.replace(str(root) + os.sep, "")
                warnings.append((message, digests.get(index, b"")))
    return packages, warnings


def _without_lines(warning: str) -> str:
    """Drop the line number so a warning that only moved still matches."""
    return re.sub(r":\d+:", ":", warning)


def main(argv: list[str] | None = None) -> int:
    """Exit 1 if the PR adds anything that needs review, a new warning, or something
    we couldn't fully check. See pipsentry.policy for the exit codes.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("base", help="Base commit")
    parser.add_argument("head", help="Head commit")
    args = parser.parse_args(argv)
    try:
        before, before_warnings = inventory(args.base)
        after, after_warnings = inventory(args.head)
    except (subprocess.CalledProcessError, OSError, ValueError) as exc:
        render_terminal({}, [f"Could not compare Git trees ({type(exc).__name__})"])
        return EXIT_FAILED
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
    reports, errors = inspect_packages(named_targets(after - before), PyPIClient())
    warnings = new_warnings + errors
    verdicts = {name: verdict(report) for name, report in reports.items()}
    for name, report in reports.items():
        report["verdict"] = str(verdicts[name])
    render_terminal(reports, warnings)
    return EXIT_FAILED if gate_fails(verdicts.values(), "review", warnings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
