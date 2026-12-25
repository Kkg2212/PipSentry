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
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from pipsentry.cli import _Inspector, as_findings, expand, inspect_packages
from pipsentry.compare import compare_releases
from pipsentry.environment import Environment
from pipsentry.extract import ExtractionResult, extract_manifest, is_manifest
from pipsentry.locks import MAX_LOCK, is_lock
from pipsentry.models import Finding, Target, named_targets
from pipsentry.policy import EXIT_FAILED, MAX_WORKERS, gate_fails, verdict
from pipsentry.pypi_client import PyPIClient, PyPIError
from pipsentry.report import render_terminal
from pipsentry.settings import PolicyError, Settings, parse_settings
from pipsentry.tree import Tree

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


def inventory(
    ref: str, extra: ExtractionResult | None = None
) -> tuple[set[Target], list[tuple[str, bytes]]]:
    """Dependency names declared in the manifests at ``ref``.

    ``extra`` collects constraints and lockfile edges, which only matter for the
    dependency tree.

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
            if extra is not None:
                extra.constraints += result.constraints
                for name, needs in result.edges.items():
                    extra.edges.setdefault(name, set()).update(needs)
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


def base_policy(ref: str) -> Settings:
    """The policy of the base commit. A pull request must not approve itself."""
    names = git("ls-tree", "--name-only", ref, "pyproject.toml").split()
    if not names:
        return Settings()
    return parse_settings(git("cat-file", "blob", f"{ref}:pyproject.toml"))


def upgrades(before: Tree, reports: dict[str, dict]) -> dict[str, tuple[str, str]]:
    """{label: (old version, new version)} for packages that both sides install."""
    old: dict[str, set[str]] = {}
    for target in before.targets:
        pins = [s.version for s in SpecifierSet(target.specifier) if s.operator == "=="]
        version = target.resolved or (pins[0] if len(pins) == 1 else "")
        if version and "*" not in version:
            old.setdefault(canonicalize_name(target.name), set()).add(version)
    found = {}
    for label, report in reports.items():
        known = old.get(canonicalize_name(report["name"]), set())
        version = report.get("version")
        if version and known and version not in known:
            found[label] = (max(known, key=Version), version)
    return found


def add_changes(
    before: Tree, reports: dict[str, dict], client: PyPIClient, settings: Settings
) -> None:
    """Say what each upgraded package can do that its old version could not."""
    env = Environment.current()
    inspector = _Inspector(None, False, env, False, settings)

    def compare(item: tuple[str, tuple[str, str]]) -> tuple[str, dict]:
        label, (old, new) = item
        report = reports[label]
        try:
            found, details = compare_releases(client, report["name"], old, new, env)
        except PyPIError as exc:
            found = [Finding("incomplete", f"Could not compare with {old}: {exc}")]
            details = {"changes": None, "from": old}
        kept = {k: v for k, v in report.items() if k not in ("findings", "risk")}
        kept |= {"changes": details["changes"], "from": old}
        # The release itself was inspected already. Its gaps are listed there.
        findings = as_findings(report["findings"])
        known = {f.check for f in findings}
        findings += [
            f for f in found if f.check != "incomplete" or f.check not in known
        ]
        return label, inspector.report(report["name"], findings, kept)

    with ThreadPoolExecutor(MAX_WORKERS) as pool:
        reports.update(pool.map(compare, upgrades(before, reports).items()))


def trees_of(
    before: set[Target],
    after: set[Target],
    old: ExtractionResult,
    new: ExtractionResult,
    client: PyPIClient,
) -> tuple[Tree, Tree]:
    """The changed packages, and every indirect one that is new or has a new version.

    Both sides are resolved in full. A changed package can force another version of
    something that an unchanged package already needed. Also returns the old side.
    """

    def resolved(targets: set[Target], details: ExtractionResult) -> Tree:
        result = ExtractionResult(constraints=details.constraints, edges=details.edges)
        result.declarations = {t: ("", 1) for t in sorted(targets, key=str)}
        return expand(result, client, Environment.current(), download=True)

    tree = resolved(after, new)
    base = resolved(before, old)
    if not any(t.via for t in tree.targets) and not tree.problems:
        tree.targets = [t for t in tree.targets if t not in before]
        return tree, base
    known = {(canonicalize_name(t.name), t.specifier) for t in base.targets if t.via}
    tree.targets = [
        t
        for t in tree.targets
        if (
            (canonicalize_name(t.name), t.specifier) not in known
            if t.via
            else t not in before
        )
    ]
    # A gap about one package may be old. A failed resolution hides new packages.
    if not tree.failed:
        tree.problems = [p for p in tree.problems if p not in base.problems]
    return tree, base


def tree_of(*args) -> Tree:
    return trees_of(*args)[0]


def main(argv: list[str] | None = None) -> int:
    """Exit 1 if the PR adds anything that needs review, a new warning, or something
    we couldn't fully check. See pipsentry.policy for the exit codes.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("base", help="Base commit")
    parser.add_argument("head", help="Head commit")
    args = parser.parse_args(argv)
    try:
        old, new = ExtractionResult(), ExtractionResult()
        before, before_warnings = inventory(args.base, old)
        after, after_warnings = inventory(args.head, new)
        settings = base_policy(args.base)
    except PolicyError as exc:
        render_terminal({}, [f"The policy of the base branch cannot be used: {exc}"])
        return EXIT_FAILED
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
    client = PyPIClient()
    problems, base = [], Tree([])
    targets = after - before
    if targets or old.constraints != new.constraints:
        tree, base = trees_of(before, after, old, new, client)
        targets, problems = tree.targets, tree.problems
    reports, errors = inspect_packages(
        named_targets(targets), client, settings=settings
    )
    add_changes(base, reports, client, settings)
    warnings = new_warnings + problems + errors
    verdicts = {name: verdict(report) for name, report in reports.items()}
    for name, report in reports.items():
        report["verdict"] = str(verdicts[name])
    render_terminal(reports, warnings)
    return EXIT_FAILED if gate_fails(verdicts.values(), "review", warnings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
