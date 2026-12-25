"""Command-line interface."""

import argparse
import logging
import re
import sys
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import NoReturn

from packaging.requirements import Requirement
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import Version

from pipsentry import __version__
from pipsentry.checks.registry import ExistenceCheck, MetadataCheck, release_history
from pipsentry.checks.releases import check_release, select_release
from pipsentry.checks.typos import TyposquatCheck
from pipsentry.extract import (
    ExtractionResult,
    extract_manifest,
    extract_project,
)
from pipsentry.models import Finding, Target, named_targets
from pipsentry.policy import (
    EXIT_FAILED,
    EXIT_OK,
    EXIT_USAGE,
    MAX_WORKERS,
    THRESHOLDS,
    Verdict,
    gate_fails,
    verdict,
    worst,
)
from pipsentry.pypi_client import PyPIClient, PyPIError
from pipsentry.report import (
    display_path,
    json_output,
    render_terminal,
    sarif_report,
)
from pipsentry.scoring import PARTIAL_SIGNALS, is_incomplete, score_findings
from pipsentry.static_analysis.analyzer import StaticAnalysisCheck, analyze_local

logger = logging.getLogger(__name__)


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse repeats rejected values, even before the scanner starts.
        if "//" in message or "@" in message or "invalid choice" in message:
            message = "Invalid arguments. Use --help to see supported options."
        super().error(message)


def _iso(moment: float) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Inspector:
    """Every check for one target. Shared by all lookup threads, so it keeps no state."""

    def __init__(self, client: PyPIClient | None, download: bool):
        self.client = client
        self.typos = TyposquatCheck()
        if client is not None:
            self.existence = ExistenceCheck(client)
            self.metadata = MetadataCheck(client)
            self.static = StaticAnalysisCheck(client) if download else None

    def run(self, label: str, target: Target) -> tuple[dict | None, list[str]]:
        """A report and any problems. Typo results survive a registry failure."""
        errors: list[str] = []
        try:
            findings = self.typos.run(target.name)
        except InvalidName:
            return None, [f"{label}: invalid package name. Supply a PyPI project name."]
        logger.info("Inspecting %s", target.name)
        report = target.describe()
        if self.client is not None and not target.public:
            findings.append(
                Finding("incomplete", "Non-default source. Public PyPI lookup skipped.")
            )
        elif self.client is not None:
            try:
                self._registry(target, findings, report)
            except PyPIError as exc:
                errors.append(f"{label}: {exc}")
                findings.append(Finding("incomplete", str(exc)))
        return _report(findings, report), errors

    def _registry(self, target: Target, findings: list[Finding], report: dict) -> None:
        name = target.name
        project = self.client.get(name)
        # Say how old the advisory and release data is, because it may be cached.
        fetched = getattr(self.client, "fetched_at", lambda *_: None)(name)
        if fetched is not None:
            report["freshness"] = {"metadata": _iso(fetched)}
        if project is None:
            if target.guessed:
                findings.append(
                    Finding(
                        "unresolved_import",
                        "Undeclared import with no PyPI project of that name. It "
                        "may be a local or renamed module.",
                    )
                )
            else:
                findings.extend(self.existence.run(name))
            return
        history = release_history(project)
        findings.extend(self.existence.run(name, history))
        findings.extend(self.metadata.run(name, history))
        release = select_release(project, target, self.client)
        if release is None:
            findings.append(
                Finding(
                    "missing_release",
                    f"No PyPI release matches {name}{target.specifier}.",
                )
            )
            return
        version = release["info"].get("version")
        if version:
            report["version"] = version
        signals, files = check_release(target, release)
        findings.extend(signals)
        if self.static:
            findings.extend(self.static.run(name, files))


def inspect_packages(
    packages: set[str] | dict[str, Target],
    client: PyPIClient | None,
    download: bool = True,
) -> tuple[dict, list[str]]:
    """Inspect every target, a few at a time. Results are always in name order."""
    targets = (
        packages
        if isinstance(packages, dict)
        else {name: Target(name) for name in packages}
    )
    ordered = sorted(targets.items())
    inspector = _Inspector(client, download)
    if client is None or len(ordered) < 2:
        results = [inspector.run(label, target) for label, target in ordered]
    else:
        with ThreadPoolExecutor(MAX_WORKERS) as pool:
            results = list(pool.map(lambda item: inspector.run(*item), ordered))
    reports, errors = {}, []
    for (label, _), (report, problems) in zip(ordered, results, strict=True):
        errors += problems
        if report is not None:
            reports[label] = report
    return reports, errors


def _report(findings: list[Finding], metadata: dict) -> dict:
    items = [asdict(f) for f in findings]
    return {**metadata, "findings": items, "risk": score_findings(items)}


def extract(path: Path) -> ExtractionResult:
    """Pick an extractor based on what kind of path this is."""
    if path.is_dir() or path.suffix == ".py":
        return extract_project(path)
    # ``-r ../common.txt`` is fine inside the project you're in, but not outside it.
    cwd = Path.cwd().resolve()
    boundary = cwd if path.resolve().is_relative_to(cwd) else path.parent
    return extract_manifest(path, boundary=boundary)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the exit code (see the README for what each means)."""
    parser = _ArgumentParser(
        prog="pipsentry",
        description="Review Python projects and dependency changes before you install.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser(
        "audit",
        help="Audit a local folder offline",
        description=(
            "Show every high-risk finding with its path. "
            "Group medium and low findings by type and count."
        ),
    )
    audit.add_argument(
        "folder",
        nargs="?",
        default=".",
        help="Folder to review (default: current directory)",
    )
    audit_output = audit.add_mutually_exclusive_group()
    audit_output.add_argument(
        "--details",
        action="store_true",
        help="Show every recorded finding with its location",
    )
    audit_output.add_argument(
        "--json",
        action="store_true",
        help="Include all recorded paths and reasons in JSON",
    )
    audit.add_argument(
        "--html",
        type=Path,
        metavar="FILE",
        help="Also create a searchable offline HTML report (new file only)",
    )
    audit.add_argument(
        "--fail-on",
        choices=tuple(THRESHOLDS),
        default="block",
        help="Lowest result that fails (default: block). medium and high are aliases",
    )
    audit.add_argument(
        "--require-auth",
        action="store_true",
        help="Ask the operating system to verify you before reading anything",
    )
    audit.add_argument(
        "--include-ignored",
        action="store_true",
        help="Also audit virtual environments, node_modules and gitignored files",
    )
    diff = commands.add_parser(
        "diff",
        help="Compare two dependency files offline",
        description="Compare names, version constraints, source types and SHA-256 pins offline.",
    )
    diff.add_argument(
        "before",
        type=Path,
        help="Original requirements file, pyproject.toml or lockfile",
    )
    diff.add_argument("after", type=Path, help="Updated dependency file")
    diff.add_argument(
        "--json", action="store_true", help="Output JSON including full SHA-256 pins"
    )
    diff.add_argument(
        "--fail-on-change", action="store_true", help="Exit 1 if dependencies differ"
    )
    scan = commands.add_parser(
        "scan", help="Inspect dependencies from a file or directory"
    )
    scan.add_argument(
        "path", help="Manifest, lockfile, source tree, .tar.gz, .zip or .whl"
    )
    scan.add_argument(
        "--sha256", metavar="HEX", help="Verify a local archive before analysis"
    )
    check = commands.add_parser("check", help="Inspect one or more packages")
    check.add_argument(
        "package",
        nargs="+",
        help="PyPI names or quoted requirements, e.g. requests==2.32.3",
    )
    for command in (scan, check):
        output = command.add_mutually_exclusive_group()
        output.add_argument("--json", action="store_true", help="Output JSON")
        output.add_argument("--sarif", action="store_true", help="Output SARIF")
        gate = command.add_mutually_exclusive_group()
        gate.add_argument(
            "--fail-on",
            choices=tuple(THRESHOLDS),
            default="block",
            help="Lowest result that fails (default: block). medium and high are "
            "aliases",
        )
        gate.add_argument(
            "--fail-on-high",
            dest="fail_on",
            action="store_const",
            const="block",
            help="Same as --fail-on block",
        )
        command.add_argument(
            "--offline",
            action="store_true",
            help="No network or registry cache. Check names only, or analyze a local archive.",
        )
        command.add_argument(
            "--no-cache", action="store_true", help="Bypass the metadata disk cache"
        )
        command.add_argument(
            "--no-snippets",
            action="store_true",
            help="Omit source excerpts from reports",
        )
        command.add_argument(
            "--strict",
            action="store_true",
            help="Require source coverage, including otherwise tolerated gaps",
        )
        command.add_argument(
            "--no-download",
            dest="download",
            action="store_false",
            help="Skip downloading archives: run only the name and metadata checks",
        )
        command.add_argument(
            "-v", "--verbose", action="store_true", help="Log progress to stderr"
        )
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        parser.error("Unrecognized arguments. Use --help to see supported options.")
    if args.command == "audit":
        from pipsentry.audit import run

        return run(
            Path(args.folder),
            args.json,
            details=args.details,
            html=args.html,
            fail_on=args.fail_on,
            require_auth=args.require_auth,
            include_ignored=args.include_ignored,
        )
    if args.command == "diff":
        from pipsentry.diff import compare

        return compare(args.before, args.after, args.json, args.fail_on_change)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    warnings: list[str] = []
    origins: dict[str, tuple[str, int]] = {}
    local = None
    if args.command == "check":
        result = ExtractionResult()
        for index, value in enumerate(args.package, 1):
            try:
                req = Requirement(value)
                if req.url:
                    raise ValueError
                for clause in req.specifier:
                    if clause.operator == "===":
                        Version(clause.version)
                result.add(
                    req.name,
                    "",
                    index,
                    str(req.specifier),
                    extras=frozenset(map(canonicalize_name, req.extras)),
                    marker=str(req.marker or ""),
                )
            except (ValueError, RecursionError):
                warnings.append(
                    f"Argument {index}: Invalid requirement. Supply a PyPI name and optional version specifier."
                )
        packages = named_targets(result.declarations)
    else:
        path = Path(args.path)
        if (
            "://" in args.path
            or args.path.replace("\\", "/").startswith("//")
            or not path.exists()
        ):
            parser.exit(
                EXIT_USAGE, "PipSentry: scan requires an existing local path.\n"
            )
        if not path.is_dir() and path.name.endswith((".tar.gz", ".whl", ".zip")):
            local = path
            if args.sha256 is not None and not re.fullmatch(
                "[a-fA-F0-9]{64}", args.sha256
            ):
                parser.error("--sha256 requires 64 hexadecimal characters")
        else:
            if args.sha256 is not None:
                parser.error("--sha256 requires a local package archive")
            result = extract(path)
            packages = named_targets(result.declarations)
            warnings = result.warnings
            origins = {key: result.declarations[t] for key, t in packages.items()}
    if local is not None:
        mode = "archive"
        findings, digest = analyze_local(local, args.sha256)
        reports = {local.name: _report(findings, {"sha256": digest})}
        origins[local.name] = (str(local), 1)
    else:
        mode = "offline" if args.offline else ("full" if args.download else "metadata")
        if args.strict and mode != "full":
            parser.error("--strict requires archive analysis")
        client = None
        if not args.offline:
            client = PyPIClient(ttl=0) if args.no_cache else PyPIClient()
        reports, errors = inspect_packages(
            packages, client, download=args.download and not args.offline
        )
        warnings.extend(errors)

    source_checked = mode in {"full", "archive"} and bool(reports) and not warnings
    gaps = PARTIAL_SIGNALS | {"missing", "missing_release"}
    for name, report in reports.items():
        items = report["findings"]
        if args.no_snippets:
            for item in items:
                item["snippet"] = None
        if is_incomplete(items):
            source_checked = False
        elif any(f["check"] in gaps for f in items):
            source_checked = False
            if args.strict:
                warnings.append(
                    f"{name}: source coverage required by --strict is unavailable"
                )
    # The user asked to skip these checks, so they do not fail the command. They are
    # still missing, so the result is not a PASS either.
    limited = mode in ("offline", "metadata")
    base = {name: verdict(report) for name, report in reports.items()}
    for name, report in reports.items():
        shown = base[name]
        if limited and shown is not Verdict.BLOCK:
            shown = Verdict.INCOMPLETE
        report["verdict"] = str(shown)
    failed = gate_fails(base.values(), args.fail_on, warnings)
    overall = worst(Verdict(r["verdict"]) for r in reports.values())
    if warnings and overall is not Verdict.BLOCK:
        overall = Verdict.INCOMPLETE
    if args.sarif:
        json_output(
            sarif_report(
                reports, warnings, origins, source_checked=source_checked, mode=mode
            )
        )
    elif args.json:
        for name, report in reports.items():
            if name in origins:
                path, line = origins[name]
                report["declared_at"] = f"{display_path(path)}:{line}"
        json_output(
            {
                "packages": reports,
                "warnings": warnings,
                "verdict": str(overall),
                "source_checked": source_checked,
                "mode": mode,
            }
        )
    else:
        render_terminal(reports, warnings, source_checked=source_checked, mode=mode)
    return EXIT_FAILED if failed else EXIT_OK


def deprecated_main(argv: Sequence[str] | None = None) -> int:
    """The old ``sentry`` command, which Sentry's own CLI also installs."""
    print(
        "The 'sentry' command is deprecated and will be removed in the next release: "
        "use 'pipsentry'.",
        file=sys.stderr,
    )
    return main(argv)
