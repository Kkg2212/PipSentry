"""Command-line interface."""

import argparse
import logging
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import NoReturn

from packaging.utils import InvalidName

from pipsentry import __version__
from pipsentry.checks.registry import ExistenceCheck, MetadataCheck
from pipsentry.checks.typos import TyposquatCheck
from pipsentry.extract import (
    ExtractionResult,
    extract_pyproject,
    extract_requirements,
    extract_source,
)
from pipsentry.models import Check, Finding
from pipsentry.pypi_client import PyPIClient, PyPIError
from pipsentry.report import (
    display_path,
    json_output,
    render_terminal,
    sarif_report,
)
from pipsentry.scoring import is_incomplete, score_findings
from pipsentry.static_analysis.analyzer import StaticAnalysisCheck

logger = logging.getLogger(__name__)


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse repeats rejected values, even before the scanner starts.
        if "//" in message or "@" in message:
            message = "Invalid arguments. Use --help to see supported options."
        super().error(message)


def inspect_packages(
    packages: set[str], client: PyPIClient, download: bool = True
) -> tuple[dict, list[str]]:
    """Run every check on each name and collect the results.

    The typo check doesn't need the network, so it runs first and still reports
    when PyPI is down. Once a registry check fails for a package, the rest would
    fail the same way, so they're skipped and the package is marked incomplete.
    With ``download=False`` no archives are fetched and source code isn't read.
    """
    offline_check = TyposquatCheck()
    registry_checks: list[Check] = [ExistenceCheck(client), MetadataCheck(client)]
    if download:
        registry_checks.append(StaticAnalysisCheck(client))
    reports = {}
    errors = []
    for package in sorted(packages):
        # Validate before logging or using the input as a report key. InvalidName
        # repeats the entire argument, which could be an authenticated URL.
        try:
            findings = offline_check.run(package)
        except InvalidName:
            errors.append("Invalid package name. Supply a PyPI project name.")
            continue
        logger.info("Inspecting %s", package)
        for check in registry_checks:
            try:
                findings.extend(check.run(package))
            except PyPIError as exc:
                errors.append(f"{package}: {exc}")
                findings.append(Finding("incomplete", f"{type(check).__name__}: {exc}"))
                break
        items = [asdict(finding) for finding in findings]
        reports[package] = {"findings": items, "risk": score_findings(items)}
    return reports, errors


def extract(path: Path) -> ExtractionResult:
    """Pick an extractor based on what kind of path this is."""
    if path.is_dir() or path.suffix == ".py":
        return extract_source(path)
    if path.name == "pyproject.toml":
        return extract_pyproject(path)
    # ``-r ../common.txt`` is fine inside the project you're in, but not outside it.
    cwd = Path.cwd().resolve()
    boundary = cwd if path.resolve().is_relative_to(cwd) else path.parent
    return extract_requirements(path, boundary=boundary)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the exit code (see the README for what each means)."""
    parser = _ArgumentParser(
        prog="pipsentry",
        description="Check Python dependencies for supply-chain risk before installing them.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser(
        "scan", help="Inspect dependencies from a file or directory"
    )
    scan.add_argument(
        "path", help="Requirements file, pyproject.toml or source directory"
    )
    check = commands.add_parser("check", help="Inspect a single package")
    check.add_argument("package", help="PyPI package name")
    for command in (scan, check):
        output = command.add_mutually_exclusive_group()
        output.add_argument("--json", action="store_true", help="Output JSON")
        output.add_argument("--sarif", action="store_true", help="Output SARIF")
        command.add_argument(
            "--fail-on-high",
            action="store_true",
            help="Return exit code 1 for high-risk findings",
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
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    warnings: list[str] = []
    origins: dict[str, tuple[str, int]] = {}
    if args.command == "check":
        packages = {args.package}
    else:
        path = Path(args.path)
        if "://" in args.path or not path.exists():
            parser.exit(2, "PipSentry: scan requires an existing local path.\n")
        result = extract(path)
        packages, warnings, origins = result.packages, result.warnings, result.origins
    reports, errors = inspect_packages(packages, PyPIClient(), download=args.download)
    warnings.extend(errors)
    if args.sarif:
        json_output(sarif_report(reports, warnings, origins))
    elif args.json:
        for name, report in reports.items():
            if name in origins:
                path, line = origins[name]
                report["declared_at"] = f"{display_path(path)}:{line}"
        json_output(
            {
                "packages": reports,
                "warnings": warnings,
                "source_checked": args.download,
            }
        )
    else:
        render_terminal(reports, warnings, source_checked=args.download)
    incomplete = any(is_incomplete(report["findings"]) for report in reports.values())
    high = any(report["risk"]["severity"] == "high" for report in reports.values())
    return 1 if warnings or incomplete or (args.fail_on_high and high) else 0
