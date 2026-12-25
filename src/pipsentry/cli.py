"""Command-line interface."""

import argparse
import logging
import re
import sys
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import NoReturn

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import Version

from pipsentry import __version__
from pipsentry.artifacts import differences
from pipsentry.checks.registry import ExistenceCheck, MetadataCheck, release_history
from pipsentry.checks.releases import check_release, index_entry, select_release
from pipsentry.checks.trust import (
    COOLDOWN_DAYS,
    ProvenanceCheck,
    cooldown,
    project_status,
)
from pipsentry.checks.typos import TyposquatCheck
from pipsentry.environment import EXAMPLES, Environment, TargetError
from pipsentry.extract import (
    ExtractionResult,
    extract_manifest,
    extract_project,
)
from pipsentry.models import Finding, Target, named_targets
from pipsentry.pip_report import extract_pip_report, is_pip_report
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
from pipsentry.schema import describe, document
from pipsentry.scoring import PARTIAL_SIGNALS, is_incomplete, score_findings
from pipsentry.selection import installable_wheels, parse_files, usable_files
from pipsentry.settings import PolicyError, Settings, load_settings
from pipsentry.static_analysis.analyzer import StaticAnalysisCheck, examine_local
from pipsentry.static_analysis.facts import Facts
from pipsentry.tree import Tree, resolve

logger = logging.getLogger(__name__)


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse repeats rejected values, even before the scanner starts.
        if "//" in message or "@" in message or "invalid choice" in message:
            message = "Invalid arguments. Use --help to see supported options."
        super().error(message)


def _days(text: str) -> int:
    if not re.fullmatch(r"[0-9]{1,4}", text):
        raise argparse.ArgumentTypeError("expected a number of days")
    return int(text)


def _version(text: str) -> str:
    try:
        return str(Version(text))
    except ValueError:
        raise argparse.ArgumentTypeError("expected a version such as 1.2.3") from None


def _date(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a date such as 2026-07-01") from None


def _output_options(command: argparse.ArgumentParser) -> None:
    output = command.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="Output JSON")
    output.add_argument("--sarif", action="store_true", help="Output SARIF")
    command.add_argument(
        "--html",
        type=Path,
        metavar="FILE",
        help="Also create a searchable offline HTML report (new file only)",
    )
    gate = command.add_mutually_exclusive_group()
    gate.add_argument(
        "--fail-on",
        choices=tuple(THRESHOLDS),
        help="Lowest result that fails (default: block). medium and high are aliases",
    )
    gate.add_argument(
        "--fail-on-high",
        dest="fail_on",
        action="store_const",
        const="block",
        help="Same as --fail-on block",
    )
    command.add_argument(
        "--no-snippets", action="store_true", help="Omit source excerpts from reports"
    )


def _target_option(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--target",
        metavar="PYTHON-PLATFORM",
        help=f"Environment to select releases for, such as {EXAMPLES} "
        "(default: this one)",
    )


def _download_options(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--offline",
        action="store_true",
        help="No network or registry cache. Check names only, or analyze a local archive.",
    )
    command.add_argument(
        "--all-wheels",
        action="store_true",
        help="Download and read every wheel, not only the one for the target",
    )
    command.add_argument(
        "--no-deps",
        dest="deps",
        action="store_false",
        help="Only look at the named packages, not at what they depend on",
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


def _shared_options(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--cooldown",
        type=_days,
        metavar="DAYS",
        help="Flag releases newer than this, pinned or not "
        f"(default: {COOLDOWN_DAYS}, 0 turns it off)",
    )
    command.add_argument(
        "--policy",
        type=Path,
        metavar="FILE",
        help="Read [tool.pipsentry] from this file (default: ./pyproject.toml)",
    )
    command.add_argument(
        "--no-cache", action="store_true", help="Bypass the metadata disk cache"
    )
    command.add_argument(
        "-v", "--verbose", action="store_true", help="Log progress to stderr"
    )


def _iso(moment: float) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _not_installable(name, target, index, env) -> tuple[str, str]:
    """A version that does not exist is an error. One for other systems is a gap."""
    wanted = SpecifierSet(target.specifier)
    versions = parse_files(name, index["files"]) if index else []
    if any(wanted.contains(f.version, prereleases=True) for f in versions):
        return "incomplete", (
            f"No release of {name}{target.specifier} fits {env.name}, so there was "
            "nothing to check. Choose the system you install on with --target."
        )
    return "missing_release", f"PyPI has no release of {name}{target.specifier}."


class _Inspector:
    """Every check for one target. Shared by all lookup threads, so it keeps no state."""

    def __init__(
        self,
        client: PyPIClient | None,
        download: bool,
        env: Environment | None,
        all_wheels: bool,
        settings: Settings | None = None,
    ):
        self.client = client
        self.settings = settings or Settings()
        days = self.settings.cooldown_days
        self.cooldown_days = COOLDOWN_DAYS if days is None else days
        self.env = env or Environment.current()
        self.typos = TyposquatCheck()
        if client is not None:
            self.existence = ExistenceCheck(client)
            self.metadata = MetadataCheck(client)
            self.provenance = ProvenanceCheck(client)
            self.static = (
                StaticAnalysisCheck(client, env=self.env, all_wheels=all_wheels)
                if download
                else None
            )

    def run(self, label: str, target: Target) -> tuple[dict | None, list[str]]:
        """A report and any problems. Typo results survive a registry failure."""
        errors: list[str] = []
        try:
            findings = self.typos.run(target.name)
        except InvalidName:
            return None, [f"{label}: invalid package name. Supply a PyPI project name."]
        logger.info("Inspecting %s", target.name)
        report = {"name": canonicalize_name(target.name), **target.describe()}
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
        return self.report(target.name, findings, report), errors

    def report(self, name: str, findings: list[Finding], metadata: dict) -> dict:
        items = [asdict(f) for f in findings]
        notes = self.settings.apply(
            name, metadata.get("version"), metadata.get("files", []), items
        )
        items += [asdict(Finding(**note)) for note in notes]
        return {
            **metadata,
            "findings": describe(canonicalize_name(name), items),
            "risk": score_findings(items),
        }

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
        index = self.client.index(name)
        findings.extend(project_status(index["status"] if index else "active"))
        if any(f.check == "quarantined" for f in findings):
            return  # PyPI serves no files, so there is nothing else to check.
        history = release_history(project)
        findings.extend(self.existence.run(name, history))
        findings.extend(self.metadata.run(name, history))
        chosen = select_release(project, index, target, self.client, self.env)
        if chosen is None:
            findings.append(
                Finding(
                    *_not_installable(name, target, index, self.env),
                )
            )
            return
        release, files = chosen
        version = release["info"].get("version")
        if version:
            report["version"] = version
        osv, available = [], []
        if version:
            osv, available = self._trust(
                target, Version(version), index, findings, report
            )
        signals, files = check_release(target, release, files, osv, available)
        findings.extend(signals)
        if self.static:
            found, coverage = self.static.examine(files)
            findings.extend(found)
            findings.extend(self.build_requirements(coverage.facts.get("sdist")))
            report["coverage"] = {"target": self.env.name, **coverage.report()}
            if len(coverage.facts) == 2:
                changes = differences(coverage.facts["sdist"], coverage.facts["wheel"])
                report["coverage"]["wheel_differences"] = changes

    def _trust(
        self,
        target: Target,
        version: Version,
        index: dict,
        findings: list[Finding],
        report: dict,
    ) -> tuple[list[dict], set[Version]]:
        """Advisories, release age and provenance. One failed lookup is one gap.

        Returns OSV's records and the versions that could be installed instead.
        """
        name = target.name
        files = parse_files(name, index["files"])
        here = usable_files(files, Target(name), self.env)
        considered = [
            f
            for f in here
            if f.version == version
            and (not target.hashes or f["sha256"] in target.hashes)
        ]
        osv: list[dict] = []

        def lookup(run) -> None:
            try:
                run()
            except PyPIError as exc:
                findings.append(Finding("incomplete", str(exc)))

        def known() -> None:
            osv.extend(self.client.osv(name, str(version)))

        def age() -> None:
            findings.extend(
                cooldown(
                    self.client,
                    name,
                    version,
                    files,
                    considered,
                    days=self.cooldown_days,
                    now=datetime.now(UTC),
                )
            )

        def built() -> None:
            # The files that would be used: the best wheel and the source archive.
            wheels = installable_wheels(considered, self.env)[:1]
            chosen = wheels + [f for f in considered if not f.wheel][:1]
            report["files"] = [
                {"filename": f["filename"], "sha256": f["sha256"]} for f in chosen
            ]
            found, report["provenance"] = self.provenance.run(
                name, version, files, chosen
            )
            findings.extend(found)

        for step in (known, age, built):
            lookup(step)
        return osv, {
            f.version
            for f in here
            if not f["yanked"]
            and (version.is_prerelease or not f.version.is_prerelease)
        }

    def build_requirements(self, facts: Facts | None) -> list[Finding]:
        """pip downloads and runs these to build the sdist."""
        found = []
        for text in facts.build_requires if facts else ():
            try:
                name = Requirement(text).name
                hits = self.typos.run(name)
            except (InvalidRequirement, InvalidName):
                continue
            found += [
                Finding(hit.check, f"Required to build the sdist: {name}. {hit.reason}")
                for hit in hits
            ]
        return found


def expand(
    result: ExtractionResult,
    client: PyPIClient,
    env: Environment,
    *,
    download: bool,
) -> Tree:
    """Everything that installing the declared targets would bring along."""
    static = StaticAnalysisCheck(client, env=env) if download else None

    def sdist_metadata(file: dict) -> dict:
        entry = index_entry(file, wheel=False)
        return static._inspect(entry).facts.metadata

    return resolve(
        list(result.declarations),
        result.constraints,
        client,
        env,
        sdist_metadata if static else None,
        edges=result.edges,
    )


def inspect_packages(
    packages: set[str] | dict[str, Target],
    client: PyPIClient | None,
    download: bool = True,
    *,
    env: Environment | None = None,
    all_wheels: bool = False,
    settings: Settings | None = None,
) -> tuple[dict, list[str]]:
    """Inspect every target, a few at a time. Results are always in name order."""
    targets = (
        packages
        if isinstance(packages, dict)
        else {name: Target(name) for name in packages}
    )
    ordered = sorted(targets.items())
    inspector = _Inspector(client, download, env, all_wheels, settings)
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


def origins_of(result: ExtractionResult) -> list[tuple[Target, tuple[str, int]]]:
    """Declarations in reverse, so a dict keeps the first place a name appears."""
    return list(reversed(result.declarations.items()))


def extract(path: Path) -> ExtractionResult:
    """Pick an extractor based on what kind of path this is."""
    if path.is_dir() or path.suffix == ".py":
        return extract_project(path)
    # ``-r ../common.txt`` is fine inside the project you're in, but not outside it.
    cwd = Path.cwd().resolve()
    boundary = cwd if path.resolve().is_relative_to(cwd) else path.parent
    return extract_manifest(path, boundary=boundary)


def _requirements(values: list[str], warnings: list[str]) -> ExtractionResult:
    """Requirements from the command line."""
    result = ExtractionResult()
    for index, value in enumerate(values, 1):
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
    return result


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
    compare = commands.add_parser(
        "compare",
        help="Show what a new release can do that an older one could not",
        description="Read two releases of a package and report new behaviour, startup "
        "files, commands, dependencies, compiled files and publishers.",
    )
    compare.add_argument("package", help="PyPI name")
    compare.add_argument("old", type=_version, help="Version to compare with")
    compare.add_argument("new", type=_version, help="Version to judge")
    installed = commands.add_parser(
        "env",
        help="Inspect an installed environment without importing its packages",
        description="Compare installed files with their RECORD, read their code as data "
        "and look up each release.",
    )
    installed.add_argument(
        "path",
        nargs="?",
        type=Path,
        help="Virtual environment or site-packages folder (default: the active one, "
        "or ./.venv)",
    )
    approve = commands.add_parser(
        "approve",
        help="Write hashes of packages that pass, for pip --require-hashes",
        description="Check requirements and everything they need. If all pass, write "
        "a requirements file with the hash of each file that was read.",
    )
    approve.add_argument("package", nargs="*", help="Requirements to approve")
    approve.add_argument(
        "-r", "--requirement", type=Path, metavar="FILE", help="Read them from a file"
    )
    approve.add_argument(
        "-o", "--output", type=Path, metavar="FILE", help="Write here, not to stdout"
    )
    approve.add_argument(
        "--reason",
        help="Accept REVIEW findings for this reason and record that in the policy file",
    )
    approve.add_argument(
        "--expires",
        type=_date,
        metavar="YYYY-MM-DD",
        help="Last day the accepted findings stay accepted",
    )
    for command in (scan, check):
        _download_options(command)
    for command in (scan, check, compare, installed):
        _output_options(command)
    for command in (scan, check, compare, approve):
        _target_option(command)
    for command in (scan, check, compare, installed, approve):
        _shared_options(command)
    installed.add_argument(
        "--offline",
        action="store_true",
        help="Read the files only. Do not look up advisories or releases",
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
    try:
        settings = load_settings(args.policy)
    except PolicyError as exc:
        parser.exit(EXIT_USAGE, f"PipSentry: the policy cannot be used: {exc}\n")
    if args.cooldown is not None:
        settings = replace(settings, cooldown_days=args.cooldown)
    args.fail_on = getattr(args, "fail_on", None) or settings.fail_on or "block"
    args.target = getattr(args, "target", None) or settings.target
    try:
        env = Environment.parse(args.target) if args.target else None
    except TargetError as exc:
        parser.error(str(exc))
    if args.command == "env":
        return _env(parser, args, settings)
    if args.command == "compare":
        return _compare(args, settings, env)
    if args.command == "approve":
        return _approve(parser, args, settings, env)
    warnings: list[str] = []
    origins: dict[str, tuple[str, int]] = {}
    local = None
    dependencies = None
    if args.command == "check":
        result = _requirements(args.package, warnings)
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
            if is_pip_report(path):
                result, reported = extract_pip_report(path)
                env = env or reported
            else:
                result = extract(path)
            packages = named_targets(result.declarations)
            warnings = result.warnings
            origins = {key: result.declarations[t] for key, t in packages.items()}
    if local is not None:
        mode = "archive"
        examination, digest = examine_local(local, args.sha256)
        findings = examination.findings
        inspector = _Inspector(None, False, None, False, settings)
        findings += inspector.build_requirements(examination.facts)
        project = examination.facts.metadata
        files = {"files": [{"filename": local.name, "sha256": digest}]}
        if project.get("version"):
            files["version"] = project["version"]
        name = project.get("name") or local.name
        reports = {
            local.name: inspector.report(name, findings, {"sha256": digest, **files})
        }
        origins[local.name] = (str(local), 1)
    else:
        mode = "offline" if args.offline else ("full" if args.download else "metadata")
        if args.strict and mode != "full":
            parser.error("--strict requires archive analysis")
        client = None
        if not args.offline:
            client = _client(args)
        if client is not None and args.deps:
            tree = expand(
                result, client, env or Environment.current(), download=args.download
            )
            warnings += tree.problems
            declared = {canonicalize_name(t.name): w for t, w in origins_of(result)}
            packages = named_targets(tree.targets)
            for label, target in packages.items():
                root = canonicalize_name((target.via or (target.name,))[0])
                if args.command == "scan" and root in declared:
                    origins[label] = declared[root]
            dependencies = {
                "method": tree.method,
                "direct": sum(not t.via for t in packages.values()),
                "total": len(packages),
            }
        reports, errors = inspect_packages(
            packages,
            client,
            download=args.download and not args.offline,
            env=env,
            all_wheels=args.all_wheels,
            settings=settings,
        )
        warnings.extend(errors)

    return _finish(
        args, reports, warnings, origins=origins, mode=mode, dependencies=dependencies
    )


def _finish(
    args: argparse.Namespace,
    reports: dict[str, dict],
    warnings: list[str],
    *,
    mode: str,
    origins: dict[str, tuple[str, int]] | None = None,
    dependencies: dict | None = None,
) -> int:
    """Decide the verdicts, print the report and return the exit code."""
    origins = origins or {}
    whole = mode in {"archive", "compare", "environment"}
    source_checked = (mode == "full" or whole) and bool(reports) and not warnings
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
            if getattr(args, "strict", False):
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
    untraced = not whole and dependencies is None and bool(reports)
    if (warnings or untraced) and overall is not Verdict.BLOCK:
        overall = Verdict.INCOMPLETE
    for name, report in reports.items():
        if name in origins:
            path, line = origins[name]
            report["declared_at"] = f"{display_path(path)}:{line}"
    result = document(
        mode,
        packages=reports,
        warnings=warnings,
        verdict=str(overall),
        source_checked=source_checked,
        dependencies=dependencies
        or {"method": "not checked", "direct": len(reports), "total": len(reports)},
    )
    if args.html is not None:
        from pipsentry.html_report import save

        if not save(args.html, result):
            return EXIT_USAGE
    if args.sarif:
        json_output(
            sarif_report(
                reports, warnings, origins, source_checked=source_checked, mode=mode
            )
        )
    elif args.json:
        json_output(result)
    else:
        render_terminal(reports, warnings, source_checked=source_checked, mode=mode)
    return EXIT_FAILED if failed else EXIT_OK


def _client(args: argparse.Namespace) -> PyPIClient:
    return PyPIClient(ttl=0) if args.no_cache else PyPIClient()


def _compare(
    args: argparse.Namespace, settings: Settings, env: Environment | None
) -> int:
    from pipsentry.compare import compare_releases

    env = env or Environment.current()
    inspector = _Inspector(None, False, env, False, settings)
    warnings: list[str] = []
    reports = {}
    try:
        name = canonicalize_name(args.package, validate=True)
        found, details = compare_releases(_client(args), name, args.old, args.new, env)
        details |= {"name": name, "version": args.new}
        reports[name] = inspector.report(name, found, details)
    except InvalidName:
        warnings.append("Invalid package name. Supply a PyPI project name.")
    except PyPIError as exc:
        warnings.append(str(exc))
    return _finish(args, reports, warnings, mode="compare")


def _env(parser, args: argparse.Namespace, settings: Settings) -> int:
    from pipsentry.installed import NoEnvironment, Reader, find_site_packages

    try:
        sites = find_site_packages(args.path)
    except (NoEnvironment, OSError):
        parser.exit(
            EXIT_USAGE,
            "PipSentry: no Python environment found. Give the path of one.\n",
        )
    found = [item for site in sites for item in Reader(site).packages()]
    client = None if args.offline else _client(args)
    # The wheel tags of that environment are unknown, and the files are already here.
    inspector = _Inspector(client, False, None, False, settings)

    def inspect(entry) -> tuple[str, dict, list[str]]:
        item, examination = entry
        label = f"{item.name}=={item.version}" if item.version else item.name
        findings = item.findings + examination.findings
        problems: list[str] = []
        details = {"name": item.name, "version": item.version or None}
        if client is not None and item.version and item.public:
            target = Target(item.name, f"=={item.version}", locked=True)
            looked_up, problems = inspector.run(label, target)
            if looked_up is not None:
                kept = ("freshness", "provenance", "files")
                details |= {k: looked_up[k] for k in kept if k in looked_up}
                findings = as_findings(looked_up["findings"]) + findings
        elif client is not None and item.version:
            reason = "Installed from a URL or folder, so it was not looked up."
            findings = [Finding("incomplete", reason), *findings]
        name = canonicalize_name(item.name)
        return label, inspector.report(name, findings, details), problems

    with ThreadPoolExecutor(MAX_WORKERS) as pool:
        results = list(pool.map(inspect, found))
    warnings = [problem for _, _, problems in results for problem in problems]
    reports = {label: report for label, report, _ in results}
    mode = "offline" if args.offline else "environment"
    return _finish(args, reports, warnings, mode=mode)


def as_findings(items: list[dict]) -> list[Finding]:
    """Findings again, from a report that is merged into another one."""
    fields = Finding.__dataclass_fields__
    kept = [i for i in items if i["check"] != "exception_expired"]
    return [
        Finding(
            **{k: tuple(v) if k == "trace" else v for k, v in i.items() if k in fields}
        )
        for i in kept
    ]


def _approve(
    parser, args: argparse.Namespace, settings: Settings, env: Environment | None
) -> int:
    from pipsentry import approve

    if bool(args.package) == bool(args.requirement):
        parser.error("approve needs requirements, or a file with -r")
    if bool(args.reason) != bool(args.expires):
        parser.error("--reason and --expires belong together")
    if args.reason and not approve.valid_reason(args.reason):
        parser.error("--reason must say why the findings are acceptable")
    if args.expires and args.expires < settings.today:
        parser.error("--expires lies in the past")
    env = env or Environment.current()
    warnings: list[str] = []
    if args.requirement:
        if not args.requirement.is_file():
            parser.exit(EXIT_USAGE, "PipSentry: approve -r needs an existing file.\n")
        result = extract(args.requirement)
        warnings += result.warnings
    else:
        result = _requirements(args.package, warnings)
    client = _client(args)
    tree = expand(result, client, env, download=True)
    warnings += tree.problems
    reports, errors = inspect_packages(
        named_targets(tree.targets), client, env=env, settings=settings
    )
    warnings += errors
    for report in reports.values():
        report["verdict"] = str(verdict(report))
    never, review = approve.blocked(reports)
    if warnings or never or not reports or (review and not args.reason):
        render_terminal(reports, warnings, source_checked=not never)
        names = ", ".join([*never, *review]) or "nothing to approve"
        print(f"Not approved: {names}. Nothing was written.", file=sys.stderr)
        return EXIT_FAILED
    if review:
        policy = args.policy or Path("pyproject.toml")
        try:
            rules = approve.undecided(reports, review)
            approve.record(policy, rules, args.reason, args.expires)
        except (PolicyError, OSError) as exc:
            print(f"The policy file could not be updated: {exc}", file=sys.stderr)
            return EXIT_USAGE
        print(f"Recorded {len(rules)} exception(s) in {policy}.", file=sys.stderr)
    text = approve.requirements(reports)
    if args.output is None:
        sys.stdout.write(text)
        return EXIT_OK
    try:
        approve.write(args.output, text)
    except OSError:
        print("The output file could not be written.", file=sys.stderr)
        return EXIT_USAGE
    print(f"Approved {len(reports)} package(s) in {args.output}.", file=sys.stderr)
    return EXIT_OK


def deprecated_main(argv: Sequence[str] | None = None) -> int:
    """The old ``sentry`` command, which Sentry's own CLI also installs."""
    print(
        "The 'sentry' command is deprecated and will be removed in the next release: "
        "use 'pipsentry'.",
        file=sys.stderr,
    )
    return main(argv)
