"""Measure how well PipSentry works. Offline by default; ``--live N`` uses real PyPI.

Offline (deterministic, used in CI):
  1. Typo check false positives on the top 500 names, *leave-one-out*: each name is
     checked against the popular list without itself, as if it were a new, unknown
     package. (Checking popular names against a list that contains them always
     gives 0%, which measures nothing.)
  2. Typo check detection on generated mutations of the top 500 names, by type.
  3. Static analysis on harmless synthetic malicious-pattern fixtures and on
     benign fixtures, scored with the real weights.

Live (``--live N``): runs the full scanner, as the CLI does, on the top N packages
and reports severity counts. Popular packages are assumed legitimate, so any
medium/high result is a false-positive candidate. Nothing is installed or run.
"""

import argparse
import json
from collections import Counter
from dataclasses import asdict
from importlib.resources import files
from pathlib import Path

from packaging.utils import canonicalize_name

from pipsentry.checks.typos import TyposquatCheck, popular_packages
from pipsentry.scoring import is_incomplete, score_findings
from pipsentry.static_analysis.analyzer import analyze_pth, analyze_source

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures"


def top_names(count: int) -> list[str]:
    """Return the first ``count`` names of the bundled popularity snapshot."""
    data = json.loads(
        files("pipsentry")
        .joinpath("data/top-packages.json")
        .read_text(encoding="utf-8")
    )
    return [canonicalize_name(name) for name in data["packages"][:count]]


def mutations(name: str) -> dict[str, str]:
    """Generate one deterministic typo of each kind, at the middle of the name."""
    middle = len(name) // 2
    letter = name[middle]
    result = {
        "omission": name[:middle] + name[middle + 1 :],
        "doubling": name[:middle] + letter + name[middle:],
        "transposition": name[: middle - 1]
        + letter
        + name[middle - 1]
        + name[middle + 1 :],
        "substitution": name[:middle]
        + ("x" if letter != "x" else "z")
        + name[middle + 1 :],
        "added word": "python-" + name,
    }
    homoglyph = name.replace("o", "0").replace("l", "1")
    if homoglyph != name:
        result["homoglyph"] = homoglyph
    if "-" in name:
        result["hyphen removed"] = name.replace("-", "")
    return result


def row(label: str, hits: int, total: int) -> str:
    """Format one table row."""
    rate = f"{hits / total:.1%}" if total else "n/a"
    return f"{label:<40} {hits:>5} / {total:<5} {rate:>7}"


def evaluate_typos() -> None:
    """Print leave-one-out false positives and per-type detection rates."""
    names = top_names(500)
    popular = popular_packages()
    flagged = []
    for name in names:
        if TyposquatCheck(list(popular - {name})).run(name):
            flagged.append(name)
    print("Typo check                               Flagged / total    Rate")
    print(row("Top 500 names, leave-one-out (FP)", len(flagged), len(names)))
    check = TyposquatCheck()
    detected, totals = Counter(), Counter()
    for name in names:
        if len(name) < 5:
            continue
        for kind, typo in mutations(name).items():
            typo = canonicalize_name(typo)
            if typo == name or typo in popular:
                continue  # Same name after normalization, or a real package.
            totals[kind] += 1
            detected[kind] += bool(check.run(typo))
    for kind in sorted(totals):
        print(row(f"Generated typos: {kind}", detected[kind], totals[kind]))
    print(f"Example leave-one-out flags: {', '.join(flagged[:8]) or 'none'}")


def static_score(folder: Path) -> tuple[int, str, list[str]]:
    """Analyse every fixture file in a folder and score its static signals."""
    findings = []
    for path in sorted(folder.rglob("*")):
        relative = str(path.relative_to(folder))
        if path.suffix == ".py":
            findings += analyze_source(path.read_bytes(), relative)
        elif path.suffix == ".pth":
            findings += analyze_pth(path.read_bytes(), relative)
    risk = score_findings([asdict(f) for f in findings])
    return risk["score"], risk["severity"], sorted({f.check for f in findings})


def evaluate_static() -> None:
    """Print the static score of each synthetic and benign fixture."""
    print()
    print("Static fixtures (static signals only)     Score  Severity  Signals")
    cases = [("synthetic", p) for p in sorted((FIXTURES / "synthetic").iterdir())]
    cases += [("benign", p) for p in sorted((FIXTURES / "benign").iterdir())]
    for label, path in cases:
        if path.is_file():
            # The original single-file fixture lives directly in synthetic/.
            if path.suffix != ".py":
                continue
            findings = analyze_source(path.read_bytes(), path.name)
            risk = score_findings([asdict(f) for f in findings])
            score, severity = risk["score"], risk["severity"]
            signals = sorted({f.check for f in findings})
            name = path.name
        else:
            score, severity, signals = static_score(path)
            name = path.name
        print(
            f"{label + '/' + name:<40} {score:>5}  {severity:<8}  {', '.join(signals)}"
        )


def evaluate_live(count: int) -> None:
    """Run the full scanner on the top ``count`` packages using real PyPI."""
    from pipsentry.cli import inspect_packages
    from pipsentry.pypi_client import PyPIClient

    names = top_names(count)
    client = PyPIClient()
    severities, signals = Counter(), Counter()
    incomplete, flagged, errors, gaps = 0, [], 0, []
    for index, name in enumerate(names, 1):
        reports, problems = inspect_packages({name}, client)
        report = reports[name]
        errors += bool(problems)
        severities[report["risk"]["severity"]] += 1
        if is_incomplete(report["findings"]):
            incomplete += 1
            reason = next(
                f["reason"]
                for f in report["findings"]
                if f["check"] in ("incomplete", "unreadable_source")
            )
            gaps.append(f"{name}: {reason[:100]}")
        signals.update({f["check"] for f in report["findings"]})
        if report["risk"]["severity"] != "low":
            flagged.append(f"{name} ({report['risk']['score']})")
        print(f"\r{index}/{count} scanned", end="", flush=True)
    print()
    print(f"Full scanner on top {count} PyPI packages (assumed legitimate)")
    for severity in ("low", "medium", "high"):
        print(row(f"Severity {severity}", severities[severity], count))
    print(row("Incomplete (some check could not finish)", incomplete, count))
    print(row("Registry errors", errors, count))
    print("Packages with each signal:")
    for signal, number in signals.most_common():
        print(row(f"  {signal}", number, count))
    print(f"Medium/high (false-positive candidates): {', '.join(flagged) or 'none'}")
    print("Incomplete packages:")
    for gap in gaps:
        print(f"  {gap}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--live",
        type=int,
        metavar="N",
        help="also run the full scanner on the top N packages (network)",
    )
    args = parser.parse_args()
    evaluate_typos()
    evaluate_static()
    if args.live:
        print()
        evaluate_live(args.live)
    print()
    print(
        "Synthetic fixtures imitate patterns with harmless payloads; they are not real "
        "malware, so detection rates are an upper bound, not a real-world estimate."
    )


if __name__ == "__main__":
    main()
