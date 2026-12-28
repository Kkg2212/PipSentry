"""Measure PipSentry on real packages. Nothing is installed, imported or run.

  benchmark.py popular --count 500 --out popular.json [--part 1/4]
      The most downloaded projects, inspected like "pipsentry check" does. They are
      taken to be harmless, so every REVIEW or BLOCK by the detector is a false alarm.
  benchmark.py malware --samples DIR --list FILE --out malware.json [--part 1/4]
                       [--split all|tuning|untouched]
      Labelled malware: zip files with the password "infected", as in DataDog's
      malicious-software-packages-dataset. FILE names one sample per line. Samples
      are only read as bytes. The command refuses to start if it can reach the
      internet: use "unshare -rn" on Linux or "sandbox-exec" on macOS. --split
      untouched reads only the projects that were never used for tuning.
  benchmark.py report popular*.json malware*.json [--check]
      Prints the figures and every miss as Markdown. With --check, fails if a target
      is missed.

Malware samples and results that name files in them must never be committed.
"""

import argparse
import hashlib
import io
import json
import re
import resource
import socket
import sys
import tarfile
import tempfile
import time
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

from pipsentry.checks.typos import ranked_names
from pipsentry.cli import inspect_packages
from pipsentry.models import Target
from pipsentry.policy import verdict
from pipsentry.pypi_client import PyPIClient
from pipsentry.scoring import is_incomplete, score_findings
from pipsentry.static_analysis.worker import examine_archive

# Facts from PyPI and OSV. They are right or wrong, but not guesses by the detector.
FACTS = {
    "known_vulnerability",
    "known_malware",
    "quarantined",
    "project_status",
    "yanked",
    "recent_release",
    "publisher_changed",
    "lost_provenance",
    "attestation_invalid",
    "hash_mismatch",
}
TARGETS = {"blocks": 0, "reviews": 0.03, "recall": 0.90}


def peak_mib() -> int:
    unit = 1024 * 1024 if sys.platform == "darwin" else 1024
    who = (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)
    return max(resource.getrusage(w).ru_maxrss for w in who) // unit


def part_of(items: list, part: str) -> list:
    number, total = map(int, part.split("/"))
    return items[number - 1 :: total]


def save(path: Path, kind: str, rows: list[dict], start: float) -> None:
    seconds = round(time.monotonic() - start, 1)
    data = {"kind": kind, "wall": seconds, "peak_mib": peak_mib(), "rows": rows}
    path.write_text(json.dumps(data))
    print(f"{len(rows)} {kind} in {seconds} s, {data['peak_mib']} MiB")


# Popular packages


def popular(args) -> None:
    start = time.monotonic()
    client = PyPIClient()

    def one(name: str) -> dict:
        began = time.monotonic()
        reports, warnings = inspect_packages({name: Target(name)}, client)
        report = reports.get(name) or {"findings": [], "risk": {"severity": "low"}}
        findings = report["findings"]
        guesses = [f for f in findings if f["check"] not in FACTS]
        coverage = (report.get("coverage") or {}).get("artifacts") or []
        return {
            "name": name,
            "version": report.get("version"),
            "verdict": verdict(report) if name in reports else "INCOMPLETE",
            "heuristic": score_findings(guesses)["severity"],
            "incomplete": is_incomplete(findings) or bool(warnings),
            "gaps": warnings + [f["reason"] for f in findings if is_incomplete([f])],
            "reasons": sorted(
                {
                    (f["check"], f["severity"], f.get("context", ""), f["file"] or "")
                    for f in guesses
                    if f["severity"] != "low"
                }
            ),
            "facts": sorted({f["check"] for f in findings if f["check"] in FACTS}),
            "artifacts": Counter(a["status"] for a in coverage),
            "seconds": round(time.monotonic() - began, 2),
        }

    ranked = ranked_names()[args.skip : args.skip + args.count]
    names = part_of(ranked, args.part)
    with ThreadPoolExecutor(8) as pool:
        save(args.out, "popular", list(pool.map(one, names)), start)


# Malware


def reachable() -> bool:
    try:
        socket.create_connection(("pypi.org", 443), timeout=3).close()
    except OSError:
        return False
    return True


def unpacked(sample: Path) -> list[tuple[str, bytes]]:
    with zipfile.ZipFile(sample) as archive:
        entries = [e for e in archive.infolist() if not e.is_dir()]
        found = [(e.filename, archive.read(e, b"infected")) for e in entries]
    nested = re.compile(
        r"\.(?:py|cfg|toml|txt|md|pth|pyc|json|exe|dll|so|png|PKG-INFO)/"
    )
    # Some samples nest each file below its own path: a/x.py/a/x.py.
    return [
        (name[match.end() :] if (match := nested.search(name)) else name, content)
        for name, content in found
    ]


def _upstream(name: str) -> bool:
    return "/sources/" in f"/{name}"


def rebuilt(files: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
    """The release files in a sample, or its unpacked project packed again.

    Some samples also hold a project folder under ``sources/``: the upstream
    repository of a compromised project, or the source the attacker published. Both
    are read, as ``pipsentry check`` reads a wheel and the source archive beside it.
    Before, its pyproject.toml was taken for the top of the whole sample and the code
    that was published was never read.
    """
    rest = [(name, content) for name, content in files if not _upstream(name)]
    upstream = [(name, content) for name, content in files if _upstream(name)]
    published = any(
        name.endswith((".py", ".tar.gz", ".whl", ".zip")) or ".dist-info/" in name
        for name, _ in rest
    )
    if not (published and upstream):
        return _packed(files, "sample")
    return _packed(rest, "sample") + _packed(upstream, "sources")


def _packed(files: list[tuple[str, bytes]], stem: str) -> list[tuple[str, bytes]]:
    markers = ("setup.py", "PKG-INFO", "pyproject.toml")
    tops = [
        name.rpartition("/")[0]
        for name, _ in files
        if name.rpartition("/")[2] in markers and "egg-info" not in name
    ]
    top = min(tops, key=lambda path: path.count("/"), default=None)
    ready = [
        (name, content)
        for name, content in files
        if name.endswith((".tar.gz", ".whl", ".zip"))
    ]
    # Archives inside an unpacked project, such as its dist/ folder, are only files
    # of that project. The release is the project around them.
    depth = min((name.count("/") for name, _ in ready), default=0)
    if ready and (top is None or top.count("/") >= depth):
        return [(name.rpartition("/")[2], content) for name, content in ready]
    buffer = io.BytesIO()
    info = next((name for name, _ in files if ".dist-info/" in name), None)
    base = info.partition(".dist-info/")[0].rpartition("/")[0] if info else ""
    # A module can be called setup.py too (lightning/pytorch/trainer/setup.py). Below
    # the folder that holds .dist-info, it is part of the wheel.
    if info and (top is None or top.count("/") > base.count("/")):
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, content in files:
                archive.writestr(name.removeprefix(f"{base}/"), content)
        return [(f"{stem}-1-py3-none-any.whl", buffer.getvalue())]
    if top is None:
        first = files[0][0].partition("/")[0]
        top = first if re.match(r"20\d\d-", first) else ""
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in files:
            if top and not name.startswith(f"{top}/"):
                continue
            member = tarfile.TarInfo(f"{stem}-1/" + name.removeprefix(f"{top}/"))
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return [(f"{stem}-1.tar.gz", buffer.getvalue())]


def project(sample: str) -> str:
    """samples/pypi/LABEL/PROJECT/...: the project a sample belongs to."""
    parts = sample.split("/")
    return parts[3] if len(parts) > 4 else sample


def split(samples: list[str], which: str) -> list[str]:
    """A fixed share of the held-out samples, chosen by a hash of the project.

    On 2026-12-28 the detector was tuned on the projects whose SHA-256, as a number,
    is 0, 1 or 2 modulo 4, after the first measurement of the whole set. Projects
    at 3 were not read, so only they ("untouched") still measure unseen code.
    Releases of one project stay together, so a campaign is never on both sides.
    """
    if which == "all":
        return samples
    untouched = which == "untouched"
    return [
        s
        for s in samples
        if (int(hashlib.sha256(project(s).encode()).hexdigest(), 16) % 4 == 3)
        == untouched
    ]


def malware(args) -> None:
    if reachable():
        raise SystemExit("Refusing to open malware in a process with network access.")
    start = time.monotonic()

    def one(line: str) -> dict:
        began = time.monotonic()
        row = {"name": line}
        try:
            files = unpacked(args.samples / line)
        except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
            return {**row, "error": f"{type(exc).__name__}: {exc}"[:200]}
        if not files:
            return {**row, "error": "The sample is empty."}
        findings = []
        for name, content in rebuilt(files):
            suffix = next(s for s in (".whl", ".zip", ".gz") if name.endswith(s))
            with tempfile.TemporaryDirectory() as folder:
                path = (
                    Path(folder) / f"sample{'.tar.gz' if suffix == '.gz' else suffix}"
                )
                path.write_bytes(content)
                findings += map(asdict, examine_archive(path, name).findings)
        return {
            **row,
            "heuristic": score_findings(findings)["severity"],
            "incomplete": is_incomplete(findings),
            "checks": sorted({f["check"] for f in findings}),
            "files": sorted(name for name, _ in files)[:12],
            "seconds": round(time.monotonic() - began, 2),
        }

    names = part_of(split(args.list.read_text().split(), args.split), args.part)
    with ThreadPoolExecutor(8) as pool:
        save(args.out, "malware", list(pool.map(one, names)), start)


# Report


def share(part: int, whole: int) -> str:
    return f"{part} of {whole} ({part / whole:.1%})" if whole else "0 of 0"


def percentile(values: list[float], at: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * at))]


def cost(files: list[dict], rows: list[dict]) -> str:
    times = [r["seconds"] for r in rows if "seconds" in r]
    return (
        f"- Time: {sum(f['wall'] for f in files):.0f} s in all, median "
        f"{percentile(times, 0.5):.1f} s, 95th percentile {percentile(times, 0.95):.1f} s "
        f"per package\n- Peak memory of one process: {max(f['peak_mib'] for f in files)} MiB"
    )


def report(args) -> int:
    loaded = [json.loads(path.read_text()) for path in args.files]
    parts = {k: [f for f in loaded if f["kind"] == k] for k in ("popular", "malware")}
    good, bad = (
        [r for f in parts[k] for r in f["rows"]] for k in ("popular", "malware")
    )
    failed = []
    alarms = []
    if good:
        blocks = [r for r in good if r["heuristic"] == "high"]
        reviews = [r for r in good if r["heuristic"] == "medium"]
        alarms = blocks + reviews
        verdicts = Counter(r["verdict"] for r in good)
        statuses = sum((Counter(r["artifacts"]) for r in good), Counter())
        print(f"## Popular packages (n = {len(good)})\n")
        print(f"- Heuristic BLOCK: {share(len(blocks), len(good))}")
        print(f"- Heuristic REVIEW: {share(len(reviews), len(good))}")
        print(f"- Final results: {dict(sorted(verdicts.items()))}")
        print(
            f"- INCOMPLETE coverage: {share(sum(r['incomplete'] for r in good), len(good))}"
        )
        print(f"- Release files: {dict(sorted(statuses.items()))}")
        print(
            cost(parts["popular"], good)
            + "\n\n| Package | Result | Why |\n|---|---|---|"
        )
        for row in alarms:
            why = "; ".join(
                f"{r[0]} in {r[3].partition('/')[2] or '-'}" for r in row["reasons"][:2]
            )
            print(f"| {row['name']} {row['version']} | {row['heuristic']} | {why} |")
        print("\nIncomplete:\n")
        for row in good:
            if row["incomplete"]:
                print(f"- {row['name']}: {(row['gaps'] or ['?'])[0]}")
        if len(blocks) > TARGETS["blocks"]:
            failed.append("heuristic BLOCK on popular packages")
        if len(reviews) > TARGETS["reviews"] * len(good):
            failed.append("heuristic REVIEW on popular packages")
    if bad:
        read = [r for r in bad if "error" not in r]
        found = [r for r in read if r["heuristic"] != "low"]
        missed = [r for r in read if r["heuristic"] == "low"]
        blocked = sum(r["heuristic"] == "high" for r in found)
        print(f"\n## Malware (n = {len(bad)}, {len(bad) - len(read)} unreadable)\n")
        print(f"- REVIEW or BLOCK (recall): {share(len(found), len(read))}")
        print(f"- BLOCK: {share(blocked, len(read))}")
        print(f"- Missed but INCOMPLETE: {sum(r['incomplete'] for r in missed)}")
        projects = {
            r["name"].split("/")[-3] if r["name"].count("/") > 2 else r["name"]
            for r in read
        }
        caught = {
            r["name"].split("/")[-3] if r["name"].count("/") > 2 else r["name"]
            for r in found
        }
        print(f"- By project name: {share(len(caught), len(projects))}")
        print(cost(parts["malware"], read))
        if alarms or good:
            precision = len(found) / (len(found) + len(alarms)) if found else 0.0
            recall = len(found) / len(read)
            f1 = 2 * precision * recall / (precision + recall) if found else 0.0
            print(
                f"- Precision {precision:.3f}, recall {recall:.3f}, F1 {f1:.3f}, with the popular packages as negatives"
            )
        print("\nMissed:\n")
        for row in missed:
            print(f"- {row['name']}: {', '.join(row['checks']) or 'no findings'}")
        for row in bad:
            if "error" in row:
                print(f"- unreadable {row['name']}: {row['error']}")
        if len(found) < TARGETS["recall"] * len(read):
            failed.append("malware recall")
    for name in failed:
        print(f"\nTarget missed: {name}")
    return int(bool(failed) and args.check)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    commands = parser.add_subparsers(required=True)
    run = commands.add_parser("popular")
    run.add_argument("--count", type=int, default=500)
    run.add_argument("--skip", type=int, default=0, help="start below this rank")
    run.set_defaults(run=popular)
    samples = commands.add_parser("malware")
    samples.add_argument("--samples", type=Path, required=True)
    samples.add_argument("--list", type=Path, required=True)
    samples.add_argument(
        "--split",
        choices=["all", "tuning", "untouched"],
        default="all",
        help="read only the projects used for tuning, or only the others",
    )
    samples.set_defaults(run=malware)
    for command in (run, samples):
        command.add_argument("--part", default="1/1", help="NUMBER/TOTAL")
        command.add_argument("--out", type=Path, required=True)
    shown = commands.add_parser("report")
    shown.add_argument("files", type=Path, nargs="+")
    shown.add_argument("--check", action="store_true")
    shown.set_defaults(run=report)
    args = parser.parse_args()
    return args.run(args) or 0


if __name__ == "__main__":
    raise SystemExit(main())
