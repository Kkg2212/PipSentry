"""Keep parser crashes and resource overruns out of the parent CLI process.

The child prints one JSON line when it starts a file and one with that file's
findings. If it dies, the last file it started is to blame: the parent starts a new
child that skips it, and reports that file as a gap. Evidence from other files stays.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pipsentry.models import Finding
    from pipsentry.static_analysis.facts import Examination

WALL_SECONDS = 180  # One archive, including restarts.
CPU_SECONDS = 150
FILE_SECONDS = 25
MAX_RESTARTS = 5
ADDRESS_SPACE = 768 * 1024 * 1024
SCRIPT = Path(__file__).resolve()
FILE_GAP = "Parser crashed or exceeded its limits on this file."
# Parsing is CPU-bound, so more children than processors only adds memory use.
_slots = threading.BoundedSemaphore(max(2, min(8, os.cpu_count() or 2)))


def _environment() -> dict[str, str]:
    """Pass no secrets to the parser. Windows needs SYSTEMROOT to start Python."""
    keep = ("SYSTEMROOT",) if sys.platform == "win32" else ()
    return {name: os.environ[name] for name in keep if name in os.environ}


def examine_archive(
    path: Path, label: str, only: Iterable[str] | None = None
) -> Examination:
    """Findings and facts. ``only`` limits a wheel to the named members."""
    names = None if only is None else json.dumps(sorted(only)).encode()
    return _run(str(path.resolve()), label, names)


def inspect_archive(path: Path, label: str) -> list[Finding]:
    return examine_archive(path, label).findings


def list_wheels(paths: list[Path]) -> list[list[list]]:
    """[name, size, CRC-32, offset, packed size] for each member of each wheel.

    An unreadable wheel gives an empty list, which no real wheel has.
    """
    batch = json.dumps([str(p.resolve()) for p in paths]).encode()
    facts = _run("--list", "Wheel listing", batch).facts
    return facts.listings or [[] for _ in paths]


def inspect_sources(batch: bytes) -> list[Finding]:
    """Parse bounded local source snapshots without giving the worker file access instructions."""
    return _run("--sources", "Python source batch", batch).findings


class _Progress:
    """What a child reported before it stopped, for whatever reason."""

    def __init__(self, output: bytes | None):
        self.current: tuple[int, str] | None = None
        self.findings: list[dict] = []
        self.result: dict | None = None
        for line in (output or b"").splitlines():
            try:
                kind, value = json.loads(line)
            except (ValueError, TypeError, RecursionError):
                break  # The line it was writing when it died.
            if kind == "start":
                self.current = (value[0], value[1])
            elif kind == "file":
                self.findings += value
                self.current = None
            elif kind == "done":
                self.result = value


def _run(target: str, label: str, batch: bytes | None = None) -> Examination:
    """Launch a clean interpreter without user site packages or PYTHONPATH."""
    from pipsentry.models import Finding
    from pipsentry.static_analysis.facts import Examination, Facts

    skipped: dict[int, str] = {}
    deadline = time.monotonic() + WALL_SECONDS
    progress = _Progress(None)
    problem = "Parser failed or exceeded resource limits."
    with _slots:
        while True:
            command = [
                *(sys.executable, "-I", "-S", "-B", str(SCRIPT)),
                *(target, label, str(FILE_SECONDS)),
                ",".join(map(str, sorted(skipped))),
            ]
            try:
                completed = subprocess.run(
                    command,
                    input=batch,
                    stdin=subprocess.DEVNULL if batch is None else None,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    check=True,
                    timeout=max(1, deadline - time.monotonic()),
                    env=_environment(),
                )
                progress = _Progress(completed.stdout)
                if progress.result is not None:
                    return Examination(
                        [_finding(item) for item in progress.result["findings"]],
                        Facts(**progress.result["facts"]),
                    )
                break
            except subprocess.TimeoutExpired as exc:
                progress = _Progress(exc.stdout)
                problem = f"Analysis timed out after {WALL_SECONDS} seconds."
                break
            except subprocess.CalledProcessError as exc:
                progress = _Progress(exc.stdout)
                if progress.current is None or len(skipped) >= MAX_RESTARTS:
                    if len(skipped) >= MAX_RESTARTS:
                        problem = (
                            f"Analysis stopped after {MAX_RESTARTS + 1} files broke "
                            "the parser. Later files were not inspected."
                        )
                    break
                skipped[progress.current[0]] = progress.current[1]
            except (OSError, TypeError, ValueError, RecursionError):
                break
    # No complete run. Report what was seen, and every known gap.
    known = {item.get("file") for item in progress.findings}
    gaps = [
        Finding("incomplete", FILE_GAP, name)
        for name in skipped.values()
        if name not in known
    ]
    found = [_finding(item) for item in progress.findings]
    return Examination([*found, *gaps, Finding("incomplete", problem, label)])


def _finding(item: dict) -> Finding:
    from pipsentry.models import Finding

    return Finding(**{**item, "trace": tuple(item.get("trace", ()))})


def _limits() -> None:
    if sys.platform == "win32":
        return
    import resource

    def lower(kind: int, budget: int) -> None:
        soft, hard = resource.getrlimit(kind)
        if soft == resource.RLIM_INFINITY or soft > budget:
            resource.setrlimit(kind, (budget, hard))

    lower(resource.RLIMIT_CORE, 0)
    lower(resource.RLIMIT_CPU, CPU_SECONDS)
    # Darwin does not enforce a useful RLIMIT_AS for Python processes.
    if sys.platform.startswith("linux"):
        lower(resource.RLIMIT_AS, ADDRESS_SPACE)


def _load_package() -> None:
    """Import pipsentry from this file's own package folder, and nothing else.

    -I -S leave only the standard library on sys.path. Adding the folder above
    the package would also expose every module installed beside it, ahead of
    the standard library.
    """
    import importlib.util

    folder = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "pipsentry", folder / "__init__.py", submodule_search_locations=[str(folder)]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["pipsentry"] = module
    spec.loader.exec_module(module)


class Guard:
    """Runs one file at a time under a deadline that also stops C code."""

    def __init__(self, seconds: float, skip: frozenset[int]):
        self.seconds, self.skip, self.index = seconds, skip, 0
        self._null = open(os.devnull, "w")  # noqa: SIM115 -- open until exit

    @staticmethod
    def send(kind: str, value: object) -> None:
        sys.stdout.write(json.dumps([kind, value]) + "\n")
        sys.stdout.flush()

    def __call__(
        self, name: str, analyse: Callable[[], Iterable[Finding]]
    ) -> list[Finding]:
        import faulthandler
        from dataclasses import asdict

        from pipsentry.models import Finding

        self.index += 1
        if self.index in self.skip:
            found = [Finding("incomplete", FILE_GAP, name)]
        else:
            self.send("start", [self.index, name])
            # A C thread enforces this, so a parser that never returns still stops.
            faulthandler.dump_traceback_later(self.seconds, exit=True, file=self._null)
            try:
                found = list(analyse())
            except MemoryError:
                found = [Finding("incomplete", FILE_GAP, name)]
            finally:
                faulthandler.cancel_dump_traceback_later()
        self.send("file", [asdict(item) for item in found[:200]])
        return found


def _source_batch(guard: Guard):
    from pipsentry.static_analysis.patterns import (
        PTH_ROLE,
        _pth_findings,
        file_findings,
        support_file,
    )

    stream = sys.stdin.buffer
    while header := stream.readline():
        name, role, size = json.loads(header)
        source = stream.read(size)
        if len(source) != size:
            raise EOFError
        imports = {}

        def analyse(source=source, name=name, role=role, imports=imports):
            if role == PTH_ROLE:
                return _pth_findings(source, name)
            # Nobody imports a project's own tests and tools in normal use.
            root = not support_file(name)
            return file_findings(source, name, role, imports=imports, root=root)

        yield from _batch_results(guard(name, analyse), name, imports)


def _batch_results(items, name, imports):
    from dataclasses import replace

    from pipsentry.models import Finding

    # One representative location per reason per file. Never return code.
    seen = set()
    for item in items:
        key = item.check, item.reason
        if key not in seen:
            seen.add(key)
            yield replace(item, snippet=None)
    if len(imports) > 512:
        yield Finding("incomplete", "Import name limit reached.", name)
    for module, line in imports.items():
        if (
            module not in sys.stdlib_module_names
            and module.isascii()
            and len(module) <= 150
        ):
            yield Finding("import_name", module, name, line)


def main() -> None:
    from dataclasses import asdict

    _limits()
    _load_package()
    from pipsentry.static_analysis.analyzer import analyze_tar, analyze_wheel
    from pipsentry.static_analysis.facts import Facts

    facts = Facts()
    target, name = sys.argv[1:3]
    seconds, skipped = sys.argv[3:5] or (FILE_SECONDS, "")
    skip = frozenset(map(int, filter(None, skipped.split(","))))
    guard = Guard(float(seconds), skip)
    if target == "--sources":
        findings = _source_batch(guard)
    elif target == "--list":
        findings = []
        facts.listings = [_listing(p) for p in json.loads(sys.stdin.buffer.read())]
    elif name.lower().endswith(".whl"):
        only = json.loads(sys.stdin.buffer.read() or b"null")
        only = None if only is None else frozenset(only)
        findings = analyze_wheel(
            Path(target), name, guard=guard, facts=facts, only=only
        )
    elif name.lower().endswith(".zip"):
        findings = analyze_wheel(Path(target), guard=guard, facts=facts)
    else:
        findings = analyze_tar(Path(target), guard=guard, facts=facts)
    findings = [asdict(f) for f in findings]
    guard.send("done", {"findings": findings, "facts": asdict(facts)})


def _listing(path: str) -> list[list]:
    import zipfile

    try:
        with zipfile.ZipFile(path) as archive:
            return [
                [e.filename, e.file_size, e.CRC, e.header_offset, e.compress_size]
                for e in archive.infolist()
                if not e.is_dir()
            ]
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        return []


if __name__ == "__main__":
    main()
