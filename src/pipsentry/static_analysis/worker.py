"""Keep parser crashes and resource overruns out of the parent CLI process."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pipsentry.models import Finding

WALL_SECONDS = 90
CPU_SECONDS = 60
ADDRESS_SPACE = 768 * 1024 * 1024


def _environment() -> dict[str, str]:
    """Pass no secrets to the parser. Windows needs SYSTEMROOT to start Python."""
    keep = ("SYSTEMROOT",) if sys.platform == "win32" else ()
    return {name: os.environ[name] for name in keep if name in os.environ}


def inspect_archive(path: Path, label: str) -> list[Finding]:
    return _run(str(path.resolve()), label)


def inspect_sources(batch: bytes) -> list[Finding]:
    """Parse bounded local source snapshots without giving the worker file access instructions."""
    return _run("--sources", "Python source batch", batch)


def _run(target: str, label: str, batch: bytes | None = None) -> list[Finding]:
    """Launch a clean interpreter without user site packages or PYTHONPATH."""
    from pipsentry.models import Finding

    command = [
        sys.executable,
        "-I",
        "-S",
        "-B",
        str(Path(__file__).resolve()),
        target,
        label,
    ]
    try:
        completed = subprocess.run(
            command,
            input=batch,
            stdin=subprocess.DEVNULL if batch is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=WALL_SECONDS,
            env=_environment(),
        )
        payload = json.loads(completed.stdout)
        if not isinstance(payload, list):
            raise TypeError
        return [Finding(**item) for item in payload]
    except subprocess.TimeoutExpired:
        return [
            Finding(
                "incomplete",
                f"Analysis timed out after {WALL_SECONDS} seconds.",
                label,
            )
        ]
    except (
        subprocess.CalledProcessError,
        OSError,
        TypeError,
        ValueError,
        RecursionError,
    ):
        return [
            Finding(
                "incomplete",
                "Parser failed or exceeded resource limits.",
                label,
            )
        ]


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


def _source_batch():
    from dataclasses import replace

    from pipsentry.models import Finding
    from pipsentry.static_analysis.patterns import (
        PTH_ROLE,
        _pth_findings,
        _source_findings,
    )

    stream = sys.stdin.buffer
    while header := stream.readline():
        name, role, size = json.loads(header)
        source = stream.read(size)
        if len(source) != size:
            raise EOFError
        imports = {}
        items = (
            _pth_findings(source, name)
            if role == PTH_ROLE
            else _source_findings(source, name, role, imports=imports)
        )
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


if __name__ == "__main__":
    _limits()
    _load_package()
    from pipsentry.static_analysis.analyzer import analyze_tar, analyze_wheel

    archive = Path(sys.argv[1])
    name = sys.argv[2]
    if sys.argv[1] == "--sources":
        findings = _source_batch()
    elif name.lower().endswith(".whl"):
        findings = analyze_wheel(archive, name)
    elif name.lower().endswith(".zip"):
        findings = analyze_wheel(archive)
    else:
        findings = analyze_tar(archive)
    json.dump([asdict(f) for f in findings], sys.stdout)
