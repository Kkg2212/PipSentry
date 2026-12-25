"""Rebuild the bundled name lists. Nothing is installed or imported.

    python scripts/refresh_data.py              download the sources and rebuild
    python scripts/refresh_data.py --snapshot F rebuild the popular names from a saved file
    python scripts/refresh_data.py --check      confirm the files match their record

data/top-packages.txt   the most downloaded projects, most popular first
data/import-map.json    import names that differ from the project name. They are read
                        from the file lists of popular wheels. scripts/import-names.json
                        holds choices made by hand and wins.
data/sources.json       date, source and SHA-256 of each, shown in every report
"""

import argparse
import hashlib
import json
import re
import sys
import tempfile
import zipfile
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from packaging.utils import canonicalize_name

from pipsentry.http import FetchError, Transport
from pipsentry.pypi_client import PyPIClient, PyPIError
from pipsentry.remote import RemoteWheel

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "src" / "pipsentry" / "data"
NAMES, IMPORTS = DATA / "top-packages.txt", DATA / "import-map.json"
SOURCES, CHOSEN = DATA / "sources.json", ROOT / "scripts" / "import-names.json"
URL = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"
PROJECTS = 3000
WHEELS = 1000  # Projects whose wheels are listed for import names.
# Folders that many wheels ship by mistake.
_COMMON = frozenset(
    [
        "test",
        "tests",
        "testing",
        "doc",
        "docs",
        "example",
        "examples",
        "script",
        "scripts",
        "benchmark",
        "benchmarks",
        "src",
        "tools",
        "build",
        "dist",
        "bin",
        "lib",
        "include",
        "share",
        "etc",
        "data",
        "config",
        "utils",
        "ci",
    ]
)
_MODULE = re.compile(r"([A-Za-z_]\w*)(?:\.py|(?:\.[\w-]+)?\.(?:so|pyd))$")


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def popular(snapshot: bytes, count: int = PROJECTS) -> tuple[str, list[str]]:
    """The date of the snapshot and its names, normalized, without repeats."""
    data = json.loads(snapshot)
    names = dict.fromkeys(
        canonicalize_name(row["project"])
        for row in data["rows"]
        if re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", row["project"])
    )
    if len(names) < count:
        sys.exit(f"The snapshot holds {len(names)} usable names, fewer than {count}.")
    return data["last_update"][:10], list(names)[:count]


def modules(paths: Iterable[str]) -> set[str]:
    """Importable names in a wheel. A folder without __init__.py is a namespace."""
    paths = [p for p in paths if ".data/" not in p and ".dist-info/" not in p]
    packages = {p.rpartition("/")[0] for p in paths if p.endswith("/__init__.py")}
    found = {m[1] for p in paths if "/" not in p and (m := _MODULE.fullmatch(p))}
    for package in packages:
        parts = package.split("/")
        above = {"/".join(parts[:n]) for n in range(1, len(parts))}
        if not above & packages and all(part.isidentifier() for part in parts):
            found.add(".".join(parts))
    return found


def import_names(
    listings: Mapping[str, Iterable[str]], chosen: Mapping[str, str | None]
) -> dict[str, str | None]:
    """Import name -> project, for names that differ. ``listings`` is in rank order."""
    found: dict[str, str | None] = {}
    owners: dict[str, set[str]] = {}
    for project, paths in listings.items():
        for module in sorted(modules(paths)):
            top = module.partition(".")[0]
            if top in _COMMON or top.startswith("_") or top in sys.stdlib_module_names:
                continue
            owners.setdefault(top, set()).add(project)
            same = canonicalize_name(module)
            # A name that is a popular project itself most likely means that project.
            # A dotted name is always kept: "ns" alone would be guessed otherwise.
            if "." in module or (same != project and same not in listings):
                found.setdefault(module, project)
    for module in [m for m in found if "." in m]:
        top = module.partition(".")[0]
        if len(owners[top]) > 1:
            found[top] = None  # Shared, so importing it alone names no project.
        elif top not in found and canonicalize_name(top) != found[module]:
            found[top] = found.pop(module)
    return dict(sorted({**found, **chosen}.items()))


def listing(client: PyPIClient, transport: Transport, project: str) -> list[str]:
    """File names in the smallest wheel of the newest release."""
    release = client.get(project)
    wheels = [
        f
        for f in (release or {}).get("urls", [])
        if f.get("packagetype") == "bdist_wheel" and isinstance(f.get("size"), int)
    ]
    if not wheels:
        return []
    with tempfile.TemporaryDirectory(prefix="pipsentry-") as folder:
        item = min(wheels, key=lambda f: (f["size"], f["filename"]))
        wheel = RemoteWheel(transport, item, Path(folder) / "wheel")
        wheel.fetch_directory()
        with zipfile.ZipFile(wheel.path) as archive:
            return archive.namelist()


def listings(projects: list[str]) -> dict[str, list[str]]:
    client = PyPIClient()

    def read(project: str) -> list[str]:
        try:
            return listing(client, client.transport, project)
        except (PyPIError, FetchError, zipfile.BadZipFile) as exc:
            print(f"skipped {project}: {exc}", file=sys.stderr)
            return []

    with ThreadPoolExecutor(12) as pool:
        return dict(zip(projects, pool.map(read, projects), strict=True))


def write(path: Path, value: object) -> bytes:
    text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")
    return text.encode()


def check() -> list[str]:
    """Problems with the bundled files, compared to their record."""
    sources = json.loads(SOURCES.read_text(encoding="utf-8"))
    problems = [
        f"{path.name} does not match sources.json"
        for path, key in ((NAMES, "popular_names"), (IMPORTS, "import_names"))
        # A Windows checkout may have changed the line endings.
        if digest(path.read_bytes().replace(b"\r\n", b"\n")) != sources[key]["sha256"]
    ]
    chosen = json.loads(CHOSEN.read_text(encoding="utf-8"))
    if not chosen.items() <= json.loads(IMPORTS.read_text(encoding="utf-8")).items():
        problems.append("import-map.json lacks entries of import-names.json")
    return problems


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--snapshot", type=Path, help="saved copy of the download list")
    parser.add_argument("--check", action="store_true", help="only verify the files")
    args = parser.parse_args()
    if args.check:
        sys.exit("\n".join(check()) or 0)
    if args.snapshot:
        snapshot = args.snapshot.read_bytes()
    else:
        reply = Transport().fetch(URL, limit=16 * 1024 * 1024)
        if reply.status != 200:
            sys.exit(f"{URL} returned HTTP status {reply.status}")
        snapshot = reply.body
    updated, names = popular(snapshot)
    text = "\n".join(names) + "\n"
    NAMES.write_text(text, encoding="utf-8", newline="\n")
    chosen = json.loads(CHOSEN.read_text(encoding="utf-8"))
    mapping = write(IMPORTS, import_names(listings(names[:WHEELS]), chosen))
    write(
        SOURCES,
        {
            "popular_names": {
                "source": URL,
                "source_sha256": digest(snapshot),
                "updated": updated,
                "projects": len(names),
                "sha256": digest(text.encode()),
            },
            "import_names": {
                "source": f"File lists of wheels from the top {WHEELS} projects on PyPI",
                "updated": datetime.now(UTC).date().isoformat(),
                "entries": len(json.loads(mapping)),
                "sha256": digest(mapping),
            },
        },
    )


if __name__ == "__main__":
    main()
