"""Account for every file of a release: what was read, what was compared, what was not."""

from __future__ import annotations

import posixpath
import tempfile
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

from pipsentry.http import FetchError
from pipsentry.models import Finding
from pipsentry.static_analysis.facts import NATIVE, Examination, Facts

# Bytes of Python and scripts read from the other wheels of one release.
MAX_UNIQUE = 48 * 1024 * 1024
MAX_LISTINGS = 400
_CODE = (".py", ".pyw", ".pth", ".start", ".pyc")


@dataclass(slots=True)
class Artifact:
    filename: str
    kind: str
    status: str  # inspected, listed or skipped
    reason: str | None = None
    sha256: str | None = None
    size: int | None = None
    upload_time: str | None = None

    @classmethod
    def of(cls, item: dict, status: str, reason: str | None = None) -> Artifact:
        digest = (item.get("digests") or {}).get("sha256")
        return cls(
            str(item.get("filename"))[:300],
            "sdist" if item.get("packagetype") == "sdist" else "wheel",
            status,
            reason,
            digest if isinstance(digest, str) else None,
            item["size"] if isinstance(item.get("size"), int) else None,
            item.get("upload_time_iso_8601"),
        )


@dataclass
class Coverage:
    artifacts: list[Artifact] = field(default_factory=list)
    facts: dict[str, Facts] = field(default_factory=dict)  # by kind

    def report(self) -> dict:
        counts = {"inspected": 0, "listed": 0, "skipped": 0}
        for item in self.artifacts:
            counts[item.status] += 1
        return {
            "complete": bool(self.artifacts)
            and counts["inspected"] == len(self.artifacts),
            "counts": {**counts, "total": len(self.artifacts)},
            "artifacts": [asdict(a) for a in self.artifacts],
        }


def differences(sdist: Facts, wheel: Facts) -> dict[str, list[str]]:
    """Python files in the wheel that are missing from the sdist or differ there."""
    by_name: dict[str, list[tuple[str, list]]] = {}
    for path, entry in sdist.files.items():
        by_name.setdefault(posixpath.basename(path), []).append((path, entry))
    missing, changed = [], []
    for path, (size, crc) in sorted(wheel.files.items()):
        if not path.endswith(".py"):
            continue
        same = [
            entry
            for candidate, entry in by_name.get(posixpath.basename(path), ())
            if candidate == path or candidate.endswith("/" + path)
        ]
        if not same:
            missing.append(path)
        elif [size, crc] not in same:
            changed.append(path)
    return {"only_in_wheel": missing, "changed": changed}


def _install_path(name: str) -> str:
    """Purelib and platlib land in site-packages, so compare them as one place."""
    parts = name.split("/", 2)
    if len(parts) == 3 and parts[0].endswith(".data"):
        if parts[1] in ("purelib", "platlib"):
            return parts[2]
        return f".data/{parts[1]}/{parts[2]}"
    if parts[0].endswith(".dist-info"):
        return ".dist-info/" + "/".join(parts[1:])
    return name


def _worth_reading(name: str) -> bool:
    """Code, startup files, commands and anything at the top of site-packages."""
    from pipsentry.static_analysis.analyzer import SCRIPT_SUFFIXES

    path = _install_path(name)
    if path.startswith(".dist-info/"):
        return path == ".dist-info/entry_points.txt"
    if NATIVE.search(path):
        return False
    return (
        path.startswith(".data/scripts/")
        or path.lower().endswith((*_CODE, *SCRIPT_SUFFIXES))
        or "/" not in path
    )


def _key(member: list) -> tuple:
    return _install_path(member[0]), member[1], member[2]


class WheelComparison:
    """Compare the file lists of all other wheels with the one that was read."""

    def __init__(self, transport, cache, examine: Callable[..., Examination]):
        self.transport, self.cache, self.examine = transport, cache, examine

    def run(
        self, primary: dict, primary_facts: Facts, others: list[dict]
    ) -> tuple[list[Finding], list[Artifact]]:
        findings: list[Finding] = []
        records: list[Artifact] = []
        with tempfile.TemporaryDirectory(prefix="pipsentry-") as directory:
            folder = Path(directory)
            listings = self._listings(others[:MAX_LISTINGS], folder)
            # Facts use install paths. The primary's .data and .dist-info names
            # differ from other wheels only in prefix, which _install_path drops.
            seen = {
                (_install_path(path), *entry)
                for path, entry in primary_facts.files.items()
            }
            budget = MAX_UNIQUE
            for item in others[MAX_LISTINGS:]:
                records.append(Artifact.of(item, "skipped", "Too many wheels to list."))
            work = []
            for position, (item, listing) in enumerate(
                zip(others[:MAX_LISTINGS], listings, strict=True)
            ):
                if isinstance(listing, str):
                    work.append((item, [], position, listing))
                    continue
                unique = [
                    m for m in listing if _worth_reading(m[0]) and _key(m) not in seen
                ]
                size = sum(m[1] for m in unique)
                if size > budget:
                    work.append((item, [], position, "Too much code differs to read."))
                    continue
                seen.update(map(_key, unique))
                budget -= size
                work.append((item, unique, position, ""))

            def read(job) -> tuple[list[Finding], Artifact]:
                item, unique, position, problem = job
                try:
                    if problem:
                        raise FetchError(problem)
                    found = self._members(item, unique, folder / f"m{position}")
                except (FetchError, OSError) as exc:
                    return [], Artifact.of(item, "skipped", str(exc)[:200])
                note = f"Compared with {primary['filename']} by file list only."
                if unique:
                    note = (
                        f"Compared by file list. {len(unique)} differing file(s) read."
                    )
                return found, Artifact.of(item, "listed", note)

            with ThreadPoolExecutor(8) as pool:
                for found, record in pool.map(read, work):
                    findings += found
                    records.append(record)
        for record in records:
            if record.status == "skipped":
                findings.append(
                    Finding(
                        "incomplete",
                        f"{record.filename} could not be compared: {record.reason}",
                    )
                )
        return findings, records

    def _listings(self, items: list[dict], folder: Path) -> list[list | str]:
        """Members of each wheel, or the reason it could not be listed."""
        from pipsentry.remote import RemoteWheel
        from pipsentry.static_analysis.worker import list_wheels

        results: list[list | str | None] = [None] * len(items)
        waiting: list[tuple[int, Path]] = []
        for index, item in enumerate(items):
            digest = (item.get("digests") or {}).get("sha256")
            entry = self.cache and digest and self.cache.get("listing", digest, CACHE)
            if entry and entry.value:
                results[index] = entry.value

        def fetch(index: int) -> tuple[int, Path] | None:
            try:
                wheel = RemoteWheel(
                    self.transport, items[index], folder / f"list{index}"
                )
                wheel.fetch_directory()
            except (FetchError, OSError) as exc:
                results[index] = str(exc)[:200]
                return None
            return index, wheel.path

        missing = [i for i, value in enumerate(results) if value is None]
        if missing:
            with ThreadPoolExecutor(8) as pool:
                waiting = [w for w in pool.map(fetch, missing) if w]
        if waiting:
            listed = list_wheels([path for _, path in waiting])
            for (index, path), members in zip(waiting, listed, strict=True):
                path.unlink(missing_ok=True)
                results[index] = members or "The zip file list could not be read."
                if members and self.cache:
                    self.cache.put(
                        "listing", items[index]["digests"]["sha256"], members
                    )
        return [r if r is not None else "Not listed." for r in results]

    def _members(self, item: dict, members: list[list], path: Path) -> list[Finding]:
        from pipsentry.remote import RemoteWheel

        if not members:
            return []

        def load() -> Examination:
            wheel = RemoteWheel(self.transport, item, path)
            wheel.fetch_directory()
            wheel.fetch_members(members)
            return self.examine(path, item["filename"], [m[0] for m in members])

        names = sorted(m[0] for m in members)
        examination = cached(self.cache, item, load, extra="\n".join(names))
        return [f for f in examination.findings if f.check != "no_python_code"]


CACHE = 90 * 86400


def cached(
    cache, item: dict, load: Callable[[], Examination], extra: str = ""
) -> Examination:
    """Reuse a result for the same bytes, analyzer version and members."""
    import hashlib

    from pipsentry.static_analysis import analyzer

    if cache is None:
        return load()
    names = hashlib.sha256(extra.encode("utf-8", "surrogatepass")).hexdigest()
    # The file name is part of the evidence, so it is part of the key.
    key = "|".join(
        (analyzer.engine_version(), item["digests"]["sha256"], item["filename"], names)
    )
    entry = cache.get("analysis", key, CACHE)
    if entry:
        try:
            return Examination(
                [Finding(**f) for f in entry.value["findings"]],
                Facts(**entry.value["facts"]),
            )
        except (TypeError, KeyError):
            pass  # Written by another version.
    result = load()
    # A crash or a time limit may not happen again, so try such files next time.
    if not _temporary(result.findings):
        cache.put(
            "analysis",
            key,
            {
                "findings": [asdict(f) for f in result.findings],
                "facts": asdict(result.facts),
            },
        )
    return result


def _temporary(findings: Iterable[Finding]) -> bool:
    return any(
        f.check == "incomplete"
        and any(word in f.reason for word in ("Parser", "timed out", "stopped"))
        for f in findings
    )
