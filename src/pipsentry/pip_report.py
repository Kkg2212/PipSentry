"""Read the JSON that ``pip install --dry-run --report FILE`` writes.

The report is only read. It names the exact files pip chose, so those files are
inspected and compared with PyPI by SHA-256, whatever this machine would choose.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import Version

from pipsentry.environment import Environment
from pipsentry.extract import ExtractionResult, _read_bounded

MAX_REPORT = 32 * 1024 * 1024


def is_pip_report(path: Path) -> bool:
    """A .json file with the two keys every report has. Only the start is read."""
    if path.suffix != ".json":
        return False
    try:
        with path.open("rb") as handle:
            start = handle.read(65536)
    except OSError:
        return False
    return b'"pip_version"' in start and b'"install"' in start


def _requirements(metadata: dict, environment: dict) -> set[str]:
    names = set()
    for text in metadata.get("requires_dist") or []:
        try:
            requirement = Requirement(text)
            marker = requirement.marker
            if marker is None or marker.evaluate({**environment, "extra": ""}):
                names.add(canonicalize_name(requirement.name))
            elif "extra" in str(marker):
                # Whether an extra was requested shows in what else was installed.
                names.add(canonicalize_name(requirement.name))
        except (InvalidRequirement, InvalidName, ValueError, KeyError):
            continue
    return names


def extract_pip_report(path: Path) -> tuple[ExtractionResult, Environment | None]:
    """Exact targets, who needs whom, and the environment pip resolved for."""
    result = ExtractionResult()
    try:
        document = json.loads(_read_bounded(path, MAX_REPORT))
        items, found = document["install"], document.get("environment") or {}
        if document.get("version") != "1":
            result.warnings.append(f"{path}: unsupported pip report version")
            return result, None
        if not isinstance(items, list) or not isinstance(found, dict):
            raise TypeError
        environment = {k: v for k, v in found.items() if isinstance(v, str)}
        env = Environment.from_report(environment)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        result.warnings.append(f"{path}: not a readable pip installation report")
        return result, None
    for number, item in enumerate(items, 1):
        try:
            info, metadata = item["download_info"], item["metadata"]
            name, version = metadata["name"], str(Version(metadata["version"]))
            canonicalize_name(name, validate=True)
            if "dir_info" in info and item.get("requested"):
                continue  # The project being installed, not a dependency of it.
            url = urlsplit(info["url"])
            archive = info["archive_info"]
            hashes = archive.get("hashes") or {}
            legacy = str(archive.get("hash", "")).partition("sha256=")[2]
            digest = str(hashes.get("sha256") or legacy)
            if (
                url.scheme != "https"
                or url.netloc != "files.pythonhosted.org"
                or not re.fullmatch(r"[a-fA-F0-9]{64}", digest)
            ):
                raise ValueError
        except (KeyError, TypeError, ValueError, AttributeError):
            result.warn_private(
                f"{path}: entry {number} is not a PyPI file with a SHA-256; "
                "verify it manually",
                repr(item),
            )
            continue
        result.add(
            name,
            str(path),
            1,
            f"=={version}",
            frozenset([digest.lower()]),
            locked=True,
        )
        needs = _requirements(metadata, environment)
        if needs:
            result.edges.setdefault(canonicalize_name(name), set()).update(needs)
    return result, env
