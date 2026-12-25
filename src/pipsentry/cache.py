"""A small disk cache that never returns damaged, misplaced or expired data.

Each file holds a JSON header line and the JSON value. The header repeats the key
and carries a SHA-256 of the value. This catches corruption and mix-ups. It is not
a defence against someone who can already write to your home folder.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)
MAX_ENTRY = 16 * 1024 * 1024
MAX_BYTES = 256 * 1024 * 1024
MAX_FILES = 20_000


@dataclass(frozen=True, slots=True)
class Entry:
    value: object
    stored: float  # Unix time


def default_root() -> Path:
    return Path.home() / ".cache" / "pipsentry"


class DiskCache:
    def __init__(
        self,
        root: Path,
        *,
        max_bytes: int = MAX_BYTES,
        max_entry: int = MAX_ENTRY,
        clock: Callable[[], float] = time.time,
    ):
        self.root = root
        self.max_bytes = max_bytes
        self.max_entry = max_entry
        self._clock = clock
        self._lock = threading.Lock()
        self._room: tuple[int, int] | None = None  # bytes and files left

    def path(self, kind: str, key: str) -> Path:
        # Fixed length on every filesystem, even with a long valid project name.
        return (
            self.root / f"{hashlib.sha256(f'{kind}:{key}'.encode()).hexdigest()}.json"
        )

    def get(self, kind: str, key: str, ttl: float) -> Entry | None:
        path = self.path(kind, key)
        try:
            if path.is_symlink() or not path.is_file():
                return None
            with path.open("rb") as handle:
                header = json.loads(handle.readline(4096))
                raw = handle.read(self.max_entry + 1)
            if (
                header["key"] != f"{kind}:{key}"
                or len(raw) > self.max_entry
                or hashlib.sha256(raw).hexdigest() != header["sha256"]
                or not 0 <= self._clock() - header["time"] < ttl
            ):
                return None
            return Entry(json.loads(raw), header["time"])
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return None

    def put(self, kind: str, key: str, value: object) -> float:
        """Store a value and return the time recorded for it."""
        now = self._clock()
        temporary = None
        try:
            raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()
            header = {
                "key": f"{kind}:{key}",
                "time": now,
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
            content = json.dumps(header).encode() + b"\n" + raw
            if len(raw) > self.max_entry or len(content) > self.max_bytes:
                return now
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._reserve(len(content))
            with tempfile.NamedTemporaryFile(dir=self.root, delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(content)
            os.replace(temporary, self.path(kind, key))
            temporary = None
        except (OSError, ValueError, RecursionError):
            logger.debug("Could not write cache")
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    logger.debug("Could not remove cache temporary file")
        return now

    def _reserve(self, size: int) -> None:
        """Make room by evicting the oldest entries. Only touch our own files."""
        with self._lock:
            if self._room is None or size > self._room[0] or self._room[1] < 1:
                self._room = self._evict(size)
            self._room = (self._room[0] - size, self._room[1] - 1)

    def _evict(self, size: int) -> tuple[int, int]:
        entries = []
        for path in self.root.glob("*.json"):
            if len(path.stem) != 64 or path.stem.strip("0123456789abcdef"):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            stat = path.stat()
            entries.append((stat.st_mtime_ns, path.name, path, stat.st_size))
        entries.sort(reverse=True)
        total = sum(entry[3] for entry in entries)
        while entries and (total + size > self.max_bytes or len(entries) >= MAX_FILES):
            _, _, old, length = entries.pop()
            old.unlink(missing_ok=True)
            total -= length
        return self.max_bytes - total, MAX_FILES - len(entries)
