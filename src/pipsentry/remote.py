"""Read parts of a wheel on the file host with HTTP range requests.

A wheel is a zip file, so its file list sits at the end. Fetching only that shows
whether a wheel for another platform holds different code, for a few KB instead of
hundreds of MB. Bytes read this way cannot be checked against the wheel's SHA-256,
which covers the whole file. Reports call these wheels "listed", not "inspected".
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from pipsentry.http import FetchError, Transport

TAIL = 64 * 1024
MAX_DIRECTORY = 16 * 1024 * 1024
WHOLE = 256 * 1024  # Below this, one full request is cheaper and can be verified.
GAP = 256 * 1024  # Join ranges this close: a request costs more than the bytes.
_END = b"PK\5\6"
_END_64 = b"PK\6\7"


class RemoteWheel:
    """A sparse local copy that holds only the ranges fetched so far."""

    def __init__(self, transport: Transport, item: dict, path: Path):
        self.transport, self.url, self.path = transport, item["url"], path
        self.size = item.get("size")
        self.sha256 = (item.get("digests") or {}).get("sha256")
        if not isinstance(self.size, int) or self.size < 22 or not self.sha256:
            raise FetchError("The index gives no size or SHA-256")
        self.verified = False
        self._ranges: list[tuple[int, int]] = []
        with path.open("wb") as handle:
            handle.truncate(self.size)

    def _have(self, start: int, stop: int) -> bool:
        return any(a <= start and stop <= b for a, b in self._ranges)

    def _write(self, start: int, body: bytes) -> None:
        with self.path.open("r+b") as handle:
            handle.seek(start)
            handle.write(body)
        self._ranges.append((start, start + len(body)))

    def fetch(self, start: int, stop: int) -> None:
        start, stop = max(0, start), min(stop, self.size)
        if start >= stop or self._have(start, stop):
            return
        reply = self.transport.fetch(
            self.url,
            limit=max(stop - start, self.size if self.size <= 2**26 else 0),
            headers={"Range": f"bytes={start}-{stop - 1}"},
        )
        if reply.status == 206 and len(reply.body) == stop - start:
            self._write(start, reply.body)
        elif reply.status == 200 and len(reply.body) == self.size:
            # The server ignored the range and sent everything, so verify it.
            self._whole(reply.body)
        else:
            raise FetchError(f"Range request returned HTTP status {reply.status}")

    def _whole(self, body: bytes) -> None:
        if hashlib.sha256(body).hexdigest() != self.sha256.lower():
            raise FetchError("SHA-256 does not match PyPI")
        self._write(0, body)
        self.verified = True

    def fetch_directory(self) -> None:
        """Fetch the zip file list, whose position the last bytes give."""
        if self.size <= WHOLE:
            reply = self.transport.fetch(self.url, limit=WHOLE)
            if reply.status != 200 or len(reply.body) != self.size:
                raise FetchError(f"Download returned HTTP status {reply.status}")
            self._whole(reply.body)
            return
        self.fetch(self.size - TAIL, self.size)
        with self.path.open("rb") as handle:
            handle.seek(max(0, self.size - TAIL))
            tail = handle.read()
        position = tail.rfind(_END)
        if position < 0 or len(tail) < position + 22:
            raise FetchError("The end of the wheel is not a zip file list")
        length, offset = struct.unpack_from("<II", tail, position + 12)
        if offset == 0xFFFFFFFF or length == 0xFFFFFFFF:
            if tail.rfind(_END_64) < 0:
                raise FetchError("Unsupported zip64 file list")
            raise FetchError("Wheels over 4 GiB cannot be listed")
        if length > MAX_DIRECTORY or offset + length > self.size:
            raise FetchError("The zip file list has an invalid position or size")
        self.fetch(offset, self.size)

    def fetch_members(self, members: list[list]) -> None:
        """Fetch [name, size, crc, offset, packed size] entries, joining neighbours."""
        spans = sorted(
            # The local header repeats the name and may add up to 64 KiB of extras.
            (offset, offset + 30 + 4 * len(name) + 512 + packed)
            for name, _, _, offset, packed in members
        )
        joined: list[list[int]] = []
        for start, stop in spans:
            if joined and start <= joined[-1][1] + GAP:
                joined[-1][1] = max(joined[-1][1], stop)
            else:
                joined.append([start, stop])
        for start, stop in joined:
            self.fetch(start, stop)
