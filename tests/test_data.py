"""The bundled name lists say where they came from and match that record."""

import json
import runpy
from pathlib import Path

import pytest

from pipsentry.data_sources import data_versions

ROOT = Path(__file__).resolve().parents[1]
refresh = runpy.run_path(str(ROOT / "scripts" / "refresh_data.py"))


def test_bundled_data_matches_its_record():
    assert refresh["check"]() == []
    versions = data_versions()
    assert versions["popular_names"]["projects"] == 3000
    assert versions["popular_names"]["updated"] >= "2026-01-01"
    assert versions["import_names"]["updated"] >= "2026-01-01"


def test_popular_names_are_normalized_ranked_and_unique():
    rows = [{"project": p} for p in ("B_b", "a", "b-b", "../x", "c")]
    snapshot = json.dumps({"last_update": "2026-01-02 03:04:05", "rows": rows})
    assert refresh["popular"](snapshot.encode(), 3) == ("2026-01-02", ["b-b", "a", "c"])
    with pytest.raises(SystemExit):
        refresh["popular"](snapshot.encode(), 4)


def test_import_names_come_from_wheel_file_lists():
    listings = {
        "pillow": [
            "PIL/__init__.py",
            "PIL/Image.py",
            "pillow.libs/a.so",
            "tests/__init__.py",
        ],
        "demo": ["demo/__init__.py", "demo-1.dist-info/METADATA", "json/__init__.py"],
        "ns-one": ["ns/one/__init__.py", "ns/one/x.py"],
        "ns-two": ["ns/two/__init__.py"],
        "native": ["natv.cpython-313-darwin.so", "native.pth"],
        "late": ["PIL/__init__.py", "demo/__init__.py", "_private/__init__.py"],
        "stubs": ["PIL-stubs/__init__.pyi"],
    }
    assert refresh["import_names"](listings, {"PIL": "Pillow"}) == {
        "PIL": "Pillow",
        "natv": "native",
        "ns": None,
        "ns.one": "ns-one",
        "ns.two": "ns-two",
    }
