"""Where the bundled name lists came from. Written by scripts/refresh_data.py."""

import json
from functools import cache
from importlib.resources import files


@cache
def data_versions() -> dict[str, dict]:
    path = files("pipsentry").joinpath("data/sources.json")
    return json.loads(path.read_text(encoding="utf-8"))
