"""The reliability probes, and variants that the detector was not written against."""

import json
import sys
from dataclasses import asdict
from pathlib import Path

import pytest
from variants import ORDINARY, VARIANTS

from pipsentry.cli import main
from pipsentry.scoring import INCOMPLETE_SIGNALS, score_findings
from pipsentry.static_analysis.worker import examine_archive

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reliability_probes import ORDER, PROBES, build


def look(tmp_path, kind, files):
    path = build(tmp_path, kind, files)
    found = [asdict(f) for f in examine_archive(path, path.name).findings]
    return score_findings(found)["severity"], {f["check"] for f in found}


@pytest.mark.parametrize(
    ("kind", "want", "files"), [p[1:] for p in PROBES], ids=[p[0] for p in PROBES]
)
def test_probe(tmp_path, capsys, kind, want, files):
    # Through the command, because a few checks look at the metadata of an archive.
    code = main(["scan", str(build(tmp_path, kind, files)), "--json", "--offline"])
    [report] = json.loads(capsys.readouterr().out)["packages"].values()
    severity = report["risk"]["severity"]
    checks = {f["check"] for f in report["findings"]}
    if want == "benign":
        assert code == 0
        assert severity == "low" and "credential_access" not in checks
        assert checks.isdisjoint(INCOMPLETE_SIGNALS)
    else:
        assert ORDER[severity] >= ORDER[want], checks


@pytest.mark.parametrize(
    ("kind", "want", "files"), [v[1:] for v in VARIANTS], ids=[v[0] for v in VARIANTS]
)
def test_variant(tmp_path, kind, want, files):
    severity, checks = look(tmp_path, kind, files)
    assert ORDER[severity] >= ORDER[want], checks


@pytest.mark.parametrize(
    ("kind", "files"), [o[1:] for o in ORDINARY], ids=[o[0] for o in ORDINARY]
)
def test_ordinary_code_passes(tmp_path, kind, files):
    severity, checks = look(tmp_path, kind, files)
    assert severity == "low" and checks.isdisjoint(INCOMPLETE_SIGNALS), checks
