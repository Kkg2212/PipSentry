# PipSentry

**Check Python dependencies before you install them.**

PipSentry reads packages without installing, importing, building or running them. Each
package gets one result.

| Result | Meaning |
|---|---|
| `PASS` | Every required check ran and nothing needs your attention |
| `REVIEW` | Something a person should look at |
| `BLOCK` | A chain of harmful behaviour, or a hard fact such as a hash mismatch or known malware |
| `INCOMPLETE` | A required check could not run. The report names the file and the reason |

`PASS` is not proof of safety. See [measured results](#measured-results) and
[limits](docs/THREAT_MODEL.md#out-of-reach).

## Install

You need Python 3.11 or newer, Git and [pipx](https://pipx.pypa.io/stable/how-to/install-pipx.html).

```sh
pipx install git+https://github.com/Kkg2212/PipSentry.git
pipsentry --version
```

## Use

```sh
pipsentry check requests 'flask<3.1'          # packages and everything they need
pipsentry scan requirements.txt               # a manifest, lockfile, folder or archive
pipsentry compare requests 2.31.0 2.32.3      # what a new release can do that the old one could not
pipsentry env .venv                           # an installed environment
pipsentry approve -r requirements.in -o requirements.txt   # pinned, with hashes
pipsentry diff old/uv.lock uv.lock            # two dependency files, offline
pipsentry audit ./project                     # a whole folder, offline
```

`scan` reads requirements files, `pyproject.toml`, `setup.cfg`, `uv.lock`, `poetry.lock`,
`pdm.lock`, `Pipfile.lock`, `pylock.toml`, scripts with inline metadata, pip's
[installation report](https://pip.pypa.io/en/stable/reference/installation-report/),
source folders, wheels, zip files and `.tar.gz` archives. For a folder it reads both the
manifests and the imports.

| Option | Effect |
|---|---|
| `--target 3.12-linux-x86_64` | Judge the files that this system would install |
| `--all-wheels` | Read every wheel in full. Others are compared by file list by default |
| `--strict` | Also fail on tolerated gaps, such as wheels that were only compared |
| `--fail-on review` | Exit with 1 on `REVIEW` as well |
| `--cooldown 14` | Flag releases younger than 14 days (default 7, `0` turns it off) |
| `--offline` | No network and no cache. Names or local files only, so the result is `INCOMPLETE` |
| `--json`, `--sarif`, `--html FILE` | Other report formats, with the same content |

### Exit codes

They are the same for every command, the pre-commit hook and the action.

| Code | Meaning |
|---|---|
| `0` | Nothing reached the failure threshold and no required check was missed |
| `1` | BLOCK, INCOMPLETE, a scan problem, or REVIEW with `--fail-on review` |
| `2` | Wrong arguments, or the input or report path cannot be used |
| `3` | `audit --require-auth` could not verify you |

The pull request action fails on REVIEW. Everything else fails on BLOCK by default.
Checks you turn off with `--offline`, `--no-download` or `--no-deps` make a result
INCOMPLETE without failing the command. `--strict` fails on them.

## What it checks

- **Files.** SHA-256 of every download, all wheels of a release, the source archive, build
  configuration, startup files (`.pth`, `.start`, `sitecustomize`), installed commands,
  shell, JavaScript and PowerShell scripts, and bytecode without source.
- **Behaviour.** What runs on install, at Python startup and on import, followed across
  files. It reports secrets sent to the network, downloads and decoded code that run,
  startup persistence and hidden process calls, with the calls that lead there.
- **Names.** Lookalikes of popular projects, also among build requirements.
- **Releases.** Age, yanked files, PyPI's project status, publisher and provenance.
- **Advisories.** [OSV](https://osv.dev), with merged aliases and the versions that fix them.

A release is flagged for 7 days after upload, because most malicious releases are found
within days. A release that fixes an advisory in the version before it is exempt.

Provenance shows where a file was built. It never makes a package safe. Install the
`attestations` extra to verify signatures yourself:
`pipx inject pipsentry 'pypi-attestations>=0.0.32,<0.1'`.

## Policy

Settings go in `pyproject.toml` of the folder you run PipSentry in, or in `--policy FILE`.
The policy of a project you scan is never used.

```toml
[tool.pipsentry]
cooldown-days = 7
fail-on = "review"

[[tool.pipsentry.exceptions]]
package = "demo"
version = "1.4.2"
check = "import_execution"
sha256 = ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]
reason = "Starts its own helper process. Read by the platform team."
expires = 2027-03-01
```

An exception covers one check in one version with exactly these files. It needs a reason
and a last day. Gaps, known malware and hash mismatches cannot be excepted.
`pipsentry approve demo==1.4.2 --reason "…" --expires 2027-03-01` writes the entry for you,
along with hashes for `pip install --require-hashes`.

## Pull requests

[This workflow](.github/workflows/dependency-scan.yml) checks what a pull request adds or
changes, including new indirect packages, and compares each upgrade with the version
before. The policy comes from the base branch, so a pull request cannot approve itself.

There is also a [pre-commit hook](.pre-commit-hooks.yaml).

## Audit a folder

`pipsentry audit` checks a working tree without network access: Python source, archives,
scripts, startup folders, credential files, typos and unpinned requirements. It skips and
lists virtual environments, `node_modules` and files that Git ignores. Add
`--include-ignored` to read them too, or `--require-auth` to ask for Touch ID, Windows Hello
or PAM first. It is a project review, not antivirus for a whole computer.

## Privacy

PipSentry has no telemetry and uploads no files. Online commands send the names and versions
of packages to `pypi.org`, `files.pythonhosted.org` and `api.osv.dev`. Use `--offline` when
a name must stay private. Answers are cached in `~/.cache/pipsentry`.

## Measured results

Measured on 2026-12-28 and 29 on macOS arm64. Results in bold miss their target.

| Measure | Target | Result |
|---|---|---|
| Held-out malware given REVIEW or BLOCK, projects never read | at least 90% | **101 of 132 (76.5%), missed** |
| All held-out malware, three quarters of it used for tuning | | 442 of 567 (78.0%) |
| Top 500 packages wrongly given BLOCK | 0 | 0 |
| Top 500 packages wrongly given REVIEW | at most 3% | 13 (2.6%) |
| Ranks 1001-1500 wrongly given BLOCK | 0 | 0 |
| Ranks 1001-1500 wrongly given REVIEW | at most 3% | **21 (4.2%), missed** |
| 132-package lockfile, empty cache | under 3 minutes | 112 s |
| The same with a full cache | under 20 s | 9 to 10 s |

About one in four malicious packages that were never used for tuning got through the code checks, so do not
rely on a `PASS` alone. Most of those hold no code to judge: placeholders, compiled payloads, or a payload in a
dependency. False alarms in the top 500 were fixed before the final run, so ranks 1001-1500 are the fairer
guide. Findings from advisories, release age and publishers are not counted.

Run it yourself with [`scripts/benchmark.py`](scripts/benchmark.py).

## Development

```sh
python -m pip install -e '.[dev]'
pytest -W error
python reliability_probes.py
ruff check . && ruff format --check src tests scripts
python scripts/evaluate.py
```

[Threat model](docs/THREAT_MODEL.md) · [Report format](docs/report.schema.json) ·
[Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
