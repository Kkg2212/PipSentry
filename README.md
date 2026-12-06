# PipSentry

Check your Python dependencies for supply-chain risk **before** you `pip install` them.

[![CI](https://github.com/krishnav2007/pipsentry/actions/workflows/ci.yml/badge.svg)](https://github.com/krishnav2007/pipsentry/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pipsentry)](https://pypi.org/project/pipsentry/)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

PipSentry looks at every package in a requirements file, `pyproject.toml` or source folder. It flags names that don't exist on PyPI, near-misses of popular packages, odd release histories and suspicious code in the package itself. Nothing gets installed or run: package code is downloaded into a temporary folder and read with Python's `ast` module.

![PipSentry scanning a requirements file with two typos and a made-up package name](https://raw.githubusercontent.com/krishnav2007/pipsentry/main/docs/demo.svg)

## Why

`pip install` trusts whatever name you type. It downloads code from whoever registered that name, and for a source distribution it runs that code (`setup.py`) during the install. Attackers use this all the time:

| Attack | Real example |
|---|---|
| Typosquatting | 2017: `urlib3` and similar packages imitated `urllib3`. Their `setup.py` sent details of the installing machine to a remote server (reported by Slovakia's NBÚ). |
| Look-alike characters | 2019: `jeIlyfish`, with a capital I, imitated `jellyfish` and stole SSH and GPG keys. |
| Account takeover | 2022: `ctx` had been untouched since 2014. Someone re-registered the maintainer's expired email domain and published a version that sent environment variables, including cloud keys, to their server. |
| Dependency confusion | 2022: a malicious `torchtriton` on PyPI took priority over PyTorch's nightly package of the same name. |
| Slopsquatting | AI coding assistants invent package names that don't exist, and often the *same* names repeatedly. Anyone can register them. |

The last one is why this exists. When an assistant suggests `pip install fastapi-security-utils`, the first question should be "is that even real?"

## Install

```sh
pipx install pipsentry        # or: pip install pipsentry
```

Or straight from GitHub:

```sh
pipx install git+https://github.com/krishnav2007/pipsentry.git
```

You need Python 3.11 or newer. Use the newest Python you have, because PipSentry can only parse code written in syntax your Python understands (see [Limitations](#limitations)).

## Usage

```sh
pipsentry check some-package          # one package
pipsentry scan requirements.txt       # a requirements file and anything it -r includes
pipsentry scan pyproject.toml         # runtime, optional, build and dependency-group requirements
pipsentry scan ./src                  # imports in your code, mapped to PyPI names
```

| Flag | What it does |
|---|---|
| `--json` | JSON output: every finding, the score breakdown and where each package was declared. |
| `--sarif` | SARIF 2.1.0 output for GitHub code scanning. |
| `--fail-on-high` | Exit 1 if any package scores high. |
| `--no-download` | Only run the name and metadata checks. Much faster, but no code is checked. |
| `-v`, `--verbose` | Log progress to stderr. |
| `--version` | Print the version. |

Exit codes:

| Code | Meaning |
|---:|---|
| 0 | Done, nothing below applies. |
| 1 | A package scored high (with `--fail-on-high`), a check couldn't finish (PyPI unreachable, archive too big or unreadable), or a line in your manifest couldn't be understood (`-e .`, `--index-url`, an invalid requirement). |
| 2 | Bad arguments or a path that doesn't exist. |

An incomplete scan fails on purpose. A check that didn't run shouldn't look the same as a check that passed.

<details>
<summary>Example JSON output</summary>

```json
{
  "packages": {
    "reqeusts": {
      "findings": [
        {"check": "typosquat", "reason": "Similar to popular package(s): requests; verify the intended name.", "file": null, "line": null, "snippet": null},
        {"check": "missing", "reason": "reqeusts does not exist on PyPI; verify the name before installing.", "file": null, "line": null, "snippet": null}
      ],
      "risk": {
        "score": 100,
        "severity": "high",
        "contributions": [{"signal": "missing", "points": 70}, {"signal": "typosquat", "points": 45}]
      },
      "declared_at": "requirements.txt:2"
    }
  },
  "warnings": [],
  "source_checked": true
}
```

</details>

## What it checks

Every finding belongs to a signal, and every signal has a fixed number of points. A package's score is the sum of the signals it hit, each counted once, capped at 100.

```text
score    = min(100, sum of points for each distinct signal)
severity = low (0-29), medium (30-59), high (60-100)
```

| Signal | Points | What triggers it |
|---|---:|---|
| `missing` | 70 | The name isn't on PyPI. Either a typo or a made-up name, and both are wrong to install. |
| `typosquat` | 45 | One small change from a top-3,000 package: an edit distance of 1, swapped letters, an added `python-`/`-dev`, a dropped hyphen, or look-alikes like `l`/`1`/`I`, `rn`/`m`, `0`/`o`. |
| `install_hook` | 40 | Network or process calls, or `exec`/`eval`, inside `setup.py`, which pip runs during install. Also `.pth` lines starting with `import`, which run every time Python starts. |
| `credential_access` | 30 | Paths like `~/.ssh`, `~/.aws`, `.gnupg`, `id_rsa`, browser `Login Data`, or startup locations (LaunchAgents, autostart, `CurrentVersion\Run`, crontab). |
| `release_gap` | 20 | A new release after more than two years of silence, which is what an account takeover looks like. |
| `repo_mismatch` | 20 | Lists a popular project's GitHub/GitLab repo as its own, to borrow its stars ("starjacking"). |
| `new_package` | 15 | First uploaded less than 30 days ago. |
| `dynamic_exec` | 10 | `exec`, `eval` or `compile` anywhere in the package. |
| `encoded_payload` | 10 | base64, hex, zlib or marshal decoding, or long base64/hex string literals. |
| `few_releases`, `stale`, `missing_links`, `unknown_age` | 5 each | Fewer than 3 releases, no upload in 2 years, no project links, or no upload dates. |
| `env_access`, `obfuscation` | 5 each | Reads environment variables, or uses machine-generated names like `_0x4f2a`. |
| `incomplete`, `unreadable_source` | 0 | A check couldn't finish. No points, but the scan exits 1. |
| `skipped_source` | 0 | One stray file Python couldn't parse, like Django's deliberately broken test file. Shown, but doesn't fail the scan. |
| `no_python_code` | 0 | The archive has no `.py` files: type stubs, a meta-package or a compiled-only wheel. Shown, but doesn't fail the scan. |

Docstrings are skipped, and only the top-level `setup.py` counts as an install script, since that's the only one pip runs. The code checks see through simple hiding: `import subprocess as sp`, `run = exec`, `__import__("os").system` and `getattr(os, "system")` all resolve to the real name.

For example, a `setup.py` that decodes a base64 string and `exec`s it scores 40 + 10 + 10 = 60, which is high, from the code alone. The weights are judgement calls, with the reasoning in the table above. They aren't probabilities.

## How it works

```mermaid
flowchart LR
    A[requirements.txt<br/>pyproject.toml<br/>source folder] --> B[Package names]
    B --> C[Typo check<br/>offline]
    B --> D[PyPI JSON API<br/>cached 24h]
    D --> E[Existence and<br/>metadata checks]
    D --> F[Download sdist + wheel<br/>verify SHA-256<br/>parse with ast]
    C --> G[Score + reasons]
    E --> G
    F --> G
    G --> H[Terminal / JSON / SARIF]
```

1. **Extract** names from the input, remembering the file and line each came from.
2. **Typo check** against a bundled list of the top 3,000 PyPI projects. This needs no network, so it still runs when PyPI is down.
3. **Registry checks** read `https://pypi.org/pypi/<name>/json`. Responses are cached for a day and requests are spaced out.
4. **Code checks** download the latest sdist (its `setup.py` runs during install) and the smallest wheel (what pip usually installs). Each is checked against PyPI's SHA-256, then streamed straight into `ast.parse` without being extracted. Wheel findings the sdist already showed aren't repeated.
5. **Score** each package and print the report.

Every check has the same interface, `run(package) -> list[Finding]`, so adding one is a single class (see [Development](#development)).

### Reading hostile input safely

Any package PyPI serves could be malicious, so every step has a limit:

| Risk | What PipSentry does |
|---|---|
| Running the attacker's code | Nothing is installed, imported or executed. Code is only parsed with `ast`. |
| Tampered downloads | Files only come from `files.pythonhosted.org`, with no redirects, and must match PyPI's SHA-256. |
| Zip and tar bombs | Decompression is streamed and stops at 512 MiB. Downloads are capped at 64 MiB, archives at 50,000 entries and source files at 2 MiB. |
| Path traversal and symlinks | Nothing is written to disk, so `../../.bashrc` goes nowhere, and links are never followed. |
| Files built to be slow | Name lookups are bounded, so a crafted `a.b.b.b...` chain can't take quadratic time, and each signal keeps at most 100 examples. |
| Secrets leaking through includes | `-r /proc/self/environ` and other includes outside the project are refused, so their contents can't end up in warnings or CI logs. |
| Terminal injection | Control characters and Unicode bidi overrides from PyPI are shown as escapes. |

## Use it in CI

### GitHub Action: fail pull requests that add risky dependencies

The action compares the dependencies on the base branch with those in the pull request and scans only the new ones. It reads manifests straight out of git and never checks out or runs the PR's code. Problems that already existed on the base branch don't fail the PR.

```yaml
name: Dependency review
on:
  pull_request:
    paths: ['**/*.txt', '**/*.in', '**/pyproject.toml']
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: '3.x'
      - name: Fetch pull request head
        env:
          PR_NUMBER: ${{ github.event.pull_request.number }}
        run: git fetch --no-tags origin "refs/pull/${PR_NUMBER}/head:refs/remotes/origin/pipsentry-pr"
      - uses: krishnav2007/pipsentry@v0.1.0
        with:
          base: ${{ github.event.pull_request.base.sha }}
          head: ${{ github.event.pull_request.head.sha }}
```

This repository runs the same thing in [`.github/workflows/dependency-scan.yml`](.github/workflows/dependency-scan.yml).

### GitHub code scanning

```yaml
      - run: pipsentry scan requirements.txt --sarif > pipsentry.sarif || true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: pipsentry.sarif
```

This needs `security-events: write`. Alerts point at the line in your requirements file that declared the package.

### pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/krishnav2007/pipsentry
    rev: v0.1.0
    hooks:
      - id: pipsentry
        args: [--no-download]   # optional: fast name and metadata checks only
```

The hook runs on changed `requirements*.txt`, `requirements/*.txt`, `.in` and `pyproject.toml` files, with `--fail-on-high`.

## Evaluation

All numbers below come from `scripts/evaluate.py`, run on 2026-12-06. You can reproduce them with `python scripts/evaluate.py`, which runs offline (CI runs it too), and `python scripts/evaluate.py --live 500`, which uses the network. No real malware was downloaded.

**Typo check** on the top 500 names:

| Test | Flagged | Rate |
|---|---:|---:|
| Popular names, leave-one-out (false-positive estimate) | 45 / 500 | 9.0% |
| Generated typos: omission | 459 / 459 | 100% |
| Generated typos: doubling | 430 / 430 | 100% |
| Generated typos: transposition | 447 / 447 | 100% |
| Generated typos: substitution | 460 / 460 | 100% |
| Generated typos: homoglyph | 354 / 354 | 100% |
| Generated typos: hyphen removed | 166 / 166 | 100% |
| Generated typos: added word | 460 / 460 | 100% |

Leave-one-out checks each popular name as if it weren't on the list, which is the position a real but less popular package is in. What it flags are genuine near-twins like `boto3`/`boto` and `toml`/`tomli`. The generated typos follow the same rules the checker uses, so 100% shows the rules work as intended. It is not a real-world detection rate.

**Code checks** on the fixtures in [`tests/fixtures`](tests/fixtures/README.md) (harmless imitations, code signals only):

| Fixture | Score | Severity |
|---|---:|---|
| synthetic: decode + `exec` in `setup.py` | 60 | high |
| synthetic: hex blob + `exec` + obfuscated names | 65 | high |
| synthetic: startup persistence + process call in `setup.py` | 70 | high |
| synthetic: `os.environ` sent over the network from `setup.py` | 45 | medium |
| synthetic: `.pth` startup hook | 40 | medium |
| synthetic: process call in `setup.py` | 40 | medium |
| synthetic: SSH key theft in library code | 35 | medium |
| benign: plain `setup.py` | 0 | low |
| benign: settings read from environment variables | 5 | low |
| benign: embedded base64 image | 10 | low |
| benign: `setup.py` that runs `git describe` | 40 | medium |

All 7 synthetic samples reach at least medium from their code alone. Real malicious packages usually add registry signals on top (new, few releases, a typo name). One of the 4 benign samples is a false positive.

**Full scan of the top 500 real PyPI packages** (all assumed legitimate, so anything medium or high is a false positive):

| Result | Packages | Rate |
|---|---:|---:|
| Low | 432 / 500 | 86.4% |
| Medium | 47 / 500 | 9.4% |
| **High (false positives)** | **21 / 500** | **4.2%** |
| Incomplete (exit 1) | 13 / 500 | 2.6% |

The most common signals were `env_access` (63.6% of packages), `encoded_payload` (32.2%), `dynamic_exec` (31.4%), `install_hook` (9.4%), `stale` (9.2%) and `credential_access` (3.2%). Almost every high score is a `setup.py` that runs a compiler or `pkg-config` through `subprocess`, plus ordinary `exec` or environment use. Examples are `pillow`, `grpcio`, `psutil` and `protobuf` (65 each). So `--fail-on-high` would stop about 1 in 24 popular packages, and a high result means "go and look", not "this is malware".

The 13 incomplete results break down as follows:
- 6 packages are bigger than the 64 MiB download limit (`torch`, `pyspark`, `triton`, `opencv-python-headless`, `pymupdf`, `rapidfuzz`).
- 5 contain many files that deliberately or historically don't parse: test fixtures with invalid syntax in `ruff`, `ty`, `jedi` and `ast-serialize`, and Python 2 code in `billiard`.
- 2 have a generated `.py` file over 2 MiB (`kubernetes`, `moto`).

Running this evaluation found and fixed four false-positive bugs before these numbers were taken: the word "crontab" in mypy's stub table, docstrings that mention key files, nested `setup.py` files that pip never runs, and stub-only packages counted as incomplete.

## Limitations

- **Heuristics can be dodged and can misfire.** A low score doesn't prove a package is safe. Code can hide behind strings built at runtime (`"." + "ssh"`) or generated code.
- **Compiled code isn't analysed.** C, Rust and other native extensions run on import just like Python does, but PipSentry can only read Python. A package with no Python files at all is reported as `no_python_code`.
- **Only the latest release is checked,** not the exact version you pinned. Wheels over 64 MiB (tensorflow, torch) can't be checked, so packages that only ship big wheels show as incomplete.
- **The parser is the Python you run it on.** `ast` only understands syntax your interpreter supports. Code written for a newer Python counts as unreadable, and if more than 10% of a package's files can't be parsed, the scan is incomplete. Use the newest Python available; the bundled workflow uses `3.x`.
- **Legitimate code matches too.** `setup.py` files that call compilers or `git` trigger `install_hook`, and SSH or AWS tools trigger `credential_access`.
- **Edit distance is noisy.** PyPI has lots of real near-twins (`toml`/`tomli`).
- **Starjacking can misfire on plugins** that live in a popular parent project's repository. Popular packages are exempt, but less popular ones can still get the 20 points.
- **Metadata is limited.** The JSON API doesn't list maintainer accounts, repository ownership isn't verified, and the popularity snapshot gets old.
- **Inputs.** The import-to-package map covers common cases only (a bare `import google` gets a warning instead of a guess). Poetry/PDM tool tables and private indexes aren't supported.
- **Big files and archives.** A single `.py` file over 2 MiB (some generated API clients) or an archive over 64 MiB makes the scan incomplete instead of being skipped quietly.
- **Limits bound the worst case; they don't make it free.** A crafted archive within the limits can still take minutes of CPU and around 1 GB of memory to parse, so keep a CI timeout.

## Development

```sh
git clone https://github.com/krishnav2007/pipsentry.git
cd pipsentry
python -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'

pytest -W error                                  # offline: the network is blocked in tests
ruff check . && ruff format --check src tests scripts
python scripts/evaluate.py                       # offline evaluation
```

The tests use recorded and hand-built PyPI responses and synthetic fixtures, so they're deterministic and never touch the network. CI runs everything above on Python 3.11, 3.12 and 3.13.

```text
src/pipsentry/
├── cli.py, hooks.py         command line and pre-commit entry points
├── extract.py               manifests and imports -> package names
├── pypi_client.py           cached, rate-limited PyPI client
├── checks/                  typos.py, registry.py
├── static_analysis/         analyzer.py (archives, ast patterns)
├── scoring.py, report.py    score, terminal/JSON/SARIF output
└── data/                    top-packages.json, import-map.json
scripts/                     check_added.py (GitHub Action), evaluate.py, make_demo.py
docs/LEARNING.md             the security ideas behind each check
```

**Adding a check.** Write a class with `run(self, package) -> list[Finding]`, add it to `inspect_packages` in `cli.py`, and give each new signal a weight in `scoring.WEIGHTS` and a row in the table above:

```python
from pipsentry.models import Finding


class NoLicenseCheck:
    def __init__(self, client):
        self.client = client

    def run(self, package: str) -> list[Finding]:
        data = self.client.get(package)
        if data and not data["info"].get("license"):
            return [Finding("no_license", "No license is declared.")]
        return []
```

**Releasing.** Bump `__version__` in `src/pipsentry/__init__.py`, add a [CHANGELOG](CHANGELOG.md) entry, then push a tag like `v0.1.1`. The release workflow builds the package and publishes it to PyPI with trusted publishing.

## Roadmap

- Check the exact version you pinned instead of the latest release.
- Verify where a package came from using PyPI's Trusted Publishing attestations.
- Measure the typo check against a hold-out list of less popular packages.
- npm support.

## License

[MIT](LICENSE)
