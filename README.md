# PipSentry

**Review Python projects and dependency changes before you install.**

Run `sentry <command>` in Terminal or PowerShell. Use `sentry audit` for a folder,
`sentry diff` to review a dependency update, `sentry check` for package names and
`sentry scan` for a manifest, source tree or archive.

## Install from GitHub

Install Python 3.11+ and Git. With [pipx](https://pipx.pypa.io/stable/how-to/install-pipx.html), run these commands in Terminal or PowerShell.

```sh
pipx ensurepath
pipx install git+https://github.com/krishnav2007/PipSentry.git
```

Reopen the terminal if needed. Verify with `sentry --version` and `sentry --help`.
The package name is still `pipsentry`. The original command remains available
for scripts and for systems where another tool owns the `sentry` command.
Use `pipx upgrade pipsentry` to update or `pipx uninstall pipsentry` to remove it.

## Audit the current folder

```sh
sentry audit
sentry audit ./project --details --fail-on medium
sentry audit ./project --html review.html
```

Approve the system prompt for each audit. The audit runs with your existing
permissions. PipSentry never reads your password or biometric data.

- **macOS** uses [device owner authentication](https://developer.apple.com/documentation/localauthentication/lapolicy/deviceownerauthentication), including Touch ID or your login password.
- **Windows 11** uses [Windows Hello](https://learn.microsoft.com/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync) in a console with a configured PIN or biometric.
- **Linux** requires `/usr/bin/pamtester`, an interactive terminal and a working PAM login policy.

Choose another folder with `sentry audit ./project`. To save a report locally,
run `sentry audit ./project --json > report.json`. Keep reports private because
they include relative paths and package names.

The audit recursively checks the selected working tree, including hidden folders.
The terminal shows each high-risk finding with its relative path, line number
when available and reason. Medium and low findings are grouped separately by
type, most frequent first. Counts refer to findings, so one file can contribute
more than once. The summary also shows coverage gaps and omitted findings.
Use `--details` for every recorded path and reason in the terminal, or `--json`
for automation. Add `--fail-on medium` to block on medium findings too.

**Local HTML report**  `--html review.html` creates a self-contained file you can
open in a browser, search by path or reason and filter by severity or coverage
gap. It works alongside terminal or JSON output. Choose a new filename outside
the scanned folder. Existing files are never overwritten. Keep reports private.

Checks include

- Python build, import and startup hooks, decoded or downloaded code and environment transfers
- Shell download-and-run patterns, disguised executables and suspicious filenames
- Credential files, private key headers, startup folders and risky POSIX permissions
- Import and dependency typos, unpinned requirements and local distribution hashes
- Python source inside wheels, ZIP files and gzip-compressed tar archives

**Privacy.** The audit is offline. It sends no telemetry, uploads no files and
stores no automatic scan history. Only `--html` writes a report directly. Temporary archive copies are removed after analysis.
It never installs or runs scanned code, modifies scanned files or quarantines anything.

**Limits.** This is a project review, not whole-device antivirus. The audit
doesn't inspect native instructions, follow links, read Git history or query
live advisories. It summarizes repeated reasons per file and reports truncation
at 100,000 entries or 20,000 findings. See [scanner limits](docs/LEARNING.md).
Review flagged items before acting. A low score cannot establish safety.

## Compare dependency updates offline

```sh
sentry diff old.txt requirements.txt
sentry diff previous/uv.lock uv.lock --json --fail-on-change
```

Compare two requirements files (`.txt` or `.in`), `pyproject.toml` files or supported
lockfiles. Keep the original filenames for TOML and lockfiles in separate folders.
The comparison groups declarations by normalized name and shows additions,
removals and changes to version constraints, public source status and SHA-256
pins. Review notes flag new lookalike names, relaxed exact pins and hash changes.
JSON includes the full hashes. No PyPI access or OS prompt is needed.

This compares parsed declarations. It does not resolve versions, compare URLs,
extras or environment markers, or inspect package contents. Requirements
includes must stay under each input's folder. Warnings mean the comparison
is incomplete and return exit code 1. Changes alone return 0 unless you set
`--fail-on-change`.

## Focused dependency checks

These commands are separate from an authenticated directory audit. They query
public PyPI by default, sending project names and selected versions. Use
`--offline` for private names. Local archives always stay offline.

```sh
sentry check requests 'six==1.17.0' --no-download
sentry check requests reqeusts --offline --fail-on medium
sentry scan requirements.txt --strict --fail-on high
sentry scan uv.lock --json
sentry scan pyproject.toml --sarif
sentry scan ./src --offline
sentry scan dist/example.whl --sha256 "$EXPECTED_SHA256"
```

A batch check reviews each distinct name and version constraint once. Put the
packages together before the flags. One invalid entry produces a warning and
the other entries still get checked.

Supports requirements, Python imports, pyproject, uv, Poetry and pylock files.
Online checks select a matching release, check advisories and yanked status,
and inspect up to one source archive and one wheel. Use a lockfile for resolved
versions. `--no-download` skips archives, `--no-cache` bypasses the 24-hour
metadata cache and `--no-snippets` hides source excerpts.

**Exit codes** are 0 for completed checks, 1 for high audit findings, coverage
failures or a selected risk threshold, 2 for invalid usage or report creation errors, and 3 for failed
audit authentication. Focused checks require `--fail-on medium` or `--fail-on high`
to block on risk alone. Hash mismatches always fail. `--strict` blocks on partial coverage.

## Development

```sh
python -m pip install -e '.[dev]'
pytest -W error
ruff check . && ruff format --check src tests scripts
python scripts/evaluate.py
```

[Pre-commit hook](.pre-commit-hooks.yaml) · [Pull-request review](.github/workflows/dependency-scan.yml) · [Scoring](src/pipsentry/scoring.py) · [MIT license](LICENSE)
