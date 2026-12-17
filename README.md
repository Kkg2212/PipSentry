# PipSentry

Audit a local Python project or review a package before installation. Requires Python 3.11+ and Git.

## Install from GitHub

With [pipx](https://pipx.pypa.io/stable/how-to/install-pipx.html), run these commands in Terminal or PowerShell.

```sh
pipx ensurepath
pipx install git+https://github.com/krishnav2007/PipSentry.git
```

Reopen the terminal if needed. The command works outside virtual environments.
Use `pipx upgrade pipsentry` to update or `pipx uninstall pipsentry` to remove it.

## Audit the current folder

```sh
pipsentry audit
```

Approve the system prompt for each audit. The audit runs with your existing
permissions. PipSentry never reads your password or biometric data.

- **macOS** uses [device owner authentication](https://developer.apple.com/documentation/localauthentication/lapolicy/deviceownerauthentication), including Touch ID or your login password.
- **Windows 11** uses [Windows Hello](https://learn.microsoft.com/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync) in a console with a configured PIN or biometric.
- **Linux** requires `/usr/bin/pamtester`, an interactive terminal and a working PAM login policy.

Choose another folder with `pipsentry audit ./project`. To save a report locally,
run `pipsentry audit ./project --json > report.json`. Keep reports private because
they include relative paths and package names.

The audit recursively checks the selected working tree, including hidden folders.
The terminal shows each high-risk finding with its relative path, line number
when available and reason. Medium and low findings are grouped separately by
type, most frequent first. Counts refer to findings, so one file can contribute
more than once. The summary also shows coverage gaps and omitted findings.
Use `--json` to see every recorded path and reason.

Checks include

- Python build, import and startup hooks, decoded or downloaded code and environment transfers
- Shell download-and-run patterns, disguised executables and suspicious filenames
- Credential files, private key headers, startup folders and risky POSIX permissions
- Import and dependency typos, unpinned requirements and local distribution hashes
- Python source inside wheels, ZIP files and gzip-compressed tar archives

**Privacy.** The audit is offline. It sends no telemetry, uploads no files and
stores no scan history. Temporary archive copies are removed after analysis.
It never installs or runs scanned code, modifies files or quarantines anything.

**Limits.** This is a project review, not whole-device antivirus. The audit
doesn't inspect native instructions, follow links, read Git history or query
live advisories. It summarizes repeated reasons per file and reports truncation
at 100,000 entries or 20,000 findings. See [scanner limits](docs/LEARNING.md).
Review flagged items before acting. A low score cannot establish safety.

## Focused dependency checks

These commands are separate from an authenticated directory audit. They query
public PyPI by default, sending project names and selected versions. Use
`--offline` for private names. Local archives always stay offline.

```sh
pipsentry check 'requests==2.32.3' --no-download
pipsentry scan requirements.txt --strict --fail-on high
pipsentry scan uv.lock --json
pipsentry scan pyproject.toml --sarif
pipsentry scan ./src --offline
pipsentry scan dist/example.whl --sha256 "$EXPECTED_SHA256"
```

Supports requirements, Python imports, pyproject, uv, Poetry and pylock files.
Online checks select a matching release, check advisories and yanked status,
and inspect up to one source archive and one wheel. Use a lockfile for resolved
versions. `--no-download` skips archives, `--no-cache` bypasses the 24-hour
metadata cache and `--no-snippets` hides source excerpts.

**Exit codes** are 0 for completed checks, 1 for high audit findings, coverage
failures or a selected risk threshold, 2 for invalid usage, and 3 for failed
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
