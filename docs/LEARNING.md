# Scanner behavior and limits

## Choosing a project and release

PipSentry canonicalizes names and retains the first spelling and source line
for each distinct target. It checks near matches against a [ranked snapshot](../data/README.md).
Single edits and adjacent swaps on a target of four or more characters preserve
at least one end of the name. Indexing by length and those characters reduces
the comparisons. Separate checks cover confusing characters and added words.
A similar spelling can also belong to a legitimate package.

For PyPI requirements, a pin selects that version. A range selects the newest
matching release with files, excluding fully yanked releases. A bare name uses
PyPI’s current release. Project history supplies age, activity and release gaps.
Advisories come from the [selected release](https://docs.pypi.org/api/json/#known-vulnerabilities).
Overlapping advisory IDs are grouped and withdrawn entries are ignored. Fix
versions are advisory data. Check compatibility and rescan before upgrading.

`pyproject.toml` also supplies Poetry tables (`^`, `~`, wildcards and `||`
become PEP 440 ranges, one per branch), PDM, uv and Flit lists, and dynamic
dependencies read from requirements files by setuptools or
hatch-requirements-txt. Those files must stay inside the project.

An explicit pip index or a recognized custom source in a project file blocks
public lookups for that manifest. A uv source blocks only the dependencies it
names, and workspace members and folders inside the project are skipped, as
in lockfiles. Git, URL and path sources, archives, unsupported lock entries
and options such as `--pre` raise warnings. Options that only choose between
wheels and sdists, such as `--only-binary`, are accepted. External pip configuration, environment variables and private
names inferred from imports may be invisible to the scanner. Use `--offline`
when names must stay local. Warnings omit malformed input and credentials.
Use `--no-snippets` to suppress archive code in shared reports.

## Verifying and reading archives

Every declared SHA-256 must match a file in the selected release. Only matching
files remain eligible. Downloads use HTTPS on `files.pythonhosted.org`, with
redirects disabled. The digest is verified before parsing. A registry digest
checks transport integrity. A separately trusted lock or digest also lets you
detect a change to the expected file.

The scanner chooses one source distribution and at most one wheel, favoring
non-yanked files and smaller wheels. It reads Python syntax trees, executable
`.pth` lines and build configuration. Member paths are classified as pip
writes them: every gzip member is read, `\` separates folders, `.` segments
are dropped and `SETUP.PY` counts as `setup.py` on case-insensitive systems.
A tar link at a source path is reported when the installed code differs from
what was read, or when the link would run as a build script or startup hook.

`setup.py`, `pdm_build.py` and the hooks that `pyproject.toml` declares for
Hatch, PDM and Poetry are build scripts. An in-tree backend is too, except
that `exec` alone is expected there. Network or process calls in a module
body run on import. Those count for importable package modules, not tests,
documentation, vendored tools or code under `if __name__ == "__main__":`.
`exec` of a string literal is parsed as code in the same context, two levels
deep. Deeper or unparseable literals count as unknown code. Decoded,
decompressed and downloaded values are followed through assignments within a
function or module. Findings also cover download-and-run shell commands,
bulk environment transfers, credential and wallet paths, duplicate source
paths and unsafe build paths.

| Resource | Limit |
|---|---|
| Manifest, Python source or lockfile | 2 MiB per file, 8 MiB per lockfile |
| Requirements includes | 64 levels, 1,000 files |
| Metadata response | 64 MiB |
| Metadata cache | 24 hours, 32 MiB budget, 2,048 entries, 4 MiB per entry |
| Archive | 64 MiB compressed, 512 MiB expanded data read, 50,000 entries |
| Evidence | 100 examples per signal per archive, 3 per signal in the terminal |
| Parser subprocess | 90 seconds elapsed, 60 CPU seconds on POSIX, 768 MiB address space on Linux |

The archive worker uses an isolated interpreter that imports only the
standard library and PipSentry's own package folder, with an empty
environment. It does not provide a full operating-system sandbox. Keep a CI job timeout. Local import discovery runs
in the main process. Syntax support depends on the Python version in use.

## Interpreting reports

[Weights](../src/pipsentry/scoring.py) set review priority. With an install
hook present, ordinary decoding, environment reads and dynamic execution
seen only in unrelated files contribute zero points. Evidence stays visible.
Legitimate compilers, startup helpers and security tools can still match.

Unreadable install scripts, more than 10% unreadable Python files, resource
failures and integrity errors block the scan. Smaller parse gaps, skipped large
wheels and archives without Python code are visible in the report and block
`--strict` scans. JSON and SARIF expose the mode and `source_checked` flag.
Coverage refers to the selected artifacts. Native code, other wheels and
runtime-generated behavior can escape inspection.

The [offline evaluation](../scripts/evaluate.py) uses generated name mutations
and [harmless fixtures](../tests/fixtures/README.md). The live sample measures
flags on popular projects. Neither establishes a real-world detection rate.
