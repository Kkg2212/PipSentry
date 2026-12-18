# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [semantic versioning](https://semver.org/).

## 0.3.0 (unreleased)

- Use `sentry <command>` in Terminal or PowerShell. The `pipsentry` alias remains available.
- Compare dependency files offline with `sentry diff`, including review notes, JSON and optional failure on changes.
- Review multiple names and pins in one `sentry check` invocation.
- Add searchable offline HTML reports, full terminal details and a medium threshold to `sentry audit`.
- Escape filenames that legacy terminal encodings cannot display and correct Windows paths in pull-request warnings.
- Run the full test suite and detector evaluation on macOS and Windows in CI.

## 0.2.0 (unreleased)

### Added

- Run `pipsentry audit [folder]` for a read-only, offline project audit with OS verification, terminal or JSON output and explicit coverage gaps.
- Check local imports, scripts, executable headers, permissions, hidden paths, startup folders and credential files. Compare local distributions with declared hashes.
- Scan pinned releases, ranges, uv, Poetry and pylock lockfiles, including SHA-256 checks, yanked status and PyPI advisories.
- Inspect local archives offline and isolate archive parsing in a resource-limited subprocess.
- Detect startup execution, environment transfers, decoded execution, unsafe paths and in-tree build backends.
- Add `--offline`, `--no-cache`, `--no-snippets`, `--strict` and configurable risk thresholds.
- Check changed versions and hashes in pull requests. Report scan coverage in JSON and SARIF.
- Detect network and process calls that run when a package module is imported (`import_execution`).
- Detect `exec` of downloaded data and download-and-run shell commands (`remote_execution`, `shell_download`).
- Follow decoded and downloaded values through assignments, and detect environment transfers in any file.
- Treat Hatch, PDM and Poetry build hooks and in-tree backend modules as build scripts.
- Read Poetry dependency tables, PDM, uv and Flit dependency lists, and dynamic dependencies from requirements files.

### Changed

- Show paths for high-risk audit findings and summarize medium and low findings by type and count in the terminal. JSON retains individual findings.
- Reduce cache size, typo lookup time and runtime dependencies. Avoid echoing malformed private requirements.
- Parse `exec` of a string literal as code instead of treating it as a payload. coverage's startup hook drops from high to medium.
- Index each syntax tree in one pass. Static analysis is faster than before despite the added checks.
- Report low-risk SARIF results as notes, medium as warnings and high as errors.

### Fixed

- Report incomplete coverage for linked sources in strict, JSON and SARIF scans. Detect case variants of startup modules and hooks.
- Reject linked requirements includes and network-share paths before opening them.
- uv and pylock workspace members and Poetry directory dependencies no longer fail lockfile scans.
- A uv source now restricts only the dependencies it names, instead of every public lookup.
- `pyproject.toml` files that only configure tools no longer fail with a warning.
- Source scans skip private imports such as `_typeshed` instead of failing on invalid names.
- `--require-hashes`, `--only-binary`, `--no-binary` and `--prefer-binary` no longer fail requirements scans.

### Security

- Read every member of a multi-member gzip archive, as pip does. Code in a second member was never inspected.
- Report tar links at source paths. A hard-linked `setup.py` could take its code from an unread file.
- Classify paths as pip extracts them, so `pkg/./setup.py`, `pkg\setup.py` and `SETUP.PY` are build scripts.
- Treat `sitecustomize.py` in a wheel's `.data` folders as a startup hook.
- Load only PipSentry's package in the archive worker, never other installed modules, and pass it no environment variables.

## [0.1.0] - 2026-12-06

First release.

### Added

- `pipsentry scan` for requirements files (with `-r`/`-c` includes), `pyproject.toml` (runtime, optional, build-system and PEP 735 groups) and source folders (imports mapped to PyPI names).
- `pipsentry check <name>` for a single package.
- Existence check for names that aren't on PyPI (typos and AI-hallucinated names), and an age check for brand-new packages.
- Typosquat detection: edit distance, swapped letters, added words, dropped hyphens and look-alike characters, compared against the top 3,000 PyPI projects.
- Metadata signals: few releases, stale projects, a sudden release after a long gap, missing links and starjacking.
- Static analysis of the latest sdist and wheel without extracting or running them: install-time network and process calls, `exec` of decoded data, credential and startup paths, `.pth` hooks and obfuscated names, including aliased and `getattr`/`__import__` forms.
- A 0-100 score built from documented weights, with the reason for every point.
- Terminal, JSON and SARIF output.
- `--no-download` for a fast check that skips source analysis.
- Dropped downloads are retried once after a short pause.
- `--fail-on-high`, `--verbose` and `--version`.
- A GitHub Action that only scans dependencies a pull request adds, and a pre-commit hook.
- `scripts/evaluate.py`, an offline and live accuracy evaluation.

### Security

- Downloads only from `files.pythonhosted.org`, with no redirects, and checked against PyPI's SHA-256.
- Archives are streamed, never extracted, with limits on download size, expanded size, entry count and file size.
- Requirement includes can't leave the project folder.
- Name resolution and findings are bounded, so a crafted file can't stall or flood the scanner.
- Control characters and bidi overrides from PyPI are escaped in terminal output.

[0.1.0]: https://github.com/krishnav2007/PipSentry/releases/tag/v0.1.0
