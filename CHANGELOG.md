# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [semantic versioning](https://semver.org/).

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

[0.1.0]: https://github.com/krishnav2007/pipsentry/releases/tag/v0.1.0
