# Trust gate overhaul: progress log

Goal: make PipSentry's PASS, REVIEW, BLOCK and INCOMPLETE results trustworthy.
This file records decisions, evidence and open items. Newest evidence goes under its phase.

## Baseline (2026-12-25, commit 2c6e2d8, macOS arm64, Python 3.15.3)

| Check | Result |
|---|---|
| `pytest -W error` | 465 passed in 3.9 s |
| `ruff check .` / `ruff format --check src tests scripts` | clean, 42 files |
| `scripts/evaluate.py` | exit 0, leave-one-out name flags 45/500 (9.0%), generated typos 100% |
| `reliability_probes.py` | **3 of 31** (the brief said 2: "evidence kept beside a 1.8 MB data module" passes on this machine) |

## Primary sources consulted

- CPython 3.15.3 `site.py` (installed copy) for `.pth` and `.start` loading, and PEP 829.
- pip `main`: `req/req_file.py`, `requirements-file-format.md`, `installation-report.md`.
- PyPI: `index-api.md`, `json.md`, `integrity.md`, plus live responses for six and cryptography.
- PEPs 643, 658, 708, 714, 723, 740, 751, 792 and the OSV schema.

## Defects found while reading (not in the brief)

1. A requirements comment ending in `\` swallowed the next line. pip does not continue comments, so that
   requirement was installed but never scanned.
2. pip honours BOMs and a PEP 263 `coding:` line in requirements files. PipSentry always read UTF-8, so
   the two could see different requirements.
3. Only the first option on a requirements line was looked at: `--prefer-binary --index-url X` was
   accepted as harmless. pip also accepts abbreviated long options (`--extra-index https://...`).
4. Python 3.15 strips leading whitespace from `.pth` lines, so an indented `import` line runs.

## Tests changed for intentional behavior changes

| Test | Change | Reason |
|---|---|---|
| `test_extract::test_requirements_include_constraints_and_invalid_lines` | `urllib3` is now a constraint, not a package | `-c` files only limit versions (1.2) |
| `test_extract::test_harmless_pip_options_are_accepted` | `--pre` is carried to the target instead of warned about | `--pre` is supported (1.2) |
| `test_pypi_client::test_network_failure_is_not_reported_as_missing` | The fake fails on every attempt, and the attempt count is asserted | Connection errors are retried (1.4) |
| `test_pypi_client::test_failed_requests_are_paced` | The retry happens inside one call | Same (1.4) |
| `test_static_analysis::test_dropped_download_is_retried_...` | Gives up after `ATTEMPTS`, was 2. Renamed without "once" | Same (1.4) |

## Decisions

- Work happens on branch `trust-gate-overhaul`. Nothing is pushed, tagged or published.
