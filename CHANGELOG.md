# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [semantic versioning](https://semver.org/).

## [0.4.0] - 2026-12-29

### Added

- Pickles in model and data files are read as opcodes, never loaded. One that calls `exec`, `os.system`,
  `subprocess` and the like when it is loaded is `unsafe_pickle` and gives BLOCK. This covers `.pkl`, `.pt`,
  `.bin`, `.ckpt`, `.joblib`, `.npy`, `.npz` and PyTorch models saved as `.pth` inside a package.
  `torch.load(..., weights_only=False)` that runs on import gives REVIEW.
- A native program saved under a Python file name, to be loaded with `ctypes`, is `disguised_native` and gives
  BLOCK.
- Modules encrypted with PyArmor are `encrypted_code` and give REVIEW, since their code cannot be read.
- The user or host name sent to a server named only by a public IP address, or put in front of a domain in a
  DNS lookup, gives REVIEW wherever the code runs. Tests and examples are only noted.
- `random.choice` and `secrets.choice` are followed, so a list of collector addresses is seen.
- `scripts/benchmark.py malware --split untouched` reads only the projects that were never used for tuning.

### Changed in a way you may notice

- A command line that the package keeps encoded or scrambled (base64, hex, XOR, character arithmetic) and runs
  gives REVIEW in functions that wait for a call and in installed commands. Commands that only get encoded
  input, and test data, are left alone.
- A module that reports the user or host name as soon as it is imported on its own gives REVIEW, not LOW.
- Downloaded code, or code decoded from data the package does not hold, gives REVIEW instead of BLOCK when it
  runs in a function that waits for a call. Workers and REPLs such as ppft and browser-use do this. On import,
  at install, or when the package kept the code encoded, it is still BLOCK. Bytecode made into a function, as
  keras and dill deserialize functions, is LOW there.
- The whole environment that reaches the network through more than six calls, in code that waits, is rated
  like a secret: REVIEW for a known address, LOW otherwise. `str.format_map(os.environ)` counts as the settings
  a template names, not the whole environment.

### Fixed

- A value read inside `try:` was lost when the `except:` branch assigned a fallback, so
  `try: d = dict(os.environ) except: d = {}` hid the upload that followed.
- `socket.gethostbyname(socket.gethostname() + ".collector.example")` was taken for looking up the computer's
  own name.
- Reading a member of a `.tar.gz` twice failed, so a small data file read by two checks lost its evidence.
- A test of the pull request gate failed between midnight local time and midnight UTC east of UTC.
- The benchmark read the wrong files of some samples: the upstream repository instead of the published
  release, a project's own `dist/` archives instead of the project, and only the part of a wheel below a module
  called `setup.py`. The earlier figure of 66.5% was measured with these errors.

## [0.3.0] - 2026-12-26

### Changed in a way you may notice

- Results are `PASS`, `REVIEW`, `BLOCK` or `INCOMPLETE`. All commands, the hook and the action share one
  exit code table. A missing required check now fails the command.
- The most serious finding decides. Points are no longer added up, so weak signals never lead to `BLOCK`.
- `check` and `scan` cover the whole dependency tree. Use `--no-deps` for the old behaviour.
- `audit` no longer asks for your password or fingerprint. Add `--require-auth` to keep that. On macOS it
  needs the `auth` extra.
- `audit` skips and lists virtual environments, `node_modules` and files that Git ignores.
- The command is `pipsentry`. `sentry` is deprecated and goes away in the next release.
- JSON, SARIF and HTML follow one versioned [structure](docs/report.schema.json) with stable finding IDs.
  SARIF levels now follow each finding instead of the whole package.
- The pre-commit hook takes its threshold from the policy file. The default is still `block`.

### Added

- `pipsentry compare`: new behaviour, startup files, commands, dependencies, compiled files and publishers
  between two releases. The pull request gate runs it for every upgrade. Its report says that it does not look
  at advisories, release age or behaviour that was already there.
- `pipsentry env`: inspect an installed environment, including changed files and files of no package.
- `pipsentry approve` and `[tool.pipsentry]` exceptions with a reason, an expiry and file hashes.
- A release cooldown, PyPI project status, provenance and publisher changes, and OSV advisories.
- `Pipfile.lock`, `pdm.lock`, `setup.cfg`, inline script metadata and pip installation reports.
- `--target` for another Python or platform, and `--all-wheels`.
- Coverage for each file of a release, with its SHA-256, upload time and the reason for each gap.
- `.start` files, installed scripts, commands that shadow common tools, bytecode without source, shell,
  JavaScript and PowerShell files, and lookalike names among build requirements.
- Retries with backoff and `Retry-After`, and a digest and lifetime for each cache entry.
- Measured results with every false alarm and miss. Malware detection is 66.5%, below the
  90% target.
- `scripts/benchmark.py`, `scripts/refresh_data.py`, fuzz tests and unseen attack variants.

### Fixed

- `requests` to `requests[socks]`, removed markers and moved origins are changes in `diff` and the action.
- One heavy or broken file no longer erases the evidence from the rest of an archive.
- Behaviour is followed through functions, classes, threads and other files of the package.
- A comment that ends in `\` no longer hides the next requirement. Only the first option on a requirements
  line was checked before.
- A `.tar.gz` with data after its last readable entry is `INCOMPLETE`. It was silently cut off.
- Harmless findings can no longer use up the room for a serious one of the same kind.
- `import` lines with leading spaces in `.pth` files count as startup code, as in Python 3.15.
- `-e .`, local paths, `--pre`, the official index URL and extras that refer to the project itself work.

### Before the trust checks

- Compare dependency files offline with `pipsentry diff`, including review notes, JSON and optional failure on changes.
- Review multiple names and pins in one `pipsentry check` invocation.
- Add searchable offline HTML reports, full terminal details and a medium threshold to `pipsentry audit`.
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

[0.4.0]: https://github.com/Kkg2212/PipSentry/releases/tag/v0.4.0
[0.3.0]: https://github.com/Kkg2212/PipSentry/releases/tag/v0.3.0
[0.1.0]: https://github.com/Kkg2212/PipSentry/releases/tag/v0.1.0
