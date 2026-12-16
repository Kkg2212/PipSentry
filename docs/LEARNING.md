# How PipSentry works, concept by concept

My notes on the security ideas behind each part of the scanner, written down while building it. The README says *what* the tool does; this file is about *why*.

## 1. Finding the dependencies

You can't check a package until you know its name. PipSentry reads three kinds of input:

- **requirements files.** Each line is a PEP 508 requirement such as `requests[security]>=2; python_version < "3.13"`. That breaks down into a name, extras, a version range and an environment marker. Only the name matters here. `-r other.txt` and `-c constraints.txt` pull in more files.
- **pyproject.toml.** Runtime dependencies, optional groups, PEP 735 dependency groups and `build-system.requires`. That last one is easy to forget, but pip downloads and runs build requirements too.
- **Source code.** `ast.parse` turns a `.py` file into a tree without running it, so `import os` is just an `Import` node. Relative imports (`from . import x`) are the project's own code and get skipped.

**Import names aren't package names.** `import yaml` comes from `PyYAML`. This is a security problem, not a cosmetic one: `jwt` and `dotenv` are real but *different* projects from `PyJWT` and `python-dotenv`. A wrong mapping means the scanner happily checks the wrong code. Namespace roots like `google` are shared by dozens of projects, so a bare `import google` gets a warning instead of a guess.

**Includes can leak secrets.** A requirements file can ask the scanner to read a private file. PipSentry resolves local includes and checks that they stay inside the project folder. It also leaves the contents of malformed lines out of warnings.

## 2. Does the package exist? (slopsquatting)

A name that isn't on PyPI is either a typo or a name an AI assistant made up. LLMs tend to invent the *same* names again and again, so attackers can register them and wait. That's "slopsquatting". A missing name scores 70 by itself, because installing it is wrong either way: today it fails, and tomorrow it might install someone's malware.

A network error isn't the same as a 404. If PyPI is down, the scan is marked incomplete and never reported as "missing" or "clean".

## 3. Typosquatting and edit distance

Attackers register `reqeusts`, `colourama` or `jeIlyfish` (capital I) and wait for typos. PipSentry compares each name to the 3,000 most downloaded projects.

**Levenshtein distance** is the fewest single-letter insertions, deletions and substitutions that turn one string into another.

**Worked example: `flsk` → `flask`.** The cell in row *i*, column *j* holds the distance between the first *i* letters of `flsk` and the first *j* letters of `flask`. The first row and column count up from 0, since turning a prefix into the empty string takes one deletion per letter.

```text
      ''  f  l  a  s  k
  ''   0  1  2  3  4  5
   f   1  0  1  2  3  4
   l   2  1  0  1  2  3
   s   3  2  1  1  1  2
   k   4  3  2  2  2  1
```

Every other cell is the cheapest of three moves:

- the cell to the **left** + 1 (insert a letter)
- the cell **above** + 1 (delete a letter)
- the **diagonal** + 0 if the letters match, + 1 if they don't (keep or substitute)

Row `s`, step by step:

1. Column `f`: above is 1, so 1 + 1 = 2.
2. Column `l`: above is 0, so 0 + 1 = 1.
3. Column `a`: diagonal is 0 and `s` ≠ `a`, so 0 + 1 = 1.
4. Column `s`: diagonal is 1 and `s` = `s`, so 1 + 0 = 1.
5. Column `k`: left is 1, so 1 + 1 = 2.

The bottom-right cell is the answer: 1, for the missing `a`. `levenshtein()` in `checks/typos.py` fills in this table but only keeps one row at a time.

Edit distance alone misses some tricks:

- `djnago` is distance 2 from `django` (two substitutions), so swapped neighbours get their own check.
- `djang0` and `jeIlyfish` use look-alike characters. `skeleton()` maps `0`→`o`, `1`/`I`→`l` and `rn`→`m` before comparing.
- `python-requests` and `requests-dev` add a word, so common prefixes and suffixes are checked separately.

PyPI treats `-`, `_` and `.` as the same character and ignores case, so names are normalized first.

Similarity is a clue, not proof. `toml` and `tomli` are both real, and so are `boto` and `boto3`. Popular names are exempt, and the evaluation measures how often less popular real packages still get flagged.

## 4. Metadata signals

None of these proves anything alone, which is why they're worth 5 to 20 points:

- **New package** (under 30 days old). Most malware is new, but so is every legitimate project at first.
- **Few releases, no links, no upload for two years.** Weak context.
- **Release gap.** A release after two or more years of silence is what an account takeover looks like. In 2022 `ctx` was abandoned since 2014, and then someone re-registered the maintainer's expired email domain, reset the password and pushed a version that stole environment variables.
- **Starjacking.** PyPI shows the GitHub star count of whatever repo a package links to. A fake package can link to `github.com/psf/requests` and look like it has 50,000 stars. PipSentry flags packages that point at a popular project's repo. Popular packages are exempt, because real siblings share repos (`hatchling` lives in `hatch`, `pyarrow` in `apache/arrow`).

PyPI's JSON API doesn't list maintainer accounts, and the "author" field is free text, so there's no maintainer-count check. It would be a number with no meaning.

## 5. Static analysis without running anything

**Where code runs matters most.** For an sdist, pip runs `setup.py` during `pip install`, before you've imported anything. A `subprocess` call in `setup.py` is much more alarming than the same call in a library function nobody has called yet, so `install_hook` (40 points) only fires inside `setup.py`. The other place code runs automatically is `.pth` files: Python's `site` module executes any line starting with `import` every time the interpreter starts.

**sdist vs wheel.** A wheel is a zip of files that pip just copies into place, with no `setup.py`. It's also what pip installs most of the time. Nothing forces a wheel to contain the same code as the sdist, so PipSentry checks both and only reports the wheel findings the sdist didn't already show.

**Reading archives safely.** The archive is downloaded only from `files.pythonhosted.org`, checked against PyPI's SHA-256, and never extracted. Files are streamed straight out of the tar or zip into `ast.parse`. Paths like `../../.bashrc` and symlinks therefore never touch the disk. A "zip bomb" (a few KB that expands to gigabytes) is stopped by counting decompressed bytes as they come out.

**Seeing through simple hiding.** Matching on names like `os.system` is easy to dodge. The analyzer resolves the cheap tricks first:

```python
import subprocess as sp          # import alias
run = exec                       # rebinding
__import__("os").system(...)     # dynamic import with a literal
getattr(os, "system")(...)       # getattr with a literal
```

Anything computed at runtime, like `getattr(os, "sys" + "tem")` or decrypting a string, can't be resolved statically. That's the basic limit of static analysis, and why a low score is never proof of safety.

**Files that don't parse.** `ast` only understands the syntax of the Python running it. Code written for Python 3.12 looks like a syntax error to 3.11, so scanners should run on the newest Python available. Some projects also ship broken files on purpose: Django has a test file with a deliberate syntax error. One stray broken file is shown as `skipped_source` and doesn't fail the scan. A broken `setup.py`, or more than 10% of files broken, means real code went unchecked, so the scan is marked incomplete.

## 6. Scoring

Each signal has a fixed weight and counts once per package, capped at 100. Counting once matters because otherwise big packages would score high just for being big: botocore reads environment variables hundreds of times.

A score you can't explain is useless in a security tool, because nobody can act on "73". Every point is attributed to a named signal, and the README justifies each weight. The weights are judgement calls, not probabilities.

Missing evidence is never treated as good news. A check that couldn't finish adds no points but marks the scan incomplete, and the CLI exits 1.

**False positives are a security problem too.** If a tool flags `requests`, people learn to ignore it or switch it off. Early on, `requests` was flagged for reading `.netrc`, which it does for HTTP auth. The rule was narrowed. Running the scanner on the top 500 packages turned up three more of these, all about context:

- `mypy` was flagged for "crontab" because its table of stub packages contains `"crontab": "types-python-crontab"`. Now only real cron locations (`/etc/cron...`, `/var/spool/cron`) count.
- `pycryptodomex` was flagged because its docstrings mention key files. A docstring on its own does nothing, so docstrings are skipped. Code that decodes or runs one is still caught by the call checks.
- `mypy` ships a `setup.py` deep inside a subfolder. pip only runs the top-level one, so only that one counts as an install hook.

## 7. Reports

- **Terminal.** Package names and descriptions come from PyPI, so they're attacker-controlled. Control characters are escaped so a name can't contain terminal escape codes, and so are Unicode bidi overrides ("Trojan Source", CVE-2021-42574), which make text display in a different order from how it reads.
- **JSON** for scripts.
- **SARIF** is the format GitHub code scanning understands. Alerts have to point at a file in your repository, so each result points at the manifest line that declared the dependency. The archive file and line go in the message.

## 8. Running in CI

The GitHub Action compares the dependencies on the base branch with those in the PR and only scans what's new. It reads the manifests straight out of git (`git cat-file`) and never checks out or runs the PR's code. Checking out and installing a stranger's PR would let their code run inside your CI. Warnings that already existed on the base branch are ignored, so an old problem doesn't fail every new PR.

## 9. Measuring it honestly

Checking popular names against a list that contains them gives 0% false positives by construction, which measures nothing. The evaluation uses **leave-one-out** instead: each popular name is checked against the list *without itself*, the way a real but less popular package would be.

The synthetic "malware" fixtures are harmless imitations, and the generated typos follow the same rules the checker uses. Both show the rules work as designed. Neither is a real-world detection rate. The honest real-world number is the live run on the top 500 packages, where any medium or high result is a false positive.

## 10. Defensive engineering lessons

- **Bound time as well as size.** Resolving each node of `a.b.b.b...` back to its root costs 1 + 2 + ... + n steps, which is O(n²). That's nothing for 10 parts and 50 seconds for 50,000. Capping each walk at a constant number of steps makes it O(n). This is a denial of service through worst-case complexity, and ReDoS is the regex version of the same idea.
- **Bound output too.** An archive repeating `os.environ` seven million times produced seven million findings. Only 100 examples per signal are kept now.
- **Validate data at the boundary.** Valid JSON can still have the wrong types. PyPI responses and cache files are shape-checked before anything uses them.
- **Small parsing bugs drop dependencies.** Some editors start UTF-8 files with an invisible byte-order mark. Decoded as plain `utf-8`, the first requirement becomes `﻿requests`, which isn't a valid name, so it was silently never checked. `utf-8-sig` fixes it.
- **Clean up on failure, not only on success.** The download folder is a `TemporaryDirectory`, so it's deleted even when verification fails halfway through.

## 11. Milestone 1 — Keeping credentials out of scan errors

A private package index URL can contain a password or an access token. Repeating a bad line in a warning copies that secret into terminals, JSON, SARIF and CI logs. Even a network exception can contain the URL. Escaping terminal control characters leaves an ordinary password readable.

PipSentry builds a short warning where it detects the problem. For example, `requirements.txt:4: unsupported pip option` tells you where to look. A failed download can report `ConnectionError` without printing the original exception. Package names, file paths and downloaded source snippets can still appear in reports.

**How pull requests work.** Two different index URLs produce the same public warning. To tell them apart, the PR check compares SHA-256 digests of the hidden inputs in memory. It ignores line numbers and matches each old warning once. Moving a line is fine. Changing the URL or adding a duplicate still triggers review. The digests stay private because someone could guess a value and compare its hash. Ordinary scans skip this step.

**Your exercise.** Implement `_safe_option_name` in `src/pipsentry/extract.py`. Return just the recognized flag, or an empty string for anything unknown. The current fallback omits all flag names. Run `python -m pytest -q --runxfail tests/test_extract.py::test_safe_option_names` to see the expected values, then run the full suite. The exercise automatically stops showing as an expected failure once you return a label.
