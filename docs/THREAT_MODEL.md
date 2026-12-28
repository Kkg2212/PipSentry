# Threat model

## What PipSentry defends

A developer or CI job is about to install a Python package. PipSentry should stop, or bring to
a person's attention, a package that would harm the machine, before any of its code runs.

## Who attacks

| Attacker | Example | Main defence |
|---|---|---|
| Publishes a new package | Lookalike name, invented name | Name checks, cooldown, behaviour |
| Takes over a project | Stolen token, malicious release | Cooldown, provenance and publisher changes, `compare`, behaviour |
| Hides in one file of a release | Payload in one platform's wheel, or only in the source archive | All wheels compared, source archive read |
| Opens a pull request | Adds a package together with an exception for it | Policy from the base branch, review by default |
| Changes files after installation | Edited module, extra `.pth` file | `env` |
| Attacks the scanner | Archive bomb, parser crash, hostile file names, text that imitates a report | Limits, isolated process, escaping, named gaps |

## What is trusted

- Python, the operating system and PipSentry's own dependencies.
- TLS, and `pypi.org`, `files.pythonhosted.org` and `api.osv.dev` for the facts they publish.
  PyPI's digest shows that a download is intact. Only a digest you already had, from a lockfile or
  `approve`, shows that the file is the one you reviewed.
- The policy file in the folder you work in. Anyone who can edit it can accept findings.

## What is not trusted

Everything inside a package, a manifest or a scanned folder, including its `pyproject.toml`,
`.gitignore` and `RECORD`. A `RECORD` file describes itself, so `env` detects careless changes. An
attacker who also rewrites `RECORD` is only caught by behaviour.

## Promises

1. Scanned code is never installed, imported, built or run.
2. A required check that did not finish is INCOMPLETE and names the file and the reason.
3. `--offline` makes no network connection and does not read the cache.
4. Secrets in URLs and malformed input are not repeated in reports.

## Out of reach

The code checks missed 31 of the 132 held-out malware samples that were never used for tuning (23.5%), and 125
of all 567 (22.0%).

- **Compiled code.** It is named and never analysed. A harmful extension module can get PASS. A program saved
  under a `.py` name is caught.
- **Model files over 32 MiB**, and model files over 256 MiB in all, are not read for pickles. The second is
  named as a gap.
- **Behaviour chosen at run time** by a server, a date or a target machine, unless the code that
  fetches or decides it is itself suspicious.
- **Harmful code that waits to be called.** It is reported at a lower level, because the same calls are
  ordinary in libraries.
- **Logic flaws**, weakened cryptography and other harm without a telling action.
- **Other package indexes.** Packages that do not come from PyPI are INCOMPLETE.
- **A sandbox.** The parser process has no secrets and has limits, but not a separate system user.
