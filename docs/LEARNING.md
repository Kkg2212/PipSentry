# Limits

## What it cannot see

See the [threat model](THREAT_MODEL.md#out-of-reach). The most important gap is compiled
code: extension modules are listed as `native_code` and are not analysed.

These cases give INCOMPLETE rather than a guess:

- A dependency tree that needs a build to resolve. Use a lockfile or a pip installation report.
- Packages from Git, URLs, local folders outside the project, or another index.
- Source that the running Python cannot parse. Use the newest Python for PipSentry.
- Code that exceeds a limit below, and modules over 2 MiB that hold more than plain data.
- A wheel for another system that could not be listed or has too much different code.

External pip configuration and environment variables are not read. If they add an index, pip
may install something else than PipSentry looked at.

## Numbers

| Resource | Limit |
|---|---|
| Manifest or policy | 2 MiB, lockfiles 8 MiB, pip reports 32 MiB |
| Dependency tree | 2,000 packages |
| Metadata response | 64 MiB |
| Archive | 64 MiB compressed, 512 MiB expanded, 50,000 entries |
| Python module | 2 MiB. Up to 32 MiB if it only holds data, and then it is named |
| Archive process | 180 seconds, 25 seconds for a file, 768 MiB of memory on Linux |
| Following behaviour | 3 million steps for a package, 40 nested calls |
| Different code in other wheels | 48 MiB for a release, 400 wheels |
| Installed environment | 200,000 files, 512 MiB for a package |
| Folder audit | 100,000 entries, 20,000 findings |
| Evidence | 100 examples for each check and severity, 3 in the terminal |
| Network | 4 attempts, at most 8 seconds apart. `Retry-After` up to 30 seconds is honoured |

| Cached answer | Lifetime |
|---|---|
| Project data and advisories | 1 hour |
| "Not found" | 10 minutes |
| Provenance | 7 days |
| Metadata and results tied to a file's digest | 30 and 90 days |

Reports show when PyPI and OSV sent the data that was used.

## Reading a result

- **Severity** is how bad it is if the finding is right. **Confidence** is how often such findings are
  right. **Coverage** says what was read, and **freshness** how old the data is. They are separate fields.
- Some honest packages start a process or make a network call on import. Read the code that the
  report points to, then accept it with `approve`.
- A lookalike name is REVIEW even if the project exists, since many honest projects have similar names.
- Import names are matched to projects from a list. A name that is not on it is a guess and says so.

## How the figures are made

Popular packages count as harmless, so each REVIEW or BLOCK by the detector is counted as a false
alarm. The malware comes from
[DataDog's dataset](https://github.com/DataDog/malicious-software-packages-dataset), whose labels were
made by other people. Samples dated before 2025 were used to develop the detector. Samples from 2025 on
were held out and measured once. The results are in the
[benchmark](BENCHMARK.md). That says how the detector does on known kinds of attack. It does not
say how it does against someone who has read this code.
