# Security policy

## Reporting a problem

Report a vulnerability privately through
[GitHub security advisories](https://github.com/Kkg2212/PipSentry/security/advisories/new).
Please do not open a public issue for one, and do not attach live malware. A file name,
its SHA-256 and a description are enough.

A package that PipSentry misses is a detection gap, not a vulnerability. Report it as an
ordinary issue, and report the package itself to [PyPI](https://pypi.org/security/).

## What PipSentry does with your data

- It never installs, imports, builds or runs the code it checks.
- Online commands send package names and versions to `pypi.org`, `files.pythonhosted.org` and
  `api.osv.dev`. With the `attestations` extra, Sigstore's trust root is also fetched from
  `tuf-repo-cdn.sigstore.dev`. Nothing else leaves your computer, and `--offline` sends nothing.
- Reports can contain package names, paths and source excerpts. `--no-snippets` leaves the
  excerpts out.

## What a result means

`PASS` means that the required checks ran and found nothing. It does not prove that a package is
safe: about one in three malware samples passed the code checks. Provenance shows where a file was built, not that it is harmless. Compiled code is named but
not analysed. The [threat model](docs/THREAT_MODEL.md) has the full list, and the
[README](README.md#measured-results) has measured detection and false alarm rates.

## Supported versions

Fixes go into the latest release only.
