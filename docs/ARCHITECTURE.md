# How PipSentry works

```
input ──► extract ──► tree ──► selection ──► files ──► worker ──► findings ──► verdict ──► report
          manifests   whole    release and   hash      isolated   rate and     PASS …      terminal, JSON,
          lockfiles   graph    wheels        checked   process    except       INCOMPLETE  SARIF, HTML
```

| Step | Module | What it does |
|---|---|---|
| Read declarations | `extract`, `locks`, `manifests`, `poetry`, `reqformat`, `pip_report` | Keeps extras, markers, groups, origins, hashes and the declaring lines |
| Resolve | `tree` | Uses lockfiles and pip reports as they are. Otherwise runs pip's resolver algorithm on published wheel metadata. A package that would need a build is INCOMPLETE |
| Choose files | `selection`, `environment` | `Requires-Python`, wheel tags, hashes and yanked files, for this system or `--target` |
| Download | `http`, `pypi_client`, `cache`, `remote` | Three HTTPS hosts, no redirects, retries with backoff, and a cache with a digest and lifetime per entry. `remote` reads single members of a wheel by byte range |
| Read archives | `static_analysis.analyzer`, `worker` | One process without environment variables per archive. A file that crashes or hangs it is named and skipped, and the rest is kept |
| Compare wheels | `artifacts` | Lists every other wheel and reads files that differ from the wheel in use |
| Follow behaviour | `static_analysis.flow`, `behaviour`, `values`, `patterns` | See below |
| Judge the release | `checks.*`, `attestations` | Names, age, status, provenance and advisories |
| Decide | `scoring`, `settings`, `policy` | The most serious finding decides. Exceptions are applied, then the exit code |
| Show | `schema`, `report`, `html_report` | One [versioned structure](report.schema.json) behind every format |

`compare`, `installed` and `approve` implement the commands of those names.
`scripts/check_added.py` is the pull request gate.

## Following behaviour

`flow.py` interprets a package's source without running it. It starts at code that runs by
itself: `setup.py` and build backends, startup files, and modules that an import reaches.
It then follows calls across files, constructors, decorators, threads and exit handlers.

Values carry marks for where they came from: environment, credential file, secret, host
details, download, decoded data. A finding appears when a marked value reaches the network, a
process, `exec` or a startup location. Names and commands that are put together from pieces
are worked out first. If the target of a call cannot be worked out, that is a finding too.

When the code runs decides how serious a finding is. An upload of a token on import is
BLOCK. A call in an API client that waits for its user is LOW. Work is bounded by steps, depth
and loop length. Reaching a bound gives INCOMPLETE.

## Decisions worth knowing

- **No sums.** Many weak signals never add up to BLOCK. `score` only ranks packages.
- **A gap beats REVIEW.** With part of the code unread, a weak signal may not be the whole
  story. BLOCK beats a gap, because more reading cannot undo proof.
- **pip's view.** Paths, gzip members, `.pth` lines and requirements files are read as pip and
  `site.py` read them. Data that another installer might read differently is a gap.
- **Unused code counts less.** Where pip installs a wheel, build code and files that only the
  source archive has drop one level. They are never dropped entirely.

## Dependencies

| Package | Why |
|---|---|
| `packaging` | The reference implementation of versions, markers and tags |
| `requests` | HTTPS |
| `resolvelib` | pip's resolver algorithm. Pure Python, without dependencies |
| `pypi-attestations` (optional) | PyPI's own library for verifying provenance. It needs a dozen packages, so it is an extra |
| `pyobjc-framework-LocalAuthentication` (optional) | `audit --require-auth` on macOS |
| `jsonschema` (development) | Checks reports against the schema |
