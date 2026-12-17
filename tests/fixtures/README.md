# Fixture provenance and safety

Nothing in this folder is ever installed, imported or executed. Tests and `scripts/evaluate.py` read these files as bytes and parse them with `ast`. No real malware samples are included or downloaded.

- `pypi-six-recorded.json`: a **real** PyPI JSON response for `six`, recorded from `https://pypi.org/pypi/six/json` on 2026-12-05. It is trimmed to the fields PipSentry reads (selected `info` fields, plus each file's type, name, upload time, URL, size, yanked flag and SHA-256).
- `pypi-example.json`: hand-authored, PyPI-shaped metadata (not a recording), used for cache tests.
- `synthetic/`: harmless imitations of malicious patterns. Each subfolder is one scenario: decode-and-exec in `setup.py`, environment exfiltration, SSH key theft on import, startup persistence, a `.pth` startup hook, hex-blob obfuscation, download-and-exec on import, and a build hook that pipes a download to a shell. Payloads only print `harmless fixture`. URLs use the reserved `.invalid` domain, which can never resolve. The single `synthetic/setup.py` is the original fixture.
- `benign/`: ordinary code used to measure false positives: a plain `setup.py`, environment-based configuration, embedded base64 image data, a help message that mentions an installer command, and a `setup.py` that asks git for its version. The git one is a *known false positive* for the `install_hook` signal, kept on purpose so the evaluation shows it.
