# Bundled data

- [Popular projects](../src/pipsentry/data/top-packages.txt) contains the first 3,000 canonical names in rank order from the [30-day PyPI download snapshot](https://hugovk.dev/top-pypi-packages/) of 2026-12-01. [sources.json](../src/pipsentry/data/sources.json) records its date and SHA-256, and `scripts/refresh_data.py` rebuilds it. Keep the order when refreshing the list. The evaluation uses the first 500.
- [Import map](../src/pipsentry/data/import-map.json) maps Python imports to distributions. A null value marks an ambiguous namespace.
