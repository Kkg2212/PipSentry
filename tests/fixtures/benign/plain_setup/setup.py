# Test data only: a typical, harmless setuptools configuration.
from pathlib import Path

from setuptools import find_packages, setup

setup(
    name="example-benign",
    version="1.0.0",
    long_description=Path("README.md").read_text(encoding="utf-8"),
    packages=find_packages(),
    install_requires=["requests>=2"],
)
