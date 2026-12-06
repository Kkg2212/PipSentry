# Test data only: legitimate projects sometimes ask git for a version at build time.
# This is a known false-positive pattern for the install_hook signal.
import subprocess

from setuptools import setup

version = subprocess.check_output(["git", "describe", "--tags"], text=True).strip()
setup(name="example-git-version", version=version)
