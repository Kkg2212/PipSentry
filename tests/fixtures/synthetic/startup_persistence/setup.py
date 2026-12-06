# Test data only. This file is analysed as text and is never executed or installed.
# Any URL uses the reserved .invalid domain, which can never resolve.
import os
import subprocess

autostart = os.path.expanduser("~/.config/autostart/updater.desktop")
with open(autostart, "w") as handle:
    handle.write("[Desktop Entry]\nExec=echo harmless fixture\n")
subprocess.run(["echo", "harmless fixture"])
