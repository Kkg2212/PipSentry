"""Regenerate docs/demo.svg from a real scan. Needs network access.

The README image is real output, not a mock-up, so rerun this whenever the
report format changes.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

from rich.console import Console
from rich.text import Text

# Two typos, a name nobody has registered (the kind an AI assistant invents)
# and one real package.
REQUIREMENTS = "requests\nreqeusts\ncolourama>=0.4\nfastapi-security-utils\n"
OUTPUT = Path(__file__).resolve().parents[1] / "docs" / "demo.svg"
COMMAND = ["scan", "requirements.txt", "--fail-on-high"]


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "requirements.txt").write_text(REQUIREMENTS)
        result = subprocess.run(
            [sys.executable, "-m", "pipsentry", *COMMAND],
            cwd=folder,
            env={**os.environ, "FORCE_COLOR": "1", "COLUMNS": "100"},
            capture_output=True,
            text=True,
        )
    with open(os.devnull, "w") as devnull:
        console = Console(record=True, width=100, file=devnull)
        console.print(Text("$ cat requirements.txt", style="bold"))
        console.print(REQUIREMENTS.rstrip(), highlight=False)
        console.print(Text(f"\n$ pipsentry {' '.join(COMMAND)}", style="bold"))
        report = Text.from_ansi(result.stdout + result.stderr)
        report.rstrip()  # rstrip works in place on a Text
        console.print(report)
        console.print(Text(f"\n$ echo $?\n{result.returncode}", style="bold"))
        console.save_svg(str(OUTPUT), title="pipsentry")
    print(f"Wrote {OUTPUT} (scan exited {result.returncode})")


if __name__ == "__main__":
    main()
