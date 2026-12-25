"""Require a fresh OS challenge for each local audit. Never read a password."""

import os
import subprocess
import sys
from pathlib import Path
from threading import Event

REASON = "authorize a read-only PipSentry audit of the selected folder"
_NEEDS = {
    "darwin": "macOS needs Touch ID or a login password, and the auth extra: "
    'pip install "pipsentry[auth]".',
    "win32": "Windows needs Windows Hello set up, and a normal console window.",
    "linux": "Linux needs an interactive terminal, /usr/bin/pamtester and a PAM "
    "login policy.",
}


def requirements() -> str:
    """What identity checks need on this system, for the error message."""
    return _NEEDS.get(sys.platform, "This system has no supported identity check.")


def _mac() -> bool:
    import LocalAuthentication as la

    context = la.LAContext.alloc().init()
    policy = la.LAPolicyDeviceOwnerAuthentication
    finished = Event()
    verified = False

    def reply(success, error):
        nonlocal verified
        verified = bool(success) and error is None
        finished.set()

    try:
        available, _ = context.canEvaluatePolicy_error_(policy, None)
        if not available:
            return False
        context.evaluatePolicy_localizedReason_reply_(policy, REASON, reply)
        return finished.wait(90) and verified
    finally:
        context.invalidate()


def _linux() -> bool:
    import pwd

    # PAM controls the terminal conversation. Use the real UID, never $USER.
    if not sys.stdin.isatty():
        return False
    program = Path("/usr/bin/pamtester")
    if not program.is_file():
        return False
    user = pwd.getpwuid(os.getuid()).pw_name
    result = subprocess.run(
        [str(program), "login", user, "authenticate"],
        stdin=sys.stdin,
        stdout=sys.stderr,
        env={},
        timeout=90,
        check=False,
    )
    return result.returncode == 0


def authorize() -> bool:
    try:
        if sys.platform == "darwin":
            return _mac()
        if sys.platform == "win32":
            from pipsentry.windows_hello import verify

            return verify(REASON)
        if sys.platform.startswith("linux"):
            return _linux()
    except (Exception, KeyboardInterrupt):  # noqa: BLE001 -- fail closed on native errors
        # Native authentication errors must never fall back to unverified access.
        return False
    return False
