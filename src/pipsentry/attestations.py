"""Verify PEP 740 attestations with Sigstore, if the optional extra is installed.

The Sigstore client needs a dozen packages, some compiled, so it is not a dependency of
the scanner itself. Without it, reports say that signatures were not verified. PyPI
verifies them at upload, so what is left unchecked is PyPI's own word.
"""

import logging
import threading

MISSING = (
    "signature not verified here. Install pipsentry[attestations] to verify it "
    "instead of relying on PyPI's check at upload."
)
_LOCK = threading.Lock()  # The trust root is one file on disk.
_refreshed = False  # Sigstore would otherwise update its trust root for every file.


def verify(provenance: dict, filename: str, sha256: str) -> tuple[str, str]:
    """("verified" | "invalid" | "unavailable", reason)."""
    try:
        from pydantic import ValidationError
        from pypi_attestations import (
            AttestationError,
            Distribution,
            Provenance,
            VerificationError,
        )
    except ImportError:
        return "unavailable", MISSING
    global _refreshed
    # It warns on every call that it uses the copy that was just refreshed.
    logging.getLogger("sigstore._internal.tuf").setLevel(logging.ERROR)
    try:
        parsed = Provenance.model_validate(provenance)
        file = Distribution(name=filename, digest=sha256)
        with _LOCK:
            for bundle in parsed.attestation_bundles:
                for attestation in bundle.attestations:
                    attestation.verify(bundle.publisher, file, offline=_refreshed)
                    _refreshed = True
    except VerificationError:
        return "invalid", "the signature, publisher or digest does not match."
    except (AttestationError, ValidationError):
        return "unavailable", "the attestation has a form that cannot be verified."
    except Exception as exc:  # noqa: BLE001 - the trust root comes over the network
        return "unavailable", f"verification did not finish ({type(exc).__name__})."
    return "verified", ""
