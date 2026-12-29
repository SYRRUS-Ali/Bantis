"""Bantis dashboard service."""
import os
import re

__version__ = "0.1.0"


def recorder(service: str) -> dict:
    """Report only an explicitly supplied full source revision, never infer it from a checkout."""
    revision = os.environ.get("BANTIS_BUILD_REVISION", "")
    return {"service": service, "version": __version__,
            "revision": revision.lower() if re.fullmatch(r"[0-9A-Fa-f]{40}(?:[0-9A-Fa-f]{24})?", revision) else None}