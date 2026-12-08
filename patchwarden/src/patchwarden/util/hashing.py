"""Content hashing for provenance and opaque identifiers."""

from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def opaque_id(prefix: str, *parts: str, length: int = 10) -> str:
    """Stable identifier that does not reveal the underlying parts (e.g. file names that
    encode vulnerability categories)."""
    digest = sha256_text("\x1f".join(parts))[:length]
    return f"{prefix}-{digest}"
