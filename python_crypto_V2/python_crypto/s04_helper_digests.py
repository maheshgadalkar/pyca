#!/usr/bin/env python3
# s04_helper_digests — tiny helper module that re-exports digest constructors and names
# so that s04_import_styles can reach algorithms through an extra module boundary.
# Everything here is only "declared"; whether it is used is decided by the importer.
"""Digest helpers re-exported for the import-style scenario."""
from __future__ import annotations

from hashlib import sha512 as strong_digest  # [USED] re-exported, called from s04_import_styles
from hashlib import sha1 as weak_digest  # [UNUSED] re-exported but never imported by anyone
from hashlib import blake2b, new as new_digest  # [USED]
import hashlib  # [USED]

__all__ = ["strong_digest", "weak_digest", "blake2b", "new_digest", "DEFAULT_ALGO", "ARCHIVE_ALGO", "make_hash", "DIGEST_FACTORIES"]

DEFAULT_ALGO = "sha3_256"  # [USED] consumed by s04_import_styles.hash_default
ARCHIVE_ALGO = "sha512_256"  # [UNUSED] exported constant that nobody imports
LEGACY_ALGO = "md5"  # [UNUSED] not even exported

DIGEST_FACTORIES = {
    "sha256": hashlib.sha256,  # [USED] looked up by the importer
    "sha384": hashlib.sha384,  # [UNUSED] key never requested
    "blake2s": hashlib.blake2s,  # [USED]
}


def make_hash(name: str = DEFAULT_ALGO):
    """Factory wrapper around hashlib.new so callers never import hashlib themselves."""
    return new_digest(name)  # [USED]


def digest_hex(name: str, data: bytes) -> str:
    h = make_hash(name)
    h.update(data)
    return h.hexdigest()
