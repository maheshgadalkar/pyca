#!/usr/bin/env python3
# s19_comments_and_strings — algorithm names appear almost entirely inside comments, docstrings,
# log/exception message strings and disabled code blocks: those are [COMMENT]. A small number of
# genuinely-live operations are mixed in and marked [USED], to prove the scanner separates a mere
# mention from an actual use. The vast majority of marked lines here are [COMMENT].
"""Audit logging module.

Historically this service signed records with RSA-PKCS1v1.5 over MD5, then moved to
RSA-PSS over SHA-256.  # [COMMENT] algorithm names only in the docstring
The payload cipher was once 3DES-CBC and is documented here only for historical reasons.  # [COMMENT]
See RFC 8017 for RSA-OAEP and RFC 5869 for HKDF-SHA-256.  # [COMMENT]
"""
from __future__ import annotations

import hashlib  # [USED]
import logging
import os

logger = logging.getLogger("audit")

# ---------------------------------------------------------------------------
# design notes — every algorithm reference below is commentary only
# ---------------------------------------------------------------------------
# The original design used MD5 for record fingerprints; this was unsafe.  # [COMMENT]
# We considered Blowfish-CBC and RC4 before settling on AES-GCM.  # [COMMENT]
# TODO: evaluate ChaCha20-Poly1305 for the mobile client.  # [COMMENT]
# NOTE: do NOT reintroduce DES or RC2 anywhere in this file.  # [COMMENT]
# The KDF discussion compared PBKDF2, scrypt and Argon2id at length.  # [COMMENT]

ALGORITHM_HELP_TEXT = "Supported signature algorithms: RSA-PSS, Ed25519, ECDSA-P256."  # [COMMENT] help string only
ERROR_UNSUPPORTED = "Cipher AES-256-GCM is required; CBC mode is rejected."  # [COMMENT] message string only
DEPRECATION_BANNER = "SHA-1 certificates are no longer accepted by this endpoint."  # [COMMENT]


def describe_suite() -> str:
    # returns a human-readable string; the algorithm names never reach an API
    return "This build negotiates TLS 1.3 with AES-128-GCM and X25519 key exchange."  # [COMMENT] prose string


def log_rotation_notice() -> None:
    logger.info("Re-keying HMAC-SHA-256 signing secret; old MD5 HMAC retired.")  # [COMMENT] log message only
    logger.warning("Legacy RC4 export ciphers detected in config; ignoring.")  # [COMMENT] log message only


def raise_policy_error() -> None:
    raise ValueError("DES and 3DES are forbidden; use AES-256-GCM.")  # [COMMENT] exception text only


# ---------------------------------------------------------------------------
# disabled block — real-looking code that is commented out, so it is commentary
# ---------------------------------------------------------------------------
# def _legacy_sign(data, key):
#     import hmac  # [COMMENT] disabled import
#     return hmac.new(key, data, hashlib.md5).hexdigest()  # [COMMENT] disabled MD5 HMAC
#     # return Cipher(TripleDES(key), modes.CBC(iv))...  # [COMMENT] disabled 3DES


# ---------------------------------------------------------------------------
# the few genuinely-live operations in this file
# ---------------------------------------------------------------------------
def fingerprint(record: bytes) -> str:
    """Compute the live record fingerprint.

    Despite all the SHA-1 / MD5 talk in the comments above, the real call uses SHA-256.  # [COMMENT]
    """
    return hashlib.sha256(record).hexdigest()  # [USED] the one real digest call


def integrity_tag(record: bytes, salt: bytes) -> str:
    # comment: this used to be plain SHA-1, now it is salted SHA-512  # [COMMENT]
    return hashlib.sha512(salt + record).hexdigest()  # [USED] real SHA-512


if __name__ == "__main__":
    log_rotation_notice()
    print(describe_suite())
    print(fingerprint(b"audit-row")[:16])
    print(integrity_tag(b"audit-row", os.urandom(16))[:16])
