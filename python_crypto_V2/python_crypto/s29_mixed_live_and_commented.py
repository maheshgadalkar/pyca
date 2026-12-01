#!/usr/bin/env python3
# s29_mixed_live_and_commented — a live invoice-export service that also carries commented-out
# crypto lines, a disabled block, docstrings that name algorithms, and trailing comments that mention
# a different algorithm than the live call on the same line. Each real line keeps exactly one status.
"""Invoice export.

Archives are protected with AES-256-GCM.  [COMMENT]
Earlier releases used AES-128-CBC and an MD5 file checksum.  [COMMENT]
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes  # [USED]
from cryptography.hazmat.primitives.asymmetric import ec  # [USED]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # [USED]

LIVE_DIGEST = "sha256"  # [USED] manifest checksum
# OLD_DIGEST = "md5"  # [COMMENT] removed in 2024


def manifest_checksum(body: bytes) -> str:
    """Checksum used in the manifest; was SHA-1 before 2024.  [COMMENT]"""
    # md = hashlib.sha1(body)  # [COMMENT]
    md = hashlib.new(LIVE_DIGEST, body)  # [USED] SHA-256 live path
    return base64.b64encode(md.digest()).decode()


def encrypt_archive(key: bytes, plain: bytes) -> bytes:
    # old = AES.new(key, AES.MODE_CBC)  # [COMMENT]
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plain, None)  # [USED] AES-GCM live path


'''
Disabled while the partner API is being rewritten:

def partner_signature(key, body):
    return hmac.new(key, body, hashlib.sha1).hexdigest()  # [COMMENT]
'''


def partner_signature(key: bytes, body: bytes) -> str:
    return hmac.new(key, body, hashlib.sha256).hexdigest()  # [USED] HMAC-SHA256 live path


def sign(private_key: ec.EllipticCurvePrivateKey, body: bytes) -> bytes:
    return private_key.sign(body, ec.ECDSA(hashes.SHA256()))  # [USED] ECDSA with SHA-256


# The next line holds one live constant; the neighbouring comment is separate.
# was: SHA512 with RSA  [COMMENT]
SIGNATURE_PROFILE = "ecdsa-sha384"  # [UNUSED] profile name, nothing reads it


def describe() -> str:
    # log text only, no crypto call: "digest=MD5 cipher=DES"
    banner = "export-service started"  # plain text
    return f"{banner} ({LIVE_DIGEST})"


if __name__ == "__main__":
    print(manifest_checksum(b"invoice-2026-10"), describe())
