#!/usr/bin/env python3
# s33_uppercase_extension — small file saved with the extension ".Py" (capital P) to test the
# scanner's extension handling. Four live algorithms and one declared-but-unused one.
"""Extension-case test module."""
import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # [USED]
from Crypto.Cipher import DES3  # [USED]

LEGACY = "md5"  # [UNUSED] declared, never passed to an API


def digest(text: str) -> str:
    return hashlib.sha512(text.encode()).hexdigest()  # [USED] SHA-512


def mac(key: bytes, body: bytes) -> str:
    return hmac.new(key, body, hashlib.sha384).hexdigest()  # [USED] HMAC-SHA384


def seal(key: bytes, nonce: bytes, plain: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, plain, None)  # [USED] AES-GCM


def legacy_cbc(key: bytes, plain: bytes) -> bytes:
    return DES3.new(key, DES3.MODE_CBC).encrypt(plain)  # [USED] 3DES-CBC
