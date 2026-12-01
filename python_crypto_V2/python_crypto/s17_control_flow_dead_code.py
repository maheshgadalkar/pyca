#!/usr/bin/env python3
# s17_control_flow_dead_code — live crypto interleaved with unreachable crypto so the scanner
# must use reachability. Real calls on live paths are [USED]; equally-real calls that can never
# execute (after an unconditional return, inside `if False`, under a constant-false feature flag,
# or in a private helper that nothing calls) are [DEAD]. They are deliberately kept next to each
# other.
"""Token service mixing reachable and unreachable crypto paths."""
from __future__ import annotations

import hashlib  # [USED]
import hmac  # [USED]
import os
from typing import Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # [USED]

# constant-false compile-style flags
ENABLE_MD5_FALLBACK = False
USE_RC4 = False
LEGACY_BUILD = 0


def fingerprint(data: bytes) -> str:
    # live path first
    digest = hashlib.sha256(data).hexdigest()  # [USED] live SHA-256
    return digest
    # everything below is after an unconditional return
    weak = hashlib.md5(data).hexdigest()  # [DEAD] unreachable after return
    return weak  # noqa


def content_hash(data: bytes) -> str:
    if ENABLE_MD5_FALLBACK:
        return hashlib.md5(data).hexdigest()  # [DEAD] constant-false flag
    return hashlib.sha512(data).hexdigest()  # [USED] live SHA-512


def encrypt(data: bytes, key: bytes) -> bytes:
    if False:
        # developer left this behind; never compiled in
        return ChaCha20Poly1305(key).encrypt(os.urandom(12), data, None)  # [DEAD] inside if False
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)  # [USED] live AES-256-GCM


def stream_cipher(data: bytes, key: bytes) -> bytes:
    if USE_RC4:
        from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4  # [DEAD] import under dead flag
        from cryptography.hazmat.primitives.ciphers import Cipher
        return Cipher(ARC4(key), mode=None).encryptor().update(data)  # [DEAD] RC4 behind constant-false flag
    nonce = os.urandom(12)
    return ChaCha20Poly1305(key).encrypt(nonce, data, None)  # [USED] live ChaCha20-Poly1305


def sign(data: bytes, key: bytes) -> str:
    mac = hmac.new(key, data, hashlib.sha256).hexdigest()  # [USED] live HMAC-SHA-256
    if LEGACY_BUILD:
        return hmac.new(key, data, hashlib.sha1).hexdigest()  # [DEAD] constant-false legacy build
    return mac


def _never_called_sha1(data: bytes) -> str:
    # private helper with no caller anywhere in the module
    return hashlib.sha1(data).hexdigest()  # [DEAD] function never called


def _never_called_3des(data: bytes, key: bytes) -> bytes:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # [DEAD] in dead function
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    iv = os.urandom(8)
    return Cipher(TripleDES(key), modes.CBC(iv)).encryptor().update(data)  # [DEAD] never reached


def process(data: bytes, key: bytes) -> Dict[str, object]:
    out: Dict[str, object] = {}
    out["fp"] = fingerprint(data)  # reaches the live SHA-256
    out["ch"] = content_hash(data)  # reaches the live SHA-512
    out["sealed"] = encrypt(data, key)  # reaches the live AES-GCM
    out["stream"] = stream_cipher(data, key)  # reaches the live ChaCha20
    out["sig"] = sign(data, key)  # reaches the live HMAC-SHA-256
    while True:
        out["loop_hash"] = hashlib.sha384(data).hexdigest()  # [USED] runs once on the live path
        break
        out["after_break"] = hashlib.sha224(data).hexdigest()  # [DEAD] after break
    return out


if __name__ == "__main__":
    result = process(b"payload", os.urandom(32))
    print(result["fp"][:16], result["ch"][:16], result["sig"][:16])
