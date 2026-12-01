#!/usr/bin/env python3
# s14_digest_helper — level 2 of 3: reads the name constants from s14_crypto_config and makes
# the real crypto calls. The names flow in from the config module (already tagged [USED] there);
# here they reach a real API, so the call sites are [USED] too. This module imports no inline
# algorithm literals of its own except where it maps a config name to a primitive class.
"""Helper that turns s14_crypto_config names into real crypto operations."""
from __future__ import annotations

import hashlib  # [USED]
import hmac  # [USED]
import os
from typing import Dict

from cryptography.hazmat.primitives import hashes  # [USED]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # [USED]
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # [USED]

from s14_crypto_config import (
    PRIMARY_DIGEST,  # [USED] imported name reaches hashlib.new below
    BACKUP_DIGEST,  # [USED]
    HMAC_DIGEST,  # [USED]
    KDF_PRF,  # [USED]
    KDF_ITERATIONS,
    AEAD_NAME,  # [USED]
    DIGEST_REGISTRY,  # [USED]
)

_CRYPTOGRAPHY_HASHES = {
    "sha256": hashes.SHA256,  # [USED]
    "sha512": hashes.SHA512,  # [USED]
    "sha3_512": hashes.SHA3_512,  # [USED]
}

_AEAD_FACTORIES = {
    "AESGCM": AESGCM,  # [USED]
    "ChaCha20Poly1305": ChaCha20Poly1305,  # [UNUSED] registered factory never requested
}


def content_digest(data: bytes) -> Dict[str, str]:
    out = {}
    out["primary"] = hashlib.new(PRIMARY_DIGEST, data).hexdigest()  # [USED]
    out["archive"] = hashlib.new(BACKUP_DIGEST, data).hexdigest()  # [USED]
    # resolve through the registry the config module exported
    chosen = DIGEST_REGISTRY["default"]  # [USED] resolves to PRIMARY_DIGEST
    out["registry"] = hashlib.new(chosen, data).hexdigest()  # [USED]
    return out


def sign(data: bytes, key: bytes) -> str:
    return hmac.new(key, data, HMAC_DIGEST).hexdigest()  # [USED] HMAC digest from config


def derive(password: bytes, salt: bytes) -> bytes:
    algo = _CRYPTOGRAPHY_HASHES[KDF_PRF]()  # [USED] PBKDF2 PRF from config name
    return PBKDF2HMAC(algorithm=algo, length=32, salt=salt, iterations=KDF_ITERATIONS).derive(password)  # [USED]


def encrypt(data: bytes, key: bytes) -> bytes:
    factory = _AEAD_FACTORIES[AEAD_NAME]  # [USED] resolves AESGCM from config name
    nonce = os.urandom(12)
    return nonce + factory(key).encrypt(nonce, data, None)  # [USED]
