#!/usr/bin/env python3
# s21_legacy_migration — old and new algorithms living side by side. When a migration reads the
# OLD format and writes the NEW one, BOTH paths are runtime-reachable and [USED] (md5->sha256,
# 3DES->AES-GCM, RC4->ChaCha20-Poly1305, PKCS1v1.5->PSS, PBKDF2->Argon2id, TLS1.0->TLS1.3).
# A legacy path gated behind a constant-false COMPILE flag is [DEAD]. A legacy constant kept only
# "for reference" and never called is [UNUSED].
"""Runtime migration between legacy and modern crypto formats."""
from __future__ import annotations

import hashlib  # [USED]
import hmac  # [USED]
import os
import ssl  # [USED]
from typing import Dict, Optional

from argon2 import PasswordHasher  # [USED]
from cryptography.hazmat.primitives import hashes, serialization  # [USED]
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa  # [USED]
from cryptography.hazmat.primitives.ciphers import Cipher, modes  # [USED]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # [USED]
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # [USED]
from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4, TripleDES  # [USED]

# constant-false COMPILE flag: the gated legacy branches can never run
COMPILE_LEGACY_SUPPORT = False
# a legacy constant kept only for documentation; nothing calls through it
LEGACY_REFERENCE_CIPHER = "DES-ECB"  # [UNUSED] reference-only constant, never used

_ph = PasswordHasher()  # [USED]


# ---------------------------------------------------------------------------
# digest migration: md5 (read legacy) -> sha256 (write new) — both reachable
# ---------------------------------------------------------------------------
def migrate_fingerprint(record: bytes, stored_md5: str) -> Dict[str, str]:
    # read side verifies the legacy digest, write side emits the new one — both run
    legacy = hashlib.md5(record).hexdigest()  # [USED] legacy read: verify old MD5
    if legacy != stored_md5:
        raise ValueError("legacy fingerprint mismatch")
    modern = hashlib.sha256(record).hexdigest()  # [USED] new write: SHA-256
    return {"old": legacy, "new": modern}


# ---------------------------------------------------------------------------
# cipher migration: 3DES-CBC (decrypt legacy) -> AES-256-GCM (encrypt new)
# ---------------------------------------------------------------------------
def migrate_blob(legacy_ct: bytes, tdes_key: bytes, iv: bytes, new_key: bytes) -> bytes:
    plaintext = Cipher(TripleDES(tdes_key), modes.CBC(iv)).decryptor().update(legacy_ct)  # [USED] decrypt legacy 3DES
    nonce = os.urandom(12)
    return nonce + AESGCM(new_key).encrypt(nonce, plaintext, b"v2")  # [USED] re-encrypt with AES-256-GCM


# ---------------------------------------------------------------------------
# stream migration: RC4 (decrypt legacy) -> ChaCha20-Poly1305 (encrypt new)
# ---------------------------------------------------------------------------
def migrate_stream(legacy_ct: bytes, rc4_key: bytes, new_key: bytes) -> bytes:
    plaintext = Cipher(ARC4(rc4_key), mode=None).decryptor().update(legacy_ct)  # [USED] decrypt legacy RC4
    nonce = os.urandom(12)
    return nonce + ChaCha20Poly1305(new_key).encrypt(nonce, plaintext, None)  # [USED] re-encrypt with ChaCha20-Poly1305


# ---------------------------------------------------------------------------
# signature migration: RSA-PKCS1v1.5 (verify legacy) -> RSA-PSS (sign new)
# ---------------------------------------------------------------------------
def migrate_signature(data: bytes, priv: rsa.RSAPrivateKey, pub: rsa.RSAPublicKey, legacy_sig: bytes) -> bytes:
    # verify the legacy PKCS1v1.5 signature, then issue a PSS signature — both run
    pub.verify(legacy_sig, data, asym_padding.PKCS1v15(), hashes.SHA256())  # [USED] verify legacy RSA-PKCS1v1.5
    return priv.sign(
        data,
        asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=asym_padding.PSS.MAX_LENGTH),  # [USED] RSA-PSS MGF1
        hashes.SHA256(),  # [USED]
    )  # [USED] sign new RSA-PSS


# ---------------------------------------------------------------------------
# password migration: PBKDF2 (verify legacy) -> Argon2id (rehash new)
# ---------------------------------------------------------------------------
def migrate_password(password: bytes, legacy_salt: bytes, legacy_hash: bytes) -> str:
    check = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=legacy_salt, iterations=100_000).derive(password)  # [USED] verify legacy PBKDF2
    if not hmac.compare_digest(check, legacy_hash):
        raise ValueError("legacy password mismatch")
    return _ph.hash(password)  # [USED] rehash with Argon2id


# ---------------------------------------------------------------------------
# TLS migration: TLS 1.0 floor gated behind the dead compile flag, TLS 1.3 live
# ---------------------------------------------------------------------------
def build_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()  # [USED] TLS context
    if COMPILE_LEGACY_SUPPORT:
        ctx.minimum_version = ssl.TLSVersion.TLSv1  # [DEAD] TLS 1.0 floor behind constant-false flag
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # [DEAD] legacy cipher relax, gated out
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3  # [USED] TLS 1.3 floor
    return ctx


# ---------------------------------------------------------------------------
# gated legacy helper: real crypto that can never run (compile flag false)
# ---------------------------------------------------------------------------
def _legacy_only_decrypt(ct: bytes, key: bytes, iv: bytes) -> bytes:
    if not COMPILE_LEGACY_SUPPORT:
        raise RuntimeError("legacy support not compiled in")
    return Cipher(TripleDES(key), modes.CBC(iv)).decryptor().update(ct)  # [DEAD] unreachable, flag is false


def _reference_md4(data: bytes) -> str:
    # kept purely for reference next to the migration code; nothing calls it
    return hashlib.new("md4", data).hexdigest()  # [DEAD] function never called


if __name__ == "__main__":
    rec = b"legacy-record"
    print(migrate_fingerprint(rec, hashlib.md5(rec).hexdigest()))
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sig = priv.sign(rec, asym_padding.PKCS1v15(), hashes.SHA256())
    print(len(migrate_signature(rec, priv, priv.public_key(), sig)))
    print(build_tls_context().minimum_version)
