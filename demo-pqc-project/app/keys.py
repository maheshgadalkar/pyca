"""Session key transport using a hybrid X25519 + ML-KEM-768 KEM (post-quantum).

This replaces RSA-2048 / RSA-OAEP key transport, which Shor's algorithm breaks.
The wrapping key comes from HKDF-SHA256 over two secrets: an X25519 ECDH secret
and an ML-KEM-768 (FIPS 203) shared secret. The derivation is bound to the full
KEM transcript. The session key is then wrapped with AES-256-GCM.

Ciphertext layout: eph_x25519_pub(32) || mlkem_ct(1088) || nonce(12) || aesgcm_ct
"""
import os
from dataclasses import dataclass

import oqs  # liboqs-python: ML-KEM-768 (FIPS 203)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_KEM_ALG = "ML-KEM-768"
_X25519_PK_LEN = 32
_MLKEM768_CT_LEN = 1088  # FIPS 203 ML-KEM-768 ciphertext size
_NONCE_LEN = 12
_GCM_TAG_LEN = 16
_HKDF_INFO = b"app.keys hybrid-kem X25519+ML-KEM-768 v1"


@dataclass(frozen=True)
class HybridPublicKey:
    x25519: bytes  # raw 32-byte X25519 public key
    mlkem: bytes  # ML-KEM-768 encapsulation key


@dataclass(frozen=True)
class HybridPrivateKey:
    x25519: X25519PrivateKey
    mlkem: bytes  # ML-KEM-768 decapsulation key
    public: HybridPublicKey

    def public_key(self) -> HybridPublicKey:
        return self.public


def _raw_x25519(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive_wrap_key(ss_ecdh: bytes, ss_kem: bytes, eph_pub: bytes,
                     kem_ct: bytes, recipient: HybridPublicKey) -> bytes:
    # Combine both shared secrets and bind them to the full KEM transcript.
    digest = hashes.Hash(hashes.SHA256())
    for part in (eph_pub, kem_ct, recipient.x25519, recipient.mlkem):
        digest.update(len(part).to_bytes(4, "big") + part)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_HKDF_INFO + digest.finalize(),
    ).derive(ss_ecdh + ss_kem)


def generate_hybrid_keypair():
    # Hybrid X25519 + ML-KEM-768 keypair (replaces quantum-vulnerable RSA-2048).
    x_priv = X25519PrivateKey.generate()
    with oqs.KeyEncapsulation(_KEM_ALG) as kem:
        mlkem_pk = kem.generate_keypair()
        mlkem_sk = kem.export_secret_key()
    public_key = HybridPublicKey(x25519=_raw_x25519(x_priv.public_key()),
                                 mlkem=bytes(mlkem_pk))
    private_key = HybridPrivateKey(x25519=x_priv, mlkem=bytes(mlkem_sk),
                                   public=public_key)
    return private_key, public_key


# Deprecated alias kept for existing callers; it now returns a hybrid PQC keypair (no RSA).
generate_rsa_keypair = generate_hybrid_keypair


def encrypt_session_key(public_key: HybridPublicKey, session_key: bytes) -> bytes:
    # Hybrid KEM (X25519 + ML-KEM-768) key transport of a symmetric session key.
    eph = X25519PrivateKey.generate()
    eph_pub = _raw_x25519(eph.public_key())
    ss_ecdh = eph.exchange(X25519PublicKey.from_public_bytes(public_key.x25519))
    with oqs.KeyEncapsulation(_KEM_ALG) as kem:
        kem_ct, ss_kem = kem.encap_secret(public_key.mlkem)
    kem_ct = bytes(kem_ct)
    wrap_key = _derive_wrap_key(ss_ecdh, bytes(ss_kem), eph_pub, kem_ct, public_key)
    header = eph_pub + kem_ct
    nonce = os.urandom(_NONCE_LEN)
    return header + nonce + AESGCM(wrap_key).encrypt(nonce, session_key, header)


def decrypt_session_key(private_key: HybridPrivateKey, ciphertext: bytes) -> bytes:
    hdr_len = _X25519_PK_LEN + _MLKEM768_CT_LEN
    if len(ciphertext) < hdr_len + _NONCE_LEN + _GCM_TAG_LEN:
        raise ValueError("hybrid KEM ciphertext too short")
    header = ciphertext[:hdr_len]
    eph_pub = ciphertext[:_X25519_PK_LEN]
    kem_ct = ciphertext[_X25519_PK_LEN:hdr_len]
    nonce = ciphertext[hdr_len:hdr_len + _NONCE_LEN]
    body = ciphertext[hdr_len + _NONCE_LEN:]
    ss_ecdh = private_key.x25519.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    with oqs.KeyEncapsulation(_KEM_ALG, private_key.mlkem) as kem:
        ss_kem = kem.decap_secret(kem_ct)
    wrap_key = _derive_wrap_key(ss_ecdh, bytes(ss_kem), eph_pub, kem_ct,
                                private_key.public)
    return AESGCM(wrap_key).decrypt(nonce, body, header)
