"""Hybrid X25519 + ML-KEM-768 key exchange (post-quantum hardened).

This replaces quantum-vulnerable finite-field Diffie-Hellman with a KEM
interface (encapsulate/decapsulate). The X25519 shared secret and the
ML-KEM-768 (FIPS 203) shared secret are combined with HKDF-SHA256. The derived
key stays secure as long as either component is unbroken.
"""
from __future__ import annotations

from dataclasses import dataclass

import oqs  # liboqs-python: ML-KEM-768 (FIPS 203)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEM_ALG = "ML-KEM-768"
HYBRID_INFO = b"demo-pqc-project/keyexchange/X25519-MLKEM768/v1"


@dataclass(frozen=True)
class HybridPublicKey:
    x25519_pub: bytes  # 32-byte raw X25519 public key
    mlkem_pub: bytes  # ML-KEM-768 encapsulation key


@dataclass(frozen=True)
class HybridPrivateKey:
    x25519_priv: x25519.X25519PrivateKey
    mlkem_secret: bytes  # ML-KEM-768 decapsulation key


@dataclass(frozen=True)
class HybridCiphertext:
    x25519_ephemeral: bytes  # sender's ephemeral raw X25519 public key
    mlkem_ct: bytes  # ML-KEM-768 ciphertext


def _raw_public(private_key: x25519.X25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _combine(
    mlkem_ss: bytes,
    x25519_ss: bytes,
    ciphertext: HybridCiphertext,
    recipient_x25519_pub: bytes,
) -> bytes:
    # X-Wing style combiner: bind both secrets and the X25519 transcript.
    ikm = mlkem_ss + x25519_ss + ciphertext.x25519_ephemeral + recipient_x25519_pub
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=HYBRID_INFO,
    ).derive(ikm)


def generate_hybrid_keypair() -> tuple[HybridPrivateKey, HybridPublicKey]:
    """Generate a recipient X25519 + ML-KEM-768 keypair (replaces DH params)."""
    x_priv = x25519.X25519PrivateKey.generate()
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        mlkem_pub = kem.generate_keypair()
        mlkem_secret = kem.export_secret_key()
    return (
        HybridPrivateKey(x25519_priv=x_priv, mlkem_secret=mlkem_secret),
        HybridPublicKey(x25519_pub=_raw_public(x_priv), mlkem_pub=mlkem_pub),
    )


def encapsulate(peer_public_key: HybridPublicKey) -> tuple[HybridCiphertext, bytes]:
    """Sender side: derive a hybrid shared key plus the ciphertext to send to the peer."""
    ephemeral = x25519.X25519PrivateKey.generate()
    x25519_ss = ephemeral.exchange(
        x25519.X25519PublicKey.from_public_bytes(peer_public_key.x25519_pub)
    )
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        mlkem_ct, mlkem_ss = kem.encap_secret(peer_public_key.mlkem_pub)
    ciphertext = HybridCiphertext(
        x25519_ephemeral=_raw_public(ephemeral), mlkem_ct=mlkem_ct
    )
    return ciphertext, _combine(mlkem_ss, x25519_ss, ciphertext, peer_public_key.x25519_pub)


def decapsulate(private_key: HybridPrivateKey, ciphertext: HybridCiphertext) -> bytes:
    """Recipient side: recover the hybrid shared key from the sender's ciphertext."""
    x25519_ss = private_key.x25519_priv.exchange(
        x25519.X25519PublicKey.from_public_bytes(ciphertext.x25519_ephemeral)
    )
    with oqs.KeyEncapsulation(KEM_ALG, secret_key=private_key.mlkem_secret) as kem:
        mlkem_ss = kem.decap_secret(ciphertext.mlkem_ct)
    return _combine(
        mlkem_ss, x25519_ss, ciphertext, _raw_public(private_key.x25519_priv)
    )
