"""Hybrid X25519 + ML-KEM-768 key exchange (post-quantum safe).

This replaces the former finite-field Diffie-Hellman exchange, which Shor's
algorithm breaks. The session key combines a classical X25519 secret with an
ML-KEM-768 (FIPS 203) secret via HKDF-SHA256. It stays secure as long as
either component is unbroken.

Flow (KEM-style):
    responder: keypair = generate_hybrid_keypair(); send keypair.public_key
    initiator: ciphertext, key = encapsulate_shared_key(public_key); send ciphertext
    responder: key = derive_shared_key(keypair, ciphertext)
"""
from dataclasses import dataclass
from typing import Tuple

import oqs  # liboqs-python: ML-KEM-768 (FIPS 203)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

KEM_ALGORITHM = "ML-KEM-768"
SHARED_KEY_LENGTH = 32
_HKDF_INFO = b"demo-pqc-project/keyexchange X25519+ML-KEM-768 v1"


@dataclass(frozen=True)
class HybridPublicKey:
    x25519: bytes  # raw 32-byte X25519 public key
    mlkem: bytes  # ML-KEM-768 encapsulation key


@dataclass(frozen=True)
class HybridCiphertext:
    x25519_ephemeral: bytes  # initiator's ephemeral X25519 public key
    mlkem: bytes  # ML-KEM-768 ciphertext


@dataclass(frozen=True)
class HybridKeyPair:
    x25519_private: x25519.X25519PrivateKey
    mlkem_secret_key: bytes
    public_key: HybridPublicKey


def _raw_public_bytes(private_key: x25519.X25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _combine(mlkem_secret: bytes, x25519_secret: bytes,
             recipient: HybridPublicKey, ciphertext: HybridCiphertext) -> bytes:
    # Bind the derived key to the full handshake transcript.
    transcript = hashes.Hash(hashes.SHA256())
    for part in (recipient.x25519, recipient.mlkem,
                 ciphertext.x25519_ephemeral, ciphertext.mlkem):
        transcript.update(len(part).to_bytes(4, "big") + part)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=SHARED_KEY_LENGTH,
        salt=None,
        info=_HKDF_INFO + transcript.finalize(),
    ).derive(mlkem_secret + x25519_secret)


def generate_hybrid_keypair() -> HybridKeyPair:
    """Generate a static hybrid X25519 + ML-KEM-768 key pair (responder side)."""
    x25519_private = x25519.X25519PrivateKey.generate()
    with oqs.KeyEncapsulation(KEM_ALGORITHM) as kem:
        mlkem_public = kem.generate_keypair()
        mlkem_secret_key = kem.export_secret_key()
    return HybridKeyPair(
        x25519_private=x25519_private,
        mlkem_secret_key=mlkem_secret_key,
        public_key=HybridPublicKey(
            x25519=_raw_public_bytes(x25519_private), mlkem=mlkem_public
        ),
    )


def encapsulate_shared_key(peer_public_key: HybridPublicKey) -> Tuple[HybridCiphertext, bytes]:
    """Initiator side: returns (ciphertext to send to the peer, hybrid shared key)."""
    ephemeral = x25519.X25519PrivateKey.generate()
    x25519_secret = ephemeral.exchange(
        x25519.X25519PublicKey.from_public_bytes(peer_public_key.x25519)
    )
    with oqs.KeyEncapsulation(KEM_ALGORITHM) as kem:
        mlkem_ciphertext, mlkem_secret = kem.encap_secret(peer_public_key.mlkem)
    ciphertext = HybridCiphertext(
        x25519_ephemeral=_raw_public_bytes(ephemeral), mlkem=mlkem_ciphertext
    )
    return ciphertext, _combine(mlkem_secret, x25519_secret, peer_public_key, ciphertext)


def derive_shared_key(keypair: HybridKeyPair, peer_ciphertext: HybridCiphertext) -> bytes:
    """Responder side: recover the hybrid X25519 + ML-KEM-768 shared key."""
    x25519_secret = keypair.x25519_private.exchange(
        x25519.X25519PublicKey.from_public_bytes(peer_ciphertext.x25519_ephemeral)
    )
    with oqs.KeyEncapsulation(KEM_ALGORITHM, keypair.mlkem_secret_key) as kem:
        mlkem_secret = kem.decap_secret(peer_ciphertext.mlkem)
    return _combine(mlkem_secret, x25519_secret, keypair.public_key, peer_ciphertext)
