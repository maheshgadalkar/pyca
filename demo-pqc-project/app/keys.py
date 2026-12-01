"""Session key transport using a hybrid X25519 + ML-KEM-768 (FIPS 203) KEM."""
import os
from dataclasses import dataclass

import oqs  # liboqs-python: ML-KEM-768 (FIPS 203)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_KEM_ALG = "ML-KEM-768"
_X25519_LEN = 32
_NONCE_LEN = 12
_GCM_TAG_LEN = 16
_HKDF_INFO = b"keys.py hybrid session-key-wrap v1 X25519+ML-KEM-768"


@dataclass(frozen=True)
class HybridPublicKey:
    x25519: bytes
    mlkem: bytes


@dataclass(frozen=True)
class HybridPrivateKey:
    x25519: X25519PrivateKey
    mlkem_secret: bytes
    public: HybridPublicKey

    def public_key(self) -> HybridPublicKey:
        return self.public


def _raw(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive_kek(ss_ecdh: bytes, ss_pq: bytes, header: bytes, recipient: HybridPublicKey) -> bytes:
    # Hybrid combiner: HKDF-SHA256 over both shared secrets, bound to the transcript.
    transcript = hashes.Hash(hashes.SHA256())
    for part in (header, recipient.x25519, recipient.mlkem):
        transcript.update(part)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=_HKDF_INFO + transcript.finalize()).derive(ss_ecdh + ss_pq)


def generate_hybrid_keypair():
    # Hybrid X25519 + ML-KEM-768 (FIPS 203) replaces quantum-vulnerable RSA.
    x_priv = X25519PrivateKey.generate()
    with oqs.KeyEncapsulation(_KEM_ALG) as kem:
        mlkem_pub = kem.generate_keypair()
        mlkem_secret = kem.export_secret_key()
    public = HybridPublicKey(x25519=_raw(x_priv.public_key()), mlkem=mlkem_pub)
    private_key = HybridPrivateKey(x25519=x_priv, mlkem_secret=mlkem_secret, public=public)
    return private_key, public


# Backward-compatible alias for existing callers; now returns a hybrid PQC keypair.
generate_rsa_keypair = generate_hybrid_keypair


def encrypt_session_key(public_key: HybridPublicKey, session_key: bytes) -> bytes:
    # Hybrid KEM key transport: ephemeral X25519 ECDH + ML-KEM-768 encapsulation,
    # combined via HKDF-SHA256, then AES-256-GCM wraps the session key.
    eph = X25519PrivateKey.generate()
    eph_pub = _raw(eph.public_key())
    ss_ecdh = eph.exchange(X25519PublicKey.from_public_bytes(public_key.x25519))
    with oqs.KeyEncapsulation(_KEM_ALG) as kem:
        kem_ct, ss_pq = kem.encap_secret(public_key.mlkem)
    header = eph_pub + kem_ct
    kek = _derive_kek(ss_ecdh, ss_pq, header, public_key)
    nonce = os.urandom(_NONCE_LEN)
    return header + nonce + AESGCM(kek).encrypt(nonce, session_key, header)


def decrypt_session_key(private_key: HybridPrivateKey, ciphertext: bytes) -> bytes:
    with oqs.KeyEncapsulation(_KEM_ALG, secret_key=private_key.mlkem_secret) as kem:
        hdr_len = _X25519_LEN + kem.details["length_ciphertext"]
        if len(ciphertext) < hdr_len + _NONCE_LEN + _GCM_TAG_LEN:
            raise ValueError("malformed hybrid session-key ciphertext")
        eph_pub = ciphertext[:_X25519_LEN]
        kem_ct = ciphertext[_X25519_LEN:hdr_len]
        ss_pq = kem.decap_secret(kem_ct)
    ss_ecdh = private_key.x25519.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    header = ciphertext[:hdr_len]
    nonce = ciphertext[hdr_len:hdr_len + _NONCE_LEN]
    kek = _derive_kek(ss_ecdh, ss_pq, header, private_key.public)
    return AESGCM(kek).decrypt(nonce, ciphertext[hdr_len + _NONCE_LEN:], header)
