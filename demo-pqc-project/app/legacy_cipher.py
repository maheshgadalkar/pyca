"""Legacy symmetric encryption (3DES, RC4) - disallowed by NIST SP 800-131A."""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305


def triple_des_encrypt(key: bytes, data: bytes) -> bytes:
    # Remediated: 3DES replaced by AES-256-GCM (AEAD). key must be 32 bytes.
    # Output format: nonce(12) || ciphertext || tag(16).
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def rc4_encrypt(key: bytes, data: bytes) -> bytes:
    # Remediated: RC4 replaced by ChaCha20-Poly1305 (AEAD). key must be 32 bytes.
    # Output format: nonce(12) || ciphertext || tag(16).
    nonce = os.urandom(12)
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, data, None)
