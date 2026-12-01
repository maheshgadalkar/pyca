"""Symmetric AEAD encryption. Replaces legacy 3DES-CBC and RC4 (NIST SP 800-131A, RFC 7465)."""
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305


def aes256_gcm_encrypt(key: bytes, data: bytes, aad: bytes = b"") -> bytes:
    """Encrypt with AES-256-GCM (replaces 3DES-CBC).

    key must be 32 bytes. A fresh 96-bit random nonce is generated per call and
    prepended to the returned ciphertext+tag. Never reuse a (key, nonce) pair.
    """
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad or None)


def chacha20_poly1305_encrypt(key: bytes, data: bytes, aad: bytes = b"") -> bytes:
    """Encrypt with ChaCha20-Poly1305 (replaces RC4, RFC 7465).

    key must be 32 bytes. A fresh 96-bit random nonce is generated per call and
    prepended to the returned ciphertext+tag. Never reuse a (key, nonce) pair.
    """
    if len(key) != 32:
        raise ValueError("ChaCha20-Poly1305 requires a 32-byte key")
    nonce = os.urandom(12)
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, data, aad or None)
