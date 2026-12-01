"""Hashing helpers using weak / deprecated digests (MD5, SHA-1)."""
import hashlib
import hmac


def file_checksum(data: bytes) -> str:
    # MD5 is cryptographically broken (practical collisions).
    return hashlib.sha256(data).hexdigest()


def legacy_fingerprint(data: bytes) -> str:
    # SHA-1 is deprecated (collision attacks).
    return hashlib.sha256(data).hexdigest()


def sign_token(key: bytes, msg: bytes) -> str:
    # HMAC-MD5 is weak and must be replaced.
    return hmac.new(key, msg, hashlib.sha256).hexdigest()
