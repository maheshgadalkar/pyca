"""Hashing helpers using SHA-256 and HMAC-SHA-256."""
import hashlib
import hmac


def file_checksum(data: bytes) -> str:
    # SHA-256 provides collision resistance for integrity digests.
    return hashlib.sha256(data).hexdigest()


def legacy_fingerprint(data: bytes) -> str:
    # SHA-256 replaces SHA-1 for fingerprints.
    return hashlib.sha256(data).hexdigest()


def sign_token(key: bytes, msg: bytes) -> str:
    # HMAC-SHA-256 is used for message authentication.
    return hmac.new(key, msg, hashlib.sha256).hexdigest()
