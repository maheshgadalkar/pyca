#!/usr/bin/env python3
# s10_random_and_tokens — secure vs insecure randomness plus token / nonce / salt / IV / TOTP code.
# Secure RNG calls (secrets, os.urandom, SystemRandom, getrandom) and the HMAC-based OTP routines
# are USED crypto. Insecure generators (random, uuid4 for non-secret ids, hash-based jitter) are
# FP: they are not cryptographic algorithms. DRBG names that are only documented are COMMENT.
"""Random number generation, token minting and one-time passwords."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import random
import secrets
import struct
import time
import uuid

import pyotp  # [USED]

# ---- constants ---------------------------------------------------------------------------
TOTP_DIGEST = hashlib.sha1  # [USED] RFC 6238 default HMAC-SHA1, passed to pyotp below
TOTP_DIGEST_STRONG = hashlib.sha256  # [UNUSED] defined, no enrolment flow selects it
OTP_DIGITS = 6
TOKEN_BYTES = 32
IV_BYTES = 12
SALT_BYTES = 16


# ---- secure randomness -------------------------------------------------------------------
def new_api_token() -> str:
    return secrets.token_urlsafe(TOKEN_BYTES)  # [USED] CSPRNG token


def new_salt() -> bytes:
    return os.urandom(SALT_BYTES)  # [USED] OS CSPRNG


def new_gcm_nonce() -> bytes:
    return secrets.token_bytes(IV_BYTES)  # [USED] CSPRNG nonce


def pick_backup_codes(n: int = 10) -> list[str]:
    rng = secrets.SystemRandom()  # [USED] CSPRNG-backed Random
    return ["".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(10)) for _ in range(n)]


def constant_time_equal(a: str, b: str) -> bool:
    return secrets.compare_digest(a, b)  # [USED] constant-time compare


# ---- insecure randomness: looks like crypto, is not --------------------------------------
def jitter_seconds() -> float:
    return random.random() * 2.5  # [FP] Mersenne Twister, retry back-off jitter only


def shuffle_display_order(items: list) -> list:
    random.shuffle(items)  # [FP] UI ordering, not a secret
    return items


def request_id() -> str:
    return str(uuid.uuid4())  # [FP] correlation id, not a key or token


def cache_bucket(key: str, buckets: int = 64) -> int:
    return hash(key) % buckets  # [FP] builtin hash(), not a digest


def sample_rows(rows: list, k: int) -> list:
    return random.sample(rows, k)  # [FP] statistical sampling


def cheap_seeded_noise(seed: int) -> int:
    state = seed & 0xFFFFFFFF
    state = (1103515245 * state + 12345) & 0x7FFFFFFF  # [FP] linear congruential generator, not secure
    return state


# ---- one-time passwords ------------------------------------------------------------------
def hotp(secret: bytes, counter: int, digits: int = OTP_DIGITS) -> str:
    msg = struct.pack(">Q", counter)
    mac = hmac.new(secret, msg, hashlib.sha1).digest()  # [USED] HOTP uses HMAC-SHA1
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_now(secret: bytes, step: int = 30) -> str:
    return hotp(secret, int(time.time() // step))


def enrol_authenticator(label: str) -> str:
    secret = pyotp.random_base32()  # [USED] CSPRNG-generated secret
    totp = pyotp.TOTP(secret, digest=TOTP_DIGEST)  # [USED] TOTP with HMAC-SHA1
    return totp.provisioning_uri(name=label, issuer_name="Acme")


def verify_code(secret: str, code: str) -> bool:
    return pyotp.TOTP(secret, digest=TOTP_DIGEST).verify(code, valid_window=1)  # [USED] HMAC-SHA1 TOTP


# ---- tokens that look like hashes but are not --------------------------------------------
def short_label(text: str) -> str:
    # a display label built from the first bytes of base64: not an integrity check
    return base64.urlsafe_b64encode(text.encode())[:8].decode()  # [FP] base64 label


FIXTURE_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # [FP] hex fixture, not computed here

# DRBG notes (documentation only):
#   The platform CSPRNG is a CTR_DRBG on this kernel.                    [COMMENT] CTR_DRBG
#   Hash_DRBG and HMAC_DRBG are allowed by the FIPS profile.             [COMMENT] Hash_DRBG / HMAC_DRBG
#   Dual_EC_DRBG is forbidden and must never be enabled.                 [COMMENT] Dual_EC_DRBG


if __name__ == "__main__":
    print(new_api_token(), new_salt().hex(), totp_now(b"12345678901234567890"))
