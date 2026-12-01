#!/usr/bin/env python3
# s15_realistic_api_service — a realistic REST backend module: register/login (password
# hashing), JWT signing, PII field encryption via X25519 -> HKDF -> AES-GCM, RSA-OAEP key
# transport, HMAC-SHA-256 webhook signatures, upload SHA-256 integrity, and a TLS context.
# Every real algorithm is marked used. A legacy bcrypt verify branch is genuinely reachable
# (used); a SHA-1 webhook branch behind a constant-false flag is dead.
"""Account and document API service with combined crypto workflows."""
from __future__ import annotations

import hashlib  # [USED]
import hmac  # [USED]
import os
import secrets
import ssl  # [USED]
from typing import Dict, Optional

import bcrypt  # [USED]
import jwt  # [USED]
from argon2 import PasswordHasher  # [USED]
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives import hashes, serialization  # [USED]
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa, x25519  # [USED]
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # [USED]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # [USED]
from cryptography.hazmat.primitives import padding as sym_padding  # [USED]
from cryptography.hazmat.primitives.asymmetric import ec  # [USED]
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # [USED]

# feature flag — constant false: the SHA-1 webhook path is compiled in but never reachable
ALLOW_SHA1_WEBHOOKS = False

_password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)  # [USED]


# ---------------------------------------------------------------------------
# registration / login — Argon2id primary, bcrypt legacy verify (reachable)
# ---------------------------------------------------------------------------
def register(password: str) -> str:
    return _password_hasher.hash(password)  # [USED] Argon2id password hash


def login(password: str, stored: str) -> bool:
    if stored.startswith("$argon2"):
        try:
            return _password_hasher.verify(stored, password)  # [USED]
        except VerifyMismatchError:
            return False
    if stored.startswith("$2b$") or stored.startswith("$2a$"):
        # legacy accounts still on bcrypt — this branch really runs during migration
        return bcrypt.checkpw(password.encode(), stored.encode())  # [USED] reachable legacy verify
    return False


# ---------------------------------------------------------------------------
# JWT session tokens — HS256 signing
# ---------------------------------------------------------------------------
def issue_token(subject: str, secret: bytes) -> str:
    claims = {"sub": subject, "jti": secrets.token_hex(16)}
    return jwt.encode(claims, secret, algorithm="HS256")  # [USED] JWT HMAC-SHA-256 signing


def verify_token(token: str, secret: bytes) -> Dict[str, object]:
    return jwt.decode(token, secret, algorithms=["HS256"])  # [USED] JWT verify


# ---------------------------------------------------------------------------
# PII field encryption — X25519 ECDH -> HKDF-SHA-256 -> AES-256-GCM
# ---------------------------------------------------------------------------
def seal_pii(plaintext: bytes, recipient_pub: x25519.X25519PublicKey) -> Dict[str, bytes]:
    ephemeral = x25519.X25519PrivateKey.generate()  # [USED] X25519 ephemeral key
    shared = ephemeral.exchange(recipient_pub)  # [USED] ECDH shared secret
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"pii-v1").derive(shared)  # [USED] HKDF
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, b"pii")  # [USED] AES-256-GCM
    epk = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return {"epk": epk, "nonce": nonce, "ct": ct}


# ---------------------------------------------------------------------------
# RSA-OAEP key transport wrapping an AES data key
# ---------------------------------------------------------------------------
def wrap_data_key(data_key: bytes, rsa_pub: rsa.RSAPublicKey) -> bytes:
    return rsa_pub.encrypt(
        data_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),  # [USED] OAEP MGF1-SHA-256
            algorithm=hashes.SHA256(),  # [USED]
            label=None,
        ),
    )  # [USED] RSA-OAEP key transport


# ---------------------------------------------------------------------------
# webhook signatures — HMAC-SHA-256 live, HMAC-SHA-1 behind the dead flag
# ---------------------------------------------------------------------------
def sign_webhook(body: bytes, secret: bytes) -> str:
    if ALLOW_SHA1_WEBHOOKS:
        return hmac.new(secret, body, hashlib.sha1).hexdigest()  # [DEAD] behind constant-false flag
    return hmac.new(secret, body, hashlib.sha256).hexdigest()  # [USED] HMAC-SHA-256 webhook


def verify_webhook(body: bytes, secret: bytes, provided: str) -> bool:
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()  # [USED]
    return hmac.compare_digest(expected, provided)


# ---------------------------------------------------------------------------
# upload integrity — streamed SHA-256
# ---------------------------------------------------------------------------
def upload_checksum(chunks: list) -> str:
    h = hashlib.sha256()  # [USED] SHA-256 upload integrity
    for chunk in chunks:
        h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# TLS context for the outbound webhook client
# ---------------------------------------------------------------------------
def build_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()  # [USED] TLS context
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3  # [USED] TLS 1.3 floor
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")  # [USED] AEAD cipher suites
    return ctx


# ---------------------------------------------------------------------------
# second half of the service: legacy migration paths, other token algorithms,
# old-partner webhooks, S3 checksums and non-crypto keys that look like hashes
# ---------------------------------------------------------------------------
LEGACY_WEBHOOK_PARTNERS = set(os.environ.get("LEGACY_WEBHOOK_PARTNERS", "").split(","))  # runtime flag, not a constant


def login_with_migration(password: str, stored: str, upgrade) -> bool:
    """Accounts imported from the old platform still carry unsalted MD5 / SHA-1 hashes."""
    if login(password, stored):
        return True
    if len(stored) == 32 and hmac.compare_digest(hashlib.md5(password.encode()).hexdigest(), stored):  # [USED] legacy MD5 rows, reachable at run time
        upgrade(register(password))
        return True
    if len(stored) == 40 and hmac.compare_digest(hashlib.sha1(password.encode()).hexdigest(), stored):  # [USED] legacy SHA-1 rows, reachable at run time
        upgrade(register(password))
        return True
    return False


# --- JWT: three algorithms through one helper ------------------------------------------------
JWT_ALGORITHMS = {
    "internal": "HS256",  # [USED] selected for service-to-service tokens
    "public": "RS256",  # [USED] selected for browser tokens
    "mobile": "ES256",  # [USED] selected for the mobile app
}


def issue_for(audience: str, subject: str, key) -> str:
    return jwt.encode({"sub": subject, "aud": audience}, key, algorithm=JWT_ALGORITHMS[audience if audience in JWT_ALGORITHMS else "internal"])  # [USED] algorithm chosen per audience


def generate_signing_keys() -> Dict[str, object]:
    return {
        "public": rsa.generate_private_key(public_exponent=65537, key_size=3072),  # [USED] RSA-3072 for RS256
        "mobile": ec.generate_private_key(ec.SECP256R1()),  # [USED] P-256 for ES256
    }


# --- PII at rest: AES-256-GCM now, AES-128-CBC rows still readable ------------------------------
def encrypt_column(key32: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return b"v2:" + nonce + AESGCM(key32).encrypt(nonce, plaintext, None)  # [USED] AES-256-GCM


def decrypt_column(key32: bytes, blob: bytes) -> bytes:
    if blob.startswith(b"v2:"):
        return AESGCM(key32).decrypt(blob[3:15], blob[15:], None)  # [USED] AES-256-GCM
    # version 1 rows: AES-128-CBC with PKCS#7 padding and the first 16 key bytes
    iv, ct = blob[:16], blob[16:]
    decryptor = Cipher(algorithms.AES(key32[:16]), modes.CBC(iv)).decryptor()  # [USED] AES-128-CBC legacy read
    padded = decryptor.update(ct) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()  # [USED] PKCS#7 padding
    return unpadder.update(padded) + unpadder.finalize()


# --- webhooks for partners that never upgraded -----------------------------------------------------
def sign_for_partner(partner: str, body: bytes, secret: bytes) -> str:
    if partner in LEGACY_WEBHOOK_PARTNERS:
        return "sha1=" + hmac.new(secret, body, hashlib.sha1).hexdigest()  # [USED] HMAC-SHA-1 for old partners, decided by an environment value at run time
    return "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()  # [USED] HMAC-SHA-256 for everyone else


# --- S3 uploads: the ETag of a single-part upload is an MD5 ---------------------------------------
def s3_etag(body: bytes) -> str:
    return hashlib.md5(body).hexdigest()  # [USED] S3 single-part ETag is MD5


# --- things that only look like crypto -------------------------------------------------------------
def rate_limit_bucket(client_ip: str, buckets: int = 128) -> int:
    return hash(client_ip) % buckets  # [FP] built-in hash() to spread clients over buckets


def request_correlation_id() -> str:
    return secrets.token_hex(8)  # [USED] CSPRNG id used in logs and as a nonce prefix


def etag_header(version: int) -> str:
    return f'W/"v{version}-sha256-placeholder"'  # [FP] header text, nothing is hashed


PASSWORD_HASH_COLUMN = "password_hash"  # [FP] database column name


if __name__ == "__main__":
    pw_hash = register("hunter2")
    print(login("hunter2", pw_hash))
    tok = issue_token("alice", b"topsecret")
    print(verify_token(tok, b"topsecret")["sub"])
    peer = x25519.X25519PrivateKey.generate().public_key()
    print(seal_pii(b"ssn:123-45-6789", peer)["nonce"].hex())
    print(sign_webhook(b"event", b"whsec")[:16])
    print(upload_checksum([b"a", b"b", b"c"])[:16])
