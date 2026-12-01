#!/usr/bin/env python3
# s34_jwt_jose_tokens — token service: JWS / JWE header parsing, an allow-list with "none" rejection,
# key resolution per algorithm, PyJWT and authlib calls, plus notes about PASETO / Branca / Macaroon /
# Fernet. An HS256 verify path was disabled after an algorithm-confusion incident ([COMMENT]).
"""Issue and verify signed and encrypted tokens."""
from __future__ import annotations

import base64
import json
from typing import Dict, Optional

import jwt  # [USED]
from authlib.jose import JsonWebEncryption, JsonWebSignature  # [USED]
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # [USED]

# Only these algorithms may appear in the "alg" header of an inbound token.
ALLOWED_ALGS = ["ES256", "ES384", "RS256", "PS256", "EdDSA"]  # [USED] passed to jwt.decode as the allow-list
REJECTED_ALGS = {"none", "HS256", "HS384", "HS512"}  # [USED] checked before any decode

# Header "alg" -> hash-and-curve description, used for the audit log line.
JWS_DESCRIPTIONS = {
    "ES256": "ECDSA P-256 with SHA-256",  # [UNUSED] log text table, nothing calls through it
    "ES384": "ECDSA P-384 with SHA-384",  # [UNUSED] log text table, nothing calls through it
    "RS256": "RSASSA-PKCS1-v1_5 with SHA-256",  # [UNUSED] log text table, nothing calls through it
    "PS256": "RSASSA-PSS with SHA-256",  # [UNUSED] log text table, nothing calls through it
    "EdDSA": "Ed25519",  # [UNUSED] log text table, nothing calls through it
}

# JWE content encryption methods the partner portal accepts; A128CBC-HS256 is for old clients only.
JWE_ENC = ["A256GCM", "A128GCM", "A128CBC-HS256"]  # [USED] passed to authlib as the allowed list
JWE_ALG = ["RSA-OAEP-256", "ECDH-ES+A256KW"]  # [USED] passed to authlib as the allowed list

KID_CURRENT = "2026-10"


# ---- issuing -----------------------------------------------------------------------------
def issue_es256(private_key: ec.EllipticCurvePrivateKey, subject: str) -> str:
    return jwt.encode({"sub": subject}, private_key, algorithm="ES256", headers={"kid": KID_CURRENT})  # [USED] ES256


def issue_rs256(private_key: rsa.RSAPrivateKey, subject: str) -> str:
    return jwt.encode({"sub": subject}, private_key, algorithm="RS256")  # [USED] RS256 for legacy partners


def issue_service_token(secret: bytes) -> str:
    return jwt.encode({"sub": "svc-batch"}, secret, algorithm="HS512")  # [USED] HS512, internal tooling only


def encrypt_for_partner(partner_public_key, payload: bytes) -> bytes:
    jwe = JsonWebEncryption()
    protected = {"alg": "RSA-OAEP-256", "enc": "A256GCM"}  # [USED] RSA-OAEP-256 key wrap + AES-256-GCM
    return jwe.serialize_compact(protected, payload, partner_public_key)


def sign_detached(private_key, payload: bytes) -> bytes:
    jws = JsonWebSignature(algorithms=["ES256"])  # [USED] ES256 only
    return jws.serialize_compact({"alg": "ES256"}, payload, private_key)  # [USED] ES256


# ---- verification -------------------------------------------------------------------------
def header_alg(token: str) -> str:
    header_b64 = token.split(".")[0]
    padded = header_b64 + "=" * (-len(header_b64) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))["alg"]  # [FP] base64 header decoding, not a crypto call


def check_algorithm(token: str) -> None:
    alg = header_alg(token)
    if alg in REJECTED_ALGS:
        raise PermissionError(f"algorithm rejected: {alg}")
    if alg not in ALLOWED_ALGS:
        raise PermissionError(f"algorithm not allowed: {alg}")


def resolve_key(alg: str, keys: Dict[str, object]):
    if alg in ("ES256", "ES384"):
        return keys["ec-sig-2026"]  # [USED] EC signing key id
    if alg in ("RS256", "PS256"):
        return keys["rsa-sig-2024"]  # [USED] RSA signing key id
    if alg == "EdDSA":
        return keys["ed-sig-2026"]  # [USED] Ed25519 signing key id
    raise PermissionError(f"no key for {alg}")


def verify(token: str, keys: Dict[str, object]) -> Dict:
    check_algorithm(token)
    return jwt.decode(token, resolve_key(header_alg(token), keys), algorithms=ALLOWED_ALGS)  # [USED] allow-list verify


def decrypt_from_partner(token: bytes, private_key) -> bytes:
    jwe = JsonWebEncryption()
    return jwe.deserialize_compact(token, private_key)["payload"]  # [USED] decrypts with the algorithms the library allows


# Disabled after the 2025 algorithm-confusion incident (RS256 public key accepted as an HS256 secret):
#
# def verify_hs256(token: str, secret: bytes) -> Optional[Dict]:
#     return jwt.decode(token, secret, algorithms=["HS256"])  # [COMMENT]


# ---- other token formats (documentation only) ----------------------------------------------------
# PASETO v4.public uses Ed25519 and v4.local uses XChaCha20 with a keyed BLAKE2b tag.   [COMMENT]
# Branca tokens are XChaCha20-Poly1305 with a timestamp header.                         [COMMENT]
# Macaroons chain HMAC-SHA256 over their caveats.                                       [COMMENT]
# Fernet is AES-128-CBC with an HMAC-SHA256 tag.                                        [COMMENT]

COSE_ES256 = -7  # [FP] COSE numeric label, not a call
COSE_EDDSA = -8  # [FP] COSE numeric label, not a call
