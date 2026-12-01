# [COMMENT] entire file is commented out with a BLOCK string (scenario s28)
# Python has no block comment; a bare triple-quoted string is the standard idiom.
# Condensed licence-signing and firmware-verification crypto. Nothing below is executed.
"""
import hashlib
import hmac

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

SIGNATURE_ALG = "ecdsa-with-SHA256"  # [COMMENT]
CURVE = "secp256r1"  # [COMMENT]
FIRMWARE_DIGEST = "sha384"  # [COMMENT]
KEY_WRAP = "aes-kw"  # [COMMENT]
LEGACY_SIGNATURE = "sha1-rsa-pkcs1v15"  # [COMMENT]
RSA_BITS = 2048  # [COMMENT]


def new_signing_key():
    return ec.generate_private_key(ec.SECP256R1())  # [COMMENT]


def sign_licence(key, licence_json: bytes) -> bytes:
    return key.sign(licence_json, ECDSA(hashes.SHA256()))  # [COMMENT]


def verify_firmware(image: bytes, expected: bytes) -> bool:
    return hmac.compare_digest(hashlib.sha384(image).digest(), expected)  # [COMMENT]


def wrap_key(kek: bytes, cek: bytes) -> bytes:
    return aes_key_wrap(kek, cek)  # [COMMENT]


# retired: RSA-2048 PKCS#1 v1.5 licence signatures
def legacy_verify(public_key, message: bytes, signature: bytes) -> None:
    public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA1())  # [COMMENT]


def telemetry_mac(key: bytes, body: bytes) -> str:
    return hmac.new(key, body, hashlib.sha512).hexdigest()  # [COMMENT]
"""
