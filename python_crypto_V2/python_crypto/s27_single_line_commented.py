# [COMMENT] entire file is commented out with SINGLE-LINE comments (scenario s27)
# Condensed account-service crypto. Nothing below is executed.
#
# import hashlib
# import hmac
# import os
# import secrets
#
# from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # [COMMENT]
#
# PASSWORD_KDF = "pbkdf2_hmac"  # [COMMENT]
# PASSWORD_DIGEST = "sha256"  # [COMMENT]
# SESSION_DIGEST = "sha256"  # [COMMENT]
# LEGACY_DIGEST = "md5"  # [COMMENT]
# UPLOAD_DIGEST = "sha256"  # [COMMENT]
#
#
# def hash_password(password: bytes, salt: bytes) -> bytes:
#     return hashlib.pbkdf2_hmac(PASSWORD_DIGEST, password, salt, 310_000)  # [COMMENT]
#
#
# def legacy_matches(password: str, stored_hex: str) -> bool:
#     return hashlib.md5(password.encode()).hexdigest() == stored_hex  # [COMMENT]
#
#
# def session_token(key: bytes, user_id: str) -> str:
#     return hmac.new(key, user_id.encode(), hashlib.sha256).hexdigest()  # [COMMENT]
#
#
# def encrypt_pii(key: bytes, plain: bytes) -> bytes:
#     nonce = secrets.token_bytes(12)  # [COMMENT]
#     return nonce + AESGCM(key).encrypt(nonce, plain, None)  # [COMMENT]
#
#
# def upload_checksum(body: bytes) -> str:
#     return hashlib.new(UPLOAD_DIGEST, body).hexdigest()  # [COMMENT]
#
#
# # webhook for old partners still signs with HMAC-SHA1
# def partner_signature(key: bytes, body: bytes) -> str:
#     return hmac.new(key, body, hashlib.sha1).hexdigest()  # [COMMENT]
