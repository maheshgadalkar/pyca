#!/usr/bin/env python3
# s22_third_party_libs — one section per popular Python crypto library, each with a few
# representative calls: pycryptodome, PyNaCl, bcrypt, argon2-cffi, passlib, python-jose, authlib,
# M2Crypto, ecdsa, coincurve, Fernet, Django hashers, boto3 KMS, google-cloud-kms, azure keyvault,
# hvac (Vault), tink. Imports for libraries that are present but never called are [UNUSED].
"""A tour of third-party cryptography libraries used across the code base."""
from __future__ import annotations

import base64
import os

# ---- imports (some libraries are installed but never used) ---------------------------------
from Crypto.Cipher import AES, ChaCha20_Poly1305, DES3, PKCS1_OAEP  # [USED]
from Crypto.Hash import BLAKE2b, HMAC, RIPEMD160, SHA3_256, SHA512, keccak  # [USED]
from Crypto.PublicKey import ECC, RSA  # [USED]
from Crypto.Protocol.KDF import HKDF, PBKDF2, scrypt  # [USED]
from Crypto.Random import get_random_bytes  # [USED]
from Crypto.Signature import DSS, pkcs1_15  # [USED]
import nacl.pwhash  # [USED]
import nacl.secret  # [USED]
import nacl.signing  # [USED]
from nacl.public import Box, PrivateKey  # [USED]
import bcrypt  # [USED]
from argon2 import PasswordHasher, Type  # [USED]
from passlib.context import CryptContext  # [USED]
from cryptography.fernet import Fernet  # [USED]
from jose import jws  # [USED]
import ecdsa  # [USED]
import coincurve  # [USED]
import boto3  # [USED]
from google.cloud import kms  # [USED]
from azure.keyvault.keys.crypto import CryptographyClient, EncryptionAlgorithm  # [USED]
import hvac  # [USED]
import M2Crypto  # [UNUSED] imported for a migration that never landed
import twofish  # [UNUSED] imported, never called
import authlib.jose  # [UNUSED] imported, never called


# ---- pycryptodome ----------------------------------------------------------------------
def pycryptodome_demo(data: bytes) -> dict:
    key = get_random_bytes(32)  # [USED] CSPRNG key
    out = {}
    out["sha3"] = SHA3_256.new(data).hexdigest()  # [USED] SHA3-256
    out["blake2b"] = BLAKE2b.new(data=data, digest_bits=256).hexdigest()  # [USED] BLAKE2b-256
    out["keccak"] = keccak.new(data=data, digest_bits=256).hexdigest()  # [USED] Keccak-256
    out["ripemd"] = RIPEMD160.new(data).hexdigest()  # [USED] RIPEMD-160
    out["hmac"] = HMAC.new(key, data, digestmod=SHA512).hexdigest()  # [USED] HMAC-SHA512
    cipher = AES.new(key, AES.MODE_GCM)  # [USED] AES-256-GCM
    out["gcm"] = cipher.encrypt_and_digest(data)
    chacha = ChaCha20_Poly1305.new(key=key)  # [USED] ChaCha20-Poly1305
    out["chacha"] = chacha.encrypt_and_digest(data)
    legacy = DES3.new(DES3.adjust_key_parity(get_random_bytes(24)), DES3.MODE_CBC)  # [USED] 3DES-CBC for a legacy feed
    out["3des"] = legacy.encrypt(data.ljust(16, b" "))
    return out


def pycryptodome_asym(message: bytes) -> bytes:
    rsa_key = RSA.generate(3072)  # [USED] RSA-3072
    oaep = PKCS1_OAEP.new(rsa_key.publickey(), hashAlgo=SHA512)  # [USED] RSA-OAEP with SHA-512
    sig = pkcs1_15.new(rsa_key).sign(SHA512.new(message))  # [USED] RSA PKCS#1 v1.5 + SHA-512
    ec_key = ECC.generate(curve="P-256")  # [USED] ECC P-256
    DSS.new(ec_key, "fips-186-3").sign(SHA3_256.new(message))  # [USED] ECDSA with SHA3-256
    return oaep.encrypt(message[:32]) + sig


def pycryptodome_kdf(password: str) -> bytes:
    salt = get_random_bytes(16)
    a = PBKDF2(password, salt, 32, count=600000, hmac_hash_module=SHA512)  # [USED] PBKDF2-HMAC-SHA512
    b = scrypt(password, salt, 32, N=2 ** 17, r=8, p=1)  # [USED] scrypt
    c = HKDF(a + b, 32, salt, SHA512)  # [USED] HKDF-SHA512
    return c


# ---- PyNaCl -----------------------------------------------------------------------------
def nacl_demo(message: bytes) -> bytes:
    box_key = nacl.secret.SecretBox(os.urandom(nacl.secret.SecretBox.KEY_SIZE))  # [USED] XSalsa20-Poly1305 secretbox
    sealed = box_key.encrypt(message)
    signing = nacl.signing.SigningKey.generate()  # [USED] Ed25519
    signature = signing.sign(message)
    alice, bob = PrivateKey.generate(), PrivateKey.generate()  # [USED] Curve25519 keys
    shared = Box(alice, bob.public_key).encrypt(message)  # [USED] X25519 + XSalsa20-Poly1305
    stored = nacl.pwhash.argon2id.str(b"password")  # [USED] Argon2id
    return sealed + signature.signature + shared + stored


# ---- password hashers --------------------------------------------------------------------
def hash_password_bcrypt(pw: str) -> bytes:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12))  # [USED] bcrypt cost 12


def hash_password_argon2(pw: str) -> str:
    return PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, type=Type.ID).hash(pw)  # [USED] Argon2id


PASSLIB = CryptContext(  # [USED] passlib scheme list
    schemes=["argon2", "bcrypt", "pbkdf2_sha256", "sha512_crypt", "md5_crypt", "des_crypt", "nthash"],  # [USED] first scheme hashes, the rest verify legacy rows
    deprecated="auto",
)


def passlib_verify(pw: str, stored: str) -> bool:
    return PASSLIB.verify(pw, stored)  # [USED] verifies any scheme above


# ---- Fernet / JOSE / ECDSA wallets --------------------------------------------------------
def fernet_roundtrip(data: bytes) -> bytes:
    f = Fernet(Fernet.generate_key())  # [USED] AES-128-CBC + HMAC-SHA256
    return f.decrypt(f.encrypt(data))


def sign_jws(payload: bytes, key: str) -> str:
    return jws.sign(payload, key, algorithm="HS256")  # [USED] HS256 JWS


def wallet_sign(message: bytes) -> bytes:
    sk = ecdsa.SigningKey.generate(curve=ecdsa.SECP256k1)  # [USED] secp256k1
    return sk.sign(message, hashfunc=__import__("hashlib").sha256)  # [USED] ECDSA with SHA-256


def wallet_sign_fast(message: bytes, secret: bytes) -> bytes:
    return coincurve.PrivateKey(secret).sign_recoverable(message)  # [USED] secp256k1 recoverable ECDSA


# ---- cloud key management ----------------------------------------------------------------
def aws_kms_encrypt(key_id: str, plaintext: bytes) -> bytes:
    client = boto3.client("kms")
    return client.encrypt(KeyId=key_id, Plaintext=plaintext, EncryptionAlgorithm="SYMMETRIC_DEFAULT")["CiphertextBlob"]  # [USED] KMS symmetric


def aws_kms_sign(key_id: str, digest: bytes) -> bytes:
    client = boto3.client("kms")
    return client.sign(KeyId=key_id, Message=digest, MessageType="DIGEST", SigningAlgorithm="ECDSA_SHA_256")["Signature"]  # [USED] KMS ECDSA


def gcp_kms_sign(key_version: str, digest: bytes) -> bytes:
    client = kms.KeyManagementServiceClient()
    return client.asymmetric_sign(request={"name": key_version, "digest": {"sha256": digest}}).signature  # [USED] GCP KMS with SHA-256 digest


def azure_encrypt(client: CryptographyClient, data: bytes) -> bytes:
    return client.encrypt(EncryptionAlgorithm.rsa_oaep_256, data).ciphertext  # [USED] RSA-OAEP-256


def vault_encrypt(client: hvac.Client, name: str, data: bytes) -> str:
    b64 = base64.b64encode(data).decode()  # [FP] base64 transport encoding for the Vault API
    return client.secrets.transit.encrypt_data(name=name, plaintext=b64)["data"]["ciphertext"]  # [USED] transit key type decided in Vault


# ---- Django password hashers (settings snippet held in a constant) ----------------------------
DJANGO_PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",  # [USED] first hasher creates new hashes
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",  # [USED] verifies existing rows
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",  # [USED] verifies existing rows
    "django.contrib.auth.hashers.MD5PasswordHasher",  # [USED] verifies migrated legacy rows
    "django.contrib.auth.hashers.UnsaltedSHA1PasswordHasher",  # [UNUSED] removed from rows in 2024, entry left in the list for audit
]
