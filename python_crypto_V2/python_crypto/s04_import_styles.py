#!/usr/bin/env python3
# s04_import_styles — document-signing micro-service exercising every way Python code can
# bring a crypto symbol into scope: aliased module import, from-import with alias, wildcard
# import, lazy import inside a function, try/except fallback import, importlib / __import__ /
# getattr dynamic lookup, function-pointer tables, re-export through s04_helper_digests,
# and imports that are never used anywhere.
"""Document signing helpers."""
from __future__ import annotations

import importlib
import sys
from typing import Callable, Dict

# aliased module import
import hashlib as hl  # [USED]
import hmac as mac_mod  # [USED]
# from-import of a specific symbol with an alias
from hashlib import sha256 as digest  # [USED]
from hashlib import sha3_256 as _sha3  # [UNUSED] imported but never referenced
# wildcard import (hashlib defines __all__)
from hashlib import *  # [USED] provides blake2s / sha384 below
# re-export through the helper module
from s04_helper_digests import strong_digest, DEFAULT_ALGO, make_hash, DIGEST_FACTORIES  # [USED]
from s04_helper_digests import blake2b as helper_blake2b  # [UNUSED] alias never called
# third-party symbols, some used, some not
from cryptography.hazmat.primitives import hashes as crypto_hashes  # [USED]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # [UNUSED] never instantiated in this module
from Crypto.Cipher import DES  # [UNUSED]
import crypt  # [UNUSED] legacy module imported for a feature that was removed
import secrets as rng  # [USED]

# conditional import with fallback: prefer blake3, otherwise fall back to blake2b
try:
    from blake3 import blake3 as fast_digest  # [USED] primary branch
except ImportError:  # pragma: no cover
    fast_digest = lambda data: hl.blake2b(data, digest_size=32)  # [USED] fallback branch is a real path

# conditional import where the fallback is the only path that can ever run (sha3 stdlib always wins)
try:
    from hashlib import sha3_512 as wide_digest  # [USED]
except ImportError:  # pragma: no cover
    from sha3 import sha3_512 as wide_digest  # [DEAD] pysha3 backport branch cannot be reached on py>=3.6


def hash_aliased(data: bytes) -> str:
    return hl.sha512(data).hexdigest()  # [USED]


def hash_from_import(data: bytes) -> str:
    return digest(data).hexdigest()  # [USED] sha256 via alias


def hash_wildcard(data: bytes) -> str:
    return blake2s(data).hexdigest() + sha384(data).hexdigest()  # [USED] names come from the star import


def hash_helper(data: bytes) -> str:
    h = make_hash(DEFAULT_ALGO)  # [USED] helper resolves to hashlib.new("sha3_256")
    h.update(data)
    return strong_digest(data).hexdigest() + h.hexdigest()  # [USED]


def hash_helper_table(data: bytes) -> str:
    ctor = DIGEST_FACTORIES["sha256"]  # [USED]
    ctor2 = DIGEST_FACTORIES["blake2s"]  # [USED]
    return ctor(data).hexdigest() + ctor2(data).hexdigest()


# lazy import inside a function
def password_hash(password: str) -> bytes:
    import bcrypt  # [USED] lazy import
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))  # [USED]


def password_hash_argon(password: str) -> str:
    from argon2 import PasswordHasher, Type  # [USED] lazy import
    return PasswordHasher(type=Type.ID).hash(password)  # [USED]


# dynamic lookup: getattr on hashlib with a runtime name
def hash_by_getattr(name: str, data: bytes) -> str:
    ctor = getattr(hl, name)  # [USED] resolved at runtime
    return ctor(data).hexdigest()


# dynamic lookup: importlib.import_module with a module path assembled at runtime
def hash_by_importlib(name: str, data: bytes) -> str:
    module = importlib.import_module(f"Crypto.Hash.{name}")  # [USED]
    return module.new(data=data).hexdigest()  # [USED]


# dynamic lookup: __import__ of a cipher module chosen by a string
def cipher_by_dunder_import(cipher_name: str):
    mod = __import__("Crypto.Cipher", fromlist=[cipher_name])  # [USED]
    return getattr(mod, cipher_name)  # [USED]


# function-pointer table (dlsym style)
DIGEST_TABLE: Dict[str, Callable[[bytes], "hashlib._Hash"]] = {
    "sha256": hl.sha256,  # [USED]
    "sha512": hl.sha512,  # [USED]
    "sha1": hl.sha1,  # [UNUSED] key never dispatched
    "md5": hl.md5,  # [UNUSED]
}


def dispatch(name: str, data: bytes) -> str:
    return DIGEST_TABLE[name](data).hexdigest()


def hmac_sign(key: bytes, data: bytes) -> str:
    return mac_mod.new(key, data, hl.sha256).hexdigest()  # [USED]


def cryptography_fingerprint(data: bytes) -> bytes:
    h = crypto_hashes.Hash(crypto_hashes.SHA3_384())  # [USED]
    h.update(data)
    return h.finalize()


def sign_document(doc: bytes) -> Dict[str, str]:
    key = rng.token_bytes(32)  # [USED]
    aes = cipher_by_dunder_import("AES")  # [USED]
    nonce = rng.token_bytes(12)  # [USED]
    enc = aes.new(key, aes.MODE_GCM, nonce=nonce)  # [USED]
    ciphertext, tag = enc.encrypt_and_digest(doc)
    return {
        "aliased": hash_aliased(doc),
        "from_import": hash_from_import(doc),
        "wildcard": hash_wildcard(doc),
        "helper": hash_helper(doc),
        "helper_table": hash_helper_table(doc),
        "getattr": hash_by_getattr("sha3_384", doc),  # [USED]
        "importlib": hash_by_importlib("RIPEMD160", doc),  # [USED]
        "dispatch": dispatch("sha256", doc) + dispatch("sha512", doc),  # [USED]
        "fast": fast_digest(doc).hexdigest(),
        "wide": wide_digest(doc).hexdigest(),
        "hmac": hmac_sign(key, doc),
        "fingerprint": cryptography_fingerprint(doc).hex(),
        "ciphertext": ciphertext.hex(),
        "tag": tag.hex(),
    }


if __name__ == "__main__":
    print(sign_document(sys.argv[1].encode() if len(sys.argv) > 1 else b"contract.pdf"))
    print(password_hash("hunter2"), password_hash_argon("hunter2"))
