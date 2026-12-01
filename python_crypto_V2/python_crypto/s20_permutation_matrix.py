#!/usr/bin/env python3
# s20_permutation_matrix — a deliberately dense, repetitive cross product of
#   {literal, variable, const, map value, list item, function return, default arg, env var,
#    string concat, format string}  x  {hash, hmac, cipher, signature, kdf}  x  {used, unused}.
# For every carrier style, one cell reaches a real crypto API ([USED]) and a parallel cell is
# declared but never consumed ([UNUSED]). The point is to test name-flow tracking per carrier.
"""Permutation matrix of algorithm carriers x primitives x used/unused."""
from __future__ import annotations

import hashlib  # [USED]
import hmac  # [USED]
import os
from typing import Dict, List

from cryptography.hazmat.primitives import hashes  # [USED]
from cryptography.hazmat.primitives.asymmetric import ec  # [USED]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # [USED]
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # [USED]

DATA = b"permutation-sample"
KEY = b"k" * 32
SALT = os.urandom(16)
_SIGNING_KEY = ec.generate_private_key(ec.SECP256R1())  # [USED] EC key for the signature cells

_HASHES = {
    "sha256": hashes.SHA256,  # [USED]
    "sha384": hashes.SHA384,  # [USED]
    "sha512": hashes.SHA512,  # [USED]
}


def _hobj(name: str) -> hashes.HashAlgorithm:
    return _HASHES[name]()


# ===========================================================================
# carrier 1: LITERAL  (name written inline at the call site)
# ===========================================================================
def carrier_literal() -> Dict[str, object]:
    out: Dict[str, object] = {}
    out["hash"] = hashlib.new("sha256", DATA).hexdigest()  # [USED] literal hash name
    out["hmac"] = hmac.new(KEY, DATA, "sha256").hexdigest()  # [USED] literal hmac digest
    out["cipher"] = AESGCM(KEY).encrypt(os.urandom(12), DATA, None)  # [USED] literal AES-GCM cipher
    out["sig"] = _SIGNING_KEY.sign(DATA, ec.ECDSA(hashes.SHA256()))  # [USED] literal signature hash
    out["kdf"] = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=SALT, iterations=1000).derive(DATA)  # [USED] literal KDF hash
    return out


# literal cells that are never passed to any API
_UNUSED_HASH_LITERAL = "md5"  # [UNUSED] literal hash name, never called
_UNUSED_HMAC_LITERAL = "sha1"  # [UNUSED] literal hmac digest, never called
_UNUSED_CIPHER_LITERAL = "AES/ECB/NoPadding"  # [UNUSED] literal cipher spec, never built
_UNUSED_SIG_LITERAL = "RSA-PKCS1v1.5"  # [UNUSED] literal signature name, never signed
_UNUSED_KDF_LITERAL = "scrypt"  # [UNUSED] literal KDF name, never derived


# ===========================================================================
# carrier 2: VARIABLE  (name assigned to a local, then passed)
# ===========================================================================
def carrier_variable() -> Dict[str, object]:
    hash_name = "sha384"  # [USED] variable carries hash name
    hmac_name = "sha384"  # [USED] variable carries hmac digest
    sig_name = "sha384"  # [USED] variable carries signature hash
    kdf_name = "sha384"  # [USED] variable carries KDF hash
    unused_hash = "ripemd160"  # [UNUSED] variable hash name never used
    unused_cipher = "rc4"  # [UNUSED] variable cipher name never used
    out: Dict[str, object] = {}
    out["hash"] = hashlib.new(hash_name, DATA).hexdigest()  # [USED]
    out["hmac"] = hmac.new(KEY, DATA, hmac_name).hexdigest()  # [USED]
    out["cipher"] = ChaCha20Poly1305(KEY).encrypt(os.urandom(12), DATA, None)  # [USED] variable-keyed cipher
    out["sig"] = _SIGNING_KEY.sign(DATA, ec.ECDSA(_hobj(sig_name)))  # [USED]
    out["kdf"] = PBKDF2HMAC(algorithm=_hobj(kdf_name), length=32, salt=SALT, iterations=1000).derive(DATA)  # [USED]
    return out


# ===========================================================================
# carrier 3: CONST  (module-level constants)
# ===========================================================================
HASH_CONST = "sha512"  # [USED] const hash name reaches an API
HMAC_CONST = "sha512"  # [USED] const hmac digest reaches an API
SIG_CONST = "sha512"  # [USED] const signature hash reaches an API
KDF_CONST = "sha512"  # [USED] const KDF hash reaches an API
HASH_CONST_UNUSED = "sha224"  # [UNUSED] const hash name never referenced
HMAC_CONST_UNUSED = "md5"  # [UNUSED] const hmac digest never referenced
KDF_CONST_UNUSED = "pbkdf1"  # [UNUSED] const KDF name never referenced


def carrier_const() -> Dict[str, object]:
    out: Dict[str, object] = {}
    out["hash"] = hashlib.new(HASH_CONST, DATA).hexdigest()  # [USED]
    out["hmac"] = hmac.new(KEY, DATA, HMAC_CONST).hexdigest()  # [USED]
    out["sig"] = _SIGNING_KEY.sign(DATA, ec.ECDSA(_hobj(SIG_CONST)))  # [USED]
    out["kdf"] = PBKDF2HMAC(algorithm=_hobj(KDF_CONST), length=32, salt=SALT, iterations=1000).derive(DATA)  # [USED]
    return out


# ===========================================================================
# carrier 4: MAP VALUE  (dict values, some selected, some never)
# ===========================================================================
PRIMITIVE_MAP = {
    "hash": "sha256",  # [USED] map value selected below
    "hmac": "sha512",  # [USED] map value selected below
    "sig": "sha384",  # [USED] map value selected below
    "kdf": "sha256",  # [USED] map value selected below
    "unused_hash": "whirlpool",  # [UNUSED] map value never read
    "unused_cipher": "blowfish",  # [UNUSED] map value never read
}


def carrier_map() -> Dict[str, object]:
    out: Dict[str, object] = {}
    out["hash"] = hashlib.new(PRIMITIVE_MAP["hash"], DATA).hexdigest()  # [USED]
    out["hmac"] = hmac.new(KEY, DATA, PRIMITIVE_MAP["hmac"]).hexdigest()  # [USED]
    out["sig"] = _SIGNING_KEY.sign(DATA, ec.ECDSA(_hobj(PRIMITIVE_MAP["sig"])))  # [USED]
    out["kdf"] = PBKDF2HMAC(algorithm=_hobj(PRIMITIVE_MAP["kdf"]), length=32, salt=SALT, iterations=1000).derive(DATA)  # [USED]
    return out


# ===========================================================================
# carrier 5: LIST ITEM  (iterate a list of names into an API)
# ===========================================================================
HASH_LIST = ["sha256", "sha384", "sha512"]  # [USED] every item fed to hashlib.new
UNUSED_HASH_LIST = ["md5", "sha1", "md4"]  # [UNUSED] list built but never iterated into an API


def carrier_list() -> Dict[str, str]:
    out: Dict[str, str] = {}
    for name in HASH_LIST:  # [USED] list items reach hashlib.new
        out[name] = hashlib.new(name, DATA).hexdigest()
    return out


# ===========================================================================
# carrier 6: FUNCTION RETURN  (a function returns the algorithm name)
# ===========================================================================
def pick_hash() -> str:
    return "sha256"  # [USED] returned name flows to a hash API


def pick_hmac() -> str:
    return "sha512"  # [USED] returned name flows to an hmac API


def pick_unused_cipher() -> str:
    return "des-cbc"  # [UNUSED] returned name never consumed


def carrier_return() -> Dict[str, str]:
    out: Dict[str, str] = {}
    out["hash"] = hashlib.new(pick_hash(), DATA).hexdigest()  # [USED]
    out["hmac"] = hmac.new(KEY, DATA, pick_hmac()).hexdigest()  # [USED]
    return out


# ===========================================================================
# carrier 7: DEFAULT ARGUMENT  (name is a default parameter value)
# ===========================================================================
def digest_with_default(data: bytes, algo: str = "sha256") -> str:  # [USED] default hash arg
    return hashlib.new(algo, data).hexdigest()  # [USED]


def mac_with_default(data: bytes, key: bytes, digest: str = "sha512") -> str:  # [USED] default hmac arg
    return hmac.new(key, data, digest).hexdigest()  # [USED]


def unused_default(data: bytes, algo: str = "sha1") -> bytes:  # [UNUSED] default never reaches an API; body returns raw
    return data


# ===========================================================================
# carrier 8: ENV VAR  (name pulled from the environment)
# ===========================================================================
def carrier_env() -> Dict[str, object]:
    out: Dict[str, object] = {}
    hash_name = os.environ.get("MATRIX_HASH", "sha256")  # [USED] env hash name
    hmac_name = os.environ.get("MATRIX_HMAC", "sha384")  # [USED] env hmac digest
    kdf_name = os.environ.get("MATRIX_KDF", "sha512")  # [USED] env KDF hash
    _unused = os.environ.get("MATRIX_LEGACY_HASH", "md5")  # [UNUSED] env name read but never used
    out["hash"] = hashlib.new(hash_name, DATA).hexdigest()  # [USED]
    out["hmac"] = hmac.new(KEY, DATA, hmac_name).hexdigest()  # [USED]
    out["kdf"] = PBKDF2HMAC(algorithm=_hobj(kdf_name), length=32, salt=SALT, iterations=1000).derive(DATA)  # [USED]
    return out


# ===========================================================================
# carrier 9: STRING CONCAT  (name assembled by concatenation)
# ===========================================================================
def carrier_concat() -> Dict[str, str]:
    out: Dict[str, str] = {}
    hash_name = "sha" + "256"  # [USED] concatenated hash name
    hmac_name = "sha" + "512"  # [USED] concatenated hmac digest
    unused_name = "md" + "5"  # [UNUSED] concatenated name never used
    out["hash"] = hashlib.new(hash_name, DATA).hexdigest()  # [USED]
    out["hmac"] = hmac.new(KEY, DATA, hmac_name).hexdigest()  # [USED]
    return out


# ===========================================================================
# carrier 10: FORMAT STRING  (name built via f-string / format)
# ===========================================================================
def carrier_format(bits: int = 256) -> Dict[str, str]:
    out: Dict[str, str] = {}
    hash_name = f"sha{bits}"  # [USED] format-built hash name
    hmac_name = "sha{}".format(384)  # [USED] format-built hmac digest
    unused_name = f"sha{1}"  # [UNUSED] format-built name never used
    out["hash"] = hashlib.new(hash_name, DATA).hexdigest()  # [USED]
    out["hmac"] = hmac.new(KEY, DATA, hmac_name).hexdigest()  # [USED]
    return out


if __name__ == "__main__":
    for fn in (carrier_literal, carrier_variable, carrier_const, carrier_map,
               carrier_list, carrier_return, carrier_env, carrier_concat, carrier_format):
        print(fn.__name__, len(fn()))
    print(digest_with_default(DATA)[:16], mac_with_default(DATA, KEY)[:16])
