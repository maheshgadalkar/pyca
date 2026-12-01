#!/usr/bin/env python3
# s13_config_driven — algorithms are never written inline; they are READ from .env, JSON,
# YAML and ING config and from environment variables, then fed to a real crypto API. The
# value that reaches the API is [USED] (both the config/read line and the call site). Keys
# that are parsed into a dict but never selected are [UNUSED]; a non-crypto key such as a
# crc32 checksum is [FP]. The referenced config files live in ./config and ./.env.
"""Config-driven crypto selection for the ingest service."""
from __future__ import annotations

import configparser
import hashlib  # [USED]
import hmac  # [USED]
import json
import os
from pathlib import Path
from typing import Any, Dict

import yaml
from cryptography.hazmat.primitives import hashes  # [USED]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # [USED]
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt  # [USED]
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # [USED]
from argon2 import PasswordHasher  # [USED]

CONFIG_DIR = Path(__file__).resolve().parent / "config"


# ---------------------------------------------------------------------------
# loaders — each returns a plain dict; comments in the source files carry markers
# ---------------------------------------------------------------------------
def load_env(path: Path) -> Dict[str, str]:
    env: Dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def load_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text())


def load_yaml(path: Path) -> Dict[str, Any]:
    return yaml.safe_load(path.read_text())


def load_ini(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(inline_comment_prefixes=("#", ";"))
    cp.read(path)
    return cp


# ---------------------------------------------------------------------------
# hashing — algorithm name comes from env, overridden by YAML, overridden by INI
# ---------------------------------------------------------------------------
def resolve_hash_algo() -> str:
    env = load_env(Path(__file__).resolve().parent / ".env")
    doc = load_yaml(CONFIG_DIR / "crypto.yaml")
    ini = load_ini(CONFIG_DIR / "crypto.ini")
    # override chain: env -> yaml -> ini, last non-empty wins
    algo = env.get("CRYPTO_HASH_ALGO", "")  # [USED] env hash name
    algo = doc["hash"]["primary"] or algo  # [USED] yaml hash name
    algo = ini.get("hash", "primary", fallback=algo)  # [USED] ini hash name
    return algo


def digest_payload(payload: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    algo = resolve_hash_algo()
    out["primary"] = hashlib.new(algo, payload).hexdigest()  # [USED] call site
    doc = load_yaml(CONFIG_DIR / "crypto.yaml")
    integrity = doc["hash"]["integrity"]  # [USED] yaml integrity hash
    out["integrity"] = hashlib.new(integrity, payload).hexdigest()  # [USED] call site
    ini = load_ini(CONFIG_DIR / "crypto.ini")
    ini_integrity = ini.get("hash", "integrity", fallback="sha256")  # [USED] ini integrity hash
    out["ini-integrity"] = hashlib.new(ini_integrity, payload).hexdigest()  # [USED]
    # 'legacy' / 'retired' keys are read into the dicts above but never selected here
    _parsed_but_unused = doc["hash"].get("legacy")  # [UNUSED] md5 value never fed to an API
    return out


# ---------------------------------------------------------------------------
# HMAC — digest name taken from env and from the INI [mac] section
# ---------------------------------------------------------------------------
def sign_webhook(body: bytes, key: bytes) -> str:
    env = load_env(Path(__file__).resolve().parent / ".env")
    digest_name = env.get("CRYPTO_HMAC_DIGEST", "sha256")  # [USED] env hmac digest
    mac = hmac.new(key, body, digest_name).hexdigest()  # [USED] call site
    ini = load_ini(CONFIG_DIR / "crypto.ini")
    mac_spec = ini.get("mac", "algorithm", fallback="hmac-sha256")  # [USED] ini mac spec
    mac_digest = mac_spec.split("-", 1)[1]
    ini_mac = hmac.new(key, body, mac_digest).hexdigest()  # [USED] call site from ini value
    return mac + ":" + ini_mac


# ---------------------------------------------------------------------------
# KDF — algorithm selected from env / yaml, dispatched to the matching primitive
# ---------------------------------------------------------------------------
def derive_key(password: bytes, salt: bytes) -> bytes:
    env = load_env(Path(__file__).resolve().parent / ".env")
    kdf_name = env.get("CRYPTO_KDF_ALGO", "")  # [USED] env kdf name
    doc = load_yaml(CONFIG_DIR / "crypto.yaml")
    if not kdf_name:
        kdf_name = doc["kdf"]["algorithm"]  # [USED] yaml kdf name
    if kdf_name == "argon2id":
        return PasswordHasher().hash(password).encode()  # [USED]
    if kdf_name == "scrypt":
        return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(password)  # [USED]
    prf = doc["kdf"].get("prf", "sha256")  # [USED] pbkdf2 prf from yaml
    iters = int(load_json(CONFIG_DIR / "crypto.json")["kdf"]["iterations"])
    return PBKDF2HMAC(algorithm=_hash_obj(prf), length=32, salt=salt, iterations=iters).derive(password)  # [USED]


def _hash_obj(name: str) -> hashes.HashAlgorithm:
    table = {
        "sha256": hashes.SHA256,  # [USED]
        "sha512": hashes.SHA512,  # [USED]
        "sha384": hashes.SHA384,  # [UNUSED] mapped but no config value selects it
    }
    return table[name]()


# ---------------------------------------------------------------------------
# AEAD — cipher chosen from env and yaml transformation strings
# ---------------------------------------------------------------------------
def encrypt_field(plaintext: bytes, key: bytes) -> bytes:
    env = load_env(Path(__file__).resolve().parent / ".env")
    cipher_name = env.get("CRYPTO_CIPHER", "")  # [USED] env cipher name
    doc = load_yaml(CONFIG_DIR / "crypto.yaml")
    if not cipher_name:
        cipher_name = doc["cipher"]["transformation"]  # [USED] yaml cipher name
    nonce = os.urandom(12)
    if cipher_name in ("AES-256-GCM", "AES/GCM/NoPadding"):
        return nonce + AESGCM(key).encrypt(nonce, plaintext, None)  # [USED]
    if cipher_name in ("ChaCha20Poly1305", "ChaCha20-Poly1305"):
        return nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)  # [USED]
    raise ValueError(cipher_name)


# ---------------------------------------------------------------------------
# non-crypto config values that bait the scanner
# ---------------------------------------------------------------------------
def integrity_checksum(payload: bytes) -> int:
    import zlib
    ini = load_ini(CONFIG_DIR / "crypto.ini")
    kind = ini.get("misc", "checksum", fallback="crc32")  # [FP] crc32 is not a crypto algo
    return zlib.crc32(payload)  # [FP] CRC32 checksum, not cryptographic


def env_checksum() -> str:
    env = load_env(Path(__file__).resolve().parent / ".env")
    return env.get("APP_CHECKSUM", "crc32c")  # [FP] CRC32C name, never used for crypto


if __name__ == "__main__":
    body = b"ingest-record-0001"
    print(digest_payload(body))
    print(sign_webhook(body, b"k" * 32))
    print(derive_key(b"pw", os.urandom(16)).hex()[:16])
    print(encrypt_field(body, os.urandom(32)).hex()[:16])
    print(integrity_checksum(body), env_checksum())
