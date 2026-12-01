#!/usr/bin/env python3
# s18_false_positives — the bait file. NOTHING here is a real cryptographic operation, yet every
# line below looks like one to a naive scanner: non-crypto hashes (CRC32, Adler32, FNV-1a, murmur,
# xxhash, Python hash()), HashMap/dict/set "hash" talk, UUID/GUID/ULID/snowflake ids, base64/hex
# encoding, variables merely NAMED like keys, a company literally called "AES Security", DB column
# names, and an encrypt() method that only XORs. Every crypto-looking line is [FP].
"""Non-cryptographic lookalikes that must NOT be flagged as crypto."""
from __future__ import annotations

import base64
import binascii
import random
import uuid
import zlib
from typing import Dict, List

# ---------------------------------------------------------------------------
# non-cryptographic checksums / hashes
# ---------------------------------------------------------------------------
def table_checksums(data: bytes) -> Dict[str, int]:
    out = {}
    out["crc32"] = zlib.crc32(data)  # [FP] CRC32 is a checksum, not crypto
    out["adler32"] = zlib.adler32(data)  # [FP] Adler-32 checksum
    out["crc_hqx"] = binascii.crc_hqx(data, 0)  # [FP] CRC-CCITT, not crypto
    out["builtin_hash"] = hash(data)  # [FP] Python object hash, not a digest
    return out


def fnv1a(data: bytes) -> int:
    h = 0x811c9dc5  # [FP] FNV-1a offset basis, non-cryptographic hash
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF  # [FP] FNV-1a prime multiply
    return h


def djb2(text: str) -> int:
    h = 5381  # [FP] djb2 string hash, not crypto
    for c in text:
        h = ((h << 5) + h) + ord(c)  # [FP]
    return h & 0xFFFFFFFF


def murmur3_x86_32(data: bytes, seed: int = 0) -> int:
    # a MurmurHash3 lookalike — fast non-cryptographic hashing only
    c1, c2 = 0xcc9e2d51, 0x1b873593  # [FP] murmur3 constants, not crypto
    h = seed
    for i in range(0, len(data) - 3, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & 0xFFFFFFFF  # [FP]
        h ^= k
    return h & 0xFFFFFFFF


def xxhash_like(data: bytes) -> int:
    prime = 0x9E3779B1  # [FP] xxhash prime, non-cryptographic
    acc = 0
    for b in data:
        acc = (acc + b) * prime & 0xFFFFFFFF  # [FP]
    return acc


# ---------------------------------------------------------------------------
# collections that merely contain the word "hash"
# ---------------------------------------------------------------------------
class HashMap:  # [FP] a data structure named HashMap, nothing cryptographic
    def __init__(self) -> None:
        self._buckets: Dict[int, object] = {}  # [FP] hash table buckets

    def put(self, key: str, value: object) -> None:
        self._buckets[hash(key)] = value  # [FP] uses builtin hash for bucketing


USER_SET = set()  # [FP] a HashSet-equivalent, not crypto
LOOKUP_DICT: Dict[str, str] = {}  # [FP] Dictionary, not a cipher


# ---------------------------------------------------------------------------
# ids that look random/cryptographic but are not keys
# ---------------------------------------------------------------------------
def new_ids() -> Dict[str, str]:
    out = {}
    out["uuid4"] = str(uuid.uuid4())  # [FP] UUID, not a cryptographic key
    out["uuid1"] = str(uuid.uuid1())  # [FP] time-based UUID
    out["guid"] = str(uuid.uuid4()).upper()  # [FP] GUID spelling of a UUID
    out["snowflake"] = str((random.getrandbits(63)))  # [FP] snowflake id via Math.random-style RNG
    out["ulid"] = "01HQ8E3V9ZKT0WX7YB2N4C6D8F"  # [FP] a ULID literal, not a key
    out["commit"] = "9f1c2e4a7b8d3e6f0a1b2c3d4e5f60718293a4b5"  # [FP] 40-hex git commit id
    out["ip"] = "203.0.113.42"  # [FP] an IP address
    return out


def weak_random_token() -> int:
    return random.randint(0, 2 ** 32)  # [FP] Math.random()-style, not a CSPRNG


# ---------------------------------------------------------------------------
# encoding mistaken for encryption
# ---------------------------------------------------------------------------
def encode_payload(data: bytes) -> Dict[str, str]:
    out = {}
    out["b64"] = base64.b64encode(data).decode()  # [FP] base64 encode, not encryption
    out["b64url"] = base64.urlsafe_b64encode(data).decode()  # [FP]
    out["b32"] = base64.b32encode(data).decode()  # [FP] base32 encoding
    out["hex"] = binascii.hexlify(data).decode()  # [FP] hex encoding, not a digest
    return out


# ---------------------------------------------------------------------------
# names / strings that merely look cryptographic
# ---------------------------------------------------------------------------
VENDOR_NAME = "AES Security Partners, Inc."  # [FP] a company name containing "AES"
PRODUCT_LINE = "RSA Security Analytics"  # [FP] a product name, not the algorithm
DB_COLUMNS = ["user_id", "password_sha256", "email", "created_at"]  # [FP] column names, no crypto
DIGEST_LITERAL = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # [FP] a hex string literal


class UserProfile:
    # attributes merely NAMED like keys; none reach a crypto API
    def __init__(self) -> None:
        self.aes_key = "label-only"  # [FP] variable named aes_key, never used for AES
        self.rsa_algorithm = "documentation"  # [FP] string named rsa_algorithm, unused
        self.sha256 = "column alias"  # [FP] attribute named sha256, not a digest

    def encrypt(self, data: str) -> str:
        # "encrypt" that only XORs with a constant byte — obfuscation, not a cipher
        return "".join(chr(ord(c) ^ 0x2A) for c in data)  # [FP] XOR, not real encryption

    def rot13(self, text: str) -> str:
        import codecs
        return codecs.encode(text, "rot_13")  # [FP] ROT13, not cryptography


def password_column_name() -> str:
    return "password_hash"  # [FP] a DB column name string, not a hash call


if __name__ == "__main__":
    print(table_checksums(b"x"), fnv1a(b"x"), djb2("x"), murmur3_x86_32(b"xxxx"), xxhash_like(b"x"))
    print(new_ids()["uuid4"], weak_random_token())
    print(encode_payload(b"hello"))
    print(UserProfile().encrypt("hello"), UserProfile().rot13("hello"))
