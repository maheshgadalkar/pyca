#!/usr/bin/env python3
# s02_hash_variable_driven — audit-trail integrity hasher where the digest name arrives
# through every indirection a real code base uses: single variable, list loop, dict lookup,
# tuple, enum, class constant, default argument, ternary, match/case, if/elif chain, string
# concatenation, format strings, upper/lower/replace, bit-size integers, nested function
# return values and closures. About half of the declared names are never selected.
"""Audit-trail hashing helpers for the compliance service."""
from __future__ import annotations

import enum
import hashlib  # [USED]
import os
from typing import Callable, Dict, List, Tuple

# ---------------------------------------------------------------- 1. single variable
DIGEST = "sha256"  # [USED]


def hash_single(data: bytes) -> str:
    return hashlib.new(DIGEST, data).hexdigest()  # [USED]


# ---------------------------------------------------------------- 2. list loop (sliced)
ROTATION_DIGESTS: List[str] = [
    "sha512",  # [USED]
    "sha3_256",  # [USED]
    "blake2s",  # [UNUSED] beyond the [:2] slice, never reached
    "sha224",  # [UNUSED]
]


def hash_rotation(data: bytes) -> List[str]:
    return [hashlib.new(name, data).hexdigest() for name in ROTATION_DIGESTS[:2]]  # [USED]


# ---------------------------------------------------------------- 3. dict lookup
PROFILE_TABLE: Dict[str, str] = {
    "fips": "sha384",  # [USED]
    "fast": "blake2b",  # [USED] default profile
    "legacy": "sha1",  # [UNUSED] no caller ever asks for this profile
    "paranoid": "sha3_512",  # [UNUSED]
}


def hash_for_profile(profile: str, data: bytes) -> str:
    name = PROFILE_TABLE.get(profile, PROFILE_TABLE["fast"])
    return hashlib.new(name, data).hexdigest()  # [USED]


# ---------------------------------------------------------------- 4. tuple
CHECKSUM_PAIR: Tuple[str, str] = (
    "md5",  # [USED] S3-style ETag side channel, element [0]
    "whirlpool",  # [UNUSED] element [1] is never unpacked
)


def etag(data: bytes) -> str:
    etag_alg = CHECKSUM_PAIR[0]
    return hashlib.new(etag_alg, data).hexdigest()  # [USED]


# ---------------------------------------------------------------- 5. enum
class Digest(enum.Enum):
    SHA256 = "sha256"  # [USED]
    SHA3_256 = "sha3_256"  # [USED]
    SHA512 = "sha512"  # [UNUSED] member exists, nobody references it
    MD5 = "md5"  # [UNUSED]

    def hasher(self) -> "hashlib._Hash":
        return hashlib.new(self.value)  # [USED]


def hash_enum(data: bytes) -> Tuple[str, str]:
    primary = Digest.SHA256.hasher()
    primary.update(data)
    secondary = Digest.SHA3_256.hasher()
    secondary.update(data)
    return primary.hexdigest(), secondary.hexdigest()


# ---------------------------------------------------------------- 6. class constant
class AuditRecord:
    HASH_ALG = "sha512_256"  # [USED]
    LEGACY_ALG = "ripemd160"  # [UNUSED] documented for migration, never used

    def __init__(self, body: bytes) -> None:
        self.body = body

    def seal(self) -> str:
        return hashlib.new(self.HASH_ALG, self.body).hexdigest()  # [USED]


# ---------------------------------------------------------------- 7. default argument
def fingerprint(data: bytes, algorithm: str = "blake2b") -> str:  # [USED]
    return hashlib.new(algorithm, data).hexdigest()  # [USED]


def fingerprint_v0(data: bytes, algorithm: str = "md4") -> str:  # [DEAD] function is never called
    return hashlib.new(algorithm, data).hexdigest()  # [DEAD]


# ---------------------------------------------------------------- 8. ternary
FIPS_MODE = os.environ.get("AUDIT_FIPS", "0") == "1"


def hash_ternary(data: bytes) -> str:
    name = "sha384" if FIPS_MODE else "sha3_384"  # [USED] both arms reachable at runtime
    return hashlib.new(name, data).hexdigest()  # [USED]


# ---------------------------------------------------------------- 9. match / case
def digest_for_tier(tier: str, data: bytes) -> str:
    match tier:
        case "gold":
            name = "sha3_512"  # [USED]
        case "silver":
            name = "sha512"  # [USED]
        case "bronze" | "free":
            name = "sha256"  # [USED]
        case _:
            raise ValueError(f"unknown tier {tier!r}")
    return hashlib.new(name, data).hexdigest()  # [USED]


# ---------------------------------------------------------------- 10. if / elif chain
def digest_for_region(region: str, data: bytes) -> str:
    if region == "cn":
        hash_alg = "sm3"  # [USED]
    elif region == "ru":
        hash_alg = "md_gost12_256"  # [USED] OpenSSL gost engine spelling
    elif region.startswith("eu"):
        hash_alg = "sha3_256"  # [USED]
    else:
        hash_alg = "sha256"  # [USED]
    return hashlib.new(hash_alg, data).hexdigest()  # [USED]


# ---------------------------------------------------------------- 11. string concatenation
def hash_concat(data: bytes) -> str:
    family = "sha"
    name = family + "256"  # [USED]
    prefix = "sha3_"
    wide = prefix + "384"  # [USED]
    return hashlib.new(name, data).hexdigest() + hashlib.new(wide, data).hexdigest()  # [USED]


# ---------------------------------------------------------------- 12. format strings
def hash_format(data: bytes, bits: int = 512) -> str:
    percent = "sha%d" % bits  # [USED]
    fstring = f"sha3_{bits // 2}"  # [USED]
    dotted = "blake2{}".format("b")  # [USED]
    return "/".join(hashlib.new(n, data).hexdigest() for n in (percent, fstring, dotted))  # [USED]


# ---------------------------------------------------------------- 13. upper / lower / replace
def hash_normalised(data: bytes) -> str:
    from_header = "SHA-512".lower().replace("-", "")  # [USED]
    from_jose = "Sha3-256".lower().replace("-", "_")  # [USED]
    display_only = "sha256".upper()  # [UNUSED] only shown in the UI, never hashed with
    _ = display_only
    return hashlib.new(from_header, data).hexdigest() + hashlib.new(from_jose, data).hexdigest()  # [USED]


# ---------------------------------------------------------------- 14. bit size -> name
BIT_TABLE: Dict[int, str] = {
    224: "sha224",  # [UNUSED] 224 is never requested
    256: "sha256",  # [USED]
    384: "sha384",  # [USED]
    512: "sha512",  # [UNUSED]
}


def hash_by_bits(data: bytes, bits: int) -> str:
    computed = "sha" + str(bits)  # [USED]
    tabled = BIT_TABLE[bits]
    assert computed == tabled
    return hashlib.new(tabled, data).hexdigest()  # [USED]


# ---------------------------------------------------------------- 15. nested function return value
def _resolve_digest() -> str:
    def _inner() -> str:
        return "sha3_224"  # [USED]
    return _inner()


def hash_nested(data: bytes) -> str:
    return hashlib.new(_resolve_digest(), data).hexdigest()  # [USED]


# ---------------------------------------------------------------- 16. closures and lambdas
def make_hasher(name: str) -> Callable[[bytes], str]:
    def _hash(data: bytes) -> str:
        return hashlib.new(name, data).hexdigest()  # [USED]
    return _hash


blake_hasher = make_hasher("blake2s")  # [USED]
sha1_hasher = make_hasher("sha1")  # [UNUSED] closure built but never invoked
quick = lambda d: hashlib.sha256(d).hexdigest()  # [USED]

# declared-but-never-selected shadow table (migration notes)
DEPRECATED_NAMES = {
    "md2": "broken",  # [UNUSED]
    "md5": "collisions",  # [UNUSED]
    "sha1": "shattered",  # [UNUSED]
    "ripemd128": "short",  # [UNUSED]
    "tiger": "obsolete",  # [UNUSED]
    "snefru": "obsolete",  # [UNUSED]
}


def run(data: bytes = b"audit-event-0001") -> Dict[str, object]:
    return {
        "single": hash_single(data),
        "rotation": hash_rotation(data),
        "fips": hash_for_profile("fips", data),
        "default": hash_for_profile("unknown", data),
        "etag": etag(data),
        "enum": hash_enum(data),
        "record": AuditRecord(data).seal(),
        "fingerprint": fingerprint(data),
        "ternary": hash_ternary(data),
        "gold": digest_for_tier("gold", data),
        "silver": digest_for_tier("silver", data),
        "bronze": digest_for_tier("bronze", data),
        "cn": digest_for_region("cn", data),
        "ru": digest_for_region("ru", data),
        "eu": digest_for_region("eu-west", data),
        "us": digest_for_region("us", data),
        "concat": hash_concat(data),
        "format": hash_format(data),
        "normalised": hash_normalised(data),
        "bits256": hash_by_bits(data, 256),
        "bits384": hash_by_bits(data, 384),
        "nested": hash_nested(data),
        "closure": blake_hasher(data),
        "lambda": quick(data),
        "deprecated": sorted(DEPRECATED_NAMES),
    }


if __name__ == "__main__":
    for key, value in run().items():
        print(f"{key:12s} {value}")
