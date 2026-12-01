#!/usr/bin/env python3
# s01_hash_all_algorithms — artifact-store checksum manifest builder.
# Scenario: every digest the Python ecosystem can name, each really invoked, in three
# call styles: direct constructor, by-name string API (hashlib.new / Crypto.Hash.*.new)
# and through a variable that is resolved later. A few digest names are declared in
# tables but never reach a digest API (the scanner must report them as unused).
"""Checksum manifest service for the internal artifact registry."""
from __future__ import annotations

import hashlib  # [USED]
import io
import json
import sys
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List

from cryptography.hazmat.primitives import hashes  # [USED]
from Crypto.Hash import MD2, MD4, RIPEMD160, keccak, SHA512, cSHAKE128, TupleHash128  # [USED]
from Crypto.Hash import KangarooTwelve, TurboSHAKE128  # [USED]
from Crypto.Hash import SHA3_512 as _Sha3Legacy  # [UNUSED] alias imported, never called
import nacl.hash  # [USED]
import nacl.encoding
from blake3 import blake3  # [USED]
from pygost import gost34112012256, gost34112012512  # [USED]

SAMPLE = b"artifact-registry/v1.4.2/linux-amd64.tar.gz"


@dataclass
class Manifest:
    artifact: str
    digests: Dict[str, str] = field(default_factory=dict)

    def dump(self) -> str:
        return json.dumps({"artifact": self.artifact, "digests": self.digests}, indent=2)


# ---------------------------------------------------------------------------
# style 1: direct constructors
# ---------------------------------------------------------------------------
def direct_constructors(data: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    out["md5"] = hashlib.md5(data).hexdigest()  # [USED]
    out["sha1"] = hashlib.sha1(data).hexdigest()  # [USED]
    out["sha224"] = hashlib.sha224(data).hexdigest()  # [USED]
    out["sha256"] = hashlib.sha256(data).hexdigest()  # [USED]
    out["sha384"] = hashlib.sha384(data).hexdigest()  # [USED]
    out["sha512"] = hashlib.sha512(data).hexdigest()  # [USED]
    out["sha3-224"] = hashlib.sha3_224(data).hexdigest()  # [USED]
    out["sha3-256"] = hashlib.sha3_256(data).hexdigest()  # [USED]
    out["sha3-384"] = hashlib.sha3_384(data).hexdigest()  # [USED]
    out["sha3-512"] = hashlib.sha3_512(data).hexdigest()  # [USED]
    out["shake128"] = hashlib.shake_128(data).hexdigest(32)  # [USED]
    out["shake256"] = hashlib.shake_256(data).hexdigest(64)  # [USED]
    out["blake2b-512"] = hashlib.blake2b(data, digest_size=64).hexdigest()  # [USED]
    out["blake2b-256"] = hashlib.blake2b(data, digest_size=32, person=b"artifact").hexdigest()  # [USED]
    out["blake2s-256"] = hashlib.blake2s(data, digest_size=32).hexdigest()  # [USED]
    out["blake3"] = blake3(data).hexdigest()  # [USED]
    out["keccak-256"] = keccak.new(digest_bits=256, data=data).hexdigest()  # [USED]
    out["keccak-512"] = keccak.new(digest_bits=512, data=data).hexdigest()  # [USED]
    out["md2"] = MD2.new(data).hexdigest()  # [USED]
    out["md4"] = MD4.new(data).hexdigest()  # [USED]
    out["ripemd160"] = RIPEMD160.new(data).hexdigest()  # [USED]
    out["sha512/224"] = SHA512.new(data, truncate="224").hexdigest()  # [USED]
    out["cshake128"] = cSHAKE128.new(data=data, custom=b"manifest").read(32).hex()  # [USED]
    out["tuplehash128"] = TupleHash128.new(digest_bytes=32).update(b"artifact", data).hexdigest()  # [USED]
    out["k12"] = KangarooTwelve.new(data=data, custom=b"registry").read(32).hex()  # [USED]
    out["turboshake128"] = TurboSHAKE128.new(domain=0x1F, data=data).read(32).hex()  # [USED]
    out["streebog-256"] = gost34112012256.new(data).hexdigest()  # [USED]
    out["streebog-512"] = gost34112012512.new(data).hexdigest()  # [USED]
    out["nacl-sha512"] = nacl.hash.sha512(data, encoder=nacl.encoding.HexEncoder).decode()  # [USED]
    out["nacl-blake2b"] = nacl.hash.blake2b(data, digest_size=32, encoder=nacl.encoding.HexEncoder).decode()  # [USED]
    return out


# ---------------------------------------------------------------------------
# style 2: by-name string API (OpenSSL spellings through hashlib.new)
# ---------------------------------------------------------------------------
OPENSSL_DIGEST_NAMES: List[str] = [
    "md4",  # [USED]
    "md5-sha1",  # [USED]
    "ripemd160",  # [USED]
    "whirlpool",  # [USED]
    "sm3",  # [USED]
    "sha512_224",  # [USED]
    "sha512_256",  # [USED]
    "blake2b512",  # [USED]
    "blake2s256",  # [USED]
    "mdc2",  # [USED]
    "sha3_384",  # [USED]
    "shake_128",  # [USED]
]

# names we know about from other ecosystems but never feed into any API here
KNOWN_BUT_UNSUPPORTED: frozenset = frozenset({
    "tiger192,4",  # [UNUSED]
    "tiger2",  # [UNUSED]
    "haval256,5",  # [UNUSED]
    "snefru256",  # [UNUSED]
    "gost94",  # [UNUSED] GOST R 34.11-94 has no hashlib backend here
    "panama",  # [UNUSED]
    "radiogatun64",  # [UNUSED]
    "groestl-256",  # [UNUSED]
    "jh-256",  # [UNUSED]
    "lsh-256",  # [UNUSED]
    "lsh-512",  # [UNUSED]
    "kupyna-256",  # [UNUSED]
    "skein-1024",  # [UNUSED]
    "ascon-hash",  # [UNUSED]
    "sha0",  # [UNUSED]
    "parallelhash256",  # [UNUSED]
})


def by_name(data: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for digest_name in OPENSSL_DIGEST_NAMES:
        h = hashlib.new(digest_name)  # [USED]
        h.update(data)
        out[digest_name] = h.hexdigest(32) if digest_name.startswith("shake") else h.hexdigest()
    # pycryptodome by-name style: module looked up by string, then .new()
    for mod_name in ("SHA3_224", "SHA3_256", "SHAKE256", "BLAKE2s", "SHA224"):  # [USED]
        module = __import__("Crypto.Hash." + mod_name, fromlist=[mod_name])  # [USED]
        hobj = module.new(data=data)  # [USED]
        out[mod_name.lower()] = hobj.read(32).hex() if mod_name == "SHAKE256" else hobj.hexdigest()
    return out


# ---------------------------------------------------------------------------
# style 3: algorithm chosen through a variable, resolved later
# ---------------------------------------------------------------------------
PRIMARY_DIGEST = "sha256"  # [USED]
SECONDARY_DIGEST = "sha3-512"  # [USED] mapped through CRYPTOGRAPHY_TABLE
FALLBACK_DIGEST = "sha384"  # [USED] resolved via getattr on hashlib
RETIRED_DIGEST = "md5"  # [UNUSED] kept for documentation only, never selected

CRYPTOGRAPHY_TABLE: Dict[str, Callable[[], hashes.HashAlgorithm]] = {
    "sha3-512": hashes.SHA3_512,  # [USED]
    "sha3-224": hashes.SHA3_224,  # [USED]
    "sha512-256": hashes.SHA512_256,  # [USED]
    "sha512-224": hashes.SHA512_224,  # [USED]
    "sm3": hashes.SM3,  # [USED]
    "blake2b": lambda: hashes.BLAKE2b(64),  # [USED]
    "blake2s": lambda: hashes.BLAKE2s(32),  # [USED]
    "shake256": lambda: hashes.SHAKE256(64),  # [USED]
    "sha1": hashes.SHA1,  # [UNUSED] present in the table, never selected below
    "md5": hashes.MD5,  # [UNUSED]
}


def cryptography_digest(name: str, data: bytes) -> str:
    factory = CRYPTOGRAPHY_TABLE[name]
    h = hashes.Hash(factory())  # [USED]
    h.update(data)
    return h.finalize().hex()


def via_variable(data: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    algo = PRIMARY_DIGEST
    out[algo] = hashlib.new(algo, data).hexdigest()  # [USED]
    out[SECONDARY_DIGEST] = cryptography_digest(SECONDARY_DIGEST, data)
    for name in ("sha3-224", "sha512-256", "sha512-224", "sm3", "blake2b", "blake2s", "shake256"):  # [USED]
        out[name] = cryptography_digest(name, data)
    ctor = getattr(hashlib, FALLBACK_DIGEST)  # [USED]
    out[FALLBACK_DIGEST] = ctor(data).hexdigest()
    return out


def stream_file_digest(path: str, digest_name: str = "sha512") -> str:  # [USED]
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, digest_name).hexdigest()  # [USED]


def build_manifest(artifact: str, data: bytes) -> Manifest:
    manifest = Manifest(artifact)
    manifest.digests.update(direct_constructors(data))
    manifest.digests.update(by_name(data))
    manifest.digests.update(via_variable(data))
    return manifest


if __name__ == "__main__":
    payload = sys.stdin.buffer.read() if not sys.stdin.isatty() else SAMPLE
    print(build_manifest("linux-amd64.tar.gz", payload).dump())
