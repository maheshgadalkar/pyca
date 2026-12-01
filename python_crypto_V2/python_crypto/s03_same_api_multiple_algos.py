#!/usr/bin/env python3
# s03_same_api_multiple_algos — content-addressing service with ONE generic digest call
# site (compute_digest -> hashlib.new) that is reached with many algorithms: from a loop,
# from sequential literal calls, through a parameter passed from several call sites and
# through a callback table. The second half does the reverse: one algorithm reached through
# many different libraries / APIs.
"""Content addressing helpers for the blob store."""
from __future__ import annotations

import hashlib  # [USED]
import subprocess
from typing import Callable, Dict, Iterable, List

from cryptography.hazmat.primitives import hashes  # [USED]
from Crypto.Hash import SHA256 as PyCryptoSHA256  # [USED]
import nacl.hash  # [USED]
import nacl.encoding
from M2Crypto import EVP  # [USED]

# ---------------------------------------------------------------------------
# the single generic call site
# ---------------------------------------------------------------------------
def compute_digest(algorithm: str, payload: bytes) -> str:
    """Every digest in this module funnels through this one hashlib.new call."""
    h = hashlib.new(algorithm)  # [USED] generic sink, algorithm comes from callers
    h.update(payload)
    return h.hexdigest()


# 1. loop over a static list
LOOP_ALGORITHMS: List[str] = [
    "md5",  # [USED]
    "sha1",  # [USED]
    "sha224",  # [USED]
    "sha256",  # [USED]
    "sha384",  # [USED]
    "sha512",  # [USED]
    "sha3_256",  # [USED]
    "sha3_512",  # [USED]
    "blake2b",  # [USED]
    "blake2s",  # [USED]
    "sm3",  # [USED]
    "ripemd160",  # [USED]
]


def digest_all(payload: bytes) -> Dict[str, str]:
    return {name: compute_digest(name, payload) for name in LOOP_ALGORITHMS}


# 1b. loop over whatever the runtime offers (dynamic, cannot be enumerated statically)
def digest_everything_available(payload: bytes) -> Dict[str, str]:
    results = {}
    for name in sorted(hashlib.algorithms_available):  # [USED]
        try:
            results[name] = compute_digest(name, payload)
        except (ValueError, TypeError):
            results[name] = "shake-needs-length"
    return results


# 2. sequential literal calls
def digest_sequential(payload: bytes) -> List[str]:
    out = []
    out.append(compute_digest("sha512_256", payload))  # [USED]
    out.append(compute_digest("sha3_384", payload))  # [USED]
    out.append(compute_digest("whirlpool", payload))  # [USED]
    out.append(compute_digest("md4", payload))  # [USED]
    out.append(compute_digest("blake2b", payload))  # [USED]
    return out


# 3. parameter passed from several different call sites
def webhook_fingerprint(body: bytes) -> str:
    return compute_digest("sha256", body)  # [USED]


def cache_key(url: str) -> str:
    return compute_digest("sha1", url.encode())  # [USED]


def s3_etag(chunk: bytes) -> str:
    return compute_digest("md5", chunk)  # [USED]


def firmware_hash(image: bytes, strong: bool = True) -> str:
    chosen = "sha3_512" if strong else "sha256"  # [USED]
    return compute_digest(chosen, image)


# 4. callback table — the algorithm is bound inside the callable
DIGEST_CALLBACKS: Dict[str, Callable[[bytes], str]] = {
    "content": lambda d: compute_digest("sha256", d),  # [USED]
    "legacy": lambda d: compute_digest("md5", d),  # [USED]
    "wide": lambda d: compute_digest("sha512", d),  # [USED]
    "sm": lambda d: compute_digest("sm3", d),  # [USED]
}


def run_callbacks(payload: bytes) -> Dict[str, str]:
    return {label: cb(payload) for label, cb in DIGEST_CALLBACKS.items()}


# 5. a second generic sink in another library: cryptography's hashes.Hash
def cryptography_digest(algorithm: hashes.HashAlgorithm, payload: bytes) -> bytes:
    h = hashes.Hash(algorithm)  # [USED] generic sink
    h.update(payload)
    return h.finalize()


def cryptography_matrix(payload: bytes) -> Dict[str, bytes]:
    algos: Iterable[hashes.HashAlgorithm] = (
        hashes.SHA1(),  # [USED]
        hashes.SHA256(),  # [USED]
        hashes.SHA384(),  # [USED]
        hashes.SHA512(),  # [USED]
        hashes.SHA3_256(),  # [USED]
        hashes.BLAKE2b(64),  # [USED]
        hashes.SM3(),  # [USED]
        hashes.MD5(),  # [USED]
    )
    return {a.name: cryptography_digest(a, payload) for a in algos}


# ---------------------------------------------------------------------------
# the reverse: ONE algorithm (SHA-256) through many APIs
# ---------------------------------------------------------------------------
def sha256_everywhere(payload: bytes) -> Dict[str, str]:
    results: Dict[str, str] = {}
    results["hashlib.ctor"] = hashlib.sha256(payload).hexdigest()  # [USED]
    results["hashlib.new"] = hashlib.new("sha256", payload).hexdigest()  # [USED]
    results["hashlib.generic"] = compute_digest("sha256", payload)  # [USED]
    results["cryptography"] = cryptography_digest(hashes.SHA256(), payload).hex()  # [USED]
    results["pycryptodome"] = PyCryptoSHA256.new(payload).hexdigest()  # [USED]
    results["pynacl"] = nacl.hash.sha256(payload, encoder=nacl.encoding.HexEncoder).decode()  # [USED]
    md = EVP.MessageDigest("sha256")  # [USED]
    md.update(payload)
    results["m2crypto"] = md.final().hex()
    proc = subprocess.run(["openssl", "dgst", "-sha256", "-r"], input=payload, capture_output=True, check=False)  # [USED]
    results["openssl-cli"] = proc.stdout.split()[0].decode() if proc.returncode == 0 else ""
    results["sha256-oid"] = "2.16.840.1.101.3.4.2.1"  # [UNUSED] OID string only labels the result row
    return results


if __name__ == "__main__":
    blob = b"blob-store sample object"
    print(digest_all(blob))
    print(len(digest_everything_available(blob)))
    print(digest_sequential(blob))
    print(webhook_fingerprint(blob), cache_key("https://example.test"), s3_etag(blob), firmware_hash(blob))
    print(run_callbacks(blob))
    print({k: v.hex() for k, v in cryptography_matrix(blob).items()})
    print(sha256_everywhere(blob))
