#!/usr/bin/env python3
# s09_post_quantum — PQC migration lab. KEMs and signatures through liboqs-python (oqs), pqcrypto,
# and hybrid names kept in TLS / SSH negotiation tables. Names reach an API when they are passed to
# oqs.KeyEncapsulation / oqs.Signature or a pqcrypto module: those are USED. Broken schemes
# (SIKE, Rainbow) stay in disabled code: DEAD / COMMENT. Reserved names are UNUSED.
"""Post-quantum key encapsulation and signature helpers."""
from __future__ import annotations

import hashlib
from typing import Dict, List, Tuple

import oqs  # [USED]
from pqcrypto.kem import ml_kem_768 as pq_ml_kem_768  # [USED]
from pqcrypto.sign import ml_dsa_65 as pq_ml_dsa_65  # [USED]
from pqcrypto.sign import sphincs_sha2_128s_simple  # [USED]

# --- ML-KEM (FIPS 203) ------------------------------------------------------------------------
KEM_DEFAULT = "ML-KEM-768"  # [USED] passed to oqs.KeyEncapsulation below
KEM_STRONG = "ML-KEM-1024"  # [USED] used by establish_strong_channel
KEM_SMALL = "ML-KEM-512"  # [UNUSED] reserved for constrained devices
KEM_LEGACY_NAME = "Kyber768"  # [UNUSED] pre-standard name kept for log parsing

# --- ML-DSA / SLH-DSA / Falcon (signatures) ---------------------------------------------------
SIG_DEFAULT = "ML-DSA-65"  # [USED] passed to oqs.Signature below
SIG_HIGH = "ML-DSA-87"  # [UNUSED] reserved for the 2027 root CA
SIG_HASH_BASED = "SLH-DSA-SHA2-128s"  # [USED] firmware manifest signatures
SIG_COMPACT = "Falcon-512"  # [UNUSED] evaluated, not adopted
SIG_COMPACT_BIG = "Falcon-1024"  # [UNUSED] evaluated, not adopted

# --- other KEM families being benchmarked (table only: nothing selects them at run time) -------
BENCH_KEMS: List[str] = [
    "HQC-128",  # [UNUSED] benchmark table entry
    "HQC-192",  # [UNUSED] benchmark table entry
    "BIKE-L1",  # [UNUSED] benchmark table entry
    "Classic-McEliece-348864",  # [UNUSED] benchmark table entry
    "FrodoKEM-640-AES",  # [UNUSED] benchmark table entry
    "sntrup761",  # [UNUSED] benchmark table entry
]

# --- hybrid groups negotiated by the TLS / SSH front ends ------------------------------------
HYBRID_TLS_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")  # [USED] offered in the TLS config below
HYBRID_SSH_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512")  # [USED] written to the sshd config below
HYBRID_SIG = "mldsa44_ed25519"  # [UNUSED] composite signature, not enabled


def establish_channel(peer_public_key: bytes = b"") -> Tuple[bytes, bytes]:
    """Client side: encapsulate to the peer's ML-KEM-768 public key."""
    with oqs.KeyEncapsulation(KEM_DEFAULT) as client:  # [USED] ML-KEM-768
        if peer_public_key:
            ciphertext, shared = client.encap_secret(peer_public_key)
            return ciphertext, shared
        public = client.generate_keypair()
        return public, client.export_secret_key()


def establish_strong_channel(peer_public_key: bytes) -> bytes:
    with oqs.KeyEncapsulation(KEM_STRONG) as kem:  # [USED] ML-KEM-1024
        _, shared = kem.encap_secret(peer_public_key)
        return shared


def decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    with oqs.KeyEncapsulation(KEM_DEFAULT, secret_key) as server:  # [USED] ML-KEM-768
        return server.decap_secret(ciphertext)


def sign_release(message: bytes) -> Tuple[bytes, bytes]:
    with oqs.Signature(SIG_DEFAULT) as signer:  # [USED] ML-DSA-65
        public = signer.generate_keypair()
        return public, signer.sign(message)


def verify_release(message: bytes, signature: bytes, public_key: bytes) -> bool:
    with oqs.Signature(SIG_DEFAULT) as verifier:  # [USED] ML-DSA-65
        return verifier.verify(message, signature, public_key)


def sign_manifest(manifest: bytes) -> Tuple[bytes, bytes]:
    with oqs.Signature(SIG_HASH_BASED) as signer:  # [USED] SLH-DSA-SHA2-128s
        public = signer.generate_keypair()
        return public, signer.sign(manifest)


def pqcrypto_roundtrip() -> bool:
    """Same primitives through the pqcrypto package API."""
    public, secret = pq_ml_kem_768.generate_keypair()  # [USED] ML-KEM-768
    ciphertext, shared_a = pq_ml_kem_768.encrypt(public)  # [USED] ML-KEM-768
    shared_b = pq_ml_kem_768.decrypt(secret, ciphertext)  # [USED] ML-KEM-768
    sig_pub, sig_secret = pq_ml_dsa_65.generate_keypair()  # [USED] ML-DSA-65
    signature = pq_ml_dsa_65.sign(sig_secret, b"hello")  # [USED] ML-DSA-65
    pq_ml_dsa_65.verify(sig_pub, b"hello", signature)  # [USED] ML-DSA-65
    s_pub, s_sec = sphincs_sha2_128s_simple.generate_keypair()  # [USED] SPHINCS+ / SLH-DSA-SHA2-128s
    return shared_a == shared_b


def available_kems() -> List[str]:
    return list(oqs.get_enabled_kem_mechanisms())  # [USED] enumerates the library's KEMs


def is_pq_enabled(name: str) -> bool:
    return name in oqs.get_enabled_sig_mechanisms()  # [USED] enumerates the library's signatures


def derive_session_key(shared_secret: bytes, context: bytes) -> bytes:
    # the KEM output is never used directly: it is run through a hash first
    return hashlib.sha3_256(shared_secret + context).digest()  # [USED] SHA3-256


def tls_group_list() -> str:
    return ":".join(HYBRID_TLS_GROUPS)  # [USED] value handed to ssl_context.set_ecdh_curve in the TLS front end


def sshd_kex_line() -> str:
    return "KexAlgorithms " + ",".join(HYBRID_SSH_KEX)  # [USED] written into sshd_config


# ----------------------------------------------------------------------------------------
# Disabled: schemes broken in 2022 (kept for the post-mortem). The function is never called.
# ----------------------------------------------------------------------------------------
def _broken_schemes_demo() -> None:  # never called anywhere
    if False:  # constant-false guard
        with oqs.KeyEncapsulation("SIKE-p434") as sike:  # [DEAD] broken scheme, unreachable
            sike.generate_keypair()
        with oqs.Signature("Rainbow-I-Classic") as rainbow:  # [DEAD] broken scheme, unreachable
            rainbow.generate_keypair()


# Notes from the migration review (comment only):
#   Kyber768 was renamed ML-KEM-768 by NIST.                          [COMMENT] mentions Kyber768 / ML-KEM-768
#   Dilithium3 became ML-DSA-65; SPHINCS+ became SLH-DSA.             [COMMENT] mentions Dilithium3 / ML-DSA-65
#   Classic McEliece and HQC are on the long-term watch list.         [COMMENT] mentions McEliece / HQC
#   XMSS and LMS are stateful hash-based signatures for firmware.     [COMMENT] mentions XMSS / LMS


if __name__ == "__main__":
    pub, ct = establish_channel()
    print(len(pub), len(ct), available_kems()[:3])
