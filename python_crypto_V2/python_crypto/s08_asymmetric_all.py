#!/usr/bin/env python3
# s08_asymmetric_all — licence-signing and key-exchange toolkit: RSA at every size with
# PKCS#1 v1.5 / OAEP / PSS and RSA-KEM, DSA, ECDSA on every curve the stack knows, JCA-style
# "SHAxxxwithYYY" signature strings resolved by a parser, EdDSA variants, ECDH/X25519/X448,
# finite-field DH groups, ElGamal, Paillier, Schnorr/BIP340, ECIES, SM2, GOST R 34.10-2012
# and BLS12-381. Some curve and signature names are listed but never selected.
"""Asymmetric primitives for the licensing service."""
from __future__ import annotations

import os
import subprocess
from typing import Callable, Dict, List, Tuple

from cryptography.hazmat.primitives import hashes, serialization  # [USED]
from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec, ed25519, ed448, x25519, x448, dh, padding, utils  # [USED]
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF  # [USED]
from Crypto.PublicKey import RSA as PyRSA, ECC as PyECC, ElGamal  # [USED]
from Crypto.Signature import pkcs1_15, pss, DSS, eddsa  # [USED]
from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5  # [USED]
from Crypto.Hash import SHA256 as PySHA256, SHA512 as PySHA512, SHA1 as PySHA1  # [USED]
from Crypto.Random import get_random_bytes  # [USED]
import nacl.signing  # [USED]
import coincurve  # [USED]
from ecies import encrypt as ecies_encrypt  # [USED]
from phe import paillier  # [USED]
from gmssl import sm2 as gm_sm2  # [USED]
from pygost import gost3410, gost34112012256  # [USED]
from py_ecc.bls import G2ProofOfPossession as bls  # [USED]

MESSAGE = b"licence:acme-corp:2026-12-31:seats=250"

# ---------------------------------------------------------------------------- RSA
RSA_KEY_SIZES: List[int] = [512, 1024, 2048, 3072, 4096, 7680, 8192]  # [USED]
RSA_EXPONENTS: Tuple[int, int] = (3, 65537)  # [USED]
RSA_DEFAULT_BITS = 3072  # [USED]
RSA_LEGACY_BITS = 768  # [UNUSED] documented in the migration ticket, never generated


def rsa_keys() -> Dict[str, rsa.RSAPrivateKey]:
    keys = {}
    for bits in RSA_KEY_SIZES:
        for e in RSA_EXPONENTS:
            keys[f"rsa-{bits}-e{e}"] = rsa.generate_private_key(public_exponent=e, key_size=bits)  # [USED]
    keys["pycryptodome-3072"] = PyRSA.generate(RSA_DEFAULT_BITS, e=65537)  # [USED]
    return keys


def rsa_encrypt_variants(pub: rsa.RSAPublicKey, data: bytes) -> Dict[str, bytes]:
    return {
        "pkcs1v15": pub.encrypt(data, padding.PKCS1v15()),  # [USED]
        "oaep-sha1": pub.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None)),  # [USED]
        "oaep-sha256": pub.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)),  # [USED]
        "oaep-sha512": pub.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA512()), algorithm=hashes.SHA512(), label=b"licence")),  # [USED]
        "oaep-sha256-mgf1sha1": pub.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA256(), label=None)),  # [USED]
    }


def rsa_sign_variants(priv: rsa.RSAPrivateKey, data: bytes) -> Dict[str, bytes]:
    return {
        "pkcs1v15-sha256": priv.sign(data, padding.PKCS1v15(), hashes.SHA256()),  # [USED]
        "pkcs1v15-sha1": priv.sign(data, padding.PKCS1v15(), hashes.SHA1()),  # [USED]
        "pkcs1v15-md5": priv.sign(data, padding.PKCS1v15(), hashes.MD5()),  # [USED]
        "pss-sha256": priv.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256()),  # [USED]
        "pss-sha384": priv.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384()),  # [USED]
        "pss-sha3-256": priv.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA3_256()), salt_length=padding.PSS.DIGEST_LENGTH), hashes.SHA3_256()),  # [USED]
        "prehashed": priv.sign(hashes.Hash(hashes.SHA256()).finalize(), padding.PKCS1v15(), utils.Prehashed(hashes.SHA256())),  # [USED]
    }


def rsa_pycryptodome(key: PyRSA.RsaKey, data: bytes) -> Dict[str, bytes]:
    h = PySHA256.new(data)  # [USED]
    return {
        "pkcs1_15": pkcs1_15.new(key).sign(h),  # [USED]
        "pss": pss.new(key, salt_bytes=32).sign(h),  # [USED]
        "oaep": PKCS1_OAEP.new(key.publickey(), hashAlgo=PySHA256).encrypt(data[:32]),  # [USED]
        "pkcs1_v1_5-enc": PKCS1_v1_5.new(key.publickey()).encrypt(data[:32]),  # [USED]
    }


def rsa_kem(pub: rsa.RSAPublicKey) -> Tuple[bytes, bytes]:
    """RSA-KEM (ISO 18033-2): random r, c = r^e mod n, K = KDF(r)."""
    numbers = pub.public_numbers()
    r = int.from_bytes(os.urandom(pub.key_size // 8), "big") % numbers.n  # [USED]
    c = pow(r, numbers.e, numbers.n).to_bytes(pub.key_size // 8, "big")
    k = X963KDF(algorithm=hashes.SHA256(), length=32, sharedinfo=b"rsa-kem").derive(r.to_bytes(pub.key_size // 8, "big"))  # [USED]
    return c, k


# ---------------------------------------------------------------------------- DSA
DSA_SIZES = (1024, 2048, 3072)  # [USED]


def dsa_signatures(data: bytes) -> Dict[str, bytes]:
    out = {}
    for bits in DSA_SIZES:
        key = dsa.generate_private_key(key_size=bits)  # [USED]
        out[f"dsa{bits}-sha256"] = key.sign(data, hashes.SHA256())  # [USED]
    out["dsa1024-sha1"] = dsa.generate_private_key(key_size=1024).sign(data, hashes.SHA1())  # [USED] SHA1withDSA
    return out


# ---------------------------------------------------------------------------- ECDSA
CURVES: Dict[str, Callable[[], ec.EllipticCurve]] = {
    "secp256r1": ec.SECP256R1,  # [USED]
    "P-256": ec.SECP256R1,  # [USED] alias spelling
    "prime256v1": ec.SECP256R1,  # [USED] OpenSSL spelling
    "secp384r1": ec.SECP384R1,  # [USED]
    "secp521r1": ec.SECP521R1,  # [USED]
    "secp256k1": ec.SECP256K1,  # [USED]
    "secp224r1": ec.SECP224R1,  # [USED]
    "secp192r1": ec.SECP192R1,  # [USED]
    "brainpoolP256r1": ec.BrainpoolP256R1,  # [USED]
    "brainpoolP384r1": ec.BrainpoolP384R1,  # [USED]
    "brainpoolP512r1": ec.BrainpoolP512R1,  # [USED]
    "sect283k1": ec.SECT283K1,  # [USED]
    "sect571r1": ec.SECT571R1,  # [UNUSED] never selected
    "sect163k1": ec.SECT163K1,  # [UNUSED]
}
ECDSA_DIGESTS = (hashes.SHA1, hashes.SHA256, hashes.SHA384, hashes.SHA512, hashes.SHA3_256)  # [USED]


def ecdsa_matrix(data: bytes) -> Dict[str, bytes]:
    out = {}
    for name, curve in CURVES.items():
        if name.startswith("sect5") or name.startswith("sect1"):
            continue
        key = ec.generate_private_key(curve())  # [USED]
        for digest in ECDSA_DIGESTS:
            out[f"{name}/{digest.name}"] = key.sign(data, ec.ECDSA(digest()))  # [USED]
    out["deterministic-rfc6979"] = DSS.new(PyECC.generate(curve="P-256"), "deterministic-rfc6979").sign(PySHA256.new(data))  # [USED]
    out["fips-186-3"] = DSS.new(PyECC.generate(curve="P-521"), "fips-186-3").sign(PySHA512.new(data))  # [USED]
    out["frp256v1"] = subprocess.run(["openssl", "ecparam", "-name", "FRP256v1", "-genkey", "-noout"], capture_output=True).stdout  # [USED] ANSSI curve via CLI
    return out


# JCA-style signature algorithm strings resolved at runtime
JCA_SIGNATURES: Dict[str, Tuple[str, str]] = {
    "SHA256withECDSA": ("ec", "sha256"),  # [USED]
    "SHA384withECDSA": ("ec", "sha384"),  # [USED]
    "SHA512withECDSA": ("ec", "sha512"),  # [USED]
    "SHA3-256withECDSA": ("ec", "sha3_256"),  # [USED]
    "SHA1withECDSA": ("ec", "sha1"),  # [UNUSED]
    "SHA256withRSA": ("rsa", "sha256"),  # [USED]
    "SHA384withRSA/PSS": ("rsa-pss", "sha384"),  # [USED]
    "SHA256withRSAandMGF1": ("rsa-pss", "sha256"),  # [USED]
    "MD5withRSA": ("rsa", "md5"),  # [USED]
    "SHA1withRSA": ("rsa", "sha1"),  # [UNUSED]
    "NONEwithRSA": ("rsa-raw", "none"),  # [USED]
    "SHA1withDSA": ("dsa", "sha1"),  # [USED]
    "SHA256withDSA": ("dsa", "sha256"),  # [UNUSED]
    "RIPEMD160withRSA": ("rsa", "ripemd160"),  # [UNUSED] no cryptography hash class
    "Ed25519": ("ed25519", "none"),  # [USED]
    "Ed448": ("ed448", "none"),  # [USED]
    "SM3withSM2": ("sm2", "sm3"),  # [UNUSED] handled by gmssl path instead
    "GOST3411-2012-256withGOST3410-2012-256": ("gost", "streebog256"),  # [UNUSED]
}
_HASH_CLASSES = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512, "sha3_256": hashes.SHA3_256, "md5": hashes.MD5}  # [USED]


def sign_jca(alg_name: str, data: bytes) -> bytes:
    family, digest = JCA_SIGNATURES[alg_name]
    if family == "ec":
        return ec.generate_private_key(ec.SECP256R1()).sign(data, ec.ECDSA(_HASH_CLASSES[digest]()))  # [USED]
    if family == "rsa":
        return rsa.generate_private_key(65537, 2048).sign(data, padding.PKCS1v15(), _HASH_CLASSES[digest]())  # [USED]
    if family == "rsa-pss":
        h = _HASH_CLASSES[digest]()
        return rsa.generate_private_key(65537, 2048).sign(data, padding.PSS(mgf=padding.MGF1(h), salt_length=h.digest_size), h)  # [USED]
    if family == "rsa-raw":
        key = rsa.generate_private_key(65537, 2048)  # [USED]
        return pow(int.from_bytes(data, "big"), key.private_numbers().d, key.public_key().public_numbers().n).to_bytes(256, "big")  # [USED] NONEwithRSA textbook
    if family == "dsa":
        return dsa.generate_private_key(2048).sign(data, _HASH_CLASSES[digest]())  # [USED]
    if family == "ed25519":
        return ed25519.Ed25519PrivateKey.generate().sign(data)  # [USED]
    if family == "ed448":
        return ed448.Ed448PrivateKey.generate().sign(data)  # [USED]
    raise ValueError(alg_name)


def sign_all_jca(data: bytes) -> Dict[str, bytes]:
    wanted = ("SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA", "SHA3-256withECDSA", "SHA256withRSA", "SHA384withRSA/PSS", "SHA256withRSAandMGF1", "MD5withRSA", "NONEwithRSA", "SHA1withDSA", "Ed25519", "Ed448")  # [USED]
    return {n: sign_jca(n, data) for n in wanted}


# ---------------------------------------------------------------------------- EdDSA family
def eddsa_variants(data: bytes) -> Dict[str, bytes]:
    out = {}
    out["ed25519"] = ed25519.Ed25519PrivateKey.generate().sign(data)  # [USED]
    out["ed448"] = ed448.Ed448PrivateKey.generate().sign(data)  # [USED]
    out["ed25519-nacl"] = nacl.signing.SigningKey.generate().sign(data).signature  # [USED]
    k25519 = PyECC.generate(curve="Ed25519")  # [USED]
    out["ed25519ctx"] = eddsa.new(k25519, "rfc8032", context=b"licence-v2").sign(data)  # [USED] Ed25519ctx
    out["ed25519ph"] = eddsa.new(k25519, "rfc8032").sign(PySHA512.new(data))  # [USED] Ed25519ph (pre-hashed)
    out["ed448-pycd"] = eddsa.new(PyECC.generate(curve="Ed448"), "rfc8032").sign(data)  # [USED]
    return out


# ---------------------------------------------------------------------------- key agreement
def key_agreement() -> Dict[str, bytes]:
    out = {}
    static_a, static_b = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())  # [USED]
    out["ecdh-p256"] = static_a.exchange(ec.ECDH(), static_b.public_key())  # [USED]
    eph = ec.generate_private_key(ec.SECP384R1())  # [USED] ephemeral => ECDHE
    out["ecdhe-p384"] = eph.exchange(ec.ECDH(), ec.generate_private_key(ec.SECP384R1()).public_key())  # [USED]
    out["x25519"] = x25519.X25519PrivateKey.generate().exchange(x25519.X25519PrivateKey.generate().public_key())  # [USED]
    out["x448"] = x448.X448PrivateKey.generate().exchange(x448.X448PrivateKey.generate().public_key())  # [USED]
    out["ecdh-secp256k1"] = coincurve.PrivateKey().ecdh(coincurve.PrivateKey().public_key.format())  # [USED]
    return out


DH_GROUPS: Dict[str, int] = {
    "modp1024": 1024,  # [USED] group 2
    "modp1536": 1536,  # [USED] group 5
    "modp2048": 2048,  # [USED] group 14
    "modp3072": 3072,  # [USED] group 15
    "modp4096": 4096,  # [USED] group 16
    "modp6144": 6144,  # [UNUSED] group 17, too slow for the handshake budget
    "modp8192": 8192,  # [UNUSED] group 18
    "ffdhe2048": 2048,  # [USED] RFC 7919
    "ffdhe3072": 3072,  # [USED]
    "ffdhe4096": 4096,  # [USED]
    "ffdhe6144": 6144,  # [UNUSED]
    "ffdhe8192": 8192,  # [UNUSED]
    "modp768": 768,  # [UNUSED] group 1, rejected by policy
}
IKE_GROUP_NUMBERS = {1: "modp768", 2: "modp1024", 5: "modp1536", 14: "modp2048", 15: "modp3072", 16: "modp4096", 17: "modp6144", 18: "modp8192", 19: "ecp256", 20: "ecp384", 21: "ecp521", 31: "curve25519"}  # [UNUSED] lookup table for log messages only


def finite_field_dh(group: str) -> bytes:
    params = dh.generate_parameters(generator=2, key_size=DH_GROUPS[group])  # [USED]
    a, b = params.generate_private_key(), params.generate_private_key()
    return a.exchange(b.public_key())  # [USED]


def dh_all() -> Dict[str, bytes]:
    return {g: finite_field_dh(g) for g in ("modp1024", "modp1536", "modp2048", "modp3072", "modp4096", "ffdhe2048", "ffdhe3072", "ffdhe4096")}  # [USED]


# ---------------------------------------------------------------------------- the rest of the zoo
def exotic_schemes(data: bytes) -> Dict[str, object]:
    out: Dict[str, object] = {}
    eg = ElGamal.generate(2048, get_random_bytes)  # [USED]
    out["elgamal-p"] = int(eg.p)
    pub, priv = paillier.generate_paillier_keypair(n_length=2048)  # [USED]
    out["paillier"] = pub.encrypt(42).ciphertext()
    out["bip340-schnorr"] = coincurve.PrivateKey().sign_schnorr(data[:32].ljust(32, b"\x00"))  # [USED]
    out["ecies-secp256k1"] = ecies_encrypt(coincurve.PrivateKey().public_key.format(), data)  # [USED]
    sm2_key = gm_sm2.CryptSM2(public_key="04" + "ab" * 64, private_key="cd" * 32)  # [USED]
    out["sm2-sign"] = sm2_key.sign(data, os.urandom(32).hex())  # [USED]
    out["sm2-encrypt"] = sm2_key.encrypt(data)  # [USED]
    curve = gost3410.CURVES["id-tc26-gost-3410-12-512-paramSetA"]  # [USED]
    prv = gost3410.prv_unmarshal(os.urandom(64))  # [USED]
    out["gost3410-2012-512"] = gost3410.sign(curve, prv, gost34112012256.new(data).digest(), mode=2012)  # [USED]
    sk = int.from_bytes(os.urandom(31), "big")
    out["bls12-381"] = bls.Sign(sk, data)  # [USED]
    out["unsupported"] = ["ECMQV", "SM9", "Cramer-Shoup", "Rabin-Williams", "ECGDSA", "ECKCDSA", "FROST", "MuSig2"]  # [UNUSED] names for the roadmap
    return out


def export_pem(priv) -> bytes:
    return priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


if __name__ == "__main__":
    keys = rsa_keys()
    k2048 = keys["rsa-2048-e65537"]
    print(rsa_encrypt_variants(k2048.public_key(), MESSAGE).keys(), rsa_sign_variants(k2048, MESSAGE).keys())
    print(rsa_pycryptodome(keys["pycryptodome-3072"], MESSAGE).keys(), rsa_kem(k2048.public_key())[1].hex())
    print(dsa_signatures(MESSAGE).keys(), len(ecdsa_matrix(MESSAGE)), sign_all_jca(MESSAGE).keys())
    print(eddsa_variants(MESSAGE).keys(), key_agreement().keys(), dh_all().keys(), exotic_schemes(MESSAGE).keys())
    print(export_pem(k2048)[:40])
