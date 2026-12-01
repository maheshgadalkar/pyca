#!/usr/bin/env python3
# s06_kdf_password_hashing — credential store + key-derivation toolbox: PBKDF1/PBKDF2 with
# every PRF, bcrypt, scrypt, Argon2 i/d/id, HKDF extract/expand/expand-label, X9.63, ConcatKDF,
# SSKDF, KBKDF counter/feedback, TLS 1.2 PRF, MGF1, crypt(3) variants, NTLM/NTLMv2/LM, Balloon,
# WPA2 PBKDF2, SRP-6a and SPAKE2. Cost parameters (rounds, N/r/p, t/m/p) live in variables.
"""Password hashing and key derivation for the identity service."""
from __future__ import annotations

import crypt  # [USED]
import hashlib  # [USED]
import hmac  # [USED]
import os
import struct
import subprocess
from typing import Dict, List

import bcrypt  # [USED]
import srp  # [USED]
from argon2 import PasswordHasher, Type, low_level  # [USED]
from cryptography.hazmat.primitives import hashes  # [USED]
from cryptography.hazmat.primitives.ciphers import algorithms  # [USED]
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # [USED]
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt  # [USED]
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand  # [USED]
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF  # [USED]
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash, ConcatKDFHMAC  # [USED]
from cryptography.hazmat.primitives.kdf.kbkdf import KBKDFHMAC, KBKDFCMAC, Mode, CounterLocation  # [USED]
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # [USED]
from Crypto.Protocol.KDF import PBKDF1, PBKDF2 as PyPBKDF2, scrypt as py_scrypt, HKDF as PyHKDF, SP800_108_Counter  # [USED]
from Crypto.Protocol.KDF import bcrypt as py_bcrypt  # [UNUSED] never called, bcrypt package is used instead
from Crypto.Hash import SHA1, SHA256, SHA512, MD5  # [USED]
from Crypto.Cipher import DES  # [USED]
from Crypto.Signature.pss import MGF1  # [USED]
from passlib.context import CryptContext  # [USED]
from passlib.hash import nthash, lmhash, sha512_crypt, md5_crypt, des_crypt, bsdi_crypt, apr_md5_crypt, phpass, grub_pbkdf2_sha512  # [USED]
from passlib.hash import sun_md5_crypt  # [UNUSED]
import nacl.pwhash  # [USED]
from spake2 import SPAKE2_A  # [USED]

SALT = os.urandom(16)  # [USED]

# ---------------------------------------------------------------------------- PBKDF1 / PBKDF2
PBKDF2_ITERATIONS = 600_000
PBKDF2_PRFS: List[str] = [
    "sha1",  # [USED]
    "sha224",  # [USED]
    "sha256",  # [USED]
    "sha384",  # [USED]
    "sha512",  # [USED]
    "sha3_256",  # [USED]
    "sha512_256",  # [USED]
    "md5",  # [USED] legacy export-format compatibility
]


def pbkdf2_matrix(password: bytes, salt: bytes) -> Dict[str, bytes]:
    out = {prf: hashlib.pbkdf2_hmac(prf, password, salt, PBKDF2_ITERATIONS, dklen=32) for prf in PBKDF2_PRFS}  # [USED]
    out["cryptography-sha256"] = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERATIONS).derive(password)  # [USED]
    out["cryptography-sha3-512"] = PBKDF2HMAC(algorithm=hashes.SHA3_512(), length=64, salt=salt, iterations=100_000).derive(password)  # [USED]
    out["pycryptodome-sha512"] = PyPBKDF2(password, salt, 32, count=PBKDF2_ITERATIONS, hmac_hash_module=SHA512)  # [USED]
    out["pbkdf1-sha1"] = PBKDF1(password, salt[:8], 16, count=1000, hashAlgo=SHA1)  # [USED]
    out["pbkdf1-md5"] = PBKDF1(password, salt[:8], 16, count=1000, hashAlgo=MD5)  # [USED]
    return out


def wpa2_psk(passphrase: str, ssid: str) -> bytes:
    wpa_iterations = 4096
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), wpa_iterations, 32)  # [USED] WPA2 PSK


# ---------------------------------------------------------------------------- bcrypt / scrypt / argon2
BCRYPT_COST = int(os.environ.get("BCRYPT_COST", "12"))
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
ARGON_T, ARGON_M, ARGON_P = 3, 65536, 4


def bcrypt_hashes(password: bytes) -> Dict[str, bytes]:
    return {
        "2b": bcrypt.hashpw(password, bcrypt.gensalt(rounds=BCRYPT_COST, prefix=b"2b")),  # [USED]
        "2a": bcrypt.hashpw(password, bcrypt.gensalt(rounds=10, prefix=b"2a")),  # [USED]
        "bcrypt_pbkdf": bcrypt.kdf(password=password, salt=SALT, desired_key_bytes=32, rounds=100),  # [USED] OpenSSH key KDF
    }


def scrypt_keys(password: bytes, salt: bytes) -> Dict[str, bytes]:
    return {
        "hashlib": hashlib.scrypt(password, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32),  # [USED]
        "cryptography": Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(password),  # [USED]
        "pycryptodome": py_scrypt(password, salt, 32, N=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P),  # [USED]
        "nacl-str": nacl.pwhash.scrypt.str(password),  # [USED]
    }


def argon2_hashes(password: bytes, salt: bytes) -> Dict[str, object]:
    ph_id = PasswordHasher(time_cost=ARGON_T, memory_cost=ARGON_M, parallelism=ARGON_P, hash_len=32, type=Type.ID)  # [USED]
    ph_i = PasswordHasher(time_cost=2, memory_cost=102400, parallelism=8, type=Type.I)  # [USED]
    raw_d = low_level.hash_secret_raw(password, salt, time_cost=ARGON_T, memory_cost=ARGON_M, parallelism=ARGON_P, hash_len=32, type=Type.D)  # [USED]
    return {
        "argon2id": ph_id.hash(password),
        "argon2i": ph_i.hash(password),
        "argon2d-raw": raw_d,
        "argon2id-cryptography": Argon2id(salt=salt, length=32, iterations=ARGON_T, lanes=ARGON_P, memory_cost=ARGON_M).derive(password),  # [USED]
        "argon2id-nacl": nacl.pwhash.argon2id.kdf(32, password, salt, opslimit=nacl.pwhash.argon2id.OPSLIMIT_MODERATE, memlimit=nacl.pwhash.argon2id.MEMLIMIT_MODERATE),  # [USED]
        "argon2i-nacl-str": nacl.pwhash.argon2i.str(password),  # [USED]
    }


# ---------------------------------------------------------------------------- HKDF family
def hkdf_keys(ikm: bytes, salt: bytes) -> Dict[str, bytes]:
    out = {}
    out["hkdf-sha256"] = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"session").derive(ikm)  # [USED]
    out["hkdf-sha512"] = HKDF(algorithm=hashes.SHA512(), length=64, salt=salt, info=b"backup").derive(ikm)  # [USED]
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()  # [USED] HKDF-Extract by hand
    out["hkdf-expand"] = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"traffic").derive(prk)  # [USED]
    out["hkdf-pycryptodome"] = PyHKDF(ikm, 32, salt, SHA256, num_keys=1, context=b"cache")  # [USED]
    out["hkdf-sha1"] = HKDF(algorithm=hashes.SHA1(), length=20, salt=salt, info=b"legacy").derive(ikm)  # [USED]
    return out


def hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    """TLS 1.3 HKDF-Expand-Label (RFC 8446 7.1) over SHA-256."""
    full_label = b"tls13 " + label.encode()
    hkdf_label = struct.pack("!H", length) + bytes([len(full_label)]) + full_label + bytes([len(context)]) + context
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=hkdf_label).derive(secret)  # [USED]


# ---------------------------------------------------------------------------- NIST / ANSI KDFs
def nist_kdfs(shared_secret: bytes, salt: bytes) -> Dict[str, bytes]:
    out = {}
    out["x963-sha256"] = X963KDF(algorithm=hashes.SHA256(), length=32, sharedinfo=b"ecies").derive(shared_secret)  # [USED]
    out["concat-hash-sha256"] = ConcatKDFHash(algorithm=hashes.SHA256(), length=32, otherinfo=b"ecdh-es").derive(shared_secret)  # [USED] SSKDF one-step
    out["concat-hmac-sha512"] = ConcatKDFHMAC(algorithm=hashes.SHA512(), length=64, salt=salt, otherinfo=b"ecdh-es").derive(shared_secret)  # [USED]
    out["kbkdf-counter-hmac"] = KBKDFHMAC(algorithm=hashes.SHA256(), mode=Mode.CounterMode, length=32, rlen=4, llen=4, location=CounterLocation.BeforeFixed, label=b"kek", context=b"v1", fixed=None).derive(shared_secret)  # [USED]
    out["kbkdf-feedback-hmac"] = KBKDFHMAC(algorithm=hashes.SHA384(), mode=Mode.FeedbackMode, length=48, rlen=4, llen=4, location=CounterLocation.BeforeFixed, label=b"dek", context=b"v1", fixed=None).derive(shared_secret)  # [USED]
    out["kbkdf-counter-cmac"] = KBKDFCMAC(algorithm=algorithms.AES, mode=Mode.CounterMode, length=32, rlen=4, llen=4, location=CounterLocation.BeforeFixed, label=b"mac", context=b"v1", fixed=None).derive(shared_secret[:32])  # [USED]
    out["sp800-108-pycd"] = SP800_108_Counter(shared_secret, 32, lambda s, x: hmac.new(s, x, hashlib.sha256).digest(), label=b"kek", context=b"v2")  # [USED]
    out["mgf1-sha256"] = MGF1(shared_secret, 48, SHA256)  # [USED]
    return out


def openssl_kdf(kdf_name: str, key: bytes, digest: str = "SHA256") -> bytes:  # [USED]
    """Shell out to `openssl kdf` for the KDFs cryptography does not expose."""
    args = ["openssl", "kdf", "-keylen", "32", "-kdfopt", f"digest:{digest}", "-kdfopt", "hexkey:" + key.hex(), "-binary", kdf_name]  # [USED]
    return subprocess.run(args, capture_output=True, check=True).stdout


def exotic_kdfs(key: bytes) -> Dict[str, bytes]:
    return {
        "sskdf": openssl_kdf("SSKDF", key),  # [USED]
        "sshkdf": openssl_kdf("SSHKDF", key),  # [USED]
        "krb5kdf": openssl_kdf("KRB5KDF", key),  # [USED]
        "x942kdf": openssl_kdf("X942KDF", key),  # [USED] ANSI X9.42
    }


def tls12_prf(secret: bytes, label: bytes, seed: bytes, length: int) -> bytes:
    """TLS 1.2 PRF = P_SHA256(secret, label + seed)."""
    seed = label + seed
    out, a = b"", seed
    while len(out) < length:
        a = hmac.new(secret, a, hashlib.sha256).digest()  # [USED] TLS 1.2 PRF inner HMAC
        out += hmac.new(secret, a + seed, hashlib.sha256).digest()  # [USED]
    return out[:length]


def tls10_prf_half(secret: bytes, seed: bytes) -> bytes:
    """Legacy TLS 1.0/1.1 PRF half: MD5 and SHA-1 halves XORed (kept for the SSL-VPN appliance)."""
    md5_half = hmac.new(secret[: len(secret) // 2], seed, hashlib.md5).digest()  # [USED]
    sha1_half = hmac.new(secret[len(secret) // 2 :], seed, hashlib.sha1).digest()  # [USED]
    return bytes(x ^ y for x, y in zip(md5_half, sha1_half))


# ---------------------------------------------------------------------------- crypt(3) and Windows
CRYPT_METHODS = {
    "$6$": crypt.METHOD_SHA512,  # [USED]
    "$5$": crypt.METHOD_SHA256,  # [USED]
    "$1$": crypt.METHOD_MD5,  # [USED]
    "$2b$": crypt.METHOD_BLOWFISH,  # [USED]
    "des": crypt.METHOD_CRYPT,  # [USED] traditional 13-char DES crypt
}


def crypt3_all(password: str) -> Dict[str, str]:
    out = {prefix: crypt.crypt(password, crypt.mksalt(method)) for prefix, method in CRYPT_METHODS.items()}  # [USED]
    out["$y$"] = crypt.crypt(password, "$y$j9T$" + os.urandom(12).hex()[:16])  # [USED] yescrypt via glibc
    out["$argon2id$"] = PasswordHasher().hash(password)  # [USED]
    out["sha512_crypt-passlib"] = sha512_crypt.using(rounds=656_000).hash(password)  # [USED]
    out["md5_crypt-passlib"] = md5_crypt.hash(password)  # [USED]
    out["des_crypt-passlib"] = des_crypt.hash(password)  # [USED]
    out["bsdi_crypt-passlib"] = bsdi_crypt.hash(password)  # [USED]
    out["apr1"] = apr_md5_crypt.hash(password)  # [USED]
    out["phpass"] = phpass.hash(password)  # [USED]
    out["grub"] = grub_pbkdf2_sha512.hash(password)  # [USED]
    return out


PASSLIB_CONTEXT = CryptContext(
    schemes=["argon2", "bcrypt", "pbkdf2_sha256", "scrypt", "sha512_crypt", "sha256_crypt", "md5_crypt", "des_crypt", "nthash", "lmhash", "bcrypt_sha256", "ldap_salted_sha1", "mysql41", "postgres_md5"],  # [USED]
    deprecated=["md5_crypt", "des_crypt", "lmhash", "nthash", "mysql41", "postgres_md5"],  # [USED]
    default="argon2",  # [USED]
)


def windows_hashes(password: str, user: str, domain: str) -> Dict[str, str]:
    nt = hashlib.new("md4", password.encode("utf-16le")).digest()  # [USED] NTLM = MD4(UTF-16LE)
    lm_pw = password.upper().encode("latin-1")[:14].ljust(14, b"\x00")
    magic = b"KGS!@#$%"
    lm = b"".join(DES.new(_lm_key(lm_pw[i:i + 7]), DES.MODE_ECB).encrypt(magic) for i in (0, 7))  # [USED] LM hash
    ntlmv2 = hmac.new(nt, (user.upper() + domain).encode("utf-16le"), "md5").digest()  # [USED] NTLMv2 = HMAC-MD5
    mschap = hashlib.sha1(nt).digest()[:8]  # [USED] MSCHAPv2 challenge derivation step
    return {
        "nt": nt.hex(), "lm": lm.hex(), "ntlmv2": ntlmv2.hex(), "mschapv2": mschap.hex(),
        "nthash-passlib": nthash.hash(password),  # [USED]
        "lmhash-passlib": lmhash.hash(password),  # [USED]
    }


def _lm_key(seven: bytes) -> bytes:
    bits = int.from_bytes(seven, "big")
    return bytes(((bits >> (49 - 7 * i)) & 0x7F) << 1 for i in range(8))


def balloon_hash(password: bytes, salt: bytes, space_cost: int = 1024, time_cost: int = 3) -> bytes:
    """Minimal Balloon hashing (Boneh/Corrigan-Gibbs/Schechter) with a SHA-256 core."""
    buf = [hashlib.sha256(b"\x00" + password + salt).digest()]  # [USED] Balloon core digest
    for m in range(1, space_cost):
        buf.append(hashlib.sha256(struct.pack("<I", m) + buf[m - 1]).digest())  # [USED]
    for t in range(time_cost):
        for m in range(space_cost):
            prev = buf[(m - 1) % space_cost]
            buf[m] = hashlib.sha256(struct.pack("<II", t, m) + prev + buf[m]).digest()  # [USED]
    return buf[-1]


# ---------------------------------------------------------------------------- PAKEs
def srp_registration(username: str, password: str) -> Dict[str, bytes]:
    salt, verifier = srp.create_salted_verification_key(username, password, hash_alg=srp.SHA256, ng_type=srp.NG_2048)  # [USED] SRP-6a
    return {"salt": salt, "verifier": verifier}


def spake2_start(password: bytes) -> bytes:
    return SPAKE2_A(password).start()  # [USED]


UNSUPPORTED_PASSWORD_SCHEMES = ("yescrypt-native", "Catena", "Lyra2", "Makwa", "OPAQUE", "CPace", "J-PAKE", "EKE")  # [UNUSED]


if __name__ == "__main__":
    pw = b"correct horse battery staple"
    print(pbkdf2_matrix(pw, SALT), wpa2_psk("passphrase", "corp-wifi").hex())
    print(bcrypt_hashes(pw), scrypt_keys(pw, SALT), argon2_hashes(pw, SALT))
    print(hkdf_keys(pw, SALT), hkdf_expand_label(SALT * 2, "key", b"", 16).hex())
    print(nist_kdfs(SALT * 2, SALT), exotic_kdfs(SALT), tls12_prf(SALT, b"master secret", SALT, 48).hex(), tls10_prf_half(SALT, SALT).hex())
    print(crypt3_all("hunter2"), PASSLIB_CONTEXT.hash("hunter2"), windows_hashes("hunter2", "alice", "CORP"))
    print(balloon_hash(pw, SALT).hex(), srp_registration("alice", "hunter2"), spake2_start(pw).hex())
