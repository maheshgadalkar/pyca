#!/usr/bin/env python3
# s05_mac_all — webhook / session-token authentication module exercising every MAC the
# Python stack offers: HMAC over every digest (both "HmacSHA256" and "sha256" spellings),
# CMAC-AES / CMAC-3DES, CBC-MAC, Retail MAC, GMAC, Poly1305, KMAC128/256, SipHash-2-4,
# keyed BLAKE2/BLAKE3, plus constant-time comparison. Names of MACs the stack cannot do
# (UMAC, VMAC, PMAC ...) sit in an unsupported-table and are never used.
"""Message authentication helpers for the webhook gateway."""
from __future__ import annotations

import hashlib  # [USED]
import hmac  # [USED]
import secrets  # [USED]
from typing import Dict, Callable

from cryptography.hazmat.primitives import hashes, cmac, poly1305, constant_time  # [USED]
from cryptography.hazmat.primitives import hmac as chmac  # [USED]
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # [USED]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # [USED]
from Crypto.Hash import HMAC as PyHMAC, CMAC as PyCMAC, Poly1305 as PyPoly1305, KMAC128, KMAC256  # [USED]
from Crypto.Hash import SHA3_384, SHA512, RIPEMD160, BLAKE2s  # [USED]
from Crypto.Cipher import AES as PyAES, DES3 as PyDES3, DES as PyDES, ChaCha20 as PyChaCha20  # [USED]
import nacl.hash  # [USED]
import nacl.encoding
import siphash  # [USED]
from blake3 import blake3  # [USED]
from pygost import gost34112012256  # [USED]

WEBHOOK_SECRET = secrets.token_bytes(32)  # [USED]

# ---------------------------------------------------------------------------
# HMAC with every digest, hashlib spelling
# ---------------------------------------------------------------------------
HMAC_DIGESTS = [
    "md5",  # [USED]
    "sha1",  # [USED]
    "sha224",  # [USED]
    "sha256",  # [USED]
    "sha384",  # [USED]
    "sha512",  # [USED]
    "sha512_224",  # [USED]
    "sha512_256",  # [USED]
    "sha3_224",  # [USED]
    "sha3_256",  # [USED]
    "sha3_384",  # [USED]
    "sha3_512",  # [USED]
    "blake2b",  # [USED]
    "blake2s",  # [USED]
    "ripemd160",  # [USED]
    "whirlpool",  # [USED]
    "sm3",  # [USED]
]


def hmac_all(key: bytes, msg: bytes) -> Dict[str, str]:
    return {name: hmac.new(key, msg, name).hexdigest() for name in HMAC_DIGESTS}  # [USED]


# Java / JCA spellings mapped onto hashlib names, both forms reach hmac.new
JCA_TO_HASHLIB: Dict[str, str] = {
    "HmacMD5": "md5",  # [USED]
    "HmacSHA1": "sha1",  # [USED]
    "HmacSHA256": "sha256",  # [USED]
    "HmacSHA384": "sha384",  # [USED]
    "HmacSHA512": "sha512",  # [USED]
    "HmacSHA512/256": "sha512_256",  # [USED]
    "HmacSHA3-256": "sha3_256",  # [USED]
    "HmacRIPEMD160": "ripemd160",  # [UNUSED] partner never negotiates this one
    "HmacWhirlpool": "whirlpool",  # [UNUSED]
}


def hmac_jca(jca_name: str, key: bytes, msg: bytes) -> str:
    digestmod = JCA_TO_HASHLIB[jca_name]
    return hmac.new(key, msg, digestmod=digestmod).hexdigest()  # [USED]


def hmac_jca_all(key: bytes, msg: bytes) -> Dict[str, str]:
    wanted = ("HmacMD5", "HmacSHA1", "HmacSHA256", "HmacSHA384", "HmacSHA512", "HmacSHA512/256", "HmacSHA3-256")  # [USED]
    return {n: hmac_jca(n, key, msg) for n in wanted}


def hmac_one_shots(key: bytes, msg: bytes) -> Dict[str, bytes]:
    out = {}
    out["sha256"] = hmac.digest(key, msg, "sha256")  # [USED]
    out["sha512"] = hmac.digest(key, msg, hashlib.sha512)  # [USED]
    out["streebog256"] = hmac.new(key, msg, gost34112012256).digest()  # [USED] HMAC-Streebog
    h = chmac.HMAC(key, hashes.SHA384())  # [USED] cryptography HMAC-SHA384
    h.update(msg)
    out["crypto-sha384"] = h.finalize()
    h2 = chmac.HMAC(key, hashes.BLAKE2s(32))  # [USED]
    h2.update(msg)
    out["crypto-blake2s"] = h2.finalize()
    out["pycd-sha3-384"] = PyHMAC.new(key, msg, digestmod=SHA3_384).digest()  # [USED]
    out["pycd-ripemd160"] = PyHMAC.new(key, msg, digestmod=RIPEMD160).digest()  # [USED]
    out["pycd-sha512"] = PyHMAC.new(key, msg, digestmod=SHA512).digest()  # [USED]
    return out


# ---------------------------------------------------------------------------
# block-cipher based MACs
# ---------------------------------------------------------------------------
def cmac_aes(key: bytes, msg: bytes) -> bytes:
    c = cmac.CMAC(algorithms.AES(key))  # [USED] CMAC-AES (OMAC1)
    c.update(msg)
    return c.finalize()


def cmac_aes_pycryptodome(key: bytes, msg: bytes) -> bytes:
    return PyCMAC.new(key, msg=msg, ciphermod=PyAES).digest()  # [USED]


def cmac_3des(key24: bytes, msg: bytes) -> bytes:
    return PyCMAC.new(key24, msg=msg, ciphermod=PyDES3).digest()  # [USED] CMAC-3DES


def cbc_mac(key: bytes, msg: bytes) -> bytes:
    """Classic CBC-MAC: AES-CBC with a zero IV, keep the last block (fixed-length messages only)."""
    padded = msg + b"\x00" * (-len(msg) % 16)
    enc = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()  # [USED] CBC-MAC
    return (enc.update(padded) + enc.finalize())[-16:]


def retail_mac(key16: bytes, msg: bytes) -> bytes:
    """ISO 9797-1 MAC algorithm 3 (Retail MAC): single-DES CBC chain, final 3DES step."""
    k1, k2 = key16[:8], key16[8:]
    padded = msg + b"\x80" + b"\x00" * (-(len(msg) + 1) % 8)
    chain = PyDES.new(k1, PyDES.MODE_CBC, iv=bytes(8)).encrypt(padded)[-8:]  # [USED] DES CBC chain
    final = PyDES3.new(k1 + k2 + k1, PyDES3.MODE_ECB)  # [USED] 2-key TDEA finalisation
    return final.encrypt(PyDES.new(k2, PyDES.MODE_ECB).decrypt(chain))  # [USED]


def gmac(key: bytes, nonce: bytes, aad: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, b"", aad)  # [USED] GMAC = GCM with empty plaintext


def gmac_pycryptodome(key: bytes, nonce: bytes, aad: bytes) -> bytes:
    g = PyAES.new(key, PyAES.MODE_GCM, nonce=nonce)  # [USED]
    g.update(aad)
    return g.digest()


# ---------------------------------------------------------------------------
# universal-hash and keyed-hash MACs
# ---------------------------------------------------------------------------
def poly1305_tag(key32: bytes, msg: bytes) -> bytes:
    p = poly1305.Poly1305(key32)  # [USED]
    p.update(msg)
    return p.finalize()


def poly1305_chacha(key32: bytes, nonce12: bytes, msg: bytes) -> bytes:
    return PyPoly1305.new(key=key32, cipher=PyChaCha20, nonce=nonce12, data=msg).digest()  # [USED]


def kmac_tags(key: bytes, msg: bytes) -> Dict[str, bytes]:
    return {
        "kmac128": KMAC128.new(key=key, mac_len=32, custom=b"webhook", data=msg).digest(),  # [USED]
        "kmac256": KMAC256.new(key=key, mac_len=64, custom=b"webhook", data=msg).digest(),  # [USED]
    }


def siphash_tags(key16: bytes, msg: bytes) -> Dict[str, bytes]:
    return {
        "siphash24-nacl": nacl.hash.siphash24(msg, key=key16, encoder=nacl.encoding.RawEncoder),  # [USED]
        "siphashx24-nacl": nacl.hash.siphashx24(msg, key=key16, encoder=nacl.encoding.RawEncoder),  # [USED]
        "siphash24-lib": siphash.SipHash_2_4(key16, msg).digest(),  # [USED]
        "siphash13-lib": siphash.SipHash_1_3(key16, msg).digest(),  # [USED]
    }


def keyed_blake(key: bytes, msg: bytes) -> Dict[str, bytes]:
    return {
        "blake2b-keyed": hashlib.blake2b(msg, key=key, digest_size=32).digest(),  # [USED]
        "blake2s-keyed": hashlib.blake2s(msg, key=key[:32], digest_size=16).digest(),  # [USED]
        "blake2b-nacl": nacl.hash.blake2b(msg, key=key, digest_size=32, encoder=nacl.encoding.RawEncoder),  # [USED]
        "blake2s-pycd": BLAKE2s.new(key=key[:32], digest_bits=256, data=msg).digest(),  # [USED]
        "blake3-keyed": blake3(msg, key=key[:32]).digest(),  # [USED]
    }


# MACs requested by partner specs that no library here implements; never used.
UNSUPPORTED_MACS = {
    "UMAC-64": None,  # [UNUSED]
    "UMAC-128": None,  # [UNUSED]
    "VMAC": None,  # [UNUSED]
    "PMAC": None,  # [UNUSED]
    "XCBC-MAC": None,  # [UNUSED]
    "OMAC2": None,  # [UNUSED]
    "Chaskey": None,  # [UNUSED]
    "Michael": None,  # [UNUSED] TKIP MIC
    "HMAC-Whirlpool": None,  # [UNUSED]
}


# ---------------------------------------------------------------------------
# verification with constant-time comparison
# ---------------------------------------------------------------------------
def verify_webhook(body: bytes, header_sig: str) -> bool:
    expected = hmac.new(WEBHOOK_SECRET, body, hashlib.sha256).hexdigest()  # [USED]
    return hmac.compare_digest(expected, header_sig)  # [USED]


def verify_session(token: bytes, tag: bytes) -> bool:
    expected = poly1305_tag(WEBHOOK_SECRET, token)
    return constant_time.bytes_eq(expected, tag) and secrets.compare_digest(expected, tag)  # [USED]


if __name__ == "__main__":
    key = WEBHOOK_SECRET
    msg = b'{"event":"invoice.paid","id":"inv_1042"}'
    print(hmac_all(key, msg))
    print(hmac_jca_all(key, msg))
    print({k: v.hex() for k, v in hmac_one_shots(key, msg).items()})
    print(cmac_aes(key, msg).hex(), cmac_aes_pycryptodome(key, msg).hex(), cmac_3des(key[:24], msg).hex())
    print(cbc_mac(key, msg).hex(), retail_mac(key[:16], msg).hex())
    nonce = secrets.token_bytes(12)  # [USED]
    print(gmac(key, nonce, msg).hex(), gmac_pycryptodome(key, nonce, msg).hex())
    print(poly1305_tag(key, msg).hex(), poly1305_chacha(key, nonce, msg).hex())
    print(kmac_tags(key, msg), siphash_tags(key[:16], msg), keyed_blake(key, msg))
    print(verify_webhook(msg, hmac.new(key, msg, "sha256").hexdigest()))  # [USED]
