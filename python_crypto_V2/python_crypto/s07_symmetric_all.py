#!/usr/bin/env python3
# s07_symmetric_all — backup-encryption engine covering block ciphers x modes x paddings x key
# sizes, stream ciphers and AEADs. Transformation strings are built by concatenation, taken
# from a mode->padding map, an enum and a config dict; key sizes are named integers. Ciphers
# the local libraries cannot run are sent to an HSM as JCA-style spec strings; a few specs
# are only listed and never selected.
"""Symmetric encryption engine for the backup service."""
from __future__ import annotations

import enum
import os
from typing import Dict, Tuple

from cryptography.hazmat.primitives import padding  # [USED]
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # [USED]
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, AESOCB3, AESCCM, AESSIV, ChaCha20Poly1305  # [USED]
from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4, TripleDES, Blowfish, CAST5, IDEA, SEED  # [USED]
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_wrap_with_padding, aes_key_unwrap  # [USED]
from Crypto.Cipher import AES, DES, DES3, ARC2, ChaCha20, ChaCha20_Poly1305, Salsa20  # [USED]
from Crypto.Cipher import CAST as PyCAST  # [UNUSED] cryptography's CAST5 is used instead
from Crypto.Util.Padding import pad, unpad  # [USED]
from M2Crypto import EVP  # [USED]
from pygost.gost3412 import GOST3412Kuznechik, GOST3412Magma  # [USED]
from pygost import gost28147  # [USED]
import nacl.secret  # [USED]
import nacl.utils
import xtea  # [USED]
from twofish import Twofish  # [USED]
import ascon  # [USED]

KEY_BITS_AES256 = 256
KEY_BITS_AES192 = 192
KEY_BITS_AES128 = 128
KEY_BITS_DES = 56
KEY_BITS_2TDEA = 112
KEY_BITS_3TDEA = 168
KEY_BITS_BLOWFISH_MAX = 448
KEY_BITS_RC4_EXPORT = 40
KEY_BITS_RC2_EFFECTIVE = 64  # [UNUSED] documented but ARC2 below uses its own literal


def _key(bits: int) -> bytes:
    return os.urandom(bits // 8)  # [USED]


# ---------------------------------------------------------------------------
# transformation strings: concatenation, map, enum, config
# ---------------------------------------------------------------------------
CIPHER_FAMILY = "AES"  # [USED]
MODE_TO_PADDING: Dict[str, str] = {
    "CBC": "PKCS7Padding",  # [USED]
    "ECB": "PKCS5Padding",  # [USED]
    "CTR": "NoPadding",  # [USED]
    "GCM": "NoPadding",  # [USED]
    "PCBC": "ISO10126Padding",  # [UNUSED] mode never requested
}


def build_transformation(mode: str) -> str:
    return CIPHER_FAMILY + "/" + mode + "/" + MODE_TO_PADDING[mode]  # [USED]


class Transformation(enum.Enum):
    AES_GCM = "AES/GCM/NoPadding"  # [USED]
    AES_CBC = "AES/CBC/PKCS7Padding"  # [USED]
    AES_CTR = "AES/CTR/NoPadding"  # [USED]
    AES_ECB = "AES/ECB/PKCS5Padding"  # [USED]
    DESEDE_CBC = "DESede/CBC/PKCS5Padding"  # [USED]
    DES_CBC = "DES/CBC/PKCS5Padding"  # [USED]
    BLOWFISH_CBC = "Blowfish/CBC/PKCS5Padding"  # [USED]
    AES_CBC_X923 = "AES/CBC/X923Padding"  # [UNUSED] never selected by any caller
    RC2_CBC = "RC2/CBC/PKCS5Padding"  # [UNUSED]


BACKUP_CONFIG = {
    "transformation": "AES/XTS/NoPadding",  # [USED] read by encrypt_volume
    "wrap": "AES/KW/NoPadding",  # [USED]
    "fallback": "TripleDES/CBC/PKCS7Padding",  # [UNUSED] dead config key
}


def parse(spec: str) -> Tuple[str, str, str]:
    alg, mode, pad_name = spec.split("/")
    return alg, mode, pad_name


# ---------------------------------------------------------------------------
# block ciphers: AES in every mode, every key size
# ---------------------------------------------------------------------------
def aes_modes(data: bytes) -> Dict[str, bytes]:
    out = {}
    iv, nonce, tweak = os.urandom(16), os.urandom(16), os.urandom(16)  # [USED]
    for bits in (KEY_BITS_AES128, KEY_BITS_AES192, KEY_BITS_AES256):
        key = _key(bits)
        padder = padding.PKCS7(128).padder()  # [USED]
        padded = padder.update(data) + padder.finalize()
        out[f"aes{bits}-ecb"] = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(padded)  # [USED]
        out[f"aes{bits}-cbc"] = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(padded)  # [USED]
        out[f"aes{bits}-cfb"] = Cipher(algorithms.AES(key), modes.CFB(iv)).encryptor().update(data)  # [USED] CFB128
        out[f"aes{bits}-cfb8"] = Cipher(algorithms.AES(key), modes.CFB8(iv)).encryptor().update(data)  # [USED]
        out[f"aes{bits}-ofb"] = Cipher(algorithms.AES(key), modes.OFB(iv)).encryptor().update(data)  # [USED]
        out[f"aes{bits}-ctr"] = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor().update(data)  # [USED]
        out[f"aes{bits}-gcm"] = Cipher(algorithms.AES(key), modes.GCM(nonce[:12])).encryptor().update(data)  # [USED]
    key512 = _key(512)
    out["aes256-xts"] = Cipher(algorithms.AES(key512), modes.XTS(tweak)).encryptor().update(data.ljust(32, b"\x00"))  # [USED]
    out["aes128-explicit"] = Cipher(algorithms.AES128(_key(128)), modes.CTR(nonce)).encryptor().update(data)  # [USED]
    out["aes256-explicit"] = Cipher(algorithms.AES256(_key(256)), modes.CBC(iv)).encryptor().update(padded)  # [USED]
    k = _key(256)
    out["pcbc"] = _pcbc_encrypt(k, iv, padded)
    out["cts"] = Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor().update(padded)  # [USED] CBC-CS1 base block pass, stealing done by caller
    out["cfb1"] = EVP.Cipher(alg="aes_256_cfb1", key=k, iv=iv, op=1).update(data)  # [USED]
    out["ocb-pycd"] = AES.new(k, AES.MODE_OCB, nonce=nonce[:15]).encrypt(data)  # [USED]
    out["ccm-pycd"] = AES.new(k, AES.MODE_CCM, nonce=nonce[:11]).encrypt(data)  # [USED]
    out["eax-pycd"] = AES.new(k, AES.MODE_EAX, nonce=nonce).encrypt(data)  # [USED]
    out["siv-pycd"] = AES.new(k + k, AES.MODE_SIV, nonce=nonce).encrypt_and_digest(data)[0]  # [USED]
    out["openpgp-cfb"] = AES.new(k, AES.MODE_OPENPGP, iv=iv).encrypt(data)  # [USED]
    out["cfb-seg8-pycd"] = AES.new(k, AES.MODE_CFB, iv=iv, segment_size=8).encrypt(data)  # [USED]
    return out


def _pcbc_encrypt(key: bytes, iv: bytes, padded: bytes) -> bytes:
    """PCBC is not offered by any library here, so it is composed from AES-ECB blocks."""
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # [USED] PCBC built on ECB
    prev_p, prev_c, out = bytes(16), iv, b""
    for i in range(0, len(padded), 16):
        block = padded[i:i + 16]
        feed = bytes(a ^ b ^ c for a, b, c in zip(block, prev_p, prev_c))
        prev_c = ecb.update(feed)
        prev_p, out = block, out + prev_c
    return out


def key_wrapping(kek: bytes, dek: bytes) -> Dict[str, bytes]:
    wrapped = aes_key_wrap(kek, dek)  # [USED] RFC 3394 AES-KW
    wrapped_pad = aes_key_wrap_with_padding(kek, dek + b"\x01")  # [USED] RFC 5649 AES-KWP
    assert aes_key_unwrap(kek, wrapped) == dek  # [USED]
    return {"kw": wrapped, "kwp": wrapped_pad}


def format_preserving(key: bytes, pan: str) -> Dict[str, str]:
    """FF1 / FF3-1 through the pyffx / ff3 style libraries used by the tokenisation team."""
    from ff3 import FF3Cipher  # [USED] lazy import
    ff3 = FF3Cipher(key.hex(), "D8E7920AFA330A73", radix=10)  # [USED] FF3-1
    import pyffx  # [USED]
    ff1 = pyffx.Integer(key, length=len(pan))  # [USED] FF1-style integer FPE
    return {"ff3-1": ff3.encrypt(pan), "ff1": str(ff1.encrypt(int(pan)))}


# ---------------------------------------------------------------------------
# legacy block ciphers
# ---------------------------------------------------------------------------
def legacy_block_ciphers(data: bytes) -> Dict[str, bytes]:
    out = {}
    iv8, iv16 = os.urandom(8), os.urandom(16)  # [USED]
    padded8 = pad(data, 8, style="pkcs7")  # [USED]
    padded16 = pad(data, 16, style="iso7816")  # [USED] ISO/IEC 7816-4 padding
    x923 = pad(data, 16, style="x923")  # [USED] ANSI X9.23 padding
    out["des-cbc"] = DES.new(_key(64), DES.MODE_CBC, iv=iv8).encrypt(padded8)  # [USED]
    out["3des-2key"] = DES3.new(DES3.adjust_key_parity(_key(KEY_BITS_2TDEA + 16)), DES3.MODE_CBC, iv=iv8).encrypt(padded8)  # [USED]
    out["3des-3key"] = Cipher(TripleDES(_key(KEY_BITS_3TDEA + 24)), modes.CBC(iv8)).encryptor().update(padded8)  # [USED]
    out["desx"] = EVP.Cipher(alg="desx_cbc", key=_key(192), iv=iv8, op=1).update(padded8)  # [USED] DES-X
    out["blowfish-cbc"] = Cipher(Blowfish(_key(KEY_BITS_BLOWFISH_MAX)), modes.CBC(iv8)).encryptor().update(padded8)  # [USED]
    out["cast5-cfb"] = Cipher(CAST5(_key(128)), modes.CFB(iv8)).encryptor().update(data)  # [USED] CAST-128
    out["idea-cbc"] = Cipher(IDEA(_key(128)), modes.CBC(iv8)).encryptor().update(padded8)  # [USED]
    out["seed-cbc"] = Cipher(SEED(_key(128)), modes.CBC(iv16)).encryptor().update(padded16)  # [USED]
    out["sm4-cbc"] = Cipher(algorithms.SM4(_key(128)), modes.CBC(iv16)).encryptor().update(x923)  # [USED]
    out["camellia-256-cbc"] = Cipher(algorithms.Camellia(_key(256)), modes.CBC(iv16)).encryptor().update(padded16)  # [USED]
    out["camellia-128-ctr"] = Cipher(algorithms.Camellia(_key(128)), modes.CTR(iv16)).encryptor().update(data)  # [USED]
    out["rc2-40-cbc"] = ARC2.new(_key(40), ARC2.MODE_CBC, iv=iv8, effective_keylen=40).encrypt(padded8)  # [USED]
    out["rc2-128-cbc"] = ARC2.new(_key(128), ARC2.MODE_CBC, iv=iv8, effective_keylen=128).encrypt(padded8)  # [USED]
    out["aria-256-gcm"] = EVP.Cipher(alg="aria_256_gcm", key=_key(256), iv=iv16[:12], op=1).update(data)  # [USED]
    out["aria-128-cbc"] = EVP.Cipher(alg="aria_128_cbc", key=_key(128), iv=iv16, op=1).update(padded16)  # [USED]
    out["twofish-ecb"] = Twofish(_key(256)).encrypt(padded16[:16])  # [USED]
    out["xtea-cbc"] = xtea.new(_key(128), mode=xtea.MODE_CBC, IV=iv8).encrypt(padded8)  # [USED]
    out["kuznyechik"] = GOST3412Kuznechik(_key(256)).encrypt(padded16[:16])  # [USED] GOST R 34.12-2015
    out["magma"] = GOST3412Magma(_key(256)).encrypt(padded8[:8])  # [USED]
    out["gost28147-cfb"] = gost28147.cfb_encrypt(_key(256), padded8, iv=iv8)  # [USED] GOST 28147-89
    out["rijndael-256-ecb"] = _rijndael256_stub(_key(256), padded16)  # [UNUSED] label only, helper body is disabled
    return out


def _rijndael256_stub(key: bytes, data: bytes) -> bytes:
    return b""
    return EVP.Cipher(alg="aes_256_ecb", key=key, iv=b"", op=1).update(data)  # [DEAD] unreachable after return


# ---------------------------------------------------------------------------
# stream ciphers
# ---------------------------------------------------------------------------
def stream_ciphers(data: bytes) -> Dict[str, bytes]:
    out = {}
    out["rc4-128"] = Cipher(ARC4(_key(128)), mode=None).encryptor().update(data)  # [USED]
    out["rc4-40"] = Cipher(ARC4(_key(KEY_BITS_RC4_EXPORT)), mode=None).encryptor().update(data)  # [USED] export RC4-40
    out["chacha20"] = Cipher(algorithms.ChaCha20(_key(256), os.urandom(16)), mode=None).encryptor().update(data)  # [USED]
    out["chacha20-pycd"] = ChaCha20.new(key=_key(256), nonce=os.urandom(12)).encrypt(data)  # [USED]
    out["xchacha20"] = ChaCha20.new(key=_key(256), nonce=os.urandom(24)).encrypt(data)  # [USED] 24-byte nonce selects XChaCha20
    out["salsa20"] = Salsa20.new(key=_key(256), nonce=os.urandom(8)).encrypt(data)  # [USED]
    out["xsalsa20-poly1305"] = nacl.secret.SecretBox(_key(256)).encrypt(data)  # [USED]
    out["rc4-m2"] = EVP.Cipher(alg="rc4", key=_key(128), iv=b"", op=1).update(data)  # [USED]
    return out


# ---------------------------------------------------------------------------
# AEADs
# ---------------------------------------------------------------------------
def aead_ciphers(data: bytes, aad: bytes) -> Dict[str, bytes]:
    out = {}
    n12, n15, n24 = os.urandom(12), os.urandom(15), os.urandom(24)  # [USED]
    out["aes-256-gcm"] = AESGCM(_key(256)).encrypt(n12, data, aad)  # [USED]
    out["aes-128-gcm-siv"] = AESGCMSIV(_key(128)).encrypt(n12, data, aad)  # [USED]
    out["aes-256-ocb3"] = AESOCB3(_key(256)).encrypt(n12, data, aad)  # [USED]
    out["aes-128-ccm"] = AESCCM(_key(128), tag_length=16).encrypt(n12, data, aad)  # [USED]
    out["aes-256-ccm8"] = AESCCM(_key(256), tag_length=8).encrypt(n12, data, aad)  # [USED] CCM-8
    out["aes-siv"] = AESSIV(_key(512)).encrypt(data, [aad, n12])  # [USED]
    out["chacha20-poly1305"] = ChaCha20Poly1305(_key(256)).encrypt(n12, data, aad)  # [USED]
    out["xchacha20-poly1305"] = ChaCha20_Poly1305.new(key=_key(256), nonce=n24).encrypt(data)  # [USED]
    out["xchacha20-poly1305-nacl"] = nacl.secret.Aead(_key(256)).encrypt(data, aad)  # [USED]
    out["aes-256-eax"] = AES.new(_key(256), AES.MODE_EAX, nonce=n15).encrypt_and_digest(data)[0]  # [USED]
    out["ascon-128"] = ascon.ascon_encrypt(_key(128), os.urandom(16), aad, data, variant="Ascon-128")  # [USED]
    out["ascon-128a"] = ascon.ascon_encrypt(_key(128), os.urandom(16), aad, data, variant="Ascon-128a")  # [USED]
    out["a128cbc-hs256"] = _aes_cbc_hmac_sha256(_key(256), os.urandom(16), data, aad)
    return out


def _aes_cbc_hmac_sha256(key32: bytes, iv: bytes, data: bytes, aad: bytes) -> bytes:
    """JWE A128CBC-HS256: AES-128-CBC then HMAC-SHA-256 over AAD || IV || CT || AL."""
    import hmac, hashlib, struct
    mac_key, enc_key = key32[:16], key32[16:]
    padder = padding.PKCS7(128).padder()  # [USED]
    ct = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor().update(padder.update(data) + padder.finalize())  # [USED]
    al = struct.pack(">Q", len(aad) * 8)
    tag = hmac.new(mac_key, aad + iv + ct + al, hashlib.sha256).digest()[:16]  # [USED]
    return iv + ct + tag


# ---------------------------------------------------------------------------
# ciphers only available on the HSM: spec strings travel over the wire
# ---------------------------------------------------------------------------
HSM_CIPHER_SPECS = {
    "serpent": "Serpent/CBC/PKCS7Padding",  # [USED]
    "threefish": "Threefish-512/CTR/NoPadding",  # [USED]
    "cast256": "CAST6/CBC/PKCS7Padding",  # [USED] CAST-256
    "rc5": "RC5/CBC/PKCS5Padding",  # [USED]
    "rc6": "RC6/CBC/PKCS5Padding",  # [USED]
    "skipjack": "Skipjack/CBC/PKCS5Padding",  # [UNUSED]
    "tea": "TEA/ECB/NoPadding",  # [UNUSED]
    "xxtea": "XXTEA/ECB/NoPadding",  # [UNUSED]
    "mars": "MARS/CBC/PKCS7Padding",  # [UNUSED]
    "lea": "LEA/GCM/NoPadding",  # [UNUSED]
    "hight": "HIGHT/CBC/PKCS5Padding",  # [UNUSED]
    "present": "PRESENT/ECB/NoPadding",  # [UNUSED]
    "simon": "SIMON128/CTR/NoPadding",  # [UNUSED]
    "speck": "SPECK128/CTR/NoPadding",  # [UNUSED]
    "misty1": "MISTY1/CBC/PKCS5Padding",  # [UNUSED]
    "kasumi": "KASUMI/CBC/NoPadding",  # [UNUSED]
    "hc256": "HC-256",  # [UNUSED]
    "rabbit": "Rabbit",  # [UNUSED]
    "sosemanuk": "Sosemanuk",  # [UNUSED]
    "grain": "Grain-128",  # [UNUSED]
    "trivium": "Trivium",  # [UNUSED]
    "a51": "A5/1",  # [UNUSED]
    "snow3g": "SNOW3G",  # [UNUSED]
    "zuc": "ZUC-128",  # [UNUSED]
    "chacha12": "ChaCha12",  # [UNUSED]
    "aegis": "AEGIS-128L",  # [UNUSED]
    "deoxys": "Deoxys-II-256-128",  # [UNUSED]
}


def hsm_encrypt(spec_name: str, data: bytes) -> bytes:
    import json
    import urllib.request
    spec = HSM_CIPHER_SPECS[spec_name]
    req = urllib.request.Request("https://hsm.internal/v1/encrypt", data=json.dumps({"transformation": spec, "data": data.hex()}).encode(), method="POST")
    return urllib.request.urlopen(req).read()


def run_transformation(spec: str, data: bytes) -> bytes:
    """Execute a JCA-style 'ALG/MODE/PADDING' string with the cryptography backend."""
    alg, mode, pad_name = parse(spec)
    algo_cls = {"AES": algorithms.AES, "DESede": TripleDES, "DES": lambda k: TripleDES(k * 3), "Blowfish": Blowfish}[alg]  # [USED]
    key = _key({"AES": 256, "DESede": 192, "DES": 64, "Blowfish": 128}[alg])
    block = 128 if alg == "AES" else 64
    if pad_name.startswith("PKCS"):
        p = padding.PKCS7(block).padder()  # [USED] PKCS5Padding is PKCS7 for 8-byte blocks
        data = p.update(data) + p.finalize()
    elif pad_name == "X923Padding":
        p = padding.ANSIX923(block).padder()  # [USED]
        data = p.update(data) + p.finalize()
    iv = os.urandom(block // 8)
    mode_obj = {"CBC": lambda: modes.CBC(iv), "GCM": lambda: modes.GCM(iv[:12]), "CTR": lambda: modes.CTR(iv), "ECB": modes.ECB}[mode]()  # [USED]
    return Cipher(algo_cls(key), mode_obj).encryptor().update(data)  # [USED]


def encrypt_volume(data: bytes) -> Dict[str, bytes]:
    alg, mode, _ = parse(BACKUP_CONFIG["transformation"])
    key = _key(512) if mode == "XTS" else _key(256)
    cipher = Cipher(getattr(algorithms, alg)(key), getattr(modes, mode)(os.urandom(16)))  # [USED] AES/XTS from config
    out = {"volume": cipher.encryptor().update(data.ljust(32, b"\x00"))}
    out["kek"] = aes_key_wrap(_key(256), key[:32])  # [USED]
    for name in ("serpent", "threefish", "cast256", "rc5", "rc6"):
        out[name] = hsm_encrypt(name, data)
    built = (build_transformation("CBC"), build_transformation("GCM"), build_transformation("CTR"), build_transformation("ECB"))  # [USED]
    from_enum = (Transformation.AES_GCM, Transformation.AES_CBC, Transformation.AES_CTR, Transformation.AES_ECB, Transformation.DESEDE_CBC, Transformation.DES_CBC, Transformation.BLOWFISH_CBC)  # [USED]
    for spec in built + tuple(t.value for t in from_enum):
        out[spec] = run_transformation(spec, data)
    return out


if __name__ == "__main__":
    sample = b"backup-chunk-000001" * 4
    print(len(aes_modes(sample)), len(legacy_block_ciphers(sample)), len(stream_ciphers(sample)), len(aead_ciphers(sample, b"hdr")))
    print(key_wrapping(_key(256), _key(256)), format_preserving(_key(128), "4111111111111111"))
    print(encrypt_volume(sample).keys())
