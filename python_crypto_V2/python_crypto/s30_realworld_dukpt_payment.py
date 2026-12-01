#!/usr/bin/env python3
# s30_realworld_dukpt_payment — payment-terminal DUKPT (ANSI X9.24) data-key derivation and track
# data decryption, in the style of a production terminal-management library. Module-level DES /
# 3DES constants, a transformation-like string built piece by piece, branching on key length,
# introspection of the key object, and a deep call chain (decrypt -> derive_session_key ->
# non_reversible_keygen -> tdes_encrypt) where the only crypto sits at the leaf. Most of the file
# is XOR and byte juggling with no algorithm names.
"""DUKPT key derivation and decryption for card-reader terminals."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from Crypto.Cipher import DES, DES3  # [USED]

ALG_DES = "DES"  # [USED] selects the single-DES leaf for 8-byte keys
ALG_TRIPLE_DES = "DESede"  # [USED] selects the two-key 3DES leaf for 16-byte keys
DES_MODE_ECB = "ECB"  # [UNUSED] declared with the others, never used by any call
DES_MODE_CBC = "CBC"  # [USED] part of the decryption transformation
DES_NO_PADDING = "NoPadding"  # [USED] part of the decryption transformation

KEY_MASK = bytes([0xC0, 0xC0, 0xC0, 0xC0, 0, 0, 0, 0, 0xC0, 0xC0, 0xC0, 0xC0, 0, 0, 0, 0])
PIN_KEY_VARIANT = bytes([0, 0, 0, 0, 0, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0, 0])


@dataclass
class TerminalKey:
    """A working key plus the algorithm name that was chosen for it."""
    material: bytes
    algorithm: str


def decrypt_track(ksn_hex: str, bdk_hex: str, cipher_hex: str) -> str:
    """Entry point: decrypt track data sent by a terminal."""
    ksn = bytes.fromhex(ksn_hex)
    cipher_text = bytes.fromhex(cipher_hex)
    bdk = bytes.fromhex(bdk_hex)
    ipek = derive_initial_key(ksn, bdk)
    session_key = derive_session_key(ksn, ipek)
    return tdes_decrypt(cipher_text, session_key).hex().upper()


def pin_encryption_key(ksn_hex: str, bdk_hex: str) -> bytes:
    """Entry point: derive the key used to encrypt a PIN block."""
    ksn = bytes.fromhex(ksn_hex)
    ipek = derive_initial_key(ksn, bytes.fromhex(bdk_hex))
    key = bytearray(derive_session_key(ksn, ipek))
    for i in range(len(key)):
        key[i] ^= PIN_KEY_VARIANT[i]
    return bytes(key)


def derive_session_key(ksn: bytes, ipek: bytes) -> bytes:
    key = bytearray(ipek[:16])
    counter = bytearray([ksn[7] & 0x1F, ksn[8], ksn[9]])
    reg = bytearray(ksn[2:8])
    reg[5] &= 0xE0

    shift = 0x10
    while shift > 0:
        if counter[0] & shift:
            reg[5] |= shift
            key = non_reversible_keygen(key, reg)
        shift >>= 1
    shift = 0x80
    while shift > 0:
        if counter[1] & shift:
            reg[6] |= shift
            key = non_reversible_keygen(key, reg)
        shift >>= 1
    shift = 0x80
    while shift > 0:
        if counter[2] & shift:
            reg[7] |= shift
            key = non_reversible_keygen(key, reg)
        shift >>= 1

    key[5] ^= 0xFF
    key[13] ^= 0xFF
    return tdes_encrypt(bytes(key), bytes(key))


def non_reversible_keygen(key: bytearray, reg: bytearray) -> bytearray:
    key_left = bytearray(key[:8])
    tmp = bytearray(reg[i] ^ key[8 + i] for i in range(8))
    right = bytearray(tdes_encrypt(bytes(tmp), bytes(key_left)))
    for i in range(8):
        right[i] ^= key[8 + i]

    for i in range(4):
        key_left[i] ^= 0xC0
        key[8 + i] ^= 0xC0
    tmp = bytearray(reg[i] ^ key[8 + i] for i in range(8))
    left = bytearray(tdes_encrypt(bytes(tmp), bytes(key_left)))
    for i in range(8):
        key[i] = left[i] ^ key[8 + i]
    key[8:16] = right
    return key


def derive_initial_key(ksn: bytes, bdk: bytes) -> bytes:
    reg = bytearray(ksn[:8])
    work = bytearray(bdk)
    reg[7] &= 0xE0
    first = tdes_encrypt(bytes(reg), bytes(work))
    result = first[:8]
    for i in range(len(work)):
        work[i] ^= KEY_MASK[i % len(KEY_MASK)]
    second = tdes_encrypt(bytes(reg), bytes(work))
    return result + second[:8]


# --- leaf crypto: single DES for 8-byte keys, two-key 3DES for 16-byte keys ---------------------

def tdes_encrypt(data: bytes, key: bytes) -> bytes:
    if len(key) == 8:
        cipher = DES.new(key, DES.MODE_ECB)  # [USED] single DES (ALG_DES)
    else:
        k24 = key[:16] + key[:8]
        cipher = DES3.new(k24, DES3.MODE_ECB)  # [USED] two-key 3DES (ALG_TRIPLE_DES)
    return cipher.encrypt(data)


def resolve_key(key: bytes) -> TerminalKey:
    if len(key) == 8:
        return TerminalKey(key, ALG_DES)  # [USED] DES for 8-byte keys
    return TerminalKey(key[:16] + key[:8], ALG_TRIPLE_DES)  # [USED] 3DES for 16-byte keys


def tdes_decrypt(data: bytes, key: bytes) -> bytes:
    k = resolve_key(key)

    # algorithm taken from the key object at run time, then the transformation string is assembled
    if k.algorithm.startswith(ALG_DES):
        parts = [k.algorithm, "/", DES_MODE_CBC, "/", DES_NO_PADDING]
        transformation = "".join(parts)
    else:
        transformation = k.algorithm
    print("using", transformation)

    iv = bytes(8)
    if k.algorithm == ALG_DES:
        cipher = DES.new(k.material, DES.MODE_CBC, iv)  # [USED] DES-CBC, no padding
    else:
        cipher = DES3.new(k.material, DES3.MODE_CBC, iv)  # [USED] 3DES-CBC, no padding
    return cipher.decrypt(data)


def bytes_to_hex(b: bytes) -> str:
    return b.hex().upper()


def maybe_pad(data: bytes, block: int = 8) -> Optional[bytes]:
    if len(data) % block == 0:
        return data
    return data + bytes(block - len(data) % block)
