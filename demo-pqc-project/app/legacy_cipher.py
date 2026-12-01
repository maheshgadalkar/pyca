"""Legacy symmetric encryption (3DES, RC4) - disallowed by NIST SP 800-131A."""
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algorithms


def triple_des_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    # 3DES (TripleDES) is legacy and disallowed for new systems.
    cipher = Cipher(algorithms.TripleDES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(data) + enc.finalize()


def rc4_encrypt(key: bytes, data: bytes) -> bytes:
    # RC4 (ARC4) is broken and must not be used.
    cipher = Cipher(decrepit_algorithms.ARC4(key), mode=None)
    enc = cipher.encryptor()
    return enc.update(data) + enc.finalize()
