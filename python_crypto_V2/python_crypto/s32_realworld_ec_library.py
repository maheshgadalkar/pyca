# Copyright 2020 Acme Ledger Labs.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in
# compliance with the License. You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under the License
# is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied. See the License for the specific language governing permissions and limitations.
#
# s32_realworld_ec_library — low-level secp256k1 ECDSA / ECDH / public-key-recovery library built on
# python-ecdsa, coincurve and cryptography. Algorithms are carried mostly by CLASS and TYPE names
# (ecdsa.SigningKey, ecdsa.SECP256k1, hashlib.sha256, a statically imported keccak256, ec.ECDH,
# ec.SECP256K1) rather than by strings. A few strings remain: "ECDSA", "secp256k1", "coincurve".
"""secp256k1 key management, deterministic signing, ECDH and public-key recovery.

Earlier drafts used secp256r1 with SHA-512; that code was removed.  [COMMENT]
"""
from __future__ import annotations

import hashlib
import importlib
import os
import threading
from pathlib import Path
from typing import Optional, Tuple

import ecdsa  # [USED]
from ecdsa import SECP256k1, SigningKey, VerifyingKey  # [USED]
from ecdsa.util import sigdecode_string, sigencode_string  # [USED]
from Crypto.Hash import keccak  # [USED]
from cryptography.hazmat.primitives.asymmetric import ec  # [USED]
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # [USED]
from cryptography.hazmat.primitives import hashes  # [USED]

ALGORITHM = "ECDSA"  # [USED] named in log lines and the key-store header
CURVE_NAME = "secp256k1"  # [USED] passed to ec.get_curve_for_oid / ecdsa curve lookup
PROVIDER = "coincurve"  # [USED] module checked by the lazy initialiser below


def keccak256(data: bytes) -> bytes:
    """Ethereum-style Keccak-256 (not the same function as SHA3-256)."""
    return keccak.new(data=data, digest_bits=256).digest()  # [USED] Keccak-256


# --------------------------------------------------------------------------------------------
# Lazily initialised curve parameters (initialisation-on-demand)
# --------------------------------------------------------------------------------------------
class Parameters:
    CURVE = None
    CURVE_ORDER = 0
    HALF_CURVE_ORDER = 0
    _lock = threading.Lock()
    _ready = False

    @classmethod
    def ensure(cls) -> None:
        if cls._ready:
            return
        with cls._lock:
            if cls._ready:
                return
            try:
                importlib.import_module(PROVIDER)  # [USED] reflection-style provider check
            except ImportError as e:
                raise RuntimeError("coincurve is not available on the path") from e
            cls.CURVE = SECP256k1  # [USED] secp256k1 curve object
            cls.CURVE_ORDER = SECP256k1.order
            cls.HALF_CURVE_ORDER = cls.CURVE_ORDER >> 1
            if cls.CURVE_ORDER >= SECP256k1.curve.p():
                raise RuntimeError("secp256k1.n should be smaller than secp256k1.q, but is not")
            cls._ready = True


# --------------------------------------------------------------------------------------------
# Low-level helpers
# --------------------------------------------------------------------------------------------
def _decompress_key(x: int, y_bit: bool) -> Optional[Tuple[int, int]]:
    """Return the curve point with the given x and y parity, or None when x is not on the curve."""
    Parameters.ensure()
    curve = SECP256k1.curve
    p = curve.p()
    alpha = (pow(x, 3, p) + curve.a() * x + curve.b()) % p
    beta = pow(alpha, (p + 1) // 4, p)  # square root: p % 4 == 3 for secp256k1
    if (beta * beta) % p != alpha:
        return None
    y = beta if (beta & 1) == int(y_bit) else p - beta
    return x, y


def _recover_from_signature(v: int, r: int, s: int, message_hash: bytes) -> Optional[bytes]:
    """Recover the public key that produced (r, s) over message_hash (SEC1 v2 section 4.1.6)."""
    Parameters.ensure()
    assert v in (0, 1)
    assert r >= 0 and s >= 0
    n = Parameters.CURVE_ORDER
    point = _decompress_key(r, (v & 1) == 1)
    if point is None:
        return None
    R = ecdsa.ellipticcurve.Point(SECP256k1.curve, point[0], point[1], n)
    if R * n != ecdsa.ellipticcurve.INFINITY:
        return None
    e = int.from_bytes(message_hash, "big")
    r_inv = pow(r, -1, n)
    q = (R * s + SECP256k1.generator * ((-e) % n)) * r_inv
    if q == ecdsa.ellipticcurve.INFINITY:
        return None
    return q.x().to_bytes(32, "big") + q.y().to_bytes(32, "big")  # 64 bytes, no 0x04 prefix


def sign_hashed(hash32: bytes, key_pair: "KeyPair") -> "Signature":
    """Deterministic (RFC 6979) ECDSA over an already-hashed message, with low-S normalisation."""
    Parameters.ensure()
    sk = SigningKey.from_string(key_pair.secret_key.bytes_array(), curve=SECP256k1, hashfunc=hashlib.sha256)  # [USED] RFC 6979 uses HMAC-SHA256
    raw = sk.sign_digest_deterministic(hash32, hashfunc=hashlib.sha256, sigencode=sigencode_string)  # [USED] deterministic ECDSA with SHA-256
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")

    # Low-S normalisation: (r, s) and (r, n - s) both verify; only the canonical form is accepted.
    if s > Parameters.HALF_CURVE_ORDER:
        s = Parameters.CURVE_ORDER - s

    # Work backwards to find the recovery id.
    rec_id = -1
    public = key_pair.public_key.bytes_array()
    for i in range(2):
        k = _recover_from_signature(i, r, s, hash32)
        if k is not None and k == public:
            rec_id = i
            break
    if rec_id == -1:
        raise RuntimeError("Unexpected error - could not construct a recoverable key.")
    return Signature(rec_id, r, s)


def sign(data: bytes, key_pair: "KeyPair") -> "Signature":
    """Signs the Keccak-256 hash of the data."""
    return sign_hashed(keccak256(data), key_pair)  # [USED] Keccak-256 pre-hash


def verify_hashed(hash32: bytes, signature: "Signature", public_key: "PublicKey") -> bool:
    Parameters.ensure()
    vk = VerifyingKey.from_string(public_key.bytes_array(), curve=SECP256k1, hashfunc=hashlib.sha256)  # [USED] 64-byte x||y key
    try:
        return vk.verify_digest(signature.r.to_bytes(32, "big") + signature.s.to_bytes(32, "big"), hash32, sigdecode=sigdecode_string)  # [USED] ECDSA verify
    except ecdsa.BadSignatureError:
        return False


def verify(data: bytes, signature: "Signature", public_key: "PublicKey") -> bool:
    return verify_hashed(keccak256(data), signature, public_key)  # [USED] Keccak-256 pre-hash


def calculate_key_agreement(priv: "SecretKey", their_pub: "PublicKey") -> bytes:
    """ECDH key agreement on secp256k1; returns the 32-byte shared secret."""
    if priv is None:
        raise ValueError("missing private key")
    if their_pub is None:
        raise ValueError("missing remote public key")
    private = ec.derive_private_key(int.from_bytes(priv.bytes_array(), "big"), ec.SECP256K1())  # [USED] secp256k1 private key object
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), b"\x04" + their_pub.bytes_array())  # [USED] uncompressed point
    shared = private.exchange(ec.ECDH(), public)  # [USED] ECDH
    return shared


def derive_session_key(shared: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared)  # [USED] HKDF-SHA256 over the ECDH output


# --------------------------------------------------------------------------------------------
# Key and signature value types
# --------------------------------------------------------------------------------------------
class SecretKey:
    """A secp256k1 private key held in a mutable buffer so it can be wiped."""

    __slots__ = ("_key",)

    def __init__(self, material: bytes) -> None:
        if material is None:
            raise ValueError("key material is required")
        if len(material) != 32:
            raise ValueError("secret key must be 32 bytes")
        self._key = bytearray(material)

    def destroy(self) -> None:
        if self._key is not None:
            for i in range(len(self._key)):
                self._key[i] = 0  # zeroise
            self._key = None

    @classmethod
    def from_integer(cls, value: int) -> "SecretKey":
        if value is None:
            raise ValueError("key integer is required")
        raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
        if len(raw) > 32:
            raise ValueError("key integer is too large")
        return cls(raw.rjust(32, b"\x00"))

    @classmethod
    def from_bytes(cls, material: bytes) -> "SecretKey":
        return cls(bytes(material))

    @classmethod
    def generate(cls) -> "SecretKey":
        sk = SigningKey.generate(curve=SECP256k1)  # [USED] secp256k1 key generation
        return cls(sk.to_string())

    @classmethod
    def load(cls, path: Path) -> "SecretKey":
        """Loads a hex-encoded key from a file; the transfer buffer is wiped afterwards."""
        buf = bytearray(path.read_bytes().strip())
        try:
            if len(buf) != 64:
                raise ValueError("invalid key file")
            return cls.from_bytes(bytes.fromhex(buf.decode("ascii")))
        finally:
            for i in range(len(buf)):
                buf[i] = 0

    def store(self, path: Path) -> None:
        self._require_alive()
        hex_bytes = bytearray(bytes(self._key).hex().encode("ascii"))
        try:
            path.write_bytes(bytes(hex_bytes))
        finally:
            for i in range(len(hex_bytes)):
                hex_bytes[i] = 0

    def _require_alive(self) -> None:
        if self._key is None:
            raise RuntimeError("SecretKey has been destroyed")

    def bytes_array(self) -> bytes:
        self._require_alive()
        return bytes(self._key)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecretKey):
            return False
        self._require_alive()
        other._require_alive()
        return bytes(self._key) == bytes(other._key)

    def __hash__(self) -> int:
        self._require_alive()
        return hash(bytes(self._key))  # [FP] Python hash(), not a digest


class PublicKey:
    """A secp256k1 public key: 64 bytes, x || y."""

    BYTE_LENGTH = 64
    __slots__ = ("_key",)

    def __init__(self, material: bytes) -> None:
        if material is None:
            raise ValueError("key material is required")
        if len(material) != self.BYTE_LENGTH:
            raise ValueError(f"Key must be {self.BYTE_LENGTH} bytes long, got {len(material)}")
        self._key = bytes(material)

    @classmethod
    def from_secret_key(cls, secret_key: SecretKey) -> "PublicKey":
        Parameters.ensure()
        d = int.from_bytes(secret_key.bytes_array(), "big")
        if d.bit_length() > Parameters.CURVE_ORDER.bit_length():
            d %= Parameters.CURVE_ORDER
        point = SECP256k1.generator * d  # [USED] scalar multiplication on secp256k1
        return cls(point.x().to_bytes(32, "big") + point.y().to_bytes(32, "big"))

    @classmethod
    def from_bytes(cls, material: bytes) -> "PublicKey":
        return cls(material)

    @classmethod
    def from_integer(cls, value: int) -> "PublicKey":
        raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
        return cls(raw[-cls.BYTE_LENGTH:].rjust(cls.BYTE_LENGTH, b"\x00"))

    @classmethod
    def recover_from_signature(cls, data: bytes, signature: "Signature") -> Optional["PublicKey"]:
        """Recovers the signer's public key from a signature over the Keccak-256 hash of the data."""
        return cls.recover_from_hash_and_signature(keccak256(data), signature)  # [USED] Keccak-256 pre-hash

    @classmethod
    def recover_from_hash_and_signature(cls, hash32: bytes, signature: "Signature") -> Optional["PublicKey"]:
        raw = _recover_from_signature(signature.v, signature.r, signature.s, hash32)
        return cls(raw) if raw is not None else None

    def bytes_array(self) -> bytes:
        return self._key

    def to_hex_string(self) -> str:
        return "0x" + self._key.hex()

    def to_ec_point_bytes(self) -> bytes:
        return b"\x04" + self._key  # uncompressed-point prefix

    def __eq__(self, other: object) -> bool:
        return isinstance(other, PublicKey) and self._key == other._key

    def __hash__(self) -> int:
        return hash(self._key)  # [FP] Python hash(), not a digest

    def __repr__(self) -> str:
        return f"PublicKey({self.to_hex_string()})"


class KeyPair:
    """A secp256k1 key pair."""

    __slots__ = ("secret_key", "public_key")

    def __init__(self, secret_key: SecretKey, public_key: PublicKey) -> None:
        if secret_key is None or public_key is None:
            raise ValueError("both keys are required")
        self.secret_key = secret_key
        self.public_key = public_key

    @classmethod
    def create(cls, secret_key: SecretKey, public_key: PublicKey) -> "KeyPair":
        return cls(secret_key, public_key)

    @classmethod
    def from_secret_key(cls, secret_key: SecretKey) -> "KeyPair":
        return cls(secret_key, PublicKey.from_secret_key(secret_key))

    @classmethod
    def random(cls) -> "KeyPair":
        """Generates a new key pair; entropy is drawn from the operating system."""
        Parameters.ensure()
        sk = SigningKey.generate(curve=SECP256k1, entropy=os.urandom)  # [USED] secp256k1 key generation with OS entropy
        vk = sk.get_verifying_key()
        return cls(SecretKey(sk.to_string()), PublicKey(vk.to_string()))

    @classmethod
    def load(cls, path: Path) -> "KeyPair":
        return cls.from_secret_key(SecretKey.load(path))

    def store(self, path: Path) -> None:
        self.secret_key.store(path)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, KeyPair) and self.secret_key == other.secret_key and self.public_key == other.public_key

    def __hash__(self) -> int:
        return hash((self.secret_key, self.public_key))  # [FP] Python hash(), not a digest


class Signature:
    """A secp256k1 recoverable signature: 32-byte r, 32-byte s and a one-byte recovery id v."""

    __slots__ = ("v", "r", "s")

    def __init__(self, v: int, r: int, s: int) -> None:
        Parameters.ensure()
        if v not in (0, 1):
            raise ValueError(f"Invalid v-value, should be 0 or 1, got {v}")
        if not (1 <= r < Parameters.CURVE_ORDER):
            raise ValueError(f"Invalid r-value, should be >= 1 and < {Parameters.CURVE_ORDER}, got {r}")
        if not (1 <= s < Parameters.CURVE_ORDER):
            raise ValueError(f"Invalid s-value, should be >= 1 and < {Parameters.CURVE_ORDER}, got {s}")
        self.v = v
        self.r = r
        self.s = s

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Signature":
        if raw is None:
            raise ValueError("signature bytes are required")
        if len(raw) != 65:
            raise ValueError(f"Signature must be 65 bytes, but got {len(raw)} instead")
        return cls(raw[64], int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:64], "big"))

    @classmethod
    def create(cls, v: int, r: int, s: int) -> "Signature":
        return cls(v, r, s)

    def is_canonical(self) -> bool:
        """The canonical form has s less than or equal to half the curve order."""
        return self.s <= Parameters.HALF_CURVE_ORDER

    def to_bytes(self) -> bytes:
        return self.r.to_bytes(32, "big") + self.s.to_bytes(32, "big") + bytes([self.v])

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Signature) and (self.r, self.s, self.v) == (other.r, other.s, other.v)

    def __hash__(self) -> int:
        return hash((self.r, self.s, self.v))  # [FP] Python hash(), not a digest

    def __repr__(self) -> str:
        return f"Signature(r={self.r}, s={self.s}, v={self.v})"


# --------------------------------------------------------------------------------------------
# Convenience wrappers
# --------------------------------------------------------------------------------------------
def address_from_public_key(public_key: PublicKey) -> str:
    """Ethereum-style address: the last 20 bytes of the Keccak-256 of the 64-byte public key."""
    return "0x" + keccak256(public_key.bytes_array())[-20:].hex()  # [USED] Keccak-256 address derivation


def sign_message(message: bytes, key_pair: KeyPair) -> bytes:
    return sign(message, key_pair).to_bytes()


def verify_message(message: bytes, signature_bytes: bytes, public_key: PublicKey) -> bool:
    return verify(message, Signature.from_bytes(signature_bytes), public_key)


def recover_signer(message: bytes, signature_bytes: bytes) -> Optional[str]:
    pub = PublicKey.recover_from_signature(message, Signature.from_bytes(signature_bytes))
    return address_from_public_key(pub) if pub is not None else None


def fast_sign(secret: bytes, hash32: bytes) -> bytes:
    """Same curve through the coincurve binding (libsecp256k1), used for bulk signing."""
    import coincurve  # [USED] lazy import of the provider
    return coincurve.PrivateKey(secret).sign_recoverable(hash32, hasher=None)  # [USED] secp256k1 recoverable ECDSA


def self_test() -> bool:
    pair = KeyPair.random()
    sig = sign(b"self-test", pair)
    return verify(b"self-test", sig, pair.public_key) and sig.is_canonical()


# Notes (documentation only):
#   SHA3-256 is not Keccak-256; the padding differs, so addresses would not match.  [COMMENT]
#   secp256r1 (P-256) signatures are handled by the separate TLS code path.         [COMMENT]


if __name__ == "__main__":
    print(self_test(), ALGORITHM, CURVE_NAME)
