#!/usr/bin/env python3
# s16_patterns_oop — crypto hidden behind OOP indirection: a strategy hierarchy (base class with
# an overridden algorithm in a subclass), an abstract factory, a registry, a builder, an enum whose
# members carry an algorithm property, and a tiny DI container wiring a cipher. Algorithms that are
# resolved and reach a real API are [USED]; a registry entry that is registered but never resolved
# is [UNUSED].
"""Object-oriented crypto strategy / factory / registry / DI sample."""
from __future__ import annotations

import abc
import enum
import hashlib  # [USED]
import hmac  # [USED]
import os
from typing import Callable, Dict, Type

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # [USED]


# ---------------------------------------------------------------------------
# strategy: base digest, overridden algorithm in subclasses
# ---------------------------------------------------------------------------
class DigestStrategy(abc.ABC):
    algorithm = "sha256"  # [USED] base default, used by Sha256Strategy

    def digest(self, data: bytes) -> str:
        return hashlib.new(self.algorithm, data).hexdigest()  # [USED] strategy call site


class Sha256Strategy(DigestStrategy):
    algorithm = "sha256"  # [USED] overrides base with the same name


class Sha3Strategy(DigestStrategy):
    algorithm = "sha3_512"  # [USED] overridden algorithm


class Blake2Strategy(DigestStrategy):
    algorithm = "blake2b"  # [USED]


class RetiredStrategy(DigestStrategy):
    algorithm = "md5"  # [UNUSED] class defined but never instantiated or resolved


# ---------------------------------------------------------------------------
# abstract factory + registry
# ---------------------------------------------------------------------------
class AeadFactory(abc.ABC):
    @abc.abstractmethod
    def build(self, key: bytes):
        ...


class AesGcmFactory(AeadFactory):
    def build(self, key: bytes):
        return AESGCM(key)  # [USED] AES-256-GCM factory product


class ChaChaFactory(AeadFactory):
    def build(self, key: bytes):
        return ChaCha20Poly1305(key)  # [USED] ChaCha20-Poly1305 factory product


AEAD_REGISTRY: Dict[str, Type[AeadFactory]] = {}


def register_aead(name: str) -> Callable[[Type[AeadFactory]], Type[AeadFactory]]:
    def deco(cls: Type[AeadFactory]) -> Type[AeadFactory]:
        AEAD_REGISTRY[name] = cls
        return cls
    return deco


register_aead("aes-256-gcm")(AesGcmFactory)  # [USED] resolved below
register_aead("chacha20-poly1305")(ChaChaFactory)  # [USED] resolved below
register_aead("aes-128-ccm")(AesGcmFactory)  # [UNUSED] registered, never resolved


def seal(name: str, key: bytes, data: bytes) -> bytes:
    factory = AEAD_REGISTRY[name]()  # resolves a registered factory
    nonce = os.urandom(12)
    return nonce + factory.build(key).encrypt(nonce, data, None)  # [USED] AEAD encrypt via factory


# ---------------------------------------------------------------------------
# enum whose members carry an algorithm property
# ---------------------------------------------------------------------------
class MacSuite(enum.Enum):
    STANDARD = ("sha256", 32)  # [USED] digest name selected in mac()
    STRONG = ("sha512", 64)  # [USED]
    LEGACY = ("sha1", 20)  # [UNUSED] enum member never chosen by any caller

    @property
    def digest_name(self) -> str:
        return self.value[0]


def mac(suite: MacSuite, key: bytes, data: bytes) -> str:
    return hmac.new(key, data, suite.digest_name).hexdigest()  # [USED] HMAC digest from enum


# ---------------------------------------------------------------------------
# builder
# ---------------------------------------------------------------------------
class CipherBuilder:
    def __init__(self) -> None:
        self._algo = "aes-256-gcm"  # [USED] builder default reaches seal()
        self._key = b""

    def with_algo(self, name: str) -> "CipherBuilder":
        self._algo = name  # [USED] carries algorithm name into the build
        return self

    def with_key(self, key: bytes) -> "CipherBuilder":
        self._key = key
        return self

    def encrypt(self, data: bytes) -> bytes:
        return seal(self._algo, self._key, data)  # [USED] built cipher runs


# ---------------------------------------------------------------------------
# tiny DI container wiring a digest strategy and an AEAD
# ---------------------------------------------------------------------------
class Container:
    def __init__(self) -> None:
        self._bindings: Dict[str, object] = {}

    def bind(self, key: str, provider: object) -> None:
        self._bindings[key] = provider

    def resolve(self, key: str):
        return self._bindings[key]


def build_container() -> Container:
    c = Container()
    c.bind("digest", Sha3Strategy())  # [USED] wires the SHA3 strategy
    c.bind("aead_factory", AesGcmFactory())  # [USED] wires the AES-GCM factory
    return c


def run_container(c: Container, data: bytes, key: bytes) -> Dict[str, object]:
    digest_strategy: DigestStrategy = c.resolve("digest")
    factory: AeadFactory = c.resolve("aead_factory")
    nonce = os.urandom(12)
    return {
        "digest": digest_strategy.digest(data),  # [USED] resolved strategy runs
        "sealed": nonce + factory.build(key).encrypt(nonce, data, None),  # [USED] resolved AEAD runs
    }


if __name__ == "__main__":
    print(Sha256Strategy().digest(b"x"), Sha3Strategy().digest(b"x")[:16], Blake2Strategy().digest(b"x")[:16])
    print(seal("aes-256-gcm", os.urandom(32), b"hi").hex()[:16])
    print(mac(MacSuite.STANDARD, b"k" * 32, b"hi")[:16], mac(MacSuite.STRONG, b"k" * 32, b"hi")[:16])
    print(CipherBuilder().with_algo("chacha20-poly1305").with_key(os.urandom(32)).encrypt(b"hi").hex()[:16])
    print(run_container(build_container(), b"hi", os.urandom(32))["digest"][:16])
