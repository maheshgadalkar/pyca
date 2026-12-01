#!/usr/bin/env python3
# s26_env_and_cli — command-line checksum / encrypt tool. Algorithms come from environment
# variables and CLI flags with defaults, an allow-list, a --legacy switch and a variable that is read
# from the environment but never used. Defaults and the allow-list entries that reach hashlib / hmac
# / the cipher factory are USED; the unused environment read is UNUSED.
"""checksum tool: python s26_env_and_cli.py --digest sha512 file ..."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import sys
from typing import List

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # [USED]

DEFAULT_DIGEST = "sha256"  # [USED] default for --digest
DEFAULT_MAC = "sha256"  # [USED] default for --mac
DEFAULT_CIPHER = "aes-256-gcm"  # [USED] default for --cipher

DIGEST_ALLOW = {"sha256", "sha384", "sha512", "sha3_256"}  # [USED] values the validator accepts
LEGACY_ONLY = {"md5", "sha1"}  # [USED] accepted only with --legacy

UNUSED_ENV = os.environ.get("ACME_UNUSED_ALGO", "ripemd160")  # [UNUSED] read, never consulted again


def parse(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="checksum and encrypt files")
    p.add_argument("--digest", default=os.environ.get("ACME_DIGEST", DEFAULT_DIGEST))  # [USED] env overrides the default
    p.add_argument("--mac", default=os.environ.get("ACME_MAC", DEFAULT_MAC))  # [USED] env overrides the default
    p.add_argument("--cipher", default=os.environ.get("ACME_CIPHER", DEFAULT_CIPHER))  # [USED] env overrides the default
    p.add_argument("--legacy", action="store_true", help="allow md5 / sha1 for old manifests")
    p.add_argument("files", nargs="*")
    return p.parse_args(argv)


def validate(ns: argparse.Namespace) -> None:
    allowed = set(DIGEST_ALLOW)
    if ns.legacy:
        allowed |= LEGACY_ONLY
    if ns.digest not in allowed:
        raise SystemExit(f"digest not permitted: {ns.digest}")


def checksum(ns: argparse.Namespace, data: bytes) -> str:
    return hashlib.new(ns.digest, data).hexdigest()  # [USED] name from env / CLI


def mac(ns: argparse.Namespace, key: bytes, data: bytes) -> str:
    return hmac.new(key, data, ns.mac).hexdigest()  # [USED] name from env / CLI


def encrypt(ns: argparse.Namespace, key: bytes, data: bytes) -> bytes:
    nonce = os.urandom(12)
    if ns.cipher == "aes-256-gcm":
        return nonce + AESGCM(key).encrypt(nonce, data, None)  # [USED] AES-GCM branch
    if ns.cipher == "chacha20-poly1305":
        return nonce + ChaCha20Poly1305(key).encrypt(nonce, data, None)  # [USED] ChaCha20-Poly1305 branch
    raise SystemExit(f"unsupported cipher: {ns.cipher}")


def main(argv: List[str]) -> int:
    ns = parse(argv)
    validate(ns)
    for path in ns.files:
        data = open(path, "rb").read()
        print(ns.digest, checksum(ns, data), path)
        print(ns.mac, mac(ns, b"k" * 32, data))
        print(len(encrypt(ns, os.urandom(32), data)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
