#!/usr/bin/env python3
# s25_string_building — algorithm names assembled at runtime: concatenation, f-strings, % and
# str.format, join, upper / lower / replace / strip, slicing, regex extraction from a header, an
# int-to-name table, a char list, a reversed string, a base64 config value and a URL query parameter.
# The scanner has to resolve the final name. Names that are built but never passed on are [UNUSED].
"""Dynamic algorithm-name construction."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # [USED]

DATA = b"payload"
KEY = b"\x00" * 32


# 1. concatenation -> "sha256"
def concat_digest() -> str:
    prefix = "sha"  # [USED] first half of the name
    bits = "256"  # [USED] second half of the name
    return hashlib.new(prefix + bits, DATA).hexdigest()  # [USED] resolves to sha256


# 2. f-string with an int -> "sha384"
def fstring_digest(size: int = 384) -> str:
    return hashlib.new(f"sha{size}", DATA).hexdigest()  # [USED] resolves to sha384 for the default


# 3. percent-format and str.format -> "sha512" / "sha3_256"
def format_digests() -> tuple:
    a = hashlib.new("sha%d" % 512, DATA).hexdigest()  # [USED] resolves to sha512
    b = hashlib.new("{}{}_{}".format("sha", 3, 256), DATA).hexdigest()  # [USED] resolves to sha3_256
    return a, b


# 4. normalise whatever the caller passes -> "sha3_256"
def normalised(raw: str) -> str:
    name = raw.strip().lower().replace("-", "_")  # " SHA3-256 " -> "sha3_256"
    return hashlib.new(name, DATA).hexdigest()  # [USED] name normalised from the argument


def call_normalised() -> str:
    return normalised(" SHA3-256 ")  # [USED] passes sha3-256


# 5. slice of a longer spec -> "sha1"
def sliced() -> str:
    spec = "sha1:legacy:v2"  # [USED] spec string, first field is the digest
    return hashlib.new(spec[:4], DATA).hexdigest()  # [USED] resolves to sha1


# 6. regex extraction from a header -> "sha256"
HEADER_RE = re.compile(r"digest-alg=([a-z0-9_]+)")


def from_header() -> str:
    header = "X-Meta: digest-alg=sha256; kid=2026-10"  # [USED] header value carries the name
    name = HEADER_RE.search(header).group(1)
    return hashlib.new(name, DATA).hexdigest()  # [USED] resolves to sha256


# 7. int table: bit size -> hashlib name
BITS_TO_NAME = {256: "sha256", 384: "sha384", 512: "sha512"}  # [USED] only 256 is ever looked up below


def by_bits(bits: int = 256) -> str:
    return hashlib.new(BITS_TO_NAME[bits], DATA).hexdigest()  # [USED] lookup of the table above


# 8. characters joined -> "md5"
def from_chars() -> str:
    letters = ["m", "d", "5"]  # [USED] spelled out one letter at a time
    return hashlib.new("".join(letters), DATA).hexdigest()  # [USED] resolves to md5 (legacy interop)


# 9. reversed string -> "sha1"
def reversed_name() -> str:
    backwards = "1ahs"  # [USED] reversed spelling
    return hashlib.new(backwards[::-1], DATA).hexdigest()  # [USED] resolves to sha1


# 10. base64 config value -> "sha512"
def from_b64_config() -> str:
    encoded = "c2hhNTEy"  # [USED] base64 of the digest name
    name = base64.b64decode(encoded).decode()
    return hmac.new(KEY, DATA, name).hexdigest()  # [USED] HMAC digest resolves to sha512


# 11. URL query parameter -> "sha512"
def from_query() -> str:
    url = "https://files.acme.example/verify?hash=sha512&mode=strict"  # [USED] query carries the name
    name = parse_qs(urlparse(url).query)["hash"][0]
    return hashlib.new(name, DATA).hexdigest()  # [USED] resolves to sha512


# 12. cipher class chosen by name with getattr -> algorithms.AES / algorithms.Camellia
def cipher_by_name(name: str = "AES") -> Cipher:
    cls = getattr(algorithms, name)  # [USED] dynamic lookup in the cryptography algorithms module
    return Cipher(cls(KEY), modes.CBC(b"\x00" * 16))  # [USED] CBC with the chosen block cipher


def call_cipher_by_name() -> Cipher:
    return cipher_by_name("Camellia")  # [USED] passes Camellia


# 13. pieces that are defined but never joined
UNJOINED_PREFIX = "hmac"  # [UNUSED] never concatenated with a digest
UNJOINED_DIGEST = "md4"  # [UNUSED] never passed to any API
DEAD_FORMAT = "sha%d"  # [UNUSED] format string with no caller


if __name__ == "__main__":
    print(concat_digest(), fstring_digest(), call_normalised(), sliced(), from_header())
