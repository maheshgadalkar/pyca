# Copyright 2019 Acme Platform Services.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
# in compliance with the License. You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under the License
# is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
# or implied. See the License for the specific language governing permissions and limitations.
#
# s31_realworld_utility_class — a shared "common_utils / string_utils" module of the kind every
# enterprise code base has: padding, regex replace, HTML escaping, template substitution,
# random-password generation, base64 helpers, file IO, unicode normalisation. About 90 percent is not
# cryptography; the few crypto helpers are buried in the middle. Several names are deliberately
# misleading (random_hash returns a UUID).
"""String and file utilities shared by the platform services."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import random
import re
import secrets
import string
import unicodedata
import uuid
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

# Declared as the generic type, instantiated as the secure one.
RANDOM: random.Random = secrets.SystemRandom()  # [USED] CSPRNG-backed generator used for passwords

UPPERCASE_ALPHA = string.ascii_uppercase
LOWERCASE_ALPHA = string.ascii_lowercase
DIGITS = string.digits
# Used in tests as well
SPECIAL = "".join(chr(c) for c in range(ord("!"), ord("/") + 1))
ALPHANUMERIC = UPPERCASE_ALPHA + LOWERCASE_ALPHA + DIGITS

TEMPLATE_ALLOWED_TAGS: Dict[str, List[str]] = {
    "BLOCKS": ["p", "div", "h1", "h2", "ul", "ol", "li"],
    "FORMATTING": ["b", "i", "u", "em", "strong"],
    "LINKS": ["a"],
    "TABLES": ["table", "tr", "td", "th"],
}

HASH_ALGORITHM = "sha256"  # [USED] consumed by hash_value below


def hash_value(value: str, length: int = 32) -> str:
    """Hashes a value and returns the first ``length`` bytes as hex.

    Historically this function used MD5.  [COMMENT]
    """
    in_bytes = value.encode("utf-8")
    alg = hashlib.new(HASH_ALGORITHM)  # [USED] SHA-256 through the constant above
    alg.update(in_bytes)
    out_bytes = alg.digest()[:length]
    return "".join("%02x" % b for b in out_bytes)


def hash_value_default(value: str) -> str:
    return hash_value(value, 32)


def regex_replace_all(haystack: str, needle_regex: str, replacement: str) -> str:
    """Replaces all matches of a pattern.

    The default ``re.sub`` does not hand the match object to a callback with defaults applied,
    which is why this helper exists.

    :param haystack: the string to search
    :param needle_regex: the regular expression
    :param replacement: the replacement text
    :return: the string with all matches replaced
    """
    return re.compile(needle_regex).sub(replacement, haystack)


def left_pad(value: str, amount: int, fill_character: Optional[str] = None) -> str:
    fill = fill_character if fill_character else " "
    out = ""
    while len(out) + len(value) < amount:
        out += fill
    return out + value


def right_pad(value: str, amount: int, fill_character: Optional[str] = None) -> str:
    fill = fill_character if fill_character else " "
    out = value
    while len(out) < amount:
        out += fill
    return out


def random_string(length: int) -> str:
    return random_string_from_chars(length, ALPHANUMERIC)


def substitute_template(template: str, values: Dict[str, str], html_encode: bool = False) -> str:
    def repl(match: "re.Match[str]") -> str:
        path = match.group(1)
        value = values.get(path, "")
        return html_encode_value(value) if html_encode else value

    return regex_replace_callback(template, r"\{([\w./]+)\}", repl)


def regex_replace_callback(source: Optional[str], regex_string: str, replace_function: Callable[["re.Match[str]"], str]) -> str:
    if source is None or not source.strip():  # avoid errors, save CPU
        return ""
    return re.sub(regex_string, replace_function, source)


def html_encode_value(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def random_hash() -> str:
    """Returns a random identifier. The name says 'hash' but this is a plain UUID, not a digest."""
    return str(uuid.uuid4())  # [FP] name says hash, value is a UUID


def base64_decode(encoded: Optional[str]) -> Optional[str]:
    if encoded is None:
        return None
    return base64.b64decode(encoded.encode()).decode()  # [FP] encoding, not encryption


def base64_encode(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    return base64.b64encode(value.encode()).decode()  # [FP] encoding, not encryption


def base64_encode_file(path: Path) -> str:
    if path is None:
        raise ValueError("Source file is null")
    if not path.exists():
        raise ValueError("Source file does not exist")
    return base64.b64encode(path.read_bytes()).decode()  # [FP] encoding, not encryption


def base64_decode_to_file(encoded: str, target: Path) -> None:
    if target is None:
        raise ValueError("Target file is null")
    if encoded is None:
        raise ValueError("Source data is null")
    target.write_bytes(base64.b64decode(encoded.encode()))  # [FP] encoding, not encryption


def string_from_file(source: Optional[Path], encoding: str = "utf-8") -> Optional[str]:
    if source is None:
        return None
    return source.read_text(encoding=encoding)


def string_to_file(value: Optional[str], destination: Optional[Path], encoding: str = "utf-8") -> None:
    if destination is None:
        raise ValueError("Destination file is null")
    if value is None:
        raise ValueError("Value to write is null")
    destination.write_text(value, encoding=encoding)


def html_to_plain_text(source: Optional[str]) -> str:
    if source is None:
        return ""
    text = re.sub(r"(?i)<br\s*/?>", "\r\n", source)
    text = re.sub(r"(?i)</(p|div|li|tr|h[1-6])>", "\r\n", text)
    text = re.sub(r"<[^>]+>", "", text)
    return html.unescape(text)


def random_strong_password(
    min_len: int,
    max_len: int,
    no_of_caps_alpha: int,
    no_of_lowercase_alpha: int,
    no_of_digits: int,
    no_of_spl_chars: int,
) -> str:
    """Returns a random strong password.

    :param min_len: minimum length
    :param max_len: maximum length
    :param no_of_caps_alpha: minimum number of capitals
    :param no_of_lowercase_alpha: minimum number of lowercase letters
    :param no_of_digits: minimum number of digits
    :param no_of_spl_chars: exact number of special characters
    """
    if min_len > max_len:
        raise ValueError("Min. Length > Max. Length!")
    if no_of_caps_alpha + no_of_lowercase_alpha + no_of_digits + no_of_spl_chars > min_len:
        raise ValueError("Min. Length should be at least the sum of all character classes")
    return _generate_password(min_len, max_len, no_of_caps_alpha, no_of_lowercase_alpha, no_of_digits, no_of_spl_chars)


def random_strong_password_legacy(min_len: int, max_len: int, no_of_caps_alpha: int, no_of_digits: int, no_of_spl_chars: int) -> str:
    """Deprecated: use random_strong_password, which also takes a lowercase count."""
    if min_len > max_len:
        raise ValueError("Min. Length > Max. Length!")
    return _generate_password(min_len, max_len, no_of_caps_alpha, 0, no_of_digits, no_of_spl_chars)


def _generate_password(min_len, max_len, caps, lower, digits, special) -> str:
    upper_letters = random_string_from_chars(caps, UPPERCASE_ALPHA)
    lower_letters = random_string_from_chars(lower, LOWERCASE_ALPHA)
    numbers = random_string_from_chars(digits, DIGITS)
    special_chars = random_string_from_chars(special, SPECIAL)

    fixed = caps + lower + digits + special
    lower_bound = min_len - fixed
    upper_bound = max_len - fixed
    total_chars = random_string_between(lower_bound, upper_bound, ALPHANUMERIC)

    combined = list(upper_letters + lower_letters + numbers + special_chars + total_chars)
    RANDOM.shuffle(combined)
    return "".join(combined)


def random_string_from_chars(count: int, allowed: str) -> str:
    if count == 0:
        return ""
    if count < 0:
        raise ValueError(f"The requested length for the random string was negative: {count}")
    if allowed is None:
        raise ValueError("The char set 'allowed' cannot be None.")
    if len(allowed) == 0:
        raise ValueError("The char set 'allowed' cannot be empty.")
    return "".join(allowed[RANDOM.randrange(len(allowed))] for _ in range(count))


def random_string_between(min_bound: int, max_bound: int, allowed: str) -> str:
    if min_bound == max_bound:
        return random_string_from_chars(min_bound, allowed)
    if min_bound > max_bound:
        raise ValueError(f"The minimum bound ({min_bound}) was larger than the maximum bound ({max_bound}).")
    random_length = min_bound + RANDOM.randrange(max_bound - min_bound + 1)
    return random_string_from_chars(random_length, allowed)


def string_range(begin: str, end: str) -> str:
    if begin > end:
        raise ValueError("The 'begin' character cannot be larger than the 'end' character.")
    return "".join(chr(c) for c in range(ord(begin), ord(end) + 1))


def _hmac_sha256_bytes(key: str, value_to_sign: str) -> bytes:
    secret_key = key.encode("utf-8")
    digest_name = "sha256"  # [USED] HMAC digest name used on the next line
    mac = hmac.new(secret_key, value_to_sign.encode("utf-8"), digest_name)  # [USED] HMAC-SHA256
    return mac.digest()


def generate_hmac_sha256(key: str, value_to_sign: str) -> str:
    try:
        digest = _hmac_sha256_bytes(key, value_to_sign)
        return "".join("%02x" % b for b in digest)
    except (ValueError, TypeError) as e:
        raise RuntimeError("Utils::generate_hmac_sha256::Unable to sign: " + str(e)) from e


def generate_hmac_sha256_base64(key: str, value_to_sign: str) -> str:
    try:
        return base64.b64encode(_hmac_sha256_bytes(key, value_to_sign)).decode()  # [FP] encoding step only
    except (ValueError, TypeError) as e:
        raise RuntimeError("Utils::generate_hmac_sha256_base64::Unable to sign: " + str(e)) from e


def escape_xml(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def regex_quote(unquoted_literal: str) -> str:
    return re.escape(unquoted_literal)


def substring_before(value: Optional[str], separator: Optional[str]) -> Optional[str]:
    if value is None or separator is None:
        return value
    pos = value.find(separator)
    return value if pos < 0 else value[:pos]


def substring_before_last(value: Optional[str], separator: Optional[str]) -> Optional[str]:
    if value is None or separator is None:
        return value
    pos = value.rfind(separator)
    return value if pos < 0 else value[:pos]


def substring_after(value: Optional[str], separator: Optional[str]) -> Optional[str]:
    if value is None or separator is None:
        return value
    pos = value.find(separator)
    return "" if pos < 0 else value[pos + len(separator):]


def substring_after_last(value: Optional[str], separator: Optional[str]) -> Optional[str]:
    if value is None or separator is None:
        return value
    pos = value.rfind(separator)
    return "" if pos < 0 else value[pos + len(separator):]


def remove_end(value: Optional[str], to_remove: Optional[str]) -> Optional[str]:
    if value is None or to_remove is None:
        return value
    return value[: -len(to_remove)] if to_remove and value.endswith(to_remove) else value


def sanitize_html(source: str, policy_names: Iterable[str]) -> str:
    allowed: List[str] = []
    for policy in policy_names:
        tags = TEMPLATE_ALLOWED_TAGS.get(policy)
        if tags is None:
            raise ValueError(f"Sanitizer policy not found: {policy}")
        allowed.extend(tags)

    def keep_or_drop(match: "re.Match[str]") -> str:
        return match.group(0) if match.group(1).lower() in allowed else ""

    return re.sub(r"</?([a-zA-Z0-9]+)[^>]*>", keep_or_drop, source)


def string_simplify(value: str) -> str:
    normalized = unicodedata.normalize("NFD", value)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))  # removes combining marks


def is_string_simplified(value: str) -> bool:
    return unicodedata.is_normalized("NFD", value)


def chunk(items: List[str], size: int) -> List[List[str]]:
    if size <= 0:
        raise ValueError("size must be positive")
    return [items[i:i + size] for i in range(0, len(items), size)]


def slugify(value: str) -> str:
    value = string_simplify(value).lower()
    value = re.sub(r"[^a-z0-9]+", "-", value)
    return value.strip("-")


def truncate(value: str, width: int, suffix: str = "...") -> str:
    if len(value) <= width:
        return value
    return value[: max(0, width - len(suffix))] + suffix


def human_bytes(n: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(n)
    for u in units:
        if size < 1024 or u == units[-1]:
            return f"{size:.1f} {u}"
        size /= 1024
    return f"{n} B"


def parse_key_value_lines(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if sep:
            out[key.strip()] = value.strip()
    return out


# --- value-object helpers: __hash__ / __eq__ are not cryptography ------------------------------

class Key2:
    """Immutable pair used as a cache key."""

    __slots__ = ("a", "b")

    def __init__(self, a: str, b: str) -> None:
        self.a = a
        self.b = b

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Key2) and (self.a, self.b) == (other.a, other.b)

    def __hash__(self) -> int:
        return hash((self.a, self.b))  # [FP] Python hash(), not a cryptographic hash
