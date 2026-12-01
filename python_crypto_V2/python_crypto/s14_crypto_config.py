#!/usr/bin/env python3
# s14_crypto_config — level 1 of 3: a constants module. It defines algorithm NAMES only and
# calls no crypto itself. The helper (s14_digest_helper) reads these and calls crypto; the
# consumer (s14_cross_file) calls the helper. A scanner must follow two hops of indirection.
# The names selected downstream are [USED] at their definition; one constant that nothing
# downstream consumes is [UNUSED].
"""Algorithm name constants shared across the s14 modules."""
from __future__ import annotations

# digest names, resolved later through hashlib.new in the helper
PRIMARY_DIGEST = "sha256"          # [USED] selected by digest_helper.content_digest
BACKUP_DIGEST = "sha3_512"         # [USED] selected by digest_helper.content_digest
HMAC_DIGEST = "sha512"             # [USED] selected by digest_helper.sign
RETIRED_DIGEST = "md5"             # [UNUSED] defined here, consumed by no module

# KDF + cipher names consumed by the helper
KDF_PRF = "sha256"                 # [USED] PBKDF2 PRF chosen in the helper
KDF_ITERATIONS = 310000
AEAD_NAME = "AESGCM"               # [USED] cipher factory key in the helper
AEAD_KEY_BITS = 256

# a small registry mapping friendly names to the hashlib spellings the helper uses
DIGEST_REGISTRY = {
    "default": PRIMARY_DIGEST,     # [USED] re-exports the primary digest
    "archive": BACKUP_DIGEST,      # [USED] re-exports the backup digest
    "legacy": RETIRED_DIGEST,      # [UNUSED] registry entry never resolved downstream
}
