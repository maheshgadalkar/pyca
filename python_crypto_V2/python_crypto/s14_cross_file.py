#!/usr/bin/env python3
# s14_cross_file — level 3 of 3: the consumer. It never names an algorithm; it only calls the
# helper, which calls crypto, using names defined two modules away in s14_crypto_config. The
# import of the helper module is the one crypto-bearing line here (the helper really runs). All
# algorithm literals stay in the other two files; this file proves the scanner must trace calls.
"""Document service that persists records through the s14 digest helper."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict

import s14_digest_helper as crypto  # [USED] pulls in the real crypto helper


@dataclass
class Record:
    doc_id: str
    body: bytes


class DocumentStore:
    def __init__(self, hmac_key: bytes, aead_key: bytes) -> None:
        self._hmac_key = hmac_key
        self._aead_key = aead_key

    def persist(self, rec: Record) -> Dict[str, object]:
        digests = crypto.content_digest(rec.body)  # [USED] indirect digest call
        signature = crypto.sign(rec.body, self._hmac_key)  # [USED] indirect HMAC
        sealed = crypto.encrypt(rec.body, self._aead_key)  # [USED] indirect AEAD
        return {"id": rec.doc_id, "digests": digests, "sig": signature, "blob": sealed}

    def derive_tenant_key(self, password: bytes) -> bytes:
        salt = os.urandom(16)
        return crypto.derive(password, salt)  # [USED] indirect KDF


if __name__ == "__main__":
    store = DocumentStore(hmac_key=b"h" * 32, aead_key=os.urandom(32))
    out = store.persist(Record("doc-1", b"hello world"))
    print(out["id"], out["sig"][:16])
    print(store.derive_tenant_key(b"s3cr3t").hex()[:16])
