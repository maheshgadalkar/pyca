#!/usr/bin/env python3
# s23_tests_and_fixtures — pytest module. A parametrised test over an algorithm list is USED (the
# names reach hashlib / hmac in the test body); known-answer hex vectors are FP literals; mocks of
# crypto APIs are FP; a skipped test keeps its call but is DEAD.
"""Unit tests for the crypto helpers."""
from __future__ import annotations

import hashlib
import hmac
from unittest import mock

import pytest

# ---- known-answer vectors: hex strings that look like digests, but are expected values --------
VECTORS = {
    "md5": "900150983cd24fb0d6963f7d28e17f72",  # [FP] known-answer value for "abc", not a call
    "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",  # [FP] known-answer value for "abc", not a call
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",  # [FP] known-answer value for "abc"
    "sha512_prefix": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",  # [FP] known-answer prefix
}

ALGORITHMS = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b"]  # [USED] drives the parametrised test below


@pytest.mark.parametrize("name", ALGORITHMS)
def test_every_algorithm_hashes(name):
    h = hashlib.new(name)  # [USED] name comes from the parameter list
    h.update(b"abc")
    assert h.hexdigest()


@pytest.mark.parametrize("name,expected", [("md5", VECTORS["md5"]), ("sha256", VECTORS["sha256"])])  # [USED] two algorithms from the table
def test_known_answers(name, expected):
    assert hashlib.new(name, b"abc").hexdigest() == expected  # [USED] hashlib.new with the parameter


def test_hmac_sha256_matches_reference():
    mac = hmac.new(b"key", b"The quick brown fox", hashlib.sha256)  # [USED] HMAC-SHA256
    assert len(mac.hexdigest()) == 64


def test_hmac_rejects_wrong_digest_name():
    with pytest.raises(ValueError):
        hmac.new(b"key", b"msg", "not-a-digest")  # [FP] deliberately invalid name, raises before any hashing


# ---- mocks: replacing crypto with test doubles --------------------------------------------------
def test_service_calls_signer_once():
    signer = mock.Mock()
    signer.sign.return_value = b"sig"  # [FP] mocked signer, nothing is signed
    assert signer.sign(b"payload") == b"sig"
    signer.sign.assert_called_once()


def test_token_service_with_patched_hashlib():
    with mock.patch("hashlib.sha256") as fake_sha:  # [FP] patched out, no real digest is computed
        fake_sha.return_value.hexdigest.return_value = "deadbeef"
        assert hashlib.sha256(b"x").hexdigest() == "deadbeef"


def test_fake_cipher_object():
    cipher = mock.MagicMock(name="AESCipher")  # [FP] name only: a mock called "AESCipher"
    cipher.encrypt.return_value = b"\x00" * 16
    assert len(cipher.encrypt(b"data")) == 16


# ---- skipped test: the call is real code but never runs -----------------------------------------
@pytest.mark.skip(reason="MD5 interop with the partner was shut down")
def test_partner_md5_checksum():
    assert hashlib.md5(b"partner payload").hexdigest()  # [DEAD] skipped test, never executed


# ---- fixtures -------------------------------------------------------------------------------------
@pytest.fixture
def secret_key() -> bytes:
    return hashlib.sha256(b"test-fixture-secret").digest()  # [USED] derives a deterministic test key


@pytest.fixture
def mac_algorithm() -> str:
    return "sha512"  # [USED] fixture value consumed by test_hmac_with_fixture


def test_hmac_with_fixture(secret_key, mac_algorithm):
    mac = hmac.new(secret_key, b"body", mac_algorithm)  # [USED] HMAC digest chosen by the fixture
    assert mac.digest_size == 64


# ---- test data that only looks like crypto ------------------------------------------------------
CHECKSUM_ROWS = [("file_a.bin", "crc32:3610a686"), ("file_b.bin", "adler32:024d0127")]  # [FP] file checksums, not cryptographic
PASSWORD_HASH_COLUMN = "password_hash"  # [FP] a database column name
