#!/usr/bin/env python3
# s36_database_and_storage — data-layer crypto expressed in Python: SQL strings that call database
# crypto functions (MySQL, PostgreSQL pgcrypto, SQL Server, Oracle), MongoDB field-level encryption
# algorithm names, SQLCipher pragmas, disk / archive / office-format settings, git object formats and
# wallet derivation parameters. Most are strings handed to a driver, so detection must read SQL text.
# Strings that reach a driver call are USED; settings that are only printed or logged are UNUSED.
"""Database, storage and wallet crypto helpers."""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Dict

# ---- SQL with database-side crypto ---------------------------------------------------------
MYSQL_FIND_BY_TOKEN = "SELECT id FROM sessions WHERE token_hash = SHA2(%s, 256)"  # [USED] executed by session_exists
MYSQL_INSERT_CARD = "INSERT INTO cards(pan_enc) VALUES (AES_ENCRYPT(%s, UNHEX(SHA2(%s, 512))))"  # [USED] executed by store_card
PG_REGISTER = "INSERT INTO users(email, pw) VALUES (%s, crypt(%s, gen_salt('bf', 12)))"  # [USED] executed by register
PG_FINGERPRINT = "SELECT encode(digest(%s::bytea, 'sha256'), 'hex')"  # [USED] executed by fingerprint
PG_SYMMETRIC = "SELECT pgp_sym_encrypt(%s, %s, 'cipher-algo=aes256, s2k-digest-algo=sha512')"  # [USED] executed by encrypt_note
MSSQL_HASH = "SELECT HASHBYTES('SHA2_256', ?)"  # [USED] executed by mssql_digest
ORACLE_HASH = "SELECT DBMS_CRYPTO.HASH(UTL_RAW.CAST_TO_RAW(:1), DBMS_CRYPTO.HASH_SH256) FROM dual"  # [USED] executed by oracle_digest
LEGACY_MD5_EXPORT = "SELECT MD5(lower(email)) FROM subscribers"  # [USED] partner export still hashes e-mails with MD5
PLANNED_SHA3 = "SELECT encode(digest(%s::bytea, 'sha3-256'), 'hex')"  # [UNUSED] planned migration, never executed

COLUMNS = "id, password_hash, md5_checksum, sha256_etag"  # [FP] column names, not function calls


def session_exists(cur, token: str) -> bool:
    cur.execute(MYSQL_FIND_BY_TOKEN, (token,))  # [USED] SHA2(…, 256) runs in the database
    return cur.fetchone() is not None


def store_card(cur, pan: str, secret: str) -> None:
    cur.execute(MYSQL_INSERT_CARD, (pan, secret))  # [USED] AES_ENCRYPT with a SHA-512 derived key


def register(cur, email: str, password: str) -> None:
    cur.execute(PG_REGISTER, (email, password))  # [USED] bcrypt via pgcrypto, cost 12


def fingerprint(cur, body: bytes) -> str:
    cur.execute(PG_FINGERPRINT, (body,))  # [USED] SHA-256 via pgcrypto
    return cur.fetchone()[0]


def encrypt_note(cur, note: str, passphrase: str) -> bytes:
    cur.execute(PG_SYMMETRIC, (note, passphrase))  # [USED] AES-256 with a SHA-512 s2k digest
    return cur.fetchone()[0]


def mssql_digest(cur, value: bytes) -> bytes:
    cur.execute(MSSQL_HASH, value)  # [USED] SHA2_256 via HASHBYTES
    return cur.fetchone()[0]


def oracle_digest(cur, value: bytes) -> bytes:
    cur.execute(ORACLE_HASH, [value])  # [USED] SHA-256 via DBMS_CRYPTO
    return cur.fetchone()[0]


def partner_export(cur):
    cur.execute(LEGACY_MD5_EXPORT)  # [USED] MD5 of lower-cased e-mails
    return cur.fetchall()


# ---- client-side field-level encryption (MongoDB CSFLE style) -------------------------------
FIELD_ENCRYPTION: Dict[str, str] = {
    "ssn": "AEAD_AES_256_CBC_HMAC_SHA_512-Deterministic",  # [USED] given to the key vault in algorithm_for_field
    "notes": "AEAD_AES_256_CBC_HMAC_SHA_512-Random",  # [USED] given to the key vault in algorithm_for_field
    "legacyField": "AEAD_AES_128_CBC_HMAC_SHA_256-Random",  # [UNUSED] schema entry for a dropped column
}


def algorithm_for_field(field: str) -> str:
    return FIELD_ENCRYPTION[field]  # [USED] returned to the encryption call for fields ssn and notes


# ---- SQLCipher / embedded databases ------------------------------------------------------------
def configure_sqlcipher(conn: sqlite3.Connection, passphrase: str) -> None:
    conn.execute(f"PRAGMA key = '{passphrase}'")
    conn.execute("PRAGMA cipher_page_size = 4096")
    conn.execute("PRAGMA kdf_iter = 256000")  # [USED] key-derivation iterations
    conn.execute("PRAGMA cipher_hmac_algorithm = HMAC_SHA512")  # [USED] page MAC
    conn.execute("PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512")  # [USED] key derivation
    conn.execute("PRAGMA cipher = 'aes-256-cbc'")  # [USED] page cipher


# ---- storage formats and disk settings (configuration values only printed) ---------------------
LUKS_CIPHER = "aes-xts-plain64"  # [UNUSED] config value only printed or logged, never passed to a crypto API
LUKS_HASH = "sha256"  # [UNUSED] config value only printed or logged, never passed to a crypto API
LUKS_KEY_BITS = 512  # [UNUSED] config value only printed or logged, never passed to a crypto API
ARCHIVE_ENCRYPTION = "AES-256"  # [UNUSED] config value only printed or logged, never passed to a crypto API
PDF_LEGACY_ENCRYPTION = "RC4-128"  # [UNUSED] legacy format named in the migration notes
OFFICE_AGILE = "AES-128 SHA-512 spinCount=100000"  # [UNUSED] config value only printed or logged, never passed to a crypto API
ZIP_LEGACY = "ZipCrypto"  # [UNUSED] legacy format named in the migration notes


def describe_storage() -> str:
    return f"volumes: {LUKS_CIPHER}/{LUKS_HASH}, archives: {ARCHIVE_ENCRYPTION}"


# ---- version control and wallets ------------------------------------------------------------------
def git_blob_id(content: bytes) -> str:
    """Git blob id: SHA-1 of 'blob <len>\\0<content>'."""
    header = f"blob {len(content)}\0".encode()
    h = hashlib.sha1()  # [USED] SHA-1 object id
    h.update(header)
    h.update(content)
    return h.hexdigest()


GIT_OBJECT_FORMAT = "sha256"  # [UNUSED] repository config value, never passed to a digest


def bip39_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """BIP39 seed: PBKDF2-HMAC-SHA512, 2048 iterations, salt 'mnemonic' + passphrase."""
    return hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), ("mnemonic" + passphrase).encode(), 2048)  # [USED] PBKDF2-HMAC-SHA512


WALLET_KDF = "scrypt"  # [UNUSED] config value only printed or logged, never passed to a crypto API
WALLET_SCRYPT_N = 262144  # [UNUSED] config value only printed or logged, never passed to a crypto API
WALLET_CIPHER = "aes-128-ctr"  # [UNUSED] config value only printed or logged, never passed to a crypto API
WALLET_ADDRESS_HASH = "keccak-256"  # [UNUSED] config value only printed or logged, never passed to a crypto API
