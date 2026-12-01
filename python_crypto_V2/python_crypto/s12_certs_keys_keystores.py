#!/usr/bin/env python3
# s12_certs_keys_keystores — key generation, CSRs, self-signed X.509, PKCS#8 / PKCS#12 encryption,
# fingerprints and a PKCS#11 session. Key sizes, curves, signature digests and PBE schemes are
# [USED] where they reach the cryptography / pyOpenSSL / PyKCS11 calls; named OIDs and key sizes that
# are only held in tables are [UNUSED].
"""Certificate authority helpers and keystore handling."""
from __future__ import annotations

import datetime as dt
from typing import Tuple

from cryptography import x509  # [USED]
from cryptography.hazmat.primitives import hashes, serialization  # [USED]
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa  # [USED]
from cryptography.hazmat.primitives.serialization import pkcs12  # [USED]
from cryptography.x509.oid import NameOID
from OpenSSL import crypto as ossl  # [USED]
import PyKCS11  # [USED]

# ---- parameters ---------------------------------------------------------------------------
RSA_BITS = 3072  # [USED] used for CA keys below
RSA_BITS_LEAF = 2048  # [USED] used for leaf keys below
RSA_BITS_LEGACY = 1024  # [UNUSED] only the compatibility test would use it
RSA_EXPONENT = 65537  # [USED] public exponent for generate_private_key
CURVE_LEAF = ec.SECP256R1()  # [USED] leaf EC key
CURVE_CA = ec.SECP384R1()  # [USED] CA EC key
CURVE_UNUSED = ec.SECP256K1()  # [UNUSED] wallet curve, not used by the CA
SIG_DIGEST = hashes.SHA256()  # [USED] leaf and CSR signatures
SIG_DIGEST_CA = hashes.SHA384()  # [USED] CA signatures
SIG_DIGEST_OLD = hashes.SHA1()  # [UNUSED] legacy cross-sign profile, not issued any more

OID_NAMES = {
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",  # [UNUSED] OID table for the pretty printer
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",  # [UNUSED] OID table for the pretty printer
    "1.3.101.112": "Ed25519",  # [UNUSED] OID table for the pretty printer
    "2.16.840.1.101.3.4.2.1": "id-sha256",  # [UNUSED] OID table for the pretty printer
    "2.16.840.1.101.3.4.3.17": "id-ml-dsa-44",  # [UNUSED] OID table for the pretty printer
}


# ---- keys ---------------------------------------------------------------------------------
def new_ca_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=RSA_EXPONENT, key_size=RSA_BITS)  # [USED] RSA-3072


def new_leaf_rsa() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS_LEAF)  # [USED] RSA-2048


def new_leaf_ec() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE_LEAF)  # [USED] secp256r1


def new_ca_ec() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE_CA)  # [USED] secp384r1


def new_device_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()  # [USED] Ed25519


# ---- certificates -------------------------------------------------------------------------
def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def self_signed_ca(key) -> x509.Certificate:
    now = dt.datetime.now(dt.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name("Acme Root CA"))
        .issuer_name(_name("Acme Root CA"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(key, SIG_DIGEST_CA)  # [USED] SHA-384 signature
    )


def issue_leaf(ca_key, ca_cert: x509.Certificate, leaf_key, cn: str) -> x509.Certificate:
    now = dt.datetime.now(dt.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=397))
        .sign(ca_key, SIG_DIGEST)  # [USED] SHA-256 signature
    )


def csr_for(key, cn: str) -> x509.CertificateSigningRequest:
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(_name(cn))
        .sign(key, hashes.SHA256())  # [USED] CSR signed with SHA-256
    )


def device_cert(ed_key, ca_key, ca_cert) -> x509.Certificate:
    now = dt.datetime.now(dt.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name("device-0001"))
        .issuer_name(ca_cert.subject)
        .public_key(ed_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(ca_key, hashes.SHA512())  # [USED] CA signs the Ed25519 device cert with SHA-512
    )


# ---- serialisation: PKCS#8 / PKCS#12 / PEM -------------------------------------------------
def private_key_pem(key, passphrase: bytes) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),  # [USED] PBES2 AES-256-CBC + PBKDF2-HMAC-SHA256
    )


def pkcs12_with_builder(key, cert, passphrase: bytes) -> bytes:
    enc = (
        serialization.PrivateFormat.PKCS12.encryption_builder()  # [USED] PKCS#12 PBE builder
        .kdf_rounds(50000)
        .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)  # [USED] PBESv2 SHA-256 + AES-256-CBC
        .hmac_hash(hashes.SHA256())  # [USED] PKCS#12 MAC digest
        .build(passphrase)
    )
    return pkcs12.serialize_key_and_certificates(b"builder", key, cert, None, enc)


def legacy_pkcs12(key, cert, passphrase: bytes) -> bytes:
    enc = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)  # [USED] pbeWithSHA1And3-KeyTripleDES-CBC for an old Java client
        .hmac_hash(hashes.SHA1())  # [USED] PKCS#12 MAC with SHA-1 for the same client
        .build(passphrase)
    )
    return pkcs12.serialize_key_and_certificates(b"legacy", key, cert, None, enc)


def modern_pkcs12(key, cert, passphrase: bytes) -> bytes:
    return pkcs12.serialize_key_and_certificates(
        b"modern", key, cert, None, serialization.BestAvailableEncryption(passphrase)  # [USED] AES-256-CBC PBES2
    )


def load_keystore(blob: bytes, passphrase: bytes) -> Tuple:
    return pkcs12.load_key_and_certificates(blob, passphrase)[:2]


# ---- fingerprints --------------------------------------------------------------------------
def fingerprint_sha256(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()  # [USED] SHA-256 certificate fingerprint


def fingerprint_legacy(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA1()).hex()  # [USED] SHA-1 fingerprint still shown in the old admin UI


def ossl_self_signed(bits: int = 2048):
    key = ossl.PKey()  # [USED] pyOpenSSL key object
    key.generate_key(ossl.TYPE_RSA, bits)  # [USED] RSA key generation
    cert = ossl.X509()
    cert.set_pubkey(key)
    cert.sign(key, "sha256")  # [USED] SHA-256 signature
    return cert


# ---- PKCS#11 (HSM) ----------------------------------------------------------------------------
def hsm_sign(session, key_handle, data: bytes) -> bytes:
    mech = PyKCS11.Mechanism(PyKCS11.CKM_SHA256_RSA_PKCS, None)  # [USED] CKM_SHA256_RSA_PKCS
    return bytes(session.sign(key_handle, data, mech))


def hsm_decrypt(session, key_handle, blob: bytes) -> bytes:
    mech = PyKCS11.Mechanism(PyKCS11.CKM_RSA_PKCS_OAEP, PyKCS11.RSAOAEPMechanism(PyKCS11.CKM_SHA256, PyKCS11.CKG_MGF1_SHA256))  # [USED] RSA-OAEP with SHA-256 / MGF1
    return bytes(session.decrypt(key_handle, blob, mech))


KEYSTORE_TYPES = ("PKCS12", "JKS", "JCEKS", "BKS", "BCFKS", "UBER")  # [UNUSED] formats listed for the converter help text

# Notes: the 2023 audit asked for ECDSA P-384 and SHA-384 on CA certificates.   [COMMENT] mentions P-384 / SHA-384
