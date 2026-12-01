#!/usr/bin/env python3
# s11_tls_ssh_protocols — protocol and cipher-suite configuration. Names are given to ssl,
# paramiko, a JWT library and config writers (sshd / strongSwan / Kerberos). A name that reaches an
# API or a written config the process loads is USED; allow/deny tables that nothing consults are
# UNUSED; protocol names that only appear in log text or docs are COMMENT / FP.
"""TLS, SSH, IPsec, Kerberos, Wi-Fi and token-algorithm configuration."""
from __future__ import annotations

import ssl
from typing import Dict, List

import jwt  # [USED]
import paramiko  # [USED]

# ---- TLS ----------------------------------------------------------------------------------
MIN_TLS = ssl.TLSVersion.TLSv1_2  # [USED] applied to the server context below
MAX_TLS = ssl.TLSVersion.TLSv1_3  # [USED] applied to the server context below
LEGACY_TLS = ssl.TLSVersion.TLSv1  # [UNUSED] defined for the compatibility test lab only
BANNED_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")  # [UNUSED] documentation list, not enforced here

TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:"  # [USED] part of the string given to set_ciphers
    "ECDHE-RSA-AES256-GCM-SHA384:"  # [USED]
    "ECDHE-ECDSA-CHACHA20-POLY1305:"  # [USED]
    "ECDHE-RSA-AES128-GCM-SHA256"  # [USED]
)
TLS13_SUITES = ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"]  # [USED] sent to openssl config below

OLD_CIPHER_STRING = "RC4-MD5:DES-CBC3-SHA:NULL-SHA:EXP-RC4-MD5"  # [UNUSED] kept for the downgrade test, never applied

CIPHER_SUITE_IANA = {
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": 0xC02B,  # [UNUSED] id table for the packet decoder
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA": 0x000A,  # [UNUSED] id table for the packet decoder
    "TLS_RSA_WITH_RC4_128_MD5": 0x0004,  # [UNUSED] id table for the packet decoder
    "TLS_NULL_WITH_NULL_NULL": 0x0000,  # [UNUSED] id table for the packet decoder
    "TLS_PSK_WITH_AES_128_GCM_SHA256": 0x00A8,  # [UNUSED] id table for the packet decoder
}

GROUPS = "X25519MLKEM768:X25519:prime256v1:secp384r1"  # [USED] given to set_ecdh_curve / SSL_CTX_set1_groups_list
SIGALGS = ("ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256", "ed25519")  # [USED] written to the OpenSSL config below
BAD_SIGALG = "rsa_pkcs1_sha1"  # [UNUSED] rejected-list entry, never offered


def server_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)  # [USED] TLS server
    ctx.minimum_version = MIN_TLS  # [USED] TLS 1.2 floor
    ctx.maximum_version = MAX_TLS  # [USED] TLS 1.3 ceiling
    ctx.set_ciphers(TLS12_CIPHERS)  # [USED] applies the TLS 1.2 suite list
    ctx.set_ecdh_curve("prime256v1")  # [USED] ECDHE curve
    ctx.load_cert_chain(cert, key)
    return ctx


def client_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()  # [USED] default verification
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # [USED] TLS 1.2 floor
    return ctx


def openssl_conf_fragment() -> str:
    return "\n".join([
        "[system_default_sect]",
        "MinProtocol = TLSv1.2",  # [USED] written into an openssl.cnf the process loads
        "CipherString = DEFAULT@SECLEVEL=2",
        "Ciphersuites = " + ":".join(TLS13_SUITES),
        "Groups = " + GROUPS,
        "SignatureAlgorithms = " + ":".join(SIGALGS),
    ])


# ---- SSH (paramiko client + sshd_config writer) -------------------------------------------
def ssh_transport(host: str) -> paramiko.Transport:
    t = paramiko.Transport((host, 22))  # [USED] SSH transport
    opts = t.get_security_options()
    opts.kex = ("curve25519-sha256", "diffie-hellman-group14-sha256")  # [USED] key exchange list
    opts.ciphers = ("aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes256-ctr")  # [USED] cipher list
    opts.digests = ("hmac-sha2-256-etm@openssh.com", "hmac-sha2-512")  # [USED] MAC list
    opts.key_types = ("ssh-ed25519", "rsa-sha2-512", "ecdsa-sha2-nistp256")  # [USED] host key algorithms
    return t


def sshd_config() -> str:
    return "\n".join([
        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",  # [USED] written to sshd_config
        "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",  # [USED] written to sshd_config
        "MACs hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com",  # [USED] written to sshd_config
        "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512",  # [USED] written to sshd_config
        "# PubkeyAcceptedAlgorithms ssh-rsa,ssh-dss",  # [COMMENT] disabled in the written file
    ])


LEGACY_SSH_ALGOS = ["ssh-dss", "3des-cbc", "hmac-md5", "diffie-hellman-group1-sha1", "arcfour"]  # [UNUSED] removed from the fleet policy, listed for the audit


# ---- IPsec / IKE, Kerberos, Wi-Fi ----------------------------------------------------------
IKE_PROPOSALS = {
    "site-to-site": "aes256gcm16-prfsha384-ecp384",  # [USED] rendered into swanctl.conf
    "branch": "aes128gcm16-prfsha256-ecp256",  # [USED] rendered into swanctl.conf
    "old-partner": "3des-md5-modp1024",  # [UNUSED] profile retired, never rendered
}

KRB5_ENCTYPES = "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha256-128"  # [USED] written into krb5.conf
KRB5_BANNED = "rc4-hmac des-cbc-md5 des3-cbc-sha1"  # [UNUSED] documented allow_weak_crypto exclusions

WIFI_PROFILES = {
    "corp": {"key_mgmt": "WPA-EAP", "pairwise": "CCMP", "group": "CCMP"},  # [USED] rendered into wpa_supplicant.conf
    "guest": {"key_mgmt": "SAE", "pairwise": "GCMP-256"},  # [USED] rendered into wpa_supplicant.conf
    "legacy": {"key_mgmt": "WPA-PSK", "pairwise": "TKIP"},  # [UNUSED] profile disabled
}


# ---- token algorithms (JWS / JWE headers) --------------------------------------------------
JWS_ALLOWED = ["ES256", "ES384", "RS256", "PS256", "EdDSA"]  # [USED] passed as algorithms= below
JWE_ALG = "RSA-OAEP-256"  # [UNUSED] key-wrap alg for the partner portal, feature not shipped
JWE_ENC = "A256GCM"  # [UNUSED] content-encryption for the partner portal, feature not shipped
JWT_REJECT = {"none", "HS256"}  # [UNUSED] documented rejects, enforced by the allow-list


def decode_token(token: str, public_key) -> Dict:
    return jwt.decode(token, public_key, algorithms=JWS_ALLOWED)  # [USED] allow-list of JWS algorithms


def issue_token(claims: Dict, private_key) -> str:
    return jwt.encode(claims, private_key, algorithm="ES256")  # [USED] ES256


# ---- other protocol names that are only text -----------------------------------------------
def banner() -> str:
    return "supports TLSv1.3 and DTLS1.2; SSLv3 was removed in 2016"  # [FP] banner text, no API call


# Protocol notes (documentation only):
#   PGP interop uses cv25519 / ed25519 keys, RSA4096 and AES256.      [COMMENT] mentions PGP key types
#   WireGuard uses Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s.             [COMMENT] mentions Noise suite
#   DNSSEC zones are signed with ECDSAP256SHA256 or ED25519.          [COMMENT] mentions DNSSEC algorithms
#   DKIM uses rsa-sha256 and ed25519-sha256 selectors.                [COMMENT] mentions DKIM algorithms
#   COSE labels: -7 is ES256, -8 is EdDSA, -257 is RS256.             [COMMENT] mentions COSE labels
