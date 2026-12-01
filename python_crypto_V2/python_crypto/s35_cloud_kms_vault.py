#!/usr/bin/env python3
# s35_cloud_kms_vault — key-management client code where algorithms are SPEC STRINGS and SDK enum
# constants: AWS KMS (boto3), GCP KMS, Azure Key Vault, HashiCorp Vault transit (hvac), S3 server-side
# encryption and Tink key templates. Several specs are declared for future use and never sent to a
# service: [UNUSED].
"""Cloud key management helpers."""
from __future__ import annotations

import base64
from typing import Dict, List

import boto3  # [USED]
import hvac  # [USED]
import tink  # [USED]
from tink import aead, signature  # [USED]
from azure.keyvault.keys import KeyClient  # [USED]
from azure.keyvault.keys.crypto import (  # [USED]
    CryptographyClient,
    EncryptionAlgorithm,
    KeyWrapAlgorithm,
    SignatureAlgorithm,
)
from google.cloud import kms  # [USED]

kms_client = boto3.client("kms")
s3_client = boto3.client("s3")


# ---- AWS KMS ------------------------------------------------------------------------------
def create_signing_key() -> str:
    return kms_client.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")["KeyMetadata"]["KeyId"]  # [USED] ECC P-256 signing key


def create_encryption_key() -> str:
    return kms_client.create_key(KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT")["KeyMetadata"]["KeyId"]  # [USED] symmetric key


def encrypt_with_rsa(key_id: str, plaintext: bytes) -> bytes:
    return kms_client.encrypt(KeyId=key_id, Plaintext=plaintext, EncryptionAlgorithm="RSAES_OAEP_SHA_256")["CiphertextBlob"]  # [USED] RSA-OAEP SHA-256


def sign(key_id: str, digest: bytes) -> bytes:
    return kms_client.sign(KeyId=key_id, Message=digest, MessageType="DIGEST", SigningAlgorithm="ECDSA_SHA_256")["Signature"]  # [USED] ECDSA SHA-256


def data_key(key_id: str) -> Dict:
    return kms_client.generate_data_key(KeyId=key_id, KeySpec="AES_256")  # [USED] AES-256 data key


# Specs reserved for the 2027 migration; nothing sends them to a service yet.
RESERVED_KMS_SPECS: List[str] = [
    "RSA_4096",  # [UNUSED] reserved
    "ECC_NIST_P384",  # [UNUSED] reserved
    "ECC_SECG_P256K1",  # [UNUSED] reserved
    "HMAC_512",  # [UNUSED] reserved
    "ML_DSA_65",  # [UNUSED] reserved
    "RSASSA_PSS_SHA_512",  # [UNUSED] reserved
]


# ---- Azure Key Vault ---------------------------------------------------------------------
def azure_encrypt(client: CryptographyClient, plaintext: bytes) -> bytes:
    return client.encrypt(EncryptionAlgorithm.rsa_oaep_256, plaintext).ciphertext  # [USED] RSA-OAEP-256


def azure_sign(client: CryptographyClient, digest: bytes) -> bytes:
    return client.sign(SignatureAlgorithm.es256, digest).signature  # [USED] ES256


def azure_wrap(client: CryptographyClient, cek: bytes) -> bytes:
    return client.wrap_key(KeyWrapAlgorithm.a256_key_wrap, cek).encrypted_key  # [USED] A256KW


# ---- GCP KMS ------------------------------------------------------------------------------
GCP_ALGORITHMS: Dict[str, str] = {
    "encrypt": "GOOGLE_SYMMETRIC_ENCRYPTION",  # [UNUSED] table entry, no encrypt caller exists yet
    "sign": "EC_SIGN_P256_SHA256",  # [USED] looked up by gcp_sign
    "mac": "HMAC_SHA256",  # [UNUSED] table entry, no caller
    "legacy-sign": "RSA_SIGN_PSS_2048_SHA256",  # [UNUSED] table entry, no caller
}


def gcp_sign(key_version: str, digest: bytes) -> bytes:
    client = kms.KeyManagementServiceClient()
    algo = GCP_ALGORITHMS["sign"]  # EC_SIGN_P256_SHA256 decides which digest field is used below
    assert algo.endswith("SHA256")
    return client.asymmetric_sign(request={"name": key_version, "digest": {"sha256": digest}}).signature  # [USED] SHA-256 digest with the key's algorithm


# ---- HashiCorp Vault transit --------------------------------------------------------------
def vault_create_key(client: hvac.Client, name: str) -> None:
    client.secrets.transit.create_key(name=name, key_type="aes256-gcm96")  # [USED] AES-256-GCM transit key


def vault_sign(client: hvac.Client, name: str, data: bytes) -> str:
    b64 = base64.b64encode(data).decode()  # [FP] base64 transport encoding for the Vault API
    return client.secrets.transit.sign_data(  # [USED] transit sign
        name=name, hash_input=b64, hash_algorithm="sha2-256", signature_algorithm="pss"  # [USED] SHA-256 with RSA-PSS
    )["data"]["signature"]


VAULT_OTHER_KEY_TYPES = ["chacha20-poly1305", "ed25519", "ecdsa-p256", "rsa-4096"]  # [UNUSED] listed for the capacity plan


# ---- S3 server-side encryption --------------------------------------------------------------
def put_encrypted(bucket: str, key: str, body: bytes, kms_key_id: str = "") -> None:
    if kms_key_id:
        s3_client.put_object(Bucket=bucket, Key=key, Body=body, ServerSideEncryption="aws:kms", SSEKMSKeyId=kms_key_id)  # [USED] SSE-KMS
    else:
        s3_client.put_object(Bucket=bucket, Key=key, Body=body, ServerSideEncryption="AES256")  # [USED] SSE-S3 AES-256


# ---- Tink key templates ------------------------------------------------------------------------
def new_aead():
    aead.register()  # [USED] registers the AEAD primitives
    handle = tink.new_keyset_handle(aead.aead_key_templates.AES256_GCM)  # [USED] AES256_GCM template
    return handle.primitive(aead.Aead)


def new_signer():
    signature.register()  # [USED] registers the signature primitives
    return tink.new_keyset_handle(signature.signature_key_templates.ECDSA_P256)  # [USED] ECDSA_P256 template


TINK_UNUSED_TEMPLATE = "AES128_CTR_HMAC_SHA256"  # [UNUSED] named in the capacity plan only
