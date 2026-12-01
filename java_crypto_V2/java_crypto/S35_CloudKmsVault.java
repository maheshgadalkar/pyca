package com.acme.cryptoscan;

/*
 * Scenario s35 - cloud_kms_vault
 * Key-management client code where algorithms are SPEC STRINGS and SDK enum constants: AWS KMS,
 * GCP KMS, Azure Key Vault, HashiCorp Vault transit, S3 server-side encryption and Tink key
 * templates. Several specs are declared for future use and never sent to a service.
 */

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import com.google.crypto.tink.KeyTemplates; // [USED]
import com.google.crypto.tink.KeysetHandle;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.CreateKeyRequest;
import software.amazon.awssdk.services.kms.model.DataKeySpec;
import software.amazon.awssdk.services.kms.model.EncryptRequest;
import software.amazon.awssdk.services.kms.model.EncryptionAlgorithmSpec; // [USED]
import software.amazon.awssdk.services.kms.model.KeySpec;
import software.amazon.awssdk.services.kms.model.KeyUsageType;
import software.amazon.awssdk.services.kms.model.SignRequest;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec; // [USED]

import com.azure.security.keyvault.keys.cryptography.CryptographyClient;
import com.azure.security.keyvault.keys.cryptography.models.EncryptionAlgorithm; // [USED]
import com.azure.security.keyvault.keys.cryptography.models.KeyWrapAlgorithm;
import com.azure.security.keyvault.keys.cryptography.models.SignatureAlgorithm;

public final class S35_CloudKmsVault {

    private final KmsClient kms;
    private final CryptographyClient azure;

    public S35_CloudKmsVault(KmsClient kms, CryptographyClient azure) {
        this.kms = kms;
        this.azure = azure;
    }

    // --- AWS KMS --------------------------------------------------------------------------------

    String createSigningKey() {
        return kms.createKey(CreateKeyRequest.builder()
                .keySpec(KeySpec.ECC_NIST_P256) // [USED]
                .keyUsage(KeyUsageType.SIGN_VERIFY)
                .build()).keyMetadata().keyId();
    }

    String createEncryptionKey() {
        return kms.createKey(CreateKeyRequest.builder()
                .keySpec(KeySpec.SYMMETRIC_DEFAULT) // [USED]
                .keyUsage(KeyUsageType.ENCRYPT_DECRYPT)
                .build()).keyMetadata().keyId();
    }

    byte[] encryptWithRsa(String keyId, byte[] plain) {
        return kms.encrypt(EncryptRequest.builder()
                .keyId(keyId)
                .plaintext(SdkBytes.fromByteArray(plain))
                .encryptionAlgorithm(EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256) // [USED]
                .build()).ciphertextBlob().asByteArray();
    }

    byte[] sign(String keyId, byte[] digest) {
        return kms.sign(SignRequest.builder()
                .keyId(keyId)
                .message(SdkBytes.fromByteArray(digest))
                .signingAlgorithm(SigningAlgorithmSpec.ECDSA_SHA_256) // [USED]
                .build()).signature().asByteArray();
    }

    // Specs reserved for the 2027 migration; nothing sends them to a service yet.
    private static final List<String> RESERVED_KMS_SPECS = List.of(
            "RSA_4096", // [UNUSED]
            "ECC_NIST_P384", // [UNUSED]
            "ECC_SECG_P256K1", // [UNUSED]
            "HMAC_512", // [UNUSED]
            "ML_DSA_65", // [UNUSED]
            "RSASSA_PSS_SHA_512"); // [UNUSED]

    // --- Azure Key Vault ------------------------------------------------------------------------

    byte[] azureEncrypt(byte[] plain) {
        return azure.encrypt(EncryptionAlgorithm.RSA_OAEP_256, plain).getCipherText(); // [USED]
    }

    byte[] azureSign(byte[] digest) {
        return azure.sign(SignatureAlgorithm.ES256, digest).getSignature(); // [USED]
    }

    byte[] azureWrap(byte[] cek) {
        return azure.wrapKey(KeyWrapAlgorithm.A256KW, cek).getEncryptedKey(); // [USED]
    }

    // --- HashiCorp Vault transit (REST payloads built as maps) ----------------------------------

    static Map<String, Object> vaultCreateKeyBody() {
        return Map.of("type", "aes256-gcm96", "exportable", false); // [USED]
    }

    static Map<String, Object> vaultSignBody(String inputB64) {
        return Map.of(
                "input", inputB64,
                "hash_algorithm", "sha2-256", // [USED]
                "signature_algorithm", "pss"); // [USED]
    }

    static final List<String> VAULT_OTHER_KEY_TYPES = List.of(
            "chacha20-poly1305", // [UNUSED]
            "ed25519", // [UNUSED]
            "ecdsa-p256", // [UNUSED]
            "rsa-4096"); // [UNUSED]

    // --- GCP KMS (algorithm names used as strings in a config map) -------------------------------

    static final Map<String, String> GCP_ALGORITHMS = Map.of(
            "encrypt", "GOOGLE_SYMMETRIC_ENCRYPTION", // [USED]
            "sign", "EC_SIGN_P256_SHA256", // [USED]
            "mac", "HMAC_SHA256", // [UNUSED]
            "legacy-sign", "RSA_SIGN_PSS_2048_SHA256"); // [UNUSED]

    // --- S3 server-side encryption ----------------------------------------------------------------

    static Map<String, String> s3Headers(boolean useKms, String kmsKeyId) {
        return useKms
                ? Map.of("x-amz-server-side-encryption", "aws:kms", "x-amz-server-side-encryption-aws-kms-key-id", kmsKeyId) // [USED]
                : Map.of("x-amz-server-side-encryption", "AES256"); // [USED]
    }

    // --- Tink key templates -----------------------------------------------------------------------

    static KeysetHandle newAeadKeyset() throws Exception {
        return KeysetHandle.generateNew(KeyTemplates.get("AES256_GCM")); // [USED]
    }

    static KeysetHandle newSignatureKeyset() throws Exception {
        return KeysetHandle.generateNew(KeyTemplates.get("ECDSA_P256")); // [USED]
    }

    static final String TINK_UNUSED_TEMPLATE = "AES128_CTR_HMAC_SHA256"; // [UNUSED]

    public static void main(String[] args) {
        System.out.println(DataKeySpec.AES_256 + " reserved=" + RESERVED_KMS_SPECS.size()); // [UNUSED] only printed, never sent to KMS
        System.out.println(new String(new byte[0], StandardCharsets.UTF_8));
    }
}
