package com.acme.cryptoscan;

/*
 * Scenario s14 (config module) - cross_file
 * Central constants module. Consumers reach these through S14_CryptoHelper or directly; several
 * constants are declared here and used by nobody.
 */

import java.util.List;
import java.util.Map;

public final class S14_CryptoConfig {

    // consumed via helper (two levels of indirection) by ConsumerA
    public static final String DEFAULT_DIGEST = "SHA-256"; // [USED]
    public static final String DEFAULT_HMAC = "HmacSHA256"; // [USED]
    public static final String DEFAULT_CIPHER = "AES/GCM/NoPadding"; // [USED]
    public static final int DEFAULT_KEY_BITS = 256; // [USED]

    // consumed directly by ConsumerB
    public static final String TOKEN_SIGNATURE = "SHA256withECDSA"; // [USED]
    public static final String TOKEN_CURVE = "secp256r1"; // [USED]
    public static final String PASSWORD_KDF = "PBKDF2WithHmacSHA512"; // [USED]
    public static final int PASSWORD_ITERATIONS = 310_000; // [USED]

    // declared, never referenced by any consumer or helper
    public static final String LEGACY_DIGEST = "MD5"; // [UNUSED]
    public static final String LEGACY_CIPHER = "DESede/CBC/PKCS5Padding"; // [UNUSED]
    public static final String LEGACY_SIGNATURE = "SHA1withRSA"; // [UNUSED]
    public static final String FUTURE_KEM = "ML-KEM-1024"; // [UNUSED]
    public static final List<String> FUTURE_SIGNATURES = List.of("ML-DSA-87", "SLH-DSA-SHA2-256s", "Falcon-1024"); // [UNUSED]

    // table: only the "archive" entry is selected (by the helper)
    public static final Map<String, String> DIGEST_PROFILES = Map.of(
            "archive", "SHA-512", // [USED]
            "fast", "BLAKE2B-256", // [UNUSED]
            "compat", "SHA-1" // [UNUSED]
    );

    public static final String PROVIDER = "BC";

    private S14_CryptoConfig() {}
}
