package com.acme.cryptoscan;

/*
 * Scenario s13 (helper) - config_driven
 * Settings source with an override chain: environment variable -> system property -> config file ->
 * simulated database row -> simulated feature-flag service -> hard-coded default. Only the values
 * S13_ConfigDriven actually asks for reach a crypto API.
 */

import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.function.Function;

public final class S13_RuntimeSettings {

    /** Simulated "settings" table rows keyed by setting name. */
    private static final Map<String, String> DATABASE_ROWS = Map.of(
            "crypto.digest", "SHA-384", // [USED]
            "crypto.hmac", "HmacSHA384", // [UNUSED]
            "crypto.cipher", "AES/GCM/NoPadding", // [USED]
            "crypto.legacy.cipher", "DES/CBC/PKCS5Padding" // [UNUSED]
    );

    /** Simulated feature-flag service payload. */
    private static final Map<String, String> FEATURE_FLAGS = Map.of(
            "flags.pq_signatures", "ML-DSA-65", // [USED]
            "flags.password_scheme", "argon2id", // [USED]
            "flags.password_scheme.previous", "scrypt", // [UNUSED]
            "flags.jwt_alg", "ES384" // [USED]
    );

    /** Hard-coded last-resort defaults. */
    private static final Map<String, String> DEFAULTS = Map.of(
            "crypto.digest", "SHA-256", // [USED]
            "crypto.hmac", "HmacSHA256", // [USED]
            "crypto.cipher", "AES/CBC/PKCS5Padding", // [USED]
            "crypto.kdf", "PBKDF2WithHmacSHA256", // [USED]
            "crypto.signature", "SHA256withRSA", // [USED]
            "crypto.curve", "secp256r1", // [USED]
            "crypto.legacy.digest", "MD5" // [UNUSED]
    );

    private final Properties fileConfig;
    private final Function<String, String> env;

    public S13_RuntimeSettings(Properties fileConfig, Function<String, String> env) {
        this.fileConfig = fileConfig;
        this.env = env;
    }

    /** env ?? system property ?? file ?? db ?? flag ?? default */
    public String resolve(String key) {
        String envKey = key.toUpperCase().replace('.', '_');
        return Optional.ofNullable(env.apply(envKey))
                .or(() -> Optional.ofNullable(System.getProperty(key)))
                .or(() -> Optional.ofNullable(fileConfig.getProperty(key)))
                .or(() -> Optional.ofNullable(DATABASE_ROWS.get(key)))
                .or(() -> Optional.ofNullable(FEATURE_FLAGS.get(key)))
                .orElseGet(() -> DEFAULTS.get(key));
    }

    public String resolveOr(String key, String fallback) {
        String v = resolve(key);
        return v == null ? fallback : v;
    }

    public int resolveInt(String key, int fallback) {
        try {
            return Integer.parseInt(resolve(key));
        } catch (RuntimeException e) {
            return fallback;
        }
    }

    public String flag(String name) {
        return FEATURE_FLAGS.get("flags." + name);
    }

    public String databaseRow(String name) {
        return DATABASE_ROWS.get(name);
    }
}
