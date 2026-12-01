package com.acme.cryptoscan;

/*
 * Scenario s19 - comments_and_strings
 * Release-notes / documentation helper. Cryptographic algorithm names appear ONLY inside comments,
 * Javadoc, string literals that are printed or logged, exception messages, markdown held in strings
 * and disabled code blocks. There is no live cryptographic call in this file.
 */

import java.util.List;
import java.util.logging.Logger;

public final class S19_CommentsAndStrings {

    private static final Logger LOG = Logger.getLogger("release-notes");

    /**
     * Describes the cryptographic posture of the 4.2 release.
     * <p>
     * Passwords moved from bcrypt (cost 10) to Argon2id (t=3, m=64 MiB, p=4). [COMMENT]
     * Tokens are signed with ES256; RS256 remains for legacy partners. [COMMENT]
     * PII columns use AES-256-GCM; the AES-128-CBC decrypt path is retained until Q3. [COMMENT]
     * TLS 1.0 and TLS 1.1 were removed; TLS_RSA_WITH_3DES_EDE_CBC_SHA is no longer offered. [COMMENT]
     */
    private S19_CommentsAndStrings() {}

    // Single-line comments mentioning algorithms:
    // The old checksum job used MD5 and SHA-1; both are gone. [COMMENT]
    // Webhooks: HMAC-SHA256 only (HMAC-SHA1 removed 2025-11-01). [COMMENT]
    // Key exchange: X25519 preferred, P-256 fallback, X25519MLKEM768 behind a flag. [COMMENT]

    /*
     * Block comment with a disabled code fragment:
     *   MessageDigest md = MessageDigest.getInstance("SHA-1"); [COMMENT]
     *   Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding"); [COMMENT]
     *   KeyPairGenerator.getInstance("RSA").initialize(1024); [COMMENT]
     */

    static final String RELEASE_NOTES_MD = ""
            + "## Security\n"
            + "- Password hashing: bcrypt -> Argon2id\n" // [COMMENT]
            + "- JWT: added EdDSA (Ed25519), removed HS256 for third parties\n" // [COMMENT]
            + "- Storage: AES-256-GCM everywhere, ChaCha20-Poly1305 on ARM without AES-NI\n" // [COMMENT]
            + "- PQC pilot: ML-KEM-768 hybrid key exchange on the edge\n"; // [COMMENT]

    static final List<String> FAQ = List.of(
            "Q: Which hash do you use for file integrity? A: SHA-256, with SHA-512 for archives.", // [COMMENT]
            "Q: Do you still support RC4 or DES? A: No, both were removed in 3.0.", // [COMMENT]
            "Q: Which curves? A: secp256r1, secp384r1 and Ed25519." // [COMMENT]
    );

    static String describeAlgorithmPolicy() {
        String policy = "Allowed: AES-GCM, ChaCha20-Poly1305, RSA-OAEP-256, ECDSA P-256, Ed25519, Argon2id, HKDF-SHA256"; // [COMMENT]
        String denied = "Denied: MD5, SHA-1, DES, 3DES, RC4, Blowfish, RSA-1024, PKCS#1 v1.5 encryption"; // [COMMENT]
        LOG.info(policy);
        LOG.info(denied);
        return policy + "\n" + denied;
    }

    static void failIfLegacy(String requestedAlgorithm) {
        if (requestedAlgorithm.equalsIgnoreCase("legacy")) {
            throw new IllegalArgumentException("Legacy profile (MD5 / SHA-1 / DES / RC4) is disabled; use SHA-256 or AES-GCM"); // [COMMENT]
        }
    }

    static String helpText() {
        return """
                acme-cli crypto options
                  --digest <name>     one of SHA-256, SHA-512, SHA3-256 (default SHA-256) [COMMENT]
                  --cipher <name>     one of AES-256-GCM, ChaCha20-Poly1305 [COMMENT]
                  --kdf <name>        one of Argon2id, scrypt, PBKDF2-HMAC-SHA256 [COMMENT]
                  --legacy            enables MD5 and 3DES for migration only [COMMENT]
                """; // text block: option names only, nothing is instantiated here [COMMENT]
    }

    // TODO(security): evaluate SLH-DSA-SHA2-128s for firmware signing once the HSM supports it. [COMMENT]
    // FIXME: the BLAKE2b benchmark numbers in docs/perf.md are stale. [COMMENT]

    public static void main(String[] args) {
        System.out.println(RELEASE_NOTES_MD);
        FAQ.forEach(System.out::println);
        System.out.println(describeAlgorithmPolicy());
        failIfLegacy("modern");
        System.out.println(helpText());
        System.out.println("Checksums computed with SHA-256 (see docs)"); // [COMMENT]
        System.err.println("WARN: RSA-2048 keys expire in 2030; plan the ML-DSA migration"); // [COMMENT]
    }
}
