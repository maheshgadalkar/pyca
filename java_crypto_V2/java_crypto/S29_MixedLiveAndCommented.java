package com.acme.cryptoscan;

/*
 * Scenario s29 - mixed_live_and_commented
 * A live invoice-export service that also carries commented-out crypto lines, disabled blocks,
 * Javadoc that names algorithms, and trailing comments that mention a different algorithm than
 * the live call on the same line (each real line keeps exactly one status).
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Invoice export. Archives are protected with AES-256-GCM. [COMMENT]
 * Earlier releases used AES-128-CBC with PKCS5 padding and an MD5 file checksum. [COMMENT]
 */
public final class S29_MixedLiveAndCommented {

    private static final String LIVE_DIGEST = "SHA-256"; // [USED]
    // private static final String OLD_DIGEST = "MD5"; // [COMMENT]

    private S29_MixedLiveAndCommented() {}

    /** Checksum used in the manifest; was SHA-1 before 2024. [COMMENT] */
    static String manifestChecksum(byte[] body) throws Exception {
        // MessageDigest md = MessageDigest.getInstance("SHA-1"); // [COMMENT]
        MessageDigest md = MessageDigest.getInstance(LIVE_DIGEST); // [USED]
        return Base64.getEncoder().encodeToString(md.digest(body));
    }

    static byte[] encryptArchive(byte[] key, byte[] iv, byte[] plain) throws Exception {
        // Cipher old = Cipher.getInstance("AES/CBC/PKCS5Padding"); // [COMMENT]
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); // [USED]
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv)); // [USED]
        return c.doFinal(plain);
    }

    /*
     * Disabled while the partner API is being rewritten:
     *
     * static byte[] partnerSignature(byte[] key, byte[] body) throws Exception {
     *     Mac mac = Mac.getInstance("HmacSHA1"); // [COMMENT]
     *     mac.init(new SecretKeySpec(key, "HmacSHA1")); // [COMMENT]
     *     return mac.doFinal(body);
     * }
     */

    static byte[] partnerSignature(byte[] key, byte[] body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256"); // [USED]
        mac.init(new SecretKeySpec(key, "HmacSHA256")); // [USED]
        return mac.doFinal(body);
    }

    static byte[] sign(java.security.PrivateKey key, byte[] body) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA"); // [USED]
        s.initSign(key);
        s.update(body);
        return s.sign();
    }

    // The next two lines each hold one live call; the neighbouring comment is separate.
    // was: SHA512withRSA [COMMENT]
    static final String SIGNATURE_PROFILE = "SHA384withECDSA"; // [UNUSED]

    static String describe() {
        // log text only, no crypto call: "digest=MD5 cipher=DES"
        String banner = "export-service started"; // plain text
        return banner + " (" + LIVE_DIGEST + ")";
    }

    public static void main(String[] args) throws Exception {
        byte[] body = "invoice-2026-10".getBytes(StandardCharsets.UTF_8);
        System.out.println(manifestChecksum(body));
        System.out.println(partnerSignature(new byte[32], body).length);
        System.out.println(describe());
    }
}
