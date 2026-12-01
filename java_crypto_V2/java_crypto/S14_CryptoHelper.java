package com.acme.cryptoscan;

/*
 * Scenario s14 (helper module) - cross_file
 * Wrapper that re-exports S14_CryptoConfig values behind methods. ConsumerA only ever talks to this [COMMENT]
 * class, so its algorithms are two levels away from the string literal.
 */

import java.security.MessageDigest;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec; // [USED]
import javax.crypto.spec.SecretKeySpec;

public final class S14_CryptoHelper {

    private static final SecureRandom RNG = new SecureRandom(); // [USED]

    private S14_CryptoHelper() {}

    /** Re-export: consumer -> helper -> config. */
    public static String digestName() {
        return S14_CryptoConfig.DEFAULT_DIGEST; // [USED]
    }

    public static String archiveDigestName() {
        return S14_CryptoConfig.DIGEST_PROFILES.get("archive"); // [USED]
    }

    /** Re-exported but no consumer calls it. */
    public static String legacyDigestName() {
        return S14_CryptoConfig.LEGACY_DIGEST; // [UNUSED]
    }

    public static byte[] digest(byte[] data) throws Exception {
        return MessageDigest.getInstance(digestName()).digest(data); // [USED]
    }

    public static byte[] archiveDigest(byte[] data) throws Exception {
        return MessageDigest.getInstance(archiveDigestName()).digest(data); // [USED]
    }

    public static byte[] hmac(byte[] key, byte[] data) throws Exception { // [USED]
        Mac mac = Mac.getInstance(S14_CryptoConfig.DEFAULT_HMAC); // [USED]
        mac.init(new SecretKeySpec(key, S14_CryptoConfig.DEFAULT_HMAC)); // [USED]
        return mac.doFinal(data); // [USED]
    }

    public static SecretKey newDataKey() throws Exception {
        String algo = S14_CryptoConfig.DEFAULT_CIPHER.split("/")[0]; // [USED]
        KeyGenerator kg = KeyGenerator.getInstance(algo); // [USED]
        kg.init(S14_CryptoConfig.DEFAULT_KEY_BITS, RNG); // [USED]
        return kg.generateKey(); // [USED]
    }

    public static byte[] seal(SecretKey key, byte[] plaintext) throws Exception {
        byte[] nonce = new byte[12];
        RNG.nextBytes(nonce); // [USED]
        Cipher c = Cipher.getInstance(S14_CryptoConfig.DEFAULT_CIPHER); // [USED]
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce)); // [USED]
        byte[] ct = c.doFinal(plaintext); // [USED]
        byte[] out = new byte[nonce.length + ct.length];
        System.arraycopy(nonce, 0, out, 0, nonce.length);
        System.arraycopy(ct, 0, out, nonce.length, ct.length);
        return out;
    }

    /** Wrapper around a legacy cipher that no consumer invokes any more.  [COMMENT] */
    public static byte[] legacySeal(SecretKey key, byte[] plaintext) throws Exception {
        Cipher c = Cipher.getInstance(S14_CryptoConfig.LEGACY_CIPHER); // [UNUSED]
        c.init(Cipher.ENCRYPT_MODE, key); // [UNUSED]
        return c.doFinal(plaintext); // [UNUSED]
    }
}
