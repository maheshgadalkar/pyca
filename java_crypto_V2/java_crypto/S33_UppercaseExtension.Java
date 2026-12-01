package com.acme.cryptoscan;

/*
 * Scenario s33 - uppercase_extension
 * Small file saved with the extension ".Java" (capital J) to test the scanner's extension handling.
 * Four live algorithms and one declared-but-unused one.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class S33_UppercaseExtension {

    private static final String LEGACY = "MD5"; // [UNUSED]

    public static byte[] digest(String text) throws Exception {
        return MessageDigest.getInstance("SHA-512").digest(text.getBytes(StandardCharsets.UTF_8)); // [USED]
    }

    public static byte[] mac(byte[] key, byte[] body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA384"); // [USED]
        mac.init(new SecretKeySpec(key, "HmacSHA384")); // [USED]
        return mac.doFinal(body);
    }

    public static byte[] seal(byte[] key, byte[] iv, byte[] plain) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); // [USED]
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv)); // [USED]
        return cipher.doFinal(plain);
    }

    public static byte[] legacyCbc(byte[] key, byte[] plain) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding"); // [USED]
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DESede")); // [USED]
        return cipher.doFinal(plain);
    }
}
