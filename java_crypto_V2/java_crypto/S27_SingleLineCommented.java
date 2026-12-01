// [COMMENT] entire file is commented out with SINGLE-LINE comments (scenario s27)
// Condensed account-service crypto. Nothing below is compiled or executed.
//
// package com.acme.cryptoscan;
//
// import java.nio.charset.StandardCharsets;
// import java.security.MessageDigest;
// import java.security.SecureRandom;
// import java.util.Base64;
// import javax.crypto.Cipher;
// import javax.crypto.Mac;
// import javax.crypto.SecretKeyFactory;
// import javax.crypto.spec.GCMParameterSpec;
// import javax.crypto.spec.PBEKeySpec;
// import javax.crypto.spec.SecretKeySpec;
//
// public class S27_AccountServiceCommented {
//
//     private static final String PASSWORD_KDF = "PBKDF2WithHmacSHA256"; // [COMMENT]
//     private static final String SESSION_MAC = "HmacSHA256"; // [COMMENT]
//     private static final String PII_CIPHER = "AES/GCM/NoPadding"; // [COMMENT]
//     private static final String LEGACY_DIGEST = "MD5"; // [COMMENT]
//     private static final String UPLOAD_DIGEST = "SHA-256"; // [COMMENT]
//     private static final SecureRandom RNG = new SecureRandom(); // [COMMENT]
//
//     static byte[] hashPassword(char[] pw, byte[] salt) throws Exception {
//         PBEKeySpec spec = new PBEKeySpec(pw, salt, 310_000, 256);
//         return SecretKeyFactory.getInstance(PASSWORD_KDF).generateSecret(spec).getEncoded(); // [COMMENT]
//     }
//
//     static boolean legacyMatches(String pw, String storedHex) throws Exception {
//         byte[] d = MessageDigest.getInstance(LEGACY_DIGEST).digest(pw.getBytes(StandardCharsets.UTF_8)); // [COMMENT]
//         return storedHex.equalsIgnoreCase(java.util.HexFormat.of().formatHex(d));
//     }
//
//     static String sessionToken(byte[] key, String userId) throws Exception {
//         Mac mac = Mac.getInstance(SESSION_MAC); // [COMMENT]
//         mac.init(new SecretKeySpec(key, SESSION_MAC)); // [COMMENT]
//         return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(userId.getBytes(StandardCharsets.UTF_8)));
//     }
//
//     static byte[] encryptPii(byte[] key, byte[] plain) throws Exception {
//         byte[] iv = new byte[12];
//         RNG.nextBytes(iv);
//         Cipher c = Cipher.getInstance(PII_CIPHER); // [COMMENT]
//         c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv)); // [COMMENT]
//         return c.doFinal(plain);
//     }
//
//     static byte[] uploadChecksum(byte[] body) throws Exception {
//         return MessageDigest.getInstance(UPLOAD_DIGEST).digest(body); // [COMMENT]
//     }
//
//     // webhook for old partners still signs with HMAC-SHA1
//     static byte[] partnerSignature(byte[] key, byte[] body) throws Exception {
//         Mac mac = Mac.getInstance("HmacSHA1"); // [COMMENT]
//         mac.init(new SecretKeySpec(key, "HmacSHA1")); // [COMMENT]
//         return mac.doFinal(body);
//     }
// }
