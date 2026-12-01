// [COMMENT] entire file is commented out with a BLOCK comment (scenario s28)
// Condensed licence-signing and firmware-verification crypto. Nothing below is compiled or executed.
/*
package com.acme.cryptoscan;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class S28_LicenceSignerCommented {

    private static final String SIGNATURE_ALG = "SHA256withECDSA"; // [COMMENT]
    private static final String CURVE = "secp256r1"; // [COMMENT]
    private static final String FIRMWARE_DIGEST = "SHA-384"; // [COMMENT]
    private static final String KEY_WRAP = "AESWrap"; // [COMMENT]
    private static final String LEGACY_SIGNATURE = "SHA1withRSA"; // [COMMENT]
    private static final int RSA_BITS = 2048; // [COMMENT]

    static java.security.KeyPair newSigningKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // [COMMENT]
        kpg.initialize(new ECGenParameterSpec(CURVE)); // [COMMENT]
        return kpg.generateKeyPair();
    }

    static byte[] signLicence(PrivateKey key, String licenceJson) throws Exception {
        Signature s = Signature.getInstance(SIGNATURE_ALG); // [COMMENT]
        s.initSign(key);
        s.update(licenceJson.getBytes(StandardCharsets.UTF_8));
        return s.sign();
    }

    static boolean verifyFirmware(byte[] image, byte[] expected) throws Exception {
        MessageDigest md = MessageDigest.getInstance(FIRMWARE_DIGEST); // [COMMENT]
        return MessageDigest.isEqual(md.digest(image), expected);
    }

    static byte[] deriveSharedKey(PrivateKey mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH"); // [COMMENT]
        ka.init(mine);
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    static byte[] wrapKey(SecretKeySpec kek, SecretKeySpec cek) throws Exception {
        Cipher c = Cipher.getInstance(KEY_WRAP); // [COMMENT]
        c.init(Cipher.WRAP_MODE, kek);
        return c.wrap(cek);
    }

    // retired: RSA-2048 PKCS#1 v1.5 licence signatures
    static boolean legacyVerify(byte[] spki, byte[] msg, byte[] sig) throws Exception {
        PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(spki)); // [COMMENT]
        Signature s = Signature.getInstance(LEGACY_SIGNATURE); // [COMMENT]
        s.initVerify(pub);
        s.update(msg);
        return s.verify(sig);
    }

    static byte[] telemetryMac(byte[] key, byte[] body) throws Exception {
        Mac m = Mac.getInstance("HmacSHA512"); // [COMMENT]
        m.init(new SecretKeySpec(key, "HmacSHA512")); // [COMMENT]
        return m.doFinal(body);
    }
}
*/
