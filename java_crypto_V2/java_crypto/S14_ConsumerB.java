package com.acme.cryptoscan;

/*
 * Scenario s14 (consumer B) - cross_file
 * Access-token issuer. Uses S14_CryptoConfig constants directly (one level), uses some of them and
 * ignores the rest, and imports a helper symbol it never calls.
 */

import static com.acme.cryptoscan.S14_CryptoConfig.PASSWORD_ITERATIONS; // [USED]
import static com.acme.cryptoscan.S14_CryptoConfig.PASSWORD_KDF; // [USED]
import static com.acme.cryptoscan.S14_CryptoConfig.TOKEN_CURVE; // [USED]
import static com.acme.cryptoscan.S14_CryptoConfig.TOKEN_SIGNATURE; // [USED]
import static com.acme.cryptoscan.S14_CryptoConfig.LEGACY_SIGNATURE; // [UNUSED]
import static com.acme.cryptoscan.S14_CryptoHelper.legacySeal; // [UNUSED]

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class S14_ConsumerB {

    private final KeyPair signingKey;

    S14_ConsumerB() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // [USED]
        kpg.initialize(new ECGenParameterSpec(TOKEN_CURVE)); // [USED]
        this.signingKey = kpg.generateKeyPair(); // [USED]
    }

    byte[] issueToken(String subject) throws Exception {
        Signature s = Signature.getInstance(TOKEN_SIGNATURE); // [USED]
        s.initSign(signingKey.getPrivate()); // [USED]
        s.update(subject.getBytes(StandardCharsets.UTF_8)); // [USED]
        return s.sign(); // [USED]
    }

    byte[] deriveVerifier(char[] password, byte[] salt) throws Exception {
        SecretKeyFactory f = SecretKeyFactory.getInstance(PASSWORD_KDF); // [USED]
        return f.generateSecret(new PBEKeySpec(password, salt, PASSWORD_ITERATIONS, 512)).getEncoded(); // [USED]
    }

    String audit() {
        // The config also declares a legacy RSA signature name and a 3DES cipher; neither is wired in here. [COMMENT]
        return "token-sig=" + TOKEN_SIGNATURE + " curve=" + TOKEN_CURVE + " provider=" + S14_CryptoConfig.PROVIDER; // [USED]
    }

    public static void main(String[] args) throws Exception {
        S14_ConsumerB b = new S14_ConsumerB();
        System.out.println(b.issueToken("alice").length + b.deriveVerifier("pw".toCharArray(), new byte[16]).length);
        System.out.println(b.audit());
    }
}
